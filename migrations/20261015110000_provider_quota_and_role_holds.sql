-- E4-S6 (ADR-0033 §1, ADR-0034 §3, ADR-0035 §1): cuota de la suscripción proactiva.
-- 1. `provider_quota`: última `rate_limit_event` por (tenant, perfil, limit_type) y la EWMA
--    del costo por corrida de cada rol. Solo la reemplaza una observación más nueva.
-- 2. `role_holds`: holds append-only; vale la fila más nueva del rol. Reemplaza a la pausa
--    `subscription_quota` de `role_pauses` (que queda solo para filas históricas).
-- 3. `job_dispatchable` suma el hold (por severidad del job) y la sonda tras un hold vencido.
-- 4. Las corridas cortadas por cuota no cuentan para el breaker ni para el tope diario
--    (eso último lo hace `runs::count_started_since`, por `driver_outcome`).

CREATE TABLE provider_quota (
    tenant_id uuid NOT NULL,
    profile text NOT NULL CHECK (profile ~ '^[A-Za-z0-9_.-]{1,128}$'),
    limit_type text NOT NULL CHECK (limit_type ~ '^[a-z0-9_]{1,64}$'),
    status text NOT NULL CHECK (status IN ('allowed', 'allowed_warning', 'rejected')),
    utilization double precision CHECK (utilization >= 0 AND utilization <= 1),
    resets_at timestamptz,
    observed_at timestamptz NOT NULL,
    run_id uuid REFERENCES runs (id),
    cost_ewma jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant_id, profile, limit_type),
    CONSTRAINT provider_quota_reset_bounded CHECK (
        resets_at IS NULL OR resets_at <= observed_at + interval '8 days'
    )
);

CREATE FUNCTION provider_quota_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_bad integer;
BEGIN
    IF NEW.observed_at > now() + interval '5 seconds' THEN
        RAISE EXCEPTION 'provider_quota: observed_at en el futuro'
            USING ERRCODE = 'check_violation';
    END IF;
    IF jsonb_typeof(NEW.cost_ewma) <> 'object' THEN
        RAISE EXCEPTION 'provider_quota: cost_ewma debe ser un objeto'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT count(*) INTO v_bad FROM jsonb_each(NEW.cost_ewma) e
    WHERE jsonb_typeof(e.value) <> 'number'
       OR (e.value #>> '{}')::double precision < 0
       OR (e.value #>> '{}')::double precision > 1;
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'provider_quota: cost_ewma fuera de 0..1'
            USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id <> OLD.tenant_id OR NEW.profile <> OLD.profile
            OR NEW.limit_type <> OLD.limit_type THEN
            RAISE EXCEPTION 'provider_quota: la clave es inmutable'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.observed_at < OLD.observed_at THEN
            RAISE EXCEPTION 'provider_quota: una observación más vieja no reemplaza a una nueva'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER provider_quota_guard BEFORE INSERT OR UPDATE ON provider_quota
    FOR EACH ROW EXECUTE FUNCTION provider_quota_guard();

GRANT SELECT, INSERT ON provider_quota TO agentkernel_app;
GRANT UPDATE (status, utilization, resets_at, observed_at, run_id, cost_ewma)
    ON provider_quota TO agentkernel_app;

CREATE TABLE role_holds (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Orden total entre filas de una misma transacción (comparten now(), L-150).
    seq bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    profile text NOT NULL CHECK (profile ~ '^[A-Za-z0-9_.-]{1,128}$'),
    reason text NOT NULL CHECK (reason IN ('quota', 'usage_limit', 'release')),
    min_priority smallint NOT NULL CHECK (min_priority BETWEEN 0 AND 4),
    until timestamptz NOT NULL,
    backoff_step smallint CHECK (backoff_step BETWEEN 1 AND 16),
    run_id uuid REFERENCES runs (id),
    details jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT role_holds_release_shape CHECK ((reason = 'release') = (min_priority = 0)),
    CONSTRAINT role_holds_backoff_only_usage_limit CHECK (
        backoff_step IS NULL OR reason = 'usage_limit'
    )
);
CREATE INDEX role_holds_latest ON role_holds (tenant_id, role, seq DESC);

-- Nace ahora, con `until` futuro y acotado (un hold no puede ser indefinido); la liberación
-- vence en el acto. Sin UPDATE ni DELETE para la app: un hold no se edita ni se borra.
CREATE FUNCTION role_holds_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.created_at := now();
    IF NEW.reason = 'release' THEN
        NEW.until := now();
    ELSIF NEW.until <= now() OR NEW.until > now() + interval '8 days' THEN
        RAISE EXCEPTION 'role_holds: until fuera de rango (futuro, hasta 8 días)'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER role_holds_insert_guard BEFORE INSERT ON role_holds
    FOR EACH ROW EXECUTE FUNCTION role_holds_insert_guard();

GRANT SELECT, INSERT ON role_holds TO agentkernel_app;

-- El trabajo de `p_priority` (severidad 0..3) del rol espera por el hold vigente.
CREATE FUNCTION role_held(p_tenant_id uuid, p_role text, p_priority integer, p_now timestamptz)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT COALESCE((
        SELECT h.until > p_now AND p_priority < h.min_priority
        FROM role_holds h
        WHERE h.tenant_id = p_tenant_id AND h.role = p_role
        ORDER BY h.seq DESC LIMIT 1
    ), false)
$$;

-- Perfil del último hold del rol (NULL si nunca tuvo uno).
CREATE FUNCTION role_hold_profile(p_tenant_id uuid, p_role text) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT h.profile FROM role_holds h
    WHERE h.tenant_id = p_tenant_id AND h.role = p_role
    ORDER BY h.seq DESC LIMIT 1
$$;

-- Sonda (ADR-0034 §3): el último hold del rol venció y todavía no hay una observación del
-- perfil posterior al vencimiento. Mientras tanto, un solo job arrendado por perfil.
CREATE FUNCTION quota_probe_busy(p_tenant_id uuid, p_role text, p_now timestamptz)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    WITH last AS (
        SELECT h.profile, h.until, h.min_priority FROM role_holds h
        WHERE h.tenant_id = p_tenant_id AND h.role = p_role
        ORDER BY h.seq DESC LIMIT 1
    )
    SELECT EXISTS (
        SELECT 1 FROM last l
        WHERE l.min_priority > 0 AND l.until <= p_now
          AND NOT EXISTS (
              SELECT 1 FROM provider_quota q
              WHERE q.tenant_id = p_tenant_id AND q.profile = l.profile
                AND q.observed_at > l.until
          )
          AND EXISTS (
              SELECT 1 FROM jobs j2
              WHERE j2.tenant_id = p_tenant_id AND j2.state = 'leased'
                AND role_hold_profile(j2.tenant_id, j2.role) = l.profile
          )
    )
$$;

CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT role_is_paused(j.tenant_id, j.role, p_now)
        AND issue_exhausted_budget(j.issue_id, p_now) IS NULL
        AND NOT role_held(j.tenant_id, j.role, job_severity(j), p_now)
        AND NOT quota_probe_busy(j.tenant_id, j.role, p_now)
$$;
