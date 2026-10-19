-- E4-S7 (ADR-0035 §4, ADR-0059): failover a la API para trabajo crítico, apagado por defecto.
-- 1. `role_failover_policies`: la publica el worker desde `[failover]` de `policies/quota.toml`
--    (DELETE + INSERT). Sin filas, apagado: el comportamiento es el de ADR-0033.
-- 2. `quota_failovers`: una fila por corrida que salió por la API (append-only para la app). El
--    tope `max_runs_per_hold` cuenta por tramo de hold (holds `exhausted` contiguos), no por fila
--    de `role_holds`: un rechazo que se repite no reabre el cupo.
-- 3. `quota_failover_denial(job, ahora)`: NULL si el job puede correr por la API; si no, el
--    motivo. `job_dispatchable` lo usa como excepción al hold (parte de 20261016100000, L-340).

CREATE TABLE role_failover_policies (
    role text PRIMARY KEY CHECK (role <> ''),
    -- NULL: el rol no declara perfil API (no hay failover, motivo `no_api_profile`).
    api_profile text CHECK (api_profile ~ '^[A-Za-z0-9_.-]{1,128}$'),
    max_runs_per_hold smallint NOT NULL CHECK (max_runs_per_hold BETWEEN 1 AND 10),
    updated_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON role_failover_policies FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON role_failover_policies TO agentkernel_app;

-- Hold `exhausted`: nada pasa (`min_priority = 4`) y no es una liberación.
CREATE FUNCTION role_hold_exhausted(h role_holds) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT h.min_priority = 4 AND h.reason IN ('quota', 'usage_limit')
$$;

-- Inicio del tramo del último hold del rol: el hold `exhausted` más viejo de la cadena que
-- termina en el último, donde cada uno nació antes de que venciera el anterior. NULL si el
-- último hold no está `exhausted`.
CREATE FUNCTION role_hold_stretch_seq(p_tenant_id uuid, p_role text) RETURNS bigint
LANGUAGE plpgsql STABLE AS $$
DECLARE
    v_cur role_holds%ROWTYPE;
    v_prev role_holds%ROWTYPE;
    v_steps integer := 0;
BEGIN
    SELECT * INTO v_cur FROM role_holds h
    WHERE h.tenant_id = p_tenant_id AND h.role = p_role
    ORDER BY h.seq DESC LIMIT 1;
    IF v_cur.id IS NULL OR NOT role_hold_exhausted(v_cur) THEN
        RETURN NULL;
    END IF;
    -- Tope duro: una cadena más larga se corta (cada hold dura al menos minutos).
    WHILE v_steps < 1000 LOOP
        v_prev := NULL;
        SELECT * INTO v_prev FROM role_holds h
        WHERE h.tenant_id = p_tenant_id AND h.role = p_role AND h.seq < v_cur.seq
        ORDER BY h.seq DESC LIMIT 1;
        EXIT WHEN v_prev.id IS NULL OR NOT role_hold_exhausted(v_prev)
            OR v_prev.until <= v_cur.created_at;
        v_cur := v_prev;
        v_steps := v_steps + 1;
    END LOOP;
    RETURN v_cur.seq;
END
$$;

CREATE TABLE quota_failovers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    job_id uuid NOT NULL UNIQUE REFERENCES jobs (id),
    issue_id uuid NOT NULL REFERENCES issues (id),
    run_id uuid NOT NULL UNIQUE REFERENCES runs (id),
    hold_id uuid NOT NULL REFERENCES role_holds (id),
    -- Los fija el trigger: inicio del tramo y lugar dentro del tope.
    stretch_seq bigint NOT NULL,
    slot smallint NOT NULL CHECK (slot BETWEEN 1 AND 10),
    profile text NOT NULL CHECK (profile ~ '^[A-Za-z0-9_.-]{1,128}$'),
    estimate_weighted bigint NOT NULL CHECK (estimate_weighted >= 0),
    estimate_cost_micros bigint CHECK (estimate_cost_micros >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Respaldo del tope ante dos inserciones que compiten sin el lock del checkout.
    CONSTRAINT quota_failovers_one_per_slot UNIQUE (tenant_id, role, stretch_seq, slot)
);

REVOKE ALL ON quota_failovers FROM PUBLIC;
GRANT SELECT, INSERT ON quota_failovers TO agentkernel_app;

-- El tope vive en la base (L-064): el hold tiene que ser el último del rol y estar `exhausted`,
-- la política tiene que existir con perfil API y el tramo no puede estar lleno.
CREATE FUNCTION quota_failovers_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_hold role_holds%ROWTYPE;
    v_policy role_failover_policies%ROWTYPE;
    v_used integer;
BEGIN
    NEW.created_at := now();
    SELECT * INTO v_hold FROM role_holds h
    WHERE h.tenant_id = NEW.tenant_id AND h.role = NEW.role
    ORDER BY h.seq DESC LIMIT 1;
    IF v_hold.id IS DISTINCT FROM NEW.hold_id OR NOT role_hold_exhausted(v_hold) THEN
        RAISE EXCEPTION 'quota_failovers: el hold no es el último exhausted del rol'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO v_policy FROM role_failover_policies p WHERE p.role = NEW.role;
    IF v_policy.role IS NULL OR v_policy.api_profile IS DISTINCT FROM NEW.profile THEN
        RAISE EXCEPTION 'quota_failovers: el rol no tiene failover a ese perfil'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.stretch_seq := role_hold_stretch_seq(NEW.tenant_id, NEW.role);
    SELECT count(*) INTO v_used FROM quota_failovers f
    WHERE f.tenant_id = NEW.tenant_id AND f.role = NEW.role AND f.stretch_seq = NEW.stretch_seq;
    IF v_used >= v_policy.max_runs_per_hold THEN
        RAISE EXCEPTION 'quota_failovers: tope max_runs_per_hold alcanzado'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.slot := v_used + 1;
    RETURN NEW;
END
$$;
CREATE TRIGGER quota_failovers_insert_guard BEFORE INSERT ON quota_failovers
    FOR EACH ROW EXECUTE FUNCTION quota_failovers_insert_guard();

-- La marca de failover en `runs.profile` no se borra ni se cambia: es lo que dice que la
-- corrida se pagó por la API y por qué.
CREATE FUNCTION runs_failover_profile_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.profile->>'reason' = 'quota_failover' AND NEW.profile IS DISTINCT FROM OLD.profile THEN
        RAISE EXCEPTION 'runs: el perfil de una corrida de failover no cambia'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER runs_failover_profile_guard BEFORE UPDATE OF profile ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_failover_profile_guard();

-- Costo estimado de una corrida del rol: media exponencial (alfa 0,3) de los tokens ponderados
-- de sus últimas 20 corridas, primero con `p_profile` y, sin historia de ese perfil, con
-- cualquiera (los tokens ponderados son comparables entre proveedores, E5-S1). El costo en
-- micros solo sale de corridas del perfil. Estimación local: nunca dato del proveedor.
CREATE FUNCTION role_failover_estimate(
    p_tenant_id uuid, p_role text, p_profile text, OUT weighted bigint, OUT cost_micros bigint
)
LANGUAGE sql STABLE AS $$
    WITH recent AS (
        SELECT l.run_id, l.profile, l.weighted_tokens, l.cost_micros, l.recorded_at
        FROM ledger_entries l
        WHERE l.tenant_id = p_tenant_id AND l.role = p_role
        ORDER BY l.recorded_at DESC
        LIMIT 400
    ), per_run AS (
        SELECT r.run_id, bool_or(r.profile = p_profile) AS same_profile,
            sum(r.weighted_tokens) AS w, sum(r.cost_micros) AS c, max(r.recorded_at) AS t
        FROM recent r GROUP BY r.run_id
    ), source AS (
        SELECT p.* FROM per_run p
        WHERE p.same_profile OR NOT EXISTS (SELECT 1 FROM per_run x WHERE x.same_profile)
    ), ranked AS (
        SELECT s.*, (row_number() OVER (ORDER BY s.t DESC, s.run_id) - 1) AS rn
        FROM source s
    ), last20 AS (
        SELECT r.*, power(0.7, r.rn) AS k FROM ranked r WHERE r.rn < 20
    )
    SELECT
        CASE WHEN count(*) = 0 THEN NULL
             ELSE ceil(sum(w * k) / sum(k))::bigint END,
        CASE WHEN bool_and(same_profile) AND count(*) > 0 AND count(c) = count(*)
             THEN ceil(sum(c * k) / sum(k))::bigint END
    FROM last20
$$;

-- Presupuestos que alcanzan al issue (tenant, rol, objetivo) y el remanente más chico hasta el
-- umbral duro. Con `budgets = 0` no hay techo: el failover no corre (ADR-0059 §2).
CREATE FUNCTION issue_budget_remaining(
    p_issue_id uuid, p_now timestamptz, OUT budgets integer, OUT remaining bigint
)
LANGUAGE sql STABLE AS $$
    SELECT count(*)::integer,
        min(GREATEST(b.limit_weighted * b.hard_pct / 100 - s.weighted, 0))::bigint
    FROM issues i
    JOIN budgets b ON b.tenant_id = i.tenant_id
    CROSS JOIN LATERAL budget_spent(b, p_now) s
    WHERE i.id = p_issue_id
      AND (b.scope_kind = 'tenant'
           OR (b.scope_kind = 'role' AND b.scope_id = i.role)
           OR (b.scope_kind = 'objective' AND b.scope_id = i.objective_id::text))
$$;

-- NULL: el job corre por la API. Si no, el primer motivo que lo impide (ADR-0059 §2).
CREATE FUNCTION quota_failover_denial(j jobs, p_now timestamptz) RETURNS text
LANGUAGE plpgsql STABLE COST 1000 AS $$
DECLARE
    v_policy role_failover_policies%ROWTYPE;
    v_hold role_holds%ROWTYPE;
    v_stretch bigint;
    v_used integer;
    v_budgets integer;
    v_remaining bigint;
    v_estimate bigint;
BEGIN
    SELECT * INTO v_policy FROM role_failover_policies p WHERE p.role = j.role;
    IF v_policy.role IS NULL THEN
        RETURN 'disabled';
    END IF;
    IF job_severity(j) < 3 THEN
        RETURN 'not_critical';
    END IF;
    SELECT * INTO v_hold FROM role_holds h
    WHERE h.tenant_id = j.tenant_id AND h.role = j.role
    ORDER BY h.seq DESC LIMIT 1;
    IF v_hold.id IS NULL OR NOT role_hold_exhausted(v_hold) OR v_hold.until <= p_now THEN
        RETURN 'not_exhausted';
    END IF;
    IF v_policy.api_profile IS NULL THEN
        RETURN 'no_api_profile';
    END IF;
    v_stretch := role_hold_stretch_seq(j.tenant_id, j.role);
    SELECT count(*) INTO v_used FROM quota_failovers f
    WHERE f.tenant_id = j.tenant_id AND f.role = j.role AND f.stretch_seq = v_stretch;
    IF v_used >= v_policy.max_runs_per_hold THEN
        RETURN 'max_runs_per_hold';
    END IF;
    SELECT r.budgets, r.remaining INTO v_budgets, v_remaining
    FROM issue_budget_remaining(j.issue_id, p_now) r;
    IF COALESCE(v_budgets, 0) = 0 THEN
        RETURN 'no_budget';
    END IF;
    SELECT e.weighted INTO v_estimate
    FROM role_failover_estimate(j.tenant_id, j.role, v_policy.api_profile) e;
    IF v_estimate IS NULL THEN
        RETURN 'no_estimate';
    END IF;
    IF v_estimate > v_remaining THEN
        RETURN 'insufficient_budget';
    END IF;
    RETURN NULL;
END
$$;

-- Parte de 20261016100000 (L-340) y conserva todas sus condiciones. Única novedad: el hold de
-- cuota deja pasar el job que sale por failover a la API.
CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT role_is_paused(j.tenant_id, j.role, p_now)
        AND issue_exhausted_budget(j.issue_id, p_now) IS NULL
        AND (NOT role_held(j.tenant_id, j.role, job_severity(j), p_now)
             OR quota_failover_denial(j, p_now) IS NULL)
        AND NOT quota_probe_busy(j.tenant_id, j.role, p_now)
        AND job_batch_released(j, p_now)
$$;
