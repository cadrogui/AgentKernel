-- E5-S2 (presupuestos jerárquicos) y E5-S3 (circuit breaker), ADR-0022.
--
-- 1. `budgets`: techo de tokens ponderados (y opcionalmente de costo) por tenant, objetivo,
--    rol o procedimiento, por día o por mes (UTC). El consumo sale del ledger con SQL
--    (`budget_spent`, `budget_level`); nadie lo escribe a mano. La aplicación solo LEE
--    `budgets`: los límites los fija un operador humano con `set_budget` (rol
--    `agentkernel_operator`, que la aplicación no tiene).
-- 2. `issues.pause_reason`: por qué está `paused` (si y solo si). `paused → queued` es
--    del lado del dueño: `resume_budget_paused_issue` (el SQL verifica que el presupuesto
--    volvió a alcanzar) o `reset_issue_breaker` (humano, deja `breaker.reset`).
-- 3. `role_pauses`: pausas persistidas de un rol (breaker por rol y cuota de suscripción,
--    que antes vivía en memoria del worker, ADR-0018). La aplicación solo inserta; levantar
--    una pausa del breaker es humano (`reset_role_breaker`); la de cuota vence sola.
-- 4. `runs.progressed` se decide cuando el issue sale del ciclo de la corrida (después de
--    verificar, si pasa por `verifying`) y una vez fijado no cambia (`runs_guard`).
-- 5. `ledger_entries`: el asiento hereda rol y tenant de su corrida y `recorded_at` es la
--    hora de la base; así nadie esquiva un presupuesto atribuyendo uso a otro alcance o
--    a otro período.

-- ---------------------------------------------------------------------------------------
-- Roles
DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

-- ---------------------------------------------------------------------------------------
-- Presupuestos
CREATE TYPE budget_scope AS ENUM ('tenant', 'objective', 'role', 'procedure');
CREATE TYPE budget_period AS ENUM ('day', 'month');

CREATE TABLE budgets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    scope_kind budget_scope NOT NULL,
    scope_id text NOT NULL CHECK (btrim(scope_id) <> ''),
    period budget_period NOT NULL,
    limit_weighted bigint NOT NULL CHECK (limit_weighted > 0),
    limit_cost_micros bigint CHECK (limit_cost_micros > 0),
    soft_pct smallint NOT NULL DEFAULT 80,
    hard_pct smallint NOT NULL DEFAULT 100,
    updated_by text NOT NULL CHECK (btrim(updated_by) <> ''),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT budgets_pcts CHECK (soft_pct >= 1 AND soft_pct <= hard_pct AND hard_pct <= 100),
    CONSTRAINT budgets_tenant_scope CHECK (scope_kind <> 'tenant' OR scope_id = tenant_id::text),
    CONSTRAINT budgets_one_per_scope UNIQUE (tenant_id, scope_kind, scope_id, period)
);

CREATE FUNCTION budget_period_start(p_period budget_period, p_now timestamptz)
RETURNS timestamptz
LANGUAGE sql STABLE AS $$
    SELECT date_trunc(
        CASE p_period WHEN 'day' THEN 'day' ELSE 'month' END,
        p_now AT TIME ZONE 'UTC'
    ) AT TIME ZONE 'UTC'
$$;

-- Consumo del período en curso. `procedure`: el ledger todavía no atribuye uso a
-- procedimientos (llega con el gateway, E11); hasta entonces consume 0.
CREATE FUNCTION budget_spent(b budgets, p_now timestamptz, OUT weighted bigint, OUT cost bigint)
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(sum(l.weighted_tokens), 0)::bigint, COALESCE(sum(l.cost_micros), 0)::bigint
    FROM ledger_entries l
    WHERE l.tenant_id = b.tenant_id
      AND l.recorded_at >= budget_period_start(b.period, p_now)
      AND CASE b.scope_kind
            WHEN 'tenant' THEN true
            WHEN 'role' THEN l.role = b.scope_id
            WHEN 'objective' THEN EXISTS (
                SELECT 1 FROM runs r JOIN issues i ON i.id = r.issue_id
                WHERE r.id = l.run_id AND i.objective_id::text = b.scope_id)
            WHEN 'procedure' THEN false
          END
$$;

-- 'ok', 'soft' (cruzó soft_pct) o 'hard' (llegó a hard_pct): aritmética entera, sin redondeo.
CREATE FUNCTION budget_level(b budgets, p_now timestamptz) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN s.weighted * 100 >= b.limit_weighted * b.hard_pct
            OR (b.limit_cost_micros IS NOT NULL AND s.cost * 100 >= b.limit_cost_micros * b.hard_pct)
            THEN 'hard'
        WHEN s.weighted * 100 >= b.limit_weighted * b.soft_pct
            OR (b.limit_cost_micros IS NOT NULL AND s.cost * 100 >= b.limit_cost_micros * b.soft_pct)
            THEN 'soft'
        ELSE 'ok'
    END
    FROM budget_spent(b, p_now) s
$$;

-- Presupuesto agotado que alcanza al issue (tenant, objetivo o rol), o NULL. Con varios
-- alcances aplica el más restrictivo: basta uno agotado para no despachar.
CREATE FUNCTION issue_exhausted_budget(p_issue_id uuid, p_now timestamptz) RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT b.id
    FROM issues i JOIN budgets b ON b.tenant_id = i.tenant_id
    WHERE i.id = p_issue_id
      AND (b.scope_kind = 'tenant'
           OR (b.scope_kind = 'role' AND b.scope_id = i.role)
           OR (b.scope_kind = 'objective' AND b.scope_id = i.objective_id::text))
      AND budget_level(b, p_now) = 'hard'
    ORDER BY b.scope_kind, b.id
    LIMIT 1
$$;

-- Único camino para crear o cambiar un presupuesto: operador humano, con auditoría.
CREATE FUNCTION set_budget(
    p_tenant_id uuid,
    p_scope_kind budget_scope,
    p_scope_id text,
    p_period budget_period,
    p_limit_weighted bigint,
    p_limit_cost_micros bigint,
    p_soft_pct smallint,
    p_hard_pct smallint,
    p_human text
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid;
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' THEN
        RAISE EXCEPTION 'set_budget exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO public.budgets AS b (tenant_id, scope_kind, scope_id, period, limit_weighted,
        limit_cost_micros, soft_pct, hard_pct, updated_by)
    VALUES (p_tenant_id, p_scope_kind, p_scope_id, p_period, p_limit_weighted,
        p_limit_cost_micros, p_soft_pct, p_hard_pct, p_human)
    ON CONFLICT (tenant_id, scope_kind, scope_id, period) DO UPDATE
    SET limit_weighted = EXCLUDED.limit_weighted,
        limit_cost_micros = EXCLUDED.limit_cost_micros,
        soft_pct = EXCLUDED.soft_pct, hard_pct = EXCLUDED.hard_pct,
        updated_by = EXCLUDED.updated_by, updated_at = now()
    RETURNING b.id INTO v_id;
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'budget.set',
        'budget.set:' || v_id || ':' || gen_random_uuid(), gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('budget_id', v_id, 'scope_kind', p_scope_kind,
            'scope_id', p_scope_id, 'period', p_period, 'limit_weighted', p_limit_weighted,
            'limit_cost_micros', p_limit_cost_micros, 'soft_pct', p_soft_pct,
            'hard_pct', p_hard_pct, 'human', p_human),
        'internal:budgets/' || v_id
    );
    RETURN v_id;
END
$$;

REVOKE ALL ON FUNCTION set_budget(
    uuid, budget_scope, text, budget_period, bigint, bigint, smallint, smallint, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION set_budget(
    uuid, budget_scope, text, budget_period, bigint, bigint, smallint, smallint, text
) TO agentkernel_operator;

GRANT SELECT ON budgets TO agentkernel_app, agentkernel_operator;
GRANT USAGE ON SCHEMA public TO agentkernel_operator;

-- ---------------------------------------------------------------------------------------
-- Pausa del issue con motivo
CREATE TYPE issue_pause_reason AS ENUM ('budget_hard', 'no_progress', 'consecutive_failures');

ALTER TABLE issues
    ADD COLUMN pause_reason issue_pause_reason,
    -- Último reset humano del breaker: las corridas anteriores no cuentan para dispararlo.
    ADD COLUMN breaker_reset_at timestamptz;
-- Issues pausados antes de esta migración solo pudieron llegar por presupuesto (AbortBudget).
UPDATE issues SET pause_reason = 'budget_hard' WHERE state = 'paused';
ALTER TABLE issues ADD CONSTRAINT issues_pause_reason_iff_paused CHECK (
    (state = 'paused') = (pause_reason IS NOT NULL)
);
GRANT UPDATE (pause_reason) ON issues TO agentkernel_app;

CREATE OR REPLACE FUNCTION issues_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
    v_reset boolean;
BEGIN
    -- Dueño de la tabla (migraciones, funciones SECURITY DEFINER) frente a la aplicación.
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NEW.state <> OLD.state AND NOT issue_state_edge_allowed(OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'issues: transición % -> % inválida', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'blocked' AND NEW.state = 'queued' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: reabrir un issue bloqueado es una acción humana (reopen_issue)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'paused' AND NEW.state = 'queued' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: salir de paused es del presupuesto o de un humano (resume_budget_paused_issue, reset_issue_breaker)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'paused' AND NEW.state = 'paused'
        AND NEW.pause_reason IS DISTINCT FROM OLD.pause_reason THEN
        RAISE EXCEPTION 'issues: el motivo de una pausa no cambia mientras dura'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.breaker_reset_at IS DISTINCT FROM OLD.breaker_reset_at AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: breaker_reset_at solo lo fija reset_issue_breaker'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.attempts < OLD.attempts
        OR NEW.handled_seq < OLD.handled_seq
        OR NEW.last_event_seq < OLD.last_event_seq THEN
        RAISE EXCEPTION 'issues: attempts, handled_seq y last_event_seq solo suben'
            USING ERRCODE = 'check_violation';
    END IF;
    v_reset := (OLD.state = 'verifying' AND NEW.state = 'done')
        OR (OLD.state = 'blocked' AND NEW.state = 'queued');
    IF NEW.pending_reentries < OLD.pending_reentries AND NOT v_reset THEN
        RAISE EXCEPTION 'issues: pending_reentries solo se reinicia al cerrar o al reabrir'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION issues_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_origin_seq bigint;
BEGIN
    IF NEW.state <> 'open' THEN
        RAISE EXCEPTION 'issues: un issue nace en open (llegó %)', NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.attempts <> 0 OR NEW.pending_reentries <> 0 OR NEW.handled_seq <> 0 THEN
        RAISE EXCEPTION 'issues: attempts, pending_reentries y handled_seq nacen en 0'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.requeue_reason IS NOT NULL OR NEW.block_reason IS NOT NULL
        OR NEW.pause_reason IS NOT NULL OR NEW.breaker_reset_at IS NOT NULL THEN
        RAISE EXCEPTION 'issues: requeue_reason, block_reason, pause_reason y breaker_reset_at nacen vacíos'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.max_attempts NOT BETWEEN 1 AND 20
        OR NEW.max_pending_reentries NOT BETWEEN 0 AND 20 THEN
        RAISE EXCEPTION 'issues: topes fuera de rango (max_attempts 1..20, max_pending_reentries 0..20)'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT e.seq INTO v_origin_seq FROM public.events e WHERE e.id = NEW.created_from_event;
    IF NEW.last_event_seq <> COALESCE(v_origin_seq, 0) THEN
        RAISE EXCEPTION 'issues: last_event_seq al crear debe ser el seq del evento de origen'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- Vuelta automática de una pausa por presupuesto: solo si ningún presupuesto que alcanza al
-- issue sigue agotado (lo decide el SQL, no quien llama). Devuelve si lo reanudó.
CREATE FUNCTION resume_budget_paused_issue(p_issue_id uuid) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
BEGIN
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND OR v.state <> 'paused' OR v.pause_reason <> 'budget_hard' THEN
        RETURN false;
    END IF;
    IF public.issue_exhausted_budget(p_issue_id, now()) IS NOT NULL THEN
        RETURN false;
    END IF;
    UPDATE public.issues SET state = 'queued', pause_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION resume_budget_paused_issue(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resume_budget_paused_issue(uuid) TO agentkernel_app;

-- Reset manual del breaker de un issue: humano obligatorio, deja `breaker.reset`.
CREATE FUNCTION reset_issue_breaker(p_issue_id uuid, p_human text) RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' THEN
        RAISE EXCEPTION 'reset_issue_breaker exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'paused' OR v.pause_reason NOT IN ('no_progress', 'consecutive_failures') THEN
        RAISE EXCEPTION 'el issue % no está pausado por el breaker (estado %, motivo %)',
            p_issue_id, v.state, v.pause_reason USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reset', pause_reason = NULL,
        breaker_reset_at = now(), updated_at = now()
    WHERE id = p_issue_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'breaker.reset',
        'breaker.reset:issue:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id,
        now(), '{}'::jsonb,
        jsonb_build_object('scope', 'issue', 'issue_id', p_issue_id, 'role', v.role,
            'reason', v.pause_reason, 'human', p_human),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

REVOKE ALL ON FUNCTION reset_issue_breaker(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reset_issue_breaker(uuid, text) TO agentkernel_app;

-- ---------------------------------------------------------------------------------------
-- Pausas de rol
CREATE TYPE role_pause_reason AS ENUM ('token_spike', 'consecutive_failures', 'subscription_quota');

CREATE TABLE role_pauses (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    reason role_pause_reason NOT NULL,
    paused_at timestamptz NOT NULL DEFAULT now(),
    -- NULL: hasta un reset humano. Las del breaker siempre son NULL.
    resets_at timestamptz,
    run_id uuid REFERENCES runs (id),
    details jsonb NOT NULL DEFAULT '{}',
    cleared_at timestamptz,
    cleared_by text,
    CONSTRAINT role_pauses_cleared_fields CHECK ((cleared_at IS NULL) = (cleared_by IS NULL)),
    CONSTRAINT role_pauses_breaker_needs_human CHECK (
        reason = 'subscription_quota' OR resets_at IS NULL
    )
);
CREATE INDEX role_pauses_active ON role_pauses (tenant_id, role) WHERE cleared_at IS NULL;
-- Una pausa activa del breaker por rol y motivo: dos workers que disparan a la vez no la duplican.
CREATE UNIQUE INDEX role_pauses_one_active_breaker ON role_pauses (tenant_id, role, reason)
    WHERE cleared_at IS NULL AND reason <> 'subscription_quota';

CREATE FUNCTION role_pauses_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.cleared_at IS NOT NULL OR NEW.cleared_by IS NOT NULL THEN
        RAISE EXCEPTION 'role_pauses: una pausa nace activa'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.paused_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER role_pauses_insert_guard BEFORE INSERT ON role_pauses
    FOR EACH ROW EXECUTE FUNCTION role_pauses_insert_guard();

GRANT SELECT, INSERT ON role_pauses TO agentkernel_app;

CREATE FUNCTION role_is_paused(p_tenant_id uuid, p_role text, p_now timestamptz)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM role_pauses p
        WHERE p.tenant_id = p_tenant_id AND p.role = p_role AND p.cleared_at IS NULL
          AND (p.resets_at IS NULL OR p.resets_at > p_now)
    )
$$;

-- Último reset humano del breaker del rol (las corridas anteriores no cuentan).
CREATE FUNCTION role_breaker_reset_at(p_tenant_id uuid, p_role text) RETURNS timestamptz
LANGUAGE sql STABLE AS $$
    SELECT max(p.cleared_at) FROM role_pauses p
    WHERE p.tenant_id = p_tenant_id AND p.role = p_role
      AND p.reason IN ('token_spike', 'consecutive_failures')
$$;

-- Reset manual del breaker de un rol: levanta sus pausas del breaker (no las de cuota) y
-- deja `breaker.reset` con el humano. Devuelve cuántas levantó.
CREATE FUNCTION reset_role_breaker(p_tenant_id uuid, p_role text, p_human text) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_count integer;
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' THEN
        RAISE EXCEPTION 'reset_role_breaker exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE public.role_pauses
    SET cleared_at = now(), cleared_by = p_human
    WHERE tenant_id = p_tenant_id AND role = p_role AND cleared_at IS NULL
      AND reason IN ('token_spike', 'consecutive_failures');
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count = 0 THEN
        RAISE EXCEPTION 'el rol % no tiene pausas activas del breaker', p_role
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'breaker.reset',
        'breaker.reset:role:' || p_role || ':' || gen_random_uuid(), gen_random_uuid(), now(),
        '{}'::jsonb,
        jsonb_build_object('scope', 'role', 'role', p_role, 'cleared', v_count,
            'human', p_human),
        'internal:roles/' || p_role
    );
    RETURN v_count;
END
$$;

REVOKE ALL ON FUNCTION reset_role_breaker(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reset_role_breaker(uuid, text, text) TO agentkernel_app;

-- ---------------------------------------------------------------------------------------
-- Corridas: el progreso se fija una vez, cuando el issue sale del ciclo de la corrida.
ALTER TABLE runs DROP CONSTRAINT runs_end_fields;
ALTER TABLE runs ADD CONSTRAINT runs_end_fields CHECK (
    (ended_at IS NULL) = (outcome IS NULL) AND (ended_at IS NOT NULL OR progressed IS NULL)
);
CREATE INDEX runs_issue_started ON runs (issue_id, started_at DESC);
CREATE INDEX runs_role_ended ON runs (tenant_id, role, ended_at DESC) WHERE ended_at IS NOT NULL;

CREATE FUNCTION runs_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'starting' OR NEW.ended_at IS NOT NULL OR NEW.outcome IS NOT NULL
            OR NEW.progressed IS NOT NULL THEN
            RAISE EXCEPTION 'runs: una corrida nace starting, sin fin ni progreso'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.job_id <> OLD.job_id
        OR NEW.issue_id <> OLD.issue_id OR NEW.role <> OLD.role
        OR NEW.issue_state_at_start <> OLD.issue_state_at_start
        OR NEW.started_at <> OLD.started_at THEN
        RAISE EXCEPTION 'runs: la identidad de la corrida no cambia'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.ended_at IS NOT NULL AND (NEW.ended_at IS DISTINCT FROM OLD.ended_at
        OR NEW.outcome IS DISTINCT FROM OLD.outcome OR NEW.state <> OLD.state) THEN
        RAISE EXCEPTION 'runs: una corrida terminada no cambia su fin'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.progressed IS NOT NULL AND NEW.progressed IS DISTINCT FROM OLD.progressed THEN
        RAISE EXCEPTION 'runs: el progreso de una corrida se fija una sola vez'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER runs_guard BEFORE INSERT OR UPDATE ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_guard();

-- ---------------------------------------------------------------------------------------
-- Ledger: el asiento se atribuye al rol y tenant de su corrida, con la hora de la base.
CREATE FUNCTION ledger_entries_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_role text;
    v_tenant uuid;
BEGIN
    SELECT r.role, r.tenant_id INTO v_role, v_tenant FROM public.runs r WHERE r.id = NEW.run_id;
    IF FOUND AND (NEW.role <> v_role OR NEW.tenant_id <> v_tenant) THEN
        RAISE EXCEPTION 'ledger_entries: el asiento lleva el rol y el tenant de su corrida'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.recorded_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER ledger_entries_insert_guard BEFORE INSERT ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION ledger_entries_insert_guard();
