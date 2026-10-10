-- Re-QA de E5-S2 (D1): `akctl budget` entra como `agentkernel_operator`, que solo tiene SELECT
-- sobre `budgets`; el consumo sale del ledger (`budget_spent` lee `ledger_entries`, `runs` e
-- `issues`) y fallaba con "permission denied". El reporte pasa a una función de solo lectura
-- SECURITY DEFINER con `search_path` fijo, concedida solo al operador: no le da SELECT sobre el
-- ledger, solo el resumen por presupuesto de un tenant.
--
-- Además, la vuelta automática de una pausa por presupuesto exige que algún presupuesto de la
-- base alcance al issue y que ninguno esté agotado: un `AbortBudget` sin presupuesto en la base
-- (lo decidió el driver) ya no se reanuda solo en la pasada siguiente (bucle abortar → reanudar),
-- sino con un humano (`reset_issue_breaker`, que ahora también acepta `budget_hard`). Al
-- reanudar deja `requeue_reason = reset` si no había motivo, para que el issue despierte.

-- Idempotente: E8-S3 también crea este rol.
DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

CREATE FUNCTION budget_report(p_tenant_id uuid)
RETURNS TABLE (
    id uuid,
    tenant_id uuid,
    scope_kind text,
    scope_id text,
    period text,
    period_start timestamptz,
    limit_weighted bigint,
    limit_cost_micros bigint,
    soft_pct smallint,
    hard_pct smallint,
    updated_by text,
    spent_weighted bigint,
    spent_cost bigint,
    level text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT b.id, b.tenant_id, b.scope_kind::text, b.scope_id, b.period::text,
        public.budget_period_start(b.period, now()), b.limit_weighted, b.limit_cost_micros,
        b.soft_pct, b.hard_pct, b.updated_by, s.weighted, s.cost,
        public.budget_level(b, now())
    FROM public.budgets b, LATERAL public.budget_spent(b, now()) s
    WHERE b.tenant_id = p_tenant_id
    ORDER BY b.scope_kind, b.scope_id, b.period
$$;

REVOKE ALL ON FUNCTION budget_report(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION budget_report(uuid) TO agentkernel_operator;

CREATE OR REPLACE FUNCTION resume_budget_paused_issue(p_issue_id uuid) RETURNS boolean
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
    IF NOT EXISTS (
        SELECT 1 FROM public.budgets b
        WHERE b.tenant_id = v.tenant_id
          AND (b.scope_kind = 'tenant'
               OR (b.scope_kind = 'role' AND b.scope_id = v.role)
               OR (b.scope_kind = 'objective' AND b.scope_id = v.objective_id::text))
    ) THEN
        RETURN false;
    END IF;
    IF public.issue_exhausted_budget(p_issue_id, now()) IS NOT NULL THEN
        RETURN false;
    END IF;
    UPDATE public.issues
    SET state = 'queued', pause_reason = NULL,
        requeue_reason = COALESCE(requeue_reason, 'reset'), updated_at = now()
    WHERE id = p_issue_id;
    RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION reset_issue_breaker(p_issue_id uuid, p_human text) RETURNS issue_state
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
    IF v.state <> 'paused' THEN
        RAISE EXCEPTION 'el issue % no está pausado (estado %)', p_issue_id, v.state
            USING ERRCODE = 'check_violation';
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
