-- T-11 (ADR-0075 §4): parada de emergencia en el despacho y en la emisión de credenciales.
--
-- 1. `job_dispatchable`: parte de `20261019070000_quota_failover.sql` (L-340), anteponiendo
--    `NOT platform_is_halted(j.tenant_id)` como cortocircuito inmediato.
-- 2. `issue_credential`: parte de `20261020110100_approval_single_use.sql` (7 parámetros),
--    añadiendo la guarda SQLSTATE `55000` (`object_not_in_prerequisite_state`) si el tenant
--    está parado.
-- 3. `issue_merge_credential`: parte de `20261017170100_merge_requests.sql` (4 parámetros),
--    añadiendo la misma guarda SQLSTATE `55000`.
--    `issue_verification_credential` queda exceptuada a propósito (ADR-0075 §4: `canary` la
--    necesita para hacer `rollout undo`).

-- 1 ---------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT platform_is_halted(j.tenant_id)
        AND NOT role_is_paused(j.tenant_id, j.role, p_now)
        AND issue_exhausted_budget(j.issue_id, p_now) IS NULL
        AND (NOT role_held(j.tenant_id, j.role, job_severity(j), p_now)
             OR quota_failover_denial(j, p_now) IS NULL)
        AND NOT quota_probe_busy(j.tenant_id, j.role, p_now)
        AND job_batch_released(j, p_now)
$$;

-- 2 ---------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issue_credential(
    p_run_id uuid,
    p_name text,
    p_policy_digest text,
    p_policies text[],
    p_run_max_secs integer,
    p_approval_id uuid,
    p_approval_hash text
) RETURNS TABLE (
    out_id uuid,
    out_issued_at timestamptz,
    out_expires_at timestamptz,
    out_kind text,
    out_provider text,
    out_scope jsonb,
    out_risk smallint,
    out_env_var text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_spec public.credential_catalog%ROWTYPE;
    v_row public.credentials_issued%ROWTYPE;
    v_expires timestamptz;
    v_issued bigint;
    v_approval_id uuid;
    v_approval_hash text;
    v_use_by timestamptz;
    -- Tope de emisiones por corrida (ak_broker::MAX_ISSUES_PER_RUN).
    c_max_issues CONSTANT bigint := 16;
BEGIN
    IF p_run_max_secs IS NULL OR p_run_max_secs <= 0 THEN
        RAISE EXCEPTION 'issue_credential: la vida máxima de la corrida es obligatoria'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_credential: corrida % inexistente', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF public.platform_is_halted(v_run.tenant_id) THEN
        RAISE EXCEPTION 'issue_credential: plataforma parada'
            USING ERRCODE = '55000';
    END IF;
    SELECT count(*) INTO v_issued FROM public.credentials_issued c WHERE c.run_id = p_run_id;
    IF v_issued >= c_max_issues THEN
        RAISE EXCEPTION 'issue_credential: la corrida % ya emitió % credenciales (tope %)',
            p_run_id, v_issued, c_max_issues
            USING ERRCODE = 'program_limit_exceeded';
    END IF;
    SELECT * INTO v_spec FROM public.credential_catalog c WHERE c.name = p_name FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_credential: % no está en el catálogo', p_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_spec.risk = 3 THEN
        v_approval_id := p_approval_id;
        v_approval_hash := p_approval_hash;
        SELECT a.use_by INTO v_use_by FROM public.approvals a WHERE a.id = p_approval_id;
    END IF;
    v_expires := least(
        now() + make_interval(secs => v_spec.ttl_secs),
        v_run.started_at + make_interval(secs => p_run_max_secs),
        now() + interval '60 minutes',
        v_use_by);
    IF v_expires <= now() THEN
        RAISE EXCEPTION 'issue_credential: la corrida % ya superó su vida máxima', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.credentials_issued (
        tenant_id, run_id, approval_id, approval_hash, name, kind, provider, scope, risk,
        policy_digest, policies, expires_at
    ) VALUES (
        v_run.tenant_id, p_run_id, v_approval_id, v_approval_hash, v_spec.name, v_spec.kind,
        v_spec.provider, v_spec.scope, v_spec.risk, p_policy_digest, p_policies, v_expires
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(p_run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'approval_id', v_row.approval_id, 'approval_hash', v_row.approval_hash,
        'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at, v_row.kind, v_row.provider,
        v_row.scope, v_row.risk, v_spec.env_var;
END
$$;

-- 3 ---------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issue_merge_credential(
    p_merge_request_id uuid,
    p_name text,
    p_policy_digest text,
    p_policies text[]
) RETURNS TABLE (
    out_id uuid,
    out_issued_at timestamptz,
    out_expires_at timestamptz,
    out_kind text,
    out_provider text,
    out_scope jsonb,
    out_risk smallint,
    out_env_var text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_mr public.merge_requests%ROWTYPE;
    v_spec public.credential_catalog%ROWTYPE;
    v_row public.credentials_issued%ROWTYPE;
    v_issued bigint;
    -- Tope de emisiones por pedido de merge (ak_broker::MAX_ISSUES_PER_MERGE).
    c_max_issues CONSTANT bigint := 6;
BEGIN
    SELECT * INTO v_mr FROM public.merge_requests m WHERE m.id = p_merge_request_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_merge_credential: pedido % inexistente', p_merge_request_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF public.platform_is_halted(v_mr.tenant_id) THEN
        RAISE EXCEPTION 'issue_merge_credential: plataforma parada'
            USING ERRCODE = '55000';
    END IF;
    IF v_mr.state NOT IN ('pending', 'awaiting_review') THEN
        RAISE EXCEPTION 'issue_merge_credential: el pedido % no está vivo (%)', p_merge_request_id, v_mr.state
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT count(*) INTO v_issued FROM public.credentials_issued c
    WHERE c.merge_request_id = p_merge_request_id;
    IF v_issued >= c_max_issues THEN
        RAISE EXCEPTION 'issue_merge_credential: el pedido % ya emitió % credenciales (tope %)',
            p_merge_request_id, v_issued, c_max_issues
            USING ERRCODE = 'program_limit_exceeded';
    END IF;
    SELECT * INTO v_spec FROM public.credential_catalog c WHERE c.name = p_name FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_merge_credential: % no está en el catálogo', p_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.credentials_issued (
        tenant_id, run_id, approval_id, name, kind, provider, scope, risk, policy_digest,
        policies, expires_at, merge_request_id
    ) VALUES (
        v_mr.tenant_id, v_mr.run_id, NULL, v_spec.name, v_spec.kind, v_spec.provider,
        v_spec.scope, v_spec.risk, p_policy_digest, p_policies,
        least(now() + make_interval(secs => v_spec.ttl_secs), now() + interval '10 minutes'),
        p_merge_request_id
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(v_mr.run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'merge_request_id', p_merge_request_id, 'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at, v_row.kind, v_row.provider,
        v_row.scope, v_row.risk, v_spec.env_var;
END
$$;
