-- T-17b (ADR-0074 §5.4): redefine `block_verification_push_failed` desde
-- `20261222140000_publish_commit_lease_and_block_guard.sql`:
--
-- 1. Admite bloquear una corrida que ya tiene `runs.published_commit` únicamente cuando el motivo
--    empieza con `pr_` (falla al abrir o vincular el PR tras un `push` exitoso) y `p_commit`
--    coincide con `runs.published_commit`. Sigue rechazando cualquier otro motivo si el commit ya
--    se publicó.
-- 2. Acepta `p_pr_number bigint DEFAULT NULL` (número de PR si se conoce, >= 1, solo con motivos
--    `pr_*`) y lo incluye como `"pr"` en el payload del evento `repo.push_failed`.

DROP FUNCTION public.block_verification_push_failed(uuid, uuid, jsonb, text, text, text, integer);

CREATE FUNCTION block_verification_push_failed(
    p_run_id uuid,
    p_issue_id uuid,
    p_verdict jsonb,
    p_repo text,
    p_commit text,
    p_reason text,
    p_attempts integer,
    p_pr_number bigint DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
    v_lease public.verification_leases%ROWTYPE;
    v_run public.runs%ROWTYPE;
    v_payload jsonb;
BEGIN
    IF p_verdict IS NULL
        OR jsonb_typeof(p_verdict) <> 'object'
        OR p_verdict ->> 'passed' IS DISTINCT FROM 'false'
    THEN
        RAISE EXCEPTION 'block_verification_push_failed: el veredicto debe ser un objeto JSON con passed = false'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_repo IS NULL OR char_length(p_repo) NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'block_verification_push_failed: repo inválido'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_commit IS NULL OR p_commit !~ '^[0-9a-f]{40}$' THEN
        RAISE EXCEPTION 'block_verification_push_failed: commit inválido'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_reason IS NULL OR p_reason !~ '^[a-z][a-z0-9_]{0,63}$' THEN
        RAISE EXCEPTION 'block_verification_push_failed: motivo inválido %', p_reason
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_attempts IS NULL OR p_attempts < 0 THEN
        RAISE EXCEPTION 'block_verification_push_failed: attempts debe ser >= 0'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_pr_number IS NOT NULL THEN
        IF p_pr_number < 1 THEN
            RAISE EXCEPTION 'block_verification_push_failed: pr_number inválido'
                USING ERRCODE = 'check_violation';
        END IF;
        IF p_reason NOT LIKE 'pr\_%' ESCAPE '\' THEN
            RAISE EXCEPTION 'block_verification_push_failed: pr_number solo se admite con motivos pr_*'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    -- Orden de locks: `issues` primero, `verification_leases` después, `runs` y `event_seq` al
    -- final (mismo orden que `record_verification`, `abort_verification_for_halt` y
    -- `block_verification_secret_detected`).
    SELECT * INTO v_issue FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;

    DELETE FROM public.verification_leases
    WHERE run_id = p_run_id AND issue_id = p_issue_id
    RETURNING * INTO v_lease;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF v_issue.state <> 'verifying' THEN
        RAISE EXCEPTION 'block_verification_push_failed: el issue % no está en verifying (%)',
            p_issue_id, v_issue.state
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT * INTO v_run FROM public.runs WHERE id = p_run_id AND issue_id = p_issue_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'block_verification_push_failed: no existe la corrida % del issue %',
            p_run_id, p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;

    IF v_run.published_commit IS NOT NULL THEN
        IF p_reason NOT LIKE 'pr\_%' ESCAPE '\' THEN
            RAISE EXCEPTION 'block_verification_push_failed: la corrida % ya tiene published_commit',
                p_run_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_run.published_commit IS DISTINCT FROM p_commit THEN
            RAISE EXCEPTION 'block_verification_push_failed: el commit % no coincide con published_commit de la corrida %',
                p_commit, p_run_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    IF v_run.workspace_repo IS DISTINCT FROM p_repo THEN
        RAISE EXCEPTION 'block_verification_push_failed: el repo % no coincide con workspace_repo de la corrida %',
            p_repo, p_run_id
            USING ERRCODE = 'check_violation';
    END IF;

    INSERT INTO public.verifications (run_id, issue_id, passed, verdict)
    VALUES (p_run_id, p_issue_id, false, p_verdict);

    UPDATE public.issues
    SET state = 'blocked',
        block_reason = 'push_failed',
        requeue_reason = NULL,
        updated_at = now()
    WHERE id = p_issue_id;

    UPDATE public.runs
    SET progressed = false
    WHERE id = p_run_id AND progressed IS NULL;

    v_payload := jsonb_build_object(
        'issue_id', p_issue_id,
        'run_id', p_run_id,
        'role', v_run.role,
        'repo', p_repo,
        'branch', 'ak/issue-' || p_issue_id,
        'commit', p_commit,
        'reason', p_reason,
        'attempts', p_attempts
    );
    IF p_pr_number IS NOT NULL THEN
        v_payload := v_payload || jsonb_build_object('pr', p_pr_number);
    END IF;

    PERFORM public.append_event_core(
        gen_random_uuid(),
        v_issue.tenant_id,
        'internal',
        'repo.push_failed',
        'repo.push_failed:' || p_run_id,
        v_issue.correlation_id,
        now(),
        '{}'::jsonb,
        v_payload,
        'internal:runs/' || p_run_id
    );

    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION block_verification_push_failed(uuid, uuid, jsonb, text, text, text, integer, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION block_verification_push_failed(uuid, uuid, jsonb, text, text, text, integer, bigint) TO agentkernel_app;
