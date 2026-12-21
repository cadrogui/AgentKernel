-- T-16b ronda 2 (H8 y H9, ADR-0074 §5.3):
--
-- 1. Redefine `runs_published_commit_write_once()` (desde
--    `20261222130100_runs_published_commit_and_push_failed.sql`): además de exigir que nazca vacío
--    y sea de escritura única, impide que `agentkernel_app` haga UPDATE directo sobre
--    `runs.published_commit`; solo puede fijarlo a través de `record_published_commit`.
-- 2. Crea `record_published_commit(p_run_id, p_worker_id, p_commit)` (SECURITY DEFINER, concedida
--    solo a `agentkernel_app`): exige el lease de verificación vivo de esa corrida y de ese worker
--    (`verification_leases.run_id`, `worker_id`, `lease_until > now()`, bloqueado `FOR SHARE`
--    antes de actualizar `runs` para respetar el orden de locks `verification_leases -> runs`).
--    Es idempotente para el mismo SHA; si el lease no existe, venció o es de otro worker devuelve
--    `false` sin escribir nada.
-- 3. Redefine `block_verification_push_failed(...)` (desde
--    `20261222130100_runs_published_commit_and_push_failed.sql`): rechaza bloquear la corrida si
--    ya tiene `published_commit` registrado y exige que `p_repo` coincida con
--    `runs.workspace_repo`.

-- 1 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION runs_published_commit_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.published_commit IS NOT NULL THEN
            RAISE EXCEPTION 'runs: published_commit nace vacío'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.published_commit IS NOT NULL
        AND NEW.published_commit IS DISTINCT FROM OLD.published_commit THEN
        RAISE EXCEPTION 'runs.published_commit es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.runs'::regclass),
        'MEMBER'
    );
    IF NOT v_owner_side
        AND NEW.published_commit IS DISTINCT FROM OLD.published_commit THEN
        RAISE EXCEPTION 'runs: published_commit solo lo fija record_published_commit'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION record_published_commit(
    p_run_id uuid,
    p_worker_id text,
    p_commit text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_lease public.verification_leases%ROWTYPE;
BEGIN
    IF p_worker_id IS NULL OR char_length(p_worker_id) NOT BETWEEN 1 AND 255 THEN
        RAISE EXCEPTION 'record_published_commit: worker_id inválido'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_commit IS NULL OR p_commit !~ '^[0-9a-f]{40}$' THEN
        RAISE EXCEPTION 'record_published_commit: commit inválido'
            USING ERRCODE = 'check_violation';
    END IF;

    -- Orden de locks: `verification_leases` primero (`FOR SHARE`), `runs` después (coherente con
    -- `issue_publish_credential`, `block_verification_push_failed` y `record_verification`).
    SELECT * INTO v_lease
    FROM public.verification_leases
    WHERE run_id = p_run_id
      AND worker_id = p_worker_id
      AND lease_until > now()
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    UPDATE public.runs
    SET published_commit = p_commit
    WHERE id = p_run_id;
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION record_published_commit(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION record_published_commit(uuid, text, text) TO agentkernel_app;

-- 3 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION block_verification_push_failed(
    p_run_id uuid,
    p_issue_id uuid,
    p_verdict jsonb,
    p_repo text,
    p_commit text,
    p_reason text,
    p_attempts integer
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
    v_lease public.verification_leases%ROWTYPE;
    v_run public.runs%ROWTYPE;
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
        RAISE EXCEPTION 'block_verification_push_failed: la corrida % ya tiene published_commit',
            p_run_id
            USING ERRCODE = 'check_violation';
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

    PERFORM public.append_event_core(
        gen_random_uuid(),
        v_issue.tenant_id,
        'internal',
        'repo.push_failed',
        'repo.push_failed:' || p_run_id,
        v_issue.correlation_id,
        now(),
        '{}'::jsonb,
        jsonb_build_object(
            'issue_id', p_issue_id,
            'run_id', p_run_id,
            'role', v_run.role,
            'repo', p_repo,
            'branch', 'ak/issue-' || p_issue_id,
            'commit', p_commit,
            'reason', p_reason,
            'attempts', p_attempts
        ),
        'internal:runs/' || p_run_id
    );

    RETURN true;
END
$$;
