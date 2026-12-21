-- T-16b (ADR-0074 §5.3): columna de escritura única `runs.published_commit` y bloqueo atómico
-- desde `verifying` ante falla de publicación (`block_reason = 'push_failed'`).
--
-- 1. Columna `runs.published_commit` (SHA-1 de 40 hexadecimales en minúsculas, escritura única
--    con trigger propio `runs_published_commit_write_once`, sin redefinir triggers existentes).
-- 2. Trigger propio `issues_push_failed_guard` (L-340): impide que `agentkernel_app` fije
--    `block_reason = 'push_failed'` por fuera de la función SECURITY DEFINER. La arista
--    `verifying>blocked` ya existe en `issue_state_edge_allowed`
--    (`20261218120000_tool_jobs_repo_save.sql`).
-- 3. Función `block_verification_push_failed(...)` (SECURITY DEFINER, concedida solo a
--    `agentkernel_app`): en una sola transacción toma el lock del issue, consume el lease de
--    verificación (revocando credenciales vigentes vía trigger), guarda el veredicto en
--    `verifications`, pasa el issue `verifying -> blocked` con `block_reason = 'push_failed'`,
--    fija `runs.progressed = false` (sin disparar breaker) y emite `repo.push_failed` con
--    repo, rama, commit, código e intentos (sin texto de git).

-- 1 -------------------------------------------------------------------------------------
ALTER TABLE runs
    ADD COLUMN published_commit text;

ALTER TABLE runs
    ADD CONSTRAINT runs_published_commit_format
        CHECK (published_commit IS NULL OR published_commit ~ '^[0-9a-f]{40}$');

CREATE FUNCTION runs_published_commit_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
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
    RETURN NEW;
END;
$$;

CREATE TRIGGER runs_published_commit_write_once
    BEFORE INSERT OR UPDATE OF published_commit ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_published_commit_write_once();

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION issues_push_failed_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
BEGIN
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NOT v_owner_side
        AND NEW.block_reason = 'push_failed'
        AND OLD.block_reason IS DISTINCT FROM NEW.block_reason
    THEN
        RAISE EXCEPTION 'issues: block_reason push_failed solo lo fija block_verification_push_failed'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_push_failed_guard
    BEFORE UPDATE OF state, block_reason ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_push_failed_guard();

-- 3 -------------------------------------------------------------------------------------
CREATE FUNCTION block_verification_push_failed(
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

REVOKE ALL ON FUNCTION block_verification_push_failed(uuid, uuid, jsonb, text, text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION block_verification_push_failed(uuid, uuid, jsonb, text, text, text, integer) TO agentkernel_app;
