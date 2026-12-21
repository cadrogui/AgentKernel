-- T-09d (ADR-0074 §4, ADR-0057): guardar la rama del issue tras una herramienta larga.
--
-- 1. Redefine `issue_state_edge_allowed` a partir de su última definición vigente
--    (`20261019120100_tool_jobs.sql`), admitiendo `awaiting_tool -> blocked` para bloquear el
--    issue con `repo_save_failed` si falla el guardado tras la herramienta. El trigger
--    `issues_tool_guard` sigue impidiendo que la aplicación salga de `awaiting_tool` por fuera de
--    las funciones SECURITY DEFINER de `tool_jobs`.
-- 2. Agrega `tool_jobs.saved_commit` (SHA-1 de 40 hexadecimales en minúscula, escritura única al
--    cerrar la herramienta, trigger propio sin redefinir `tool_jobs_guard`).
-- 3. Actualiza `complete_tool_job` para registrar `saved_commit` opcional al cerrar.
-- 4. Agrega `complete_tool_job_save_failed` (SECURITY DEFINER): cierra la herramienta con su
--    resultado real (sin `saved_commit`), bloquea el issue (`awaiting_tool -> blocked`,
--    `block_reason = 'repo_save_failed'`, sin reencolar) y emite `tool.completed` y
--    `repo.save_failed` en una sola transacción.

-- 1 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issue_state_edge_allowed(p_from issue_state, p_to issue_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'open>queued',
        'queued>leased', 'queued>paused',
        'leased>verifying', 'leased>queued', 'leased>waiting_approval', 'leased>blocked',
        'leased>paused', 'leased>awaiting_tool',
        'waiting_approval>queued', 'waiting_approval>blocked',
        'verifying>done', 'verifying>queued', 'verifying>failed', 'verifying>blocked',
        'verifying>merging',
        'merging>done', 'merging>blocked', 'merging>queued',
        'awaiting_tool>queued', 'awaiting_tool>blocked',
        'paused>queued',
        'blocked>queued'
    ])
$$;

-- 2 -------------------------------------------------------------------------------------
ALTER TABLE tool_jobs
    ADD COLUMN saved_commit text
    CONSTRAINT tool_jobs_saved_commit_format
        CHECK (saved_commit IS NULL OR saved_commit ~ '^[0-9a-f]{40}$');

CREATE FUNCTION tool_jobs_saved_commit_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.saved_commit IS NOT NULL THEN
            RAISE EXCEPTION 'tool_jobs: saved_commit nace vacío'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.saved_commit IS NOT NULL
        AND NEW.saved_commit IS DISTINCT FROM OLD.saved_commit THEN
        RAISE EXCEPTION 'tool_jobs.saved_commit es de escritura única (herramienta %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.saved_commit IS NOT NULL
        AND NEW.state NOT IN ('completed', 'timed_out', 'lost', 'failed') THEN
        RAISE EXCEPTION 'tool_jobs: saved_commit solo se fija al cerrar la herramienta'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tool_jobs_saved_commit_guard
    BEFORE INSERT OR UPDATE OF saved_commit, state ON tool_jobs
    FOR EACH ROW EXECUTE FUNCTION tool_jobs_saved_commit_guard();

-- 3 -------------------------------------------------------------------------------------
DROP FUNCTION complete_tool_job(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text
);

-- Informe del worker dueño. Idempotente: devuelve false si ya estaba cerrada.
CREATE FUNCTION complete_tool_job(
    p_id uuid,
    p_worker_id text,
    p_state text,
    p_exit_code integer,
    p_summary text,
    p_summary_lines integer,
    p_log_ref text,
    p_log_bytes bigint,
    p_log_truncated boolean,
    p_recall_hash text,
    p_detail text,
    p_saved_commit text DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t public.tool_jobs%ROWTYPE;
    v public.tool_jobs%ROWTYPE;
BEGIN
    IF p_state IS NULL OR p_state NOT IN ('completed', 'timed_out', 'lost', 'failed') THEN
        RAISE EXCEPTION 'complete_tool_job: estado final inválido %', p_state
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_saved_commit IS NOT NULL AND p_saved_commit !~ '^[0-9a-f]{40}$' THEN
        RAISE EXCEPTION 'complete_tool_job: saved_commit inválido %', p_saved_commit
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO t FROM public.tool_jobs WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe la herramienta %', p_id USING ERRCODE = 'no_data_found';
    END IF;
    IF t.worker_id <> p_worker_id THEN
        RAISE EXCEPTION 'complete_tool_job: la herramienta % es de otro worker', p_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF t.state NOT IN ('queued', 'running') THEN
        RETURN false;
    END IF;
    UPDATE public.tool_jobs
    SET state = p_state::tool_job_state, exit_code = p_exit_code, summary = p_summary,
        summary_lines = p_summary_lines, log_ref = p_log_ref, log_bytes = p_log_bytes,
        log_truncated = p_log_truncated, recall_hash = p_recall_hash,
        detail = NULLIF(left(btrim(p_detail), 500), ''),
        saved_commit = p_saved_commit
    WHERE id = t.id
    RETURNING * INTO v;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'tool_completed', updated_at = now()
    WHERE id = t.issue_id AND state = 'awaiting_tool';
    PERFORM public.tool_job_event(v, 'tool.completed', jsonb_build_object(
        'status', v.state, 'exit_code', v.exit_code, 'summary_lines', v.summary_lines,
        'log_ref', v.log_ref, 'log_bytes', v.log_bytes, 'log_truncated', v.log_truncated,
        'recall_hash', v.recall_hash, 'detail', v.detail, 'saved_commit', v.saved_commit,
        'duration_secs', CASE WHEN v.started_at IS NULL THEN NULL
            ELSE round(extract(epoch FROM v.ended_at - v.started_at))::bigint END));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION complete_tool_job(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complete_tool_job(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text, text
) TO agentkernel_app;

-- 4 -------------------------------------------------------------------------------------
-- Cierre del worker dueño cuando falló guardar la rama del issue tras la herramienta:
-- cierra la herramienta con su resultado real (`saved_commit = NULL`), pasa el issue de
-- `awaiting_tool` a `blocked` con `block_reason = 'repo_save_failed'` sin reencolar, y emite
-- `tool.completed` y `repo.save_failed` (misma forma que en el cierre de corrida) en una sola
-- transacción. Idempotente: devuelve false si la herramienta ya estaba cerrada.
CREATE FUNCTION complete_tool_job_save_failed(
    p_id uuid,
    p_worker_id text,
    p_state text,
    p_exit_code integer,
    p_summary text,
    p_summary_lines integer,
    p_log_ref text,
    p_log_bytes bigint,
    p_log_truncated boolean,
    p_recall_hash text,
    p_detail text,
    p_repo text,
    p_reason text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t public.tool_jobs%ROWTYPE;
    v public.tool_jobs%ROWTYPE;
    v_correlation uuid;
    v_job_id uuid;
BEGIN
    IF p_state IS NULL OR p_state NOT IN ('completed', 'timed_out', 'lost', 'failed') THEN
        RAISE EXCEPTION 'complete_tool_job_save_failed: estado final inválido %', p_state
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_repo IS NULL OR char_length(p_repo) NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'complete_tool_job_save_failed: repo inválido'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_reason IS NULL OR p_reason !~ '^[a-z][a-z0-9_]{0,39}$' THEN
        RAISE EXCEPTION 'complete_tool_job_save_failed: motivo inválido %', p_reason
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO t FROM public.tool_jobs WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe la herramienta %', p_id USING ERRCODE = 'no_data_found';
    END IF;
    IF t.worker_id <> p_worker_id THEN
        RAISE EXCEPTION 'complete_tool_job_save_failed: la herramienta % es de otro worker', p_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF t.state NOT IN ('queued', 'running') THEN
        RETURN false;
    END IF;
    UPDATE public.tool_jobs
    SET state = p_state::tool_job_state, exit_code = p_exit_code, summary = p_summary,
        summary_lines = p_summary_lines, log_ref = p_log_ref, log_bytes = p_log_bytes,
        log_truncated = p_log_truncated, recall_hash = p_recall_hash,
        detail = NULLIF(left(btrim(p_detail), 500), '')
    WHERE id = t.id
    RETURNING * INTO v;
    UPDATE public.issues
    SET state = 'blocked', block_reason = 'repo_save_failed',
        requeue_reason = NULL, updated_at = now()
    WHERE id = t.issue_id AND state = 'awaiting_tool'
    RETURNING correlation_id INTO v_correlation;
    IF v_correlation IS NULL THEN
        SELECT i.correlation_id INTO v_correlation FROM public.issues i WHERE i.id = t.issue_id;
    END IF;
    SELECT r.job_id INTO v_job_id FROM public.runs r WHERE r.id = t.run_id;
    PERFORM public.tool_job_event(v, 'tool.completed', jsonb_build_object(
        'status', v.state, 'exit_code', v.exit_code, 'summary_lines', v.summary_lines,
        'log_ref', v.log_ref, 'log_bytes', v.log_bytes, 'log_truncated', v.log_truncated,
        'recall_hash', v.recall_hash, 'detail', v.detail, 'saved_commit', v.saved_commit,
        'duration_secs', CASE WHEN v.started_at IS NULL THEN NULL
            ELSE round(extract(epoch FROM v.ended_at - v.started_at))::bigint END));
    PERFORM public.append_event_core(
        gen_random_uuid(),
        v.tenant_id,
        'internal',
        'repo.save_failed',
        'repo.save_failed:tool:' || v.id,
        COALESCE(v_correlation, v.id),
        now(),
        '{}'::jsonb,
        jsonb_build_object(
            'issue_id', v.issue_id,
            'run_id', v.run_id,
            'job_id', v_job_id,
            'role', v.role,
            'repo', p_repo,
            'reason', p_reason
        ),
        'internal:tool_jobs/' || v.id
    );
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION complete_tool_job_save_failed(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text, text, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complete_tool_job_save_failed(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text, text, text
) TO agentkernel_app;
