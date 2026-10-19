-- E3-S4 · Herramientas largas en background (ADR-0057, patrón Asynchronous Request-Reply).
--
-- El PEP del sandbox convierte una invocación marcada como larga (`policies/long_tools.toml`) en
-- un pedido y termina la corrida (`continue: false`). El worker revalida el pedido en el host,
-- cierra la corrida `awaiting_tool` con handoff y registra la herramienta en `tool_jobs`, todo en
-- una transacción. La herramienta corre DESPUÉS, en un contenedor propio sin credenciales; al
-- terminar, `complete_tool_job` deja el resultado, reencola el issue (`tool_completed`) y emite
-- `tool.completed`. Nadie despierta mientras corre (invariante 2).
--
-- 1. Aristas de `awaiting_tool` (redefine 20261017170100, la última).
-- 2. Salir de `awaiting_tool` es solo de las funciones de este archivo (trigger propio, L-340).
-- 3. `agent_visible_state` (parte de 20261019080100, la última): `awaiting_tool` es `working`.
-- 4. `tool_jobs` con guardas para las dos caras (L-067) y funciones SECURITY DEFINER.
-- 5. `tool.*` pasa a ser kind/dedupe reservado (lista combinada de 20261017100000, L-390).
--
-- Topes duros (CLAUDE.md §3), en la base además del código:
--   duración        timeout_secs 1..7200; `expires_at` = inicio + timeout + gracia (≤ 1 h);
--                   vencido sin informe, `expire_tool_jobs` lo da por perdido y despierta.
--   simultáneas     una viva por issue (índice único); por worker lo acota el worker.
--   profundidad     ≤ 10 corridas seguidas del issue terminadas `awaiting_tool` (54000).
--   tamaño          resumen ≤ 50 líneas y 8 KiB; el log completo va al object store.
--   disparador      `run_id` (único) y `artifact_hash` de la llamada que lo pidió.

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
        'awaiting_tool>queued',
        'paused>queued',
        'blocked>queued'
    ])
$$;

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION issues_tool_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state = 'awaiting_tool' AND NEW.state <> OLD.state
        AND NOT pg_has_role(
            current_user,
            (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
            'MEMBER'
        ) THEN
        RAISE EXCEPTION 'issues: salir de awaiting_tool es de la herramienta (complete_tool_job, expire_tool_jobs, lose_worker_tool_jobs)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER issues_tool_guard BEFORE UPDATE OF state ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_tool_guard();

-- 3 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent_visible_state(
    p_state issue_state,
    p_pause issue_pause_reason,
    OUT agent_state text,
    OUT agent_reason text
)
LANGUAGE sql IMMUTABLE AS $$
    SELECT
        CASE p_state
            WHEN 'open' THEN NULL
            WHEN 'queued' THEN 'queued'
            WHEN 'leased' THEN 'working'
            WHEN 'verifying' THEN 'working'
            WHEN 'awaiting_tool' THEN 'working'
            WHEN 'waiting_approval' THEN 'waiting'
            WHEN 'blocked' THEN 'waiting'
            WHEN 'paused' THEN 'waiting'
            WHEN 'merging' THEN 'waiting'
            WHEN 'done' THEN 'done'
            WHEN 'failed' THEN 'failed'
        END,
        CASE p_state
            WHEN 'waiting_approval' THEN 'approval'
            WHEN 'blocked' THEN 'human'
            WHEN 'paused' THEN CASE p_pause
                WHEN 'budget_hard' THEN 'budget'
                WHEN 'manual' THEN 'human'
                ELSE 'breaker' END
            WHEN 'merging' THEN 'merge'
            ELSE NULL
        END
$$;

-- 4 -------------------------------------------------------------------------------------
-- queued: registrada, espera un lugar en el worker. running: el contenedor corre.
-- Terminales: completed (el comando salió, con cualquier código), timed_out (el worker lo mató
-- al vencer su plazo), lost (el worker se cayó o no informó a tiempo), failed (no se pudo lanzar).
CREATE TYPE tool_job_state AS ENUM ('queued', 'running', 'completed', 'timed_out', 'lost', 'failed');

CREATE TABLE tool_jobs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    issue_id uuid NOT NULL REFERENCES issues (id),
    -- La corrida que la pidió (terminada `awaiting_tool`, con handoff): el disparador.
    run_id uuid NOT NULL UNIQUE REFERENCES runs (id),
    role text NOT NULL,
    -- Lo que el PEP le devolvió al agente: `lt-` + 16 hex del hash del artefacto.
    job_ref text NOT NULL CHECK (job_ref ~ '^lt-[0-9a-f]{16}$'),
    -- Entrada de `long_tools.toml` que la marcó como larga.
    name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    -- Comando tal como lo evaluó el PEP (redactado con el redactor de la corrida).
    command text NOT NULL CHECK (char_length(command) BETWEEN 1 AND 4000),
    artifact_hash text NOT NULL CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
    rtk_filter text CHECK (rtk_filter IS NULL OR rtk_filter ~ '^[a-z][a-z0-9-]{0,31}$'),
    -- Dónde corre: el workspace es local al host del worker (`runs.spool_ref`).
    worker_id text NOT NULL CHECK (char_length(worker_id) BETWEEN 1 AND 200),
    spool_ref text NOT NULL CHECK (char_length(spool_ref) BETWEEN 1 AND 1000),
    timeout_secs integer NOT NULL CHECK (timeout_secs BETWEEN 1 AND 7200),
    grace_secs integer NOT NULL CHECK (grace_secs BETWEEN 0 AND 3600),
    state tool_job_state NOT NULL DEFAULT 'queued',
    requested_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    -- Pasada esta hora sin informe, la herramienta se da por perdida (y el issue despierta).
    expires_at timestamptz NOT NULL,
    ended_at timestamptz,
    container text CHECK (container IS NULL OR container ~ '^ak-tool-[0-9a-f-]{36}$'),
    exit_code integer,
    summary text CHECK (summary IS NULL OR octet_length(summary) <= 8192),
    summary_lines integer CHECK (summary_lines IS NULL OR summary_lines BETWEEN 0 AND 50),
    log_ref text CHECK (log_ref IS NULL OR log_ref ~ '^traces/[0-9a-f-]{36}/tools/[0-9a-f-]{36}\.log$'),
    log_bytes bigint CHECK (log_bytes IS NULL OR log_bytes BETWEEN 0 AND 1099511627776),
    log_truncated boolean,
    recall_hash text CHECK (recall_hash IS NULL OR recall_hash ~ '^[0-9a-f]{6,64}$'),
    detail text CHECK (detail IS NULL OR char_length(detail) <= 500),
    -- COALESCE: un CHECK que da NULL pasa (L-290).
    CONSTRAINT tool_jobs_state_fields CHECK (COALESCE(
        CASE state
            WHEN 'queued' THEN started_at IS NULL AND ended_at IS NULL AND container IS NULL
            WHEN 'running' THEN started_at IS NOT NULL AND ended_at IS NULL
                AND container IS NOT NULL
            ELSE ended_at IS NOT NULL
        END, false)),
    CONSTRAINT tool_jobs_result_only_when_completed CHECK (
        state = 'completed' OR exit_code IS NULL
    )
);
CREATE UNIQUE INDEX tool_jobs_one_live_per_issue ON tool_jobs (issue_id)
    WHERE state IN ('queued', 'running');
CREATE INDEX tool_jobs_live_expiry ON tool_jobs (expires_at) WHERE state IN ('queued', 'running');
CREATE INDEX tool_jobs_live_worker ON tool_jobs (worker_id, requested_at)
    WHERE state IN ('queued', 'running');

REVOKE ALL ON tool_jobs FROM PUBLIC;
GRANT SELECT ON tool_jobs TO agentkernel_app;

CREATE FUNCTION tool_job_state_edge_allowed(p_from tool_job_state, p_to tool_job_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'queued>running', 'queued>lost', 'queued>failed',
        'running>completed', 'running>timed_out', 'running>lost', 'running>failed'
    ])
$$;

CREATE FUNCTION tool_jobs_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'tool_jobs: una herramienta no se borra'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        NEW.requested_at := now();
        IF NEW.state <> 'queued' OR NEW.started_at IS NOT NULL OR NEW.ended_at IS NOT NULL
            OR NEW.container IS NOT NULL OR NEW.exit_code IS NOT NULL OR NEW.summary IS NOT NULL
            OR NEW.summary_lines IS NOT NULL OR NEW.log_ref IS NOT NULL
            OR NEW.log_bytes IS NOT NULL OR NEW.log_truncated IS NOT NULL
            OR NEW.recall_hash IS NOT NULL OR NEW.detail IS NOT NULL THEN
            RAISE EXCEPTION 'tool_jobs: una herramienta nace queued y sin resultado'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.expires_at <= now()
            OR NEW.expires_at > now() + make_interval(secs => NEW.timeout_secs + NEW.grace_secs + 3600) THEN
            RAISE EXCEPTION 'tool_jobs: expires_at fuera de rango'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.issue_id, NEW.run_id, NEW.role, NEW.job_ref, NEW.name,
        NEW.command, NEW.artifact_hash, NEW.rtk_filter, NEW.worker_id, NEW.spool_ref,
        NEW.timeout_secs, NEW.grace_secs, NEW.requested_at)
        IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.issue_id, OLD.run_id, OLD.role, OLD.job_ref, OLD.name,
        OLD.command, OLD.artifact_hash, OLD.rtk_filter, OLD.worker_id, OLD.spool_ref,
        OLD.timeout_secs, OLD.grace_secs, OLD.requested_at) THEN
        RAISE EXCEPTION 'tool_jobs: el pedido es inmutable'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state = OLD.state THEN
        RAISE EXCEPTION 'tool_jobs: % ya está en %', OLD.id, OLD.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT public.tool_job_state_edge_allowed(OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'tool_jobs: transición % -> % inválida', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'tool_jobs: started_at no cambia'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.container IS NOT NULL AND NEW.container IS DISTINCT FROM OLD.container THEN
        RAISE EXCEPTION 'tool_jobs: el contenedor no cambia'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state = 'running' THEN
        NEW.started_at := now();
    END IF;
    IF NEW.state IN ('completed', 'timed_out', 'lost', 'failed') THEN
        NEW.ended_at := now();
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER tool_jobs_guard BEFORE INSERT OR UPDATE OR DELETE ON tool_jobs
    FOR EACH ROW EXECUTE FUNCTION tool_jobs_guard();
CREATE TRIGGER tool_jobs_no_truncate BEFORE TRUNCATE ON tool_jobs
    FOR EACH STATEMENT EXECUTE FUNCTION tool_jobs_guard();

-- Eventos de la herramienta: solo la base los emite (kind reservado).
CREATE FUNCTION tool_job_event(t tool_jobs, p_kind text, p_extra jsonb) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_correlation uuid;
BEGIN
    SELECT i.correlation_id INTO v_correlation FROM public.issues i WHERE i.id = t.issue_id;
    PERFORM public.append_event_core(
        gen_random_uuid(), t.tenant_id, 'internal', p_kind,
        p_kind || ':' || t.id,
        COALESCE(v_correlation, t.id), now(), '{}'::jsonb,
        jsonb_build_object(
            'tool_job_id', t.id, 'job_ref', t.job_ref, 'issue_id', t.issue_id,
            'run_id', t.run_id, 'role', t.role, 'name', t.name
        ) || p_extra,
        'internal:tool_jobs/' || t.id
    );
END
$$;
REVOKE ALL ON FUNCTION tool_job_event(tool_jobs, text, jsonb) FROM PUBLIC;

-- Tope de profundidad: corridas seguidas del issue que terminaron delegando una herramienta.
CREATE FUNCTION tool_chain_depth(p_issue_id uuid) RETURNS integer
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT count(*)::integer
    FROM public.runs r
    WHERE r.issue_id = p_issue_id
      AND r.outcome = 'awaiting_tool'
      AND r.started_at > COALESCE((
          SELECT max(o.started_at) FROM public.runs o
          WHERE o.issue_id = p_issue_id
            AND o.state IN ('finished', 'failed', 'aborted_budget')
            AND o.outcome IS DISTINCT FROM 'awaiting_tool'
      ), '-infinity'::timestamptz)
$$;
REVOKE ALL ON FUNCTION tool_chain_depth(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tool_chain_depth(uuid) TO agentkernel_app;

-- Pedido revalidado por el worker. La corrida ya terminó (`awaiting_tool`, con handoff) y el
-- issue espera en `awaiting_tool`.
CREATE FUNCTION request_tool_job(
    p_id uuid,
    p_run_id uuid,
    p_job_ref text,
    p_name text,
    p_command text,
    p_artifact_hash text,
    p_rtk_filter text,
    p_worker_id text,
    p_spool_ref text,
    p_timeout_secs integer,
    p_grace_secs integer
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_issue public.issues%ROWTYPE;
    v_new public.tool_jobs%ROWTYPE;
    v_depth integer;
BEGIN
    IF p_timeout_secs IS NULL OR p_timeout_secs NOT BETWEEN 1 AND 7200
        OR p_grace_secs IS NULL OR p_grace_secs NOT BETWEEN 0 AND 3600 THEN
        RAISE EXCEPTION 'request_tool_job: plazo fuera de rango (timeout 1..7200 s, gracia 0..3600 s)'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'request_tool_job: no existe la corrida %', p_run_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_run.state <> 'finished' OR v_run.outcome IS DISTINCT FROM 'awaiting_tool'
        OR v_run.handoff IS NULL THEN
        RAISE EXCEPTION 'request_tool_job: la corrida tiene que haber terminado awaiting_tool con handoff'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO v_issue FROM public.issues i WHERE i.id = v_run.issue_id FOR UPDATE;
    IF v_issue.state <> 'awaiting_tool' THEN
        RAISE EXCEPTION 'request_tool_job: el issue no espera una herramienta (está %)', v_issue.state
            USING ERRCODE = 'check_violation';
    END IF;
    v_depth := public.tool_chain_depth(v_issue.id);
    IF v_depth > 10 THEN
        RAISE EXCEPTION 'request_tool_job: el issue encadenó % herramientas largas seguidas (tope 10)', v_depth
            USING ERRCODE = 'program_limit_exceeded';
    END IF;
    INSERT INTO public.tool_jobs (
        id, tenant_id, issue_id, run_id, role, job_ref, name, command, artifact_hash,
        rtk_filter, worker_id, spool_ref, timeout_secs, grace_secs, expires_at
    ) VALUES (
        p_id, v_run.tenant_id, v_issue.id, v_run.id, v_run.role, p_job_ref, p_name, p_command,
        p_artifact_hash, p_rtk_filter, p_worker_id, p_spool_ref, p_timeout_secs, p_grace_secs,
        -- En cola, a lo sumo una hora más el plazo propio; al arrancar se recalcula.
        now() + make_interval(secs => p_timeout_secs + p_grace_secs + 3600)
    ) RETURNING * INTO v_new;
    PERFORM public.tool_job_event(v_new, 'tool.requested', jsonb_build_object(
        'command', v_new.command, 'timeout_secs', v_new.timeout_secs, 'depth', v_depth,
        'artifact_hash', v_new.artifact_hash));
    RETURN v_new.id;
END
$$;
REVOKE ALL ON FUNCTION request_tool_job(
    uuid, uuid, text, text, text, text, text, text, text, integer, integer
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION request_tool_job(
    uuid, uuid, text, text, text, text, text, text, text, integer, integer
) TO agentkernel_app;

-- El worker dueño la arranca: `running`, contenedor y nuevo vencimiento (inicio + plazo +
-- gracia). Devuelve false si ya no está en cola o es de otro worker.
CREATE FUNCTION start_tool_job(p_id uuid, p_worker_id text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t public.tool_jobs%ROWTYPE;
BEGIN
    SELECT * INTO t FROM public.tool_jobs WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR t.state <> 'queued' OR t.worker_id <> p_worker_id THEN
        RETURN false;
    END IF;
    UPDATE public.tool_jobs
    SET state = 'running', container = 'ak-tool-' || t.id,
        expires_at = now() + make_interval(secs => t.timeout_secs + t.grace_secs)
    WHERE id = t.id;
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION start_tool_job(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION start_tool_job(uuid, text) TO agentkernel_app;

-- Cierre de una herramienta bloqueada por el llamador: terminal, issue a `queued` con
-- `tool_completed` y `tool.completed`. El resultado (aunque sea "perdida") es el trabajo del wake.
CREATE FUNCTION tool_job_close_locked(
    t tool_jobs,
    p_state tool_job_state,
    p_exit_code integer,
    p_summary text,
    p_summary_lines integer,
    p_log_ref text,
    p_log_bytes bigint,
    p_log_truncated boolean,
    p_recall_hash text,
    p_detail text
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.tool_jobs%ROWTYPE;
BEGIN
    UPDATE public.tool_jobs
    SET state = p_state, exit_code = p_exit_code, summary = p_summary,
        summary_lines = p_summary_lines, log_ref = p_log_ref, log_bytes = p_log_bytes,
        log_truncated = p_log_truncated, recall_hash = p_recall_hash,
        detail = NULLIF(left(btrim(p_detail), 500), '')
    WHERE id = t.id
    RETURNING * INTO v;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'tool_completed', updated_at = now()
    WHERE id = t.issue_id AND state = 'awaiting_tool';
    PERFORM public.tool_job_event(v, 'tool.completed', jsonb_build_object(
        'status', v.state, 'exit_code', v.exit_code, 'summary_lines', v.summary_lines,
        'log_ref', v.log_ref, 'log_bytes', v.log_bytes, 'log_truncated', v.log_truncated,
        'recall_hash', v.recall_hash, 'detail', v.detail,
        'duration_secs', CASE WHEN v.started_at IS NULL THEN NULL
            ELSE round(extract(epoch FROM v.ended_at - v.started_at))::bigint END));
END
$$;
REVOKE ALL ON FUNCTION tool_job_close_locked(
    tool_jobs, tool_job_state, integer, text, integer, text, bigint, boolean, text, text
) FROM PUBLIC;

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
    p_detail text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t public.tool_jobs%ROWTYPE;
BEGIN
    IF p_state IS NULL OR p_state NOT IN ('completed', 'timed_out', 'lost', 'failed') THEN
        RAISE EXCEPTION 'complete_tool_job: estado final inválido %', p_state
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
    PERFORM public.tool_job_close_locked(t, p_state::tool_job_state, p_exit_code, p_summary,
        p_summary_lines, p_log_ref, p_log_bytes, p_log_truncated, p_recall_hash, p_detail);
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION complete_tool_job(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complete_tool_job(
    uuid, text, text, integer, text, integer, text, bigint, boolean, text, text
) TO agentkernel_app;

-- Vence con la hora de la base: lo vivo cuyo `expires_at` pasó sin informe queda `lost` y el
-- issue despierta con ese hecho. Concedida a la app: solo puede llevar hacia el cierre.
CREATE FUNCTION expire_tool_jobs(p_limit integer) RETURNS SETOF uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t public.tool_jobs%ROWTYPE;
BEGIN
    FOR t IN
        SELECT * FROM public.tool_jobs j
        WHERE j.state IN ('queued', 'running') AND j.expires_at <= now()
        ORDER BY j.expires_at, j.id
        LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000))
        FOR UPDATE SKIP LOCKED
    LOOP
        PERFORM public.tool_job_close_locked(t, 'lost', NULL, NULL, NULL, NULL, NULL, NULL,
            NULL, 'venció sin informe del worker');
        RETURN NEXT t.id;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION expire_tool_jobs(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION expire_tool_jobs(integer) TO agentkernel_app;

-- Al arrancar, el worker da por perdidas las suyas (el proceso que las seguía murió; el
-- contenedor lo elimina el reconciliador). Despierta cada issue.
CREATE FUNCTION lose_worker_tool_jobs(p_worker_id text, p_detail text) RETURNS SETOF uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t public.tool_jobs%ROWTYPE;
BEGIN
    FOR t IN
        SELECT * FROM public.tool_jobs j
        WHERE j.worker_id = p_worker_id AND j.state IN ('queued', 'running')
        ORDER BY j.requested_at, j.id
        FOR UPDATE
    LOOP
        PERFORM public.tool_job_close_locked(t, 'lost', NULL, NULL, NULL, NULL, NULL, NULL,
            NULL, p_detail);
        RETURN NEXT t.id;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION lose_worker_tool_jobs(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lose_worker_tool_jobs(text, text) TO agentkernel_app;

-- 5 -------------------------------------------------------------------------------------
-- Lista combinada de kinds reservados (L-390): la de 20261017100000 más `tool.*`.
CREATE OR REPLACE FUNCTION append_event(
    p_id uuid,
    p_tenant_id uuid,
    p_source event_source,
    p_kind text,
    p_dedupe_key text,
    p_correlation_id uuid,
    p_occurred_at timestamptz,
    p_subject jsonb,
    p_payload jsonb,
    p_raw_ref text
) RETURNS TABLE (out_id uuid, out_seq bigint, out_inserted boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_kind LIKE 'bus.%' OR p_kind LIKE 'router.%' OR p_kind LIKE 'agent.%'
        OR p_kind LIKE 'credential.%' OR p_kind LIKE 'broker.%' OR p_kind LIKE 'approval.%'
        OR p_kind LIKE 'tool.%'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%'
        OR p_dedupe_key LIKE 'approval.%' OR p_dedupe_key LIKE 'tool.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;
