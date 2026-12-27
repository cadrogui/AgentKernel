-- RH-21 (H25): herramientas largas — pausar o cancelar desde `awaiting_tool` y tope por ventana.
--
-- 1. Redefine `issue_state_edge_allowed` (desde `20261222190100_pr_watches.sql`) admitiendo
--    `awaiting_tool -> paused` para la pausa manual humana. `awaiting_tool -> blocked` ya existe.
-- 2. Extiende `pause_issue` (SECURITY DEFINER, solo `agentkernel_operator`) para aceptar también
--    `awaiting_tool`: cierra la herramienta larga viva como `lost`, emite `tool.completed`,
--    deja `requeue_reason = 'tool_completed'` para que al reanudar (`resume_issue`) el issue
--    despierte limpiamente informando la interrupción, y pasa el issue a `paused` (`manual`).
-- 3. Agrega `cancel_issue` (SECURITY DEFINER, solo `agentkernel_operator`) para cancelar a mano
--    un issue en `awaiting_tool`: cierra la herramienta viva como `lost`, emite `tool.completed`,
--    pasa el issue a `blocked` (`human_cancel`, `requeue_reason = NULL`) y emite `issue.blocked`.
--    Cualquier cierre tardío del worker (`complete_tool_job` / `complete_tool_job_save_failed`)
--    ve la herramienta ya cerrada y devuelve `false` sin tocar el issue `paused` ni `blocked`.
-- 4. Redefine `tool_chain_depth` para contar las corridas del issue con `outcome = 'awaiting_tool'`
--    en una ventana deslizante de 24 horas (`started_at >= now() - interval '24 hours'`), sin
--    reiniciarse al intercalar una corrida sin herramienta larga. Actualiza el mensaje de error
--    de `request_tool_job` (mismo ERRCODE `54000` / `program_limit_exceeded`).

-- 1 -------------------------------------------------------------------------------------
-- Desde `20261222190100_pr_watches.sql`.
CREATE OR REPLACE FUNCTION issue_state_edge_allowed(p_from issue_state, p_to issue_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'open>queued',
        'queued>leased', 'queued>paused',
        'leased>verifying', 'leased>queued', 'leased>waiting_approval', 'leased>blocked',
        'leased>paused', 'leased>awaiting_tool', 'leased>done',
        'waiting_approval>queued', 'waiting_approval>blocked',
        'verifying>done', 'verifying>queued', 'verifying>failed', 'verifying>blocked',
        'verifying>merging', 'verifying>awaiting_pr',
        'merging>done', 'merging>blocked', 'merging>queued',
        'awaiting_tool>queued', 'awaiting_tool>blocked', 'awaiting_tool>paused',
        'awaiting_pr>done', 'awaiting_pr>blocked', 'awaiting_pr>queued',
        'paused>queued',
        'blocked>queued', 'blocked>done'
    ])
$$;

-- 2 -------------------------------------------------------------------------------------
-- Desde `20261019080100_manual_pause_functions.sql`.
CREATE OR REPLACE FUNCTION pause_issue(p_tenant_id uuid, p_issue_id uuid, p_human text, p_via jsonb)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
    t public.tool_jobs%ROWTYPE;
    v_closed public.tool_jobs%ROWTYPE;
    v_closed_jobs public.tool_jobs[] := ARRAY[]::public.tool_jobs[];
    v_locked_ids uuid[];
    v_attempt integer;
BEGIN
    PERFORM public.manual_pause_check_args(p_human, p_via);
    -- Orden global de candados: `tool_jobs` (ordenado por `id`) -> `issues` -> `event_seq` al
    -- final (ADR-0014). Evita deadlock AB-BA con `complete_tool_job`,
    -- `complete_tool_job_save_failed`, `expire_tool_jobs` y `lose_worker_tool_jobs`.
    -- Si entra una delegación nueva (`leased -> awaiting_tool`) entre el paso 1 y el paso 2, la
    -- revalidación `FOR UPDATE NOWAIT` la bloquea sin esperar o aborta la subtransacción
    -- (soltando también el lock de `issues`) y reintenta de forma acotada.
    FOR v_attempt IN 1..5 LOOP
        BEGIN
            v_locked_ids := ARRAY[]::uuid[];
            FOR t IN
                SELECT * FROM public.tool_jobs j
                WHERE j.issue_id = p_issue_id
                  AND j.tenant_id = p_tenant_id
                  AND j.state IN ('queued', 'running')
                ORDER BY j.id
                FOR UPDATE
            LOOP
                v_locked_ids := array_append(v_locked_ids, t.id);
            END LOOP;

            SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
            IF NOT FOUND OR v.tenant_id <> p_tenant_id THEN
                RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
            END IF;

            FOR t IN
                SELECT * FROM public.tool_jobs j
                WHERE j.issue_id = p_issue_id
                  AND j.tenant_id = p_tenant_id
                  AND j.state IN ('queued', 'running')
                  AND NOT (j.id = ANY (v_locked_ids))
                ORDER BY j.id
                FOR UPDATE NOWAIT
            LOOP
                v_locked_ids := array_append(v_locked_ids, t.id);
            END LOOP;

            EXIT;
        EXCEPTION WHEN lock_not_available THEN
            IF v_attempt = 5 THEN
                RAISE;
            END IF;
            PERFORM pg_catalog.pg_sleep(0.01 * v_attempt);
        END;
    END LOOP;

    IF v.state NOT IN ('queued', 'awaiting_tool') THEN
        RAISE EXCEPTION 'el issue % no está en cola ni esperando herramienta (estado %)',
            p_issue_id, v.state USING ERRCODE = 'check_violation';
    END IF;
    IF v.state = 'awaiting_tool' THEN
        FOR t IN
            SELECT * FROM public.tool_jobs j
            WHERE j.id = ANY (v_locked_ids) AND j.state IN ('queued', 'running')
            ORDER BY j.id
        LOOP
            UPDATE public.tool_jobs
            SET state = 'lost',
                detail = 'issue pausado por humano'
            WHERE id = t.id
            RETURNING * INTO v_closed;
            v_closed_jobs := array_append(v_closed_jobs, v_closed);
        END LOOP;
        -- Conservamos `requeue_reason = 'tool_completed'` mientras dura la pausa para que, al
        -- reanudar con `resume_issue`, el issue vuelva a `queued` siendo accionable y el próximo
        -- wake reciba el hecho de que la herramienta fue interrumpida por pausa humana.
        UPDATE public.issues
        SET state = 'paused', pause_reason = 'manual',
            requeue_reason = 'tool_completed', updated_at = now()
        WHERE id = p_issue_id;
    ELSE
        UPDATE public.issues SET state = 'paused', pause_reason = 'manual', updated_at = now()
        WHERE id = p_issue_id;
    END IF;

    -- Eventos al final tras todas las mutaciones (`event_seq` siempre último, ADR-0014).
    FOREACH v_closed IN ARRAY v_closed_jobs LOOP
        PERFORM public.tool_job_event(v_closed, 'tool.completed', jsonb_build_object(
            'status', v_closed.state, 'exit_code', v_closed.exit_code,
            'summary_lines', v_closed.summary_lines, 'log_ref', v_closed.log_ref,
            'log_bytes', v_closed.log_bytes, 'log_truncated', v_closed.log_truncated,
            'recall_hash', v_closed.recall_hash, 'detail', v_closed.detail,
            'saved_commit', v_closed.saved_commit,
            'duration_secs', CASE WHEN v_closed.started_at IS NULL THEN NULL
                ELSE round(extract(epoch FROM v_closed.ended_at - v_closed.started_at))::bigint END));
    END LOOP;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.paused',
        'issue.paused:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'role', v.role, 'reason', 'manual',
            'human', p_human, 'via', COALESCE(p_via, '{}'::jsonb)),
        'internal:issues/' || p_issue_id
    );
    RETURN 'paused';
END
$$;

-- 3 -------------------------------------------------------------------------------------
-- Cancelación humana de un issue en `awaiting_tool`: cierra la herramienta viva como `lost`,
-- bloquea el issue con `human_cancel` (sin reencolar) y registra `issue.blocked`.
CREATE FUNCTION cancel_issue(p_tenant_id uuid, p_issue_id uuid, p_human text, p_via jsonb)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
    t public.tool_jobs%ROWTYPE;
    v_closed public.tool_jobs%ROWTYPE;
    v_closed_jobs public.tool_jobs[] := ARRAY[]::public.tool_jobs[];
    v_locked_ids uuid[];
    v_attempt integer;
BEGIN
    PERFORM public.manual_pause_check_args(p_human, p_via);
    -- Mismo orden global de candados que `pause_issue`: `tool_jobs` -> `issues` -> `event_seq`.
    FOR v_attempt IN 1..5 LOOP
        BEGIN
            v_locked_ids := ARRAY[]::uuid[];
            FOR t IN
                SELECT * FROM public.tool_jobs j
                WHERE j.issue_id = p_issue_id
                  AND j.tenant_id = p_tenant_id
                  AND j.state IN ('queued', 'running')
                ORDER BY j.id
                FOR UPDATE
            LOOP
                v_locked_ids := array_append(v_locked_ids, t.id);
            END LOOP;

            SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
            IF NOT FOUND OR v.tenant_id <> p_tenant_id THEN
                RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
            END IF;

            FOR t IN
                SELECT * FROM public.tool_jobs j
                WHERE j.issue_id = p_issue_id
                  AND j.tenant_id = p_tenant_id
                  AND j.state IN ('queued', 'running')
                  AND NOT (j.id = ANY (v_locked_ids))
                ORDER BY j.id
                FOR UPDATE NOWAIT
            LOOP
                v_locked_ids := array_append(v_locked_ids, t.id);
            END LOOP;

            EXIT;
        EXCEPTION WHEN lock_not_available THEN
            IF v_attempt = 5 THEN
                RAISE;
            END IF;
            PERFORM pg_catalog.pg_sleep(0.01 * v_attempt);
        END;
    END LOOP;

    IF v.state <> 'awaiting_tool' THEN
        RAISE EXCEPTION 'el issue % no espera una herramienta (estado %)',
            p_issue_id, v.state USING ERRCODE = 'check_violation';
    END IF;
    FOR t IN
        SELECT * FROM public.tool_jobs j
        WHERE j.id = ANY (v_locked_ids) AND j.state IN ('queued', 'running')
        ORDER BY j.id
    LOOP
        UPDATE public.tool_jobs
        SET state = 'lost',
            detail = 'issue cancelado por humano'
        WHERE id = t.id
        RETURNING * INTO v_closed;
        v_closed_jobs := array_append(v_closed_jobs, v_closed);
    END LOOP;
    UPDATE public.issues
    SET state = 'blocked', block_reason = 'human_cancel',
        requeue_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;

    -- Eventos al final tras todas las mutaciones (`event_seq` siempre último, ADR-0014).
    FOREACH v_closed IN ARRAY v_closed_jobs LOOP
        PERFORM public.tool_job_event(v_closed, 'tool.completed', jsonb_build_object(
            'status', v_closed.state, 'exit_code', v_closed.exit_code,
            'summary_lines', v_closed.summary_lines, 'log_ref', v_closed.log_ref,
            'log_bytes', v_closed.log_bytes, 'log_truncated', v_closed.log_truncated,
            'recall_hash', v_closed.recall_hash, 'detail', v_closed.detail,
            'saved_commit', v_closed.saved_commit,
            'duration_secs', CASE WHEN v_closed.started_at IS NULL THEN NULL
                ELSE round(extract(epoch FROM v_closed.ended_at - v_closed.started_at))::bigint END));
    END LOOP;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.blocked',
        'issue.blocked:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object(
            'issue_id', p_issue_id,
            'role', v.role,
            'reason', 'human_cancel',
            'pending_reentries', v.pending_reentries,
            'attempts', v.attempts,
            'human', p_human,
            'via', COALESCE(p_via, '{}'::jsonb)
        ),
        'internal:issues/' || p_issue_id
    );
    RETURN 'blocked';
END
$$;
REVOKE ALL ON FUNCTION cancel_issue(uuid, uuid, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cancel_issue(uuid, uuid, text, jsonb) TO agentkernel_operator;

-- 4 -------------------------------------------------------------------------------------
-- Tope por ventana deslizante de 24 horas: corridas del issue que delegaron una herramienta
-- larga en las últimas 24 h. No se reinicia al intercalar corridas sin herramienta.
CREATE OR REPLACE FUNCTION tool_chain_depth(p_issue_id uuid) RETURNS integer
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT count(*)::integer
    FROM public.runs r
    WHERE r.issue_id = p_issue_id
      AND r.outcome = 'awaiting_tool'
      AND r.started_at >= now() - interval '24 hours'
$$;

-- Desde `20261019120100_tool_jobs.sql`: mismo contrato y ERRCODE (`54000`), mensaje por ventana.
CREATE OR REPLACE FUNCTION request_tool_job(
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
        RAISE EXCEPTION 'request_tool_job: el issue delegó % herramientas largas en las últimas 24 h (tope 10)', v_depth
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
