-- E7-S4 (ADR-0060): pausar y reanudar a mano un rol o un issue. Son acciones humanas: las
-- funciones (SECURITY DEFINER) están concedidas solo a `agentkernel_operator`, igual que el reset
-- del breaker (20261007131000). La API las llama con `AK_OPERATOR_DATABASE_URL` y el humano es el
-- dueño de la key del pedido (ADR-0026); desde Slack, la key personal de quien escribe el comando
-- (ADR-0047 §7). `p_via` es solo auditoría (canal, workspace y usuario de Slack).
--
-- 1. `pause_role` / `resume_role`: una fila `manual` en `role_pauses` (el índice único
--    `role_pauses_one_active_breaker` ya deja una sola activa por rol y motivo). `role_is_paused`
--    no mira el motivo, así que `job_dispatchable` excluye el rol sin tocar el checkout.
--    `reset_role_breaker` solo levanta motivos del breaker: no reanuda una pausa manual.
-- 2. `pause_issue` / `resume_issue`: `queued → paused` (motivo `manual`) y vuelta. Solo desde
--    `queued`: un issue arrendado tiene una corrida viva y su job no se toca acá.
-- 3. `reset_issue_breaker` rechaza la pausa manual (antes reanudaba cualquier `paused`).
-- 4. `agent_visible_state`: la pausa manual se ve como `waiting/human`.

DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;
GRANT USAGE ON SCHEMA public TO agentkernel_operator;

-- Mismo formato que los nombres de rol de `roles/` y que el `role` de la API.
CREATE FUNCTION manual_pause_check_args(p_human text, p_via jsonb) RETURNS void
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' OR length(p_human) > 200 THEN
        RAISE EXCEPTION 'una pausa manual exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_via IS NOT NULL AND (jsonb_typeof(p_via) <> 'object' OR length(p_via::text) > 1024) THEN
        RAISE EXCEPTION 'via es un objeto de hasta 1 KiB'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
END
$$;

-- 1 -------------------------------------------------------------------------------------
CREATE FUNCTION pause_role(p_tenant_id uuid, p_role text, p_human text, p_via jsonb)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid;
BEGIN
    PERFORM public.manual_pause_check_args(p_human, p_via);
    IF p_role IS NULL OR p_role !~ '^[A-Za-z0-9_.-]{1,64}$' THEN
        RAISE EXCEPTION 'rol inválido' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO public.role_pauses (tenant_id, role, reason, details)
    VALUES (p_tenant_id, p_role, 'manual',
        jsonb_build_object('human', p_human, 'via', COALESCE(p_via, '{}'::jsonb)))
    ON CONFLICT (tenant_id, role, reason)
        WHERE cleared_at IS NULL AND reason <> 'subscription_quota' DO NOTHING
    RETURNING id INTO v_id;
    IF v_id IS NULL THEN
        RETURN false;
    END IF;
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'role.paused',
        'role.paused:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('role', p_role, 'reason', 'manual', 'pause_id', v_id,
            'human', p_human, 'via', COALESCE(p_via, '{}'::jsonb)),
        'internal:roles/' || p_role
    );
    RETURN true;
END
$$;

CREATE FUNCTION resume_role(p_tenant_id uuid, p_role text, p_human text, p_via jsonb)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_count integer;
BEGIN
    PERFORM public.manual_pause_check_args(p_human, p_via);
    UPDATE public.role_pauses
    SET cleared_at = now(), cleared_by = p_human
    WHERE tenant_id = p_tenant_id AND role = p_role AND cleared_at IS NULL
      AND reason = 'manual';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count = 0 THEN
        RAISE EXCEPTION 'el rol % no tiene una pausa manual activa', p_role
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'role.resumed',
        'role.resumed:' || p_role || ':' || gen_random_uuid(), gen_random_uuid(), now(),
        '{}'::jsonb,
        jsonb_build_object('role', p_role, 'reason', 'manual', 'cleared', v_count,
            'human', p_human, 'via', COALESCE(p_via, '{}'::jsonb)),
        'internal:roles/' || p_role
    );
    RETURN v_count;
END
$$;

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION pause_issue(p_tenant_id uuid, p_issue_id uuid, p_human text, p_via jsonb)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
BEGIN
    PERFORM public.manual_pause_check_args(p_human, p_via);
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND OR v.tenant_id <> p_tenant_id THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'queued' THEN
        RAISE EXCEPTION 'el issue % no está en cola (estado %)', p_issue_id, v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues SET state = 'paused', pause_reason = 'manual', updated_at = now()
    WHERE id = p_issue_id;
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

CREATE FUNCTION resume_issue(p_tenant_id uuid, p_issue_id uuid, p_human text, p_via jsonb)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
BEGIN
    PERFORM public.manual_pause_check_args(p_human, p_via);
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND OR v.tenant_id <> p_tenant_id THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'paused' OR v.pause_reason <> 'manual' THEN
        RAISE EXCEPTION 'el issue % no tiene una pausa manual (estado %, motivo %)',
            p_issue_id, v.state, v.pause_reason USING ERRCODE = 'check_violation';
    END IF;
    -- Pausar no consumió el motivo de reencolado ni los eventos pendientes: al volver a
    -- `queued`, el issue sigue accionable por lo mismo que antes.
    UPDATE public.issues SET state = 'queued', pause_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.resumed',
        'issue.resumed:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'role', v.role, 'reason', 'manual',
            'human', p_human, 'via', COALESCE(p_via, '{}'::jsonb)),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

REVOKE ALL ON FUNCTION manual_pause_check_args(text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION pause_role(uuid, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION resume_role(uuid, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION pause_issue(uuid, uuid, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION resume_issue(uuid, uuid, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pause_role(uuid, text, text, jsonb) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION resume_role(uuid, text, text, jsonb) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION pause_issue(uuid, uuid, text, jsonb) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION resume_issue(uuid, uuid, text, jsonb) TO agentkernel_operator;

-- 3 -------------------------------------------------------------------------------------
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
    IF v.pause_reason = 'manual' THEN
        RAISE EXCEPTION 'el issue % tiene una pausa manual: se reanuda con resume_issue', p_issue_id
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

-- 4 -------------------------------------------------------------------------------------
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
