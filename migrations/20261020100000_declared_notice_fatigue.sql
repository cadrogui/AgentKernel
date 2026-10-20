-- E7-S7 (deuda de QA, 2026-10-20): los avisos en tiempo real del estado declarado
-- (`run.concerns`, `run.agent_blocked`) llevan clave de fatiga como el camino `failed` de
-- `agent.state_changed` (ADR-0034 §1): el primero de su `(tenant, rol, clase)` sale en tiempo
-- real y los repetidos van al digest como contador.
--
-- 1. `declared_notice_fatigue(run, kind)`: SECURITY DEFINER (la app solo lee
--    `notification_fatigue`). Tenant y rol salen de `runs`, la clase de un mapeo fijo del kind
--    (L-350: nada de lo que acota viene del llamador). Sube la clave una vez por corrida y kind:
--    si el aviso ya existe (mismo dedupe que `notify_declared`), devuelve NULL sin tocarla.
-- 2. `issues_emit_agent_state` (única definición previa: 20261015150100): un `done` sigue
--    liberando las claves del rol, salvo `run_concerns` cuando la última corrida del issue
--    declaró `done_with_concerns` (si no, un reparo seguido del `done` que lo aprueba borraría
--    su propia clave y nunca habría repetición). Un `done` sin reparos la libera también.

-- 1 -------------------------------------------------------------------------------------
CREATE FUNCTION declared_notice_fatigue(p_run_id uuid, p_kind text) RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_class text;
    v_tenant uuid;
    v_role text;
    v_repeats integer;
    v_first timestamptz;
BEGIN
    v_class := CASE p_kind
        WHEN 'run.concerns' THEN 'run_concerns'
        WHEN 'run.agent_blocked' THEN 'run_agent_blocked'
    END;
    IF v_class IS NULL THEN
        RAISE EXCEPTION 'declared_notice_fatigue: % no es un aviso de estado declarado', p_kind
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT r.tenant_id, r.role INTO v_tenant, v_role FROM public.runs r WHERE r.id = p_run_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'declared_notice_fatigue: la corrida % no existe', p_run_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.events e
        WHERE e.tenant_id = v_tenant AND e.dedupe_key = p_kind || ':' || p_run_id
    ) THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.notification_fatigue AS f (tenant_id, role, failure_class)
    VALUES (v_tenant, v_role, v_class)
    ON CONFLICT (tenant_id, role, failure_class)
        DO UPDATE SET repeats = f.repeats + 1
    RETURNING f.repeats, f.first_at INTO v_repeats, v_first;
    RETURN jsonb_build_object(
        'role', v_role,
        'failure_class', v_class,
        'fatigue', jsonb_build_object('repeats', v_repeats, 'since', v_first));
END
$$;
REVOKE ALL ON FUNCTION declared_notice_fatigue(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION declared_notice_fatigue(uuid, text) TO agentkernel_app;

-- 2 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issues_emit_agent_state() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_from record;
    v_to record;
    v_run uuid;
    v_driver text;
    v_outcome text;
    v_declared text;
    v_class text;
    v_repeats integer;
    v_first timestamptz;
    v_payload jsonb;
BEGIN
    SELECT * INTO v_from FROM public.agent_visible_state(OLD.state, OLD.pause_reason);
    SELECT * INTO v_to FROM public.agent_visible_state(NEW.state, NEW.pause_reason);
    IF v_to.agent_state IS NULL
        OR (v_from.agent_state IS NOT DISTINCT FROM v_to.agent_state
            AND v_from.agent_reason IS NOT DISTINCT FROM v_to.agent_reason) THEN
        RETURN NULL;
    END IF;
    SELECT r.id, r.driver_outcome, r.outcome::text, r.declared_status
    INTO v_run, v_driver, v_outcome, v_declared
    FROM public.runs r WHERE r.issue_id = NEW.id
    ORDER BY r.started_at DESC, r.id DESC LIMIT 1;
    v_payload := jsonb_build_object(
        'issue_id', NEW.id, 'role', NEW.role, 'run_id', v_run,
        'from', v_from.agent_state, 'to', v_to.agent_state, 'reason', v_to.agent_reason);
    IF NEW.state = 'blocked' THEN
        v_payload := v_payload || jsonb_build_object('block_reason', NEW.block_reason);
        IF NEW.block_reason = 'needs_human' THEN
            v_payload := v_payload || jsonb_build_object('question', NEW.needs_human_question);
        END IF;
    END IF;
    IF v_to.agent_state = 'failed' THEN
        v_class := CASE
            WHEN v_driver IN ('completed', 'max_turns') THEN 'verification_failed'
            WHEN v_driver ~ '^[a-z_]{1,64}$' THEN v_driver
            WHEN v_outcome IS NOT NULL THEN v_outcome
            ELSE 'unknown'
        END;
        INSERT INTO public.notification_fatigue AS f (tenant_id, role, failure_class)
        VALUES (NEW.tenant_id, NEW.role, v_class)
        ON CONFLICT (tenant_id, role, failure_class)
            DO UPDATE SET repeats = f.repeats + 1
        RETURNING f.repeats, f.first_at INTO v_repeats, v_first;
        v_payload := v_payload || jsonb_build_object(
            'failure_class', v_class,
            'fatigue', jsonb_build_object('repeats', v_repeats, 'since', v_first));
    ELSIF v_to.agent_state = 'done' THEN
        -- Un éxito del rol libera todas sus claves (ADR-0034 §1), salvo la de los reparos si
        -- este mismo éxito vino con reparos.
        DELETE FROM public.notification_fatigue
        WHERE tenant_id = NEW.tenant_id AND role = NEW.role
            AND (failure_class <> 'run_concerns'
                 OR v_declared IS DISTINCT FROM 'done_with_concerns');
    END IF;
    PERFORM public.append_event_core(
        gen_random_uuid(), NEW.tenant_id, 'internal', 'agent.state_changed',
        'agent.state_changed:' || NEW.id || ':' || gen_random_uuid(), NEW.correlation_id, now(),
        '{}'::jsonb, v_payload, 'internal:issues/' || NEW.id);
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION issues_emit_agent_state() FROM PUBLIC;
