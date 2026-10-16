-- E7-S5 (ADR-0033 §2, ADR-0034 §1, §2 y §4): estado visible del agente, fatiga de avisos,
-- latido del worker, señal de vida de las corridas y salida `needs_human`.
--
-- 1. `agent.*` es un kind reservado: solo lo emite la base (trigger de `issues`), así que no
--    hay cambio de estado sin evento ni evento sin cambio.
-- 2. `agent_visible_state`: espejo SQL de `ak_domain::AgentState::derive` (un test compara las
--    dos en todas las combinaciones).
-- 3. `agent.state_changed` lo emite un trigger diferido al commit: misma transacción que la
--    transición (un rollback no deja evento) y el contador del log sigue siendo el último lock.
-- 4. `notification_fatigue`: una fila por (tenant, rol, clase de falla). La escribe solo el
--    trigger (SECURITY DEFINER); la app solo la lee.
-- 5. `worker_heartbeats`: latido por vuelta del worker.
-- 6. `runs.last_activity_at`, `runs.current_tool` (solo el nombre) y `runs.stalled_at`.
-- 7. `issues.needs_human_question` y `issues.human_answer` (la respuesta solo la escribe la
--    reapertura humana con key).

-- 1 -------------------------------------------------------------------------------------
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
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION agent_visible_state(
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
            WHEN 'done' THEN 'done'
            WHEN 'failed' THEN 'failed'
        END,
        CASE p_state
            WHEN 'waiting_approval' THEN 'approval'
            WHEN 'blocked' THEN 'human'
            WHEN 'paused' THEN CASE WHEN p_pause = 'budget_hard' THEN 'budget' ELSE 'breaker' END
            ELSE NULL
        END
$$;

-- 4 (antes que el trigger que la usa) ---------------------------------------------------
CREATE TABLE notification_fatigue (
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    failure_class text NOT NULL CHECK (failure_class ~ '^[a-z_]{1,64}$'),
    first_at timestamptz NOT NULL DEFAULT now(),
    last_at timestamptz NOT NULL DEFAULT now(),
    -- Fallas iguales después de la primera (la primera sale en tiempo real).
    repeats integer NOT NULL DEFAULT 0 CHECK (repeats >= 0),
    PRIMARY KEY (tenant_id, role, failure_class)
);

CREATE FUNCTION notification_fatigue_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.repeats <> 0 THEN
            RAISE EXCEPTION 'notification_fatigue: una clave nace sin repeticiones'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.first_at := now();
        NEW.last_at := NEW.first_at;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.role <> OLD.role
        OR NEW.failure_class <> OLD.failure_class OR NEW.first_at <> OLD.first_at THEN
        RAISE EXCEPTION 'notification_fatigue: la clave y su comienzo no cambian'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.repeats <> OLD.repeats + 1 THEN
        RAISE EXCEPTION 'notification_fatigue: las repeticiones suben de a una'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.last_at := GREATEST(OLD.last_at, now());
    RETURN NEW;
END
$$;
CREATE TRIGGER notification_fatigue_guard BEFORE INSERT OR UPDATE ON notification_fatigue
    FOR EACH ROW EXECUTE FUNCTION notification_fatigue_guard();

GRANT SELECT ON notification_fatigue TO agentkernel_app;

-- 7 (antes que el trigger que la usa) ---------------------------------------------------
ALTER TABLE issues
    ADD COLUMN needs_human_question text
        CHECK (needs_human_question IS NULL OR char_length(needs_human_question) <= 500),
    ADD COLUMN human_answer text
        CHECK (human_answer IS NULL OR char_length(human_answer) <= 4000);

CREATE FUNCTION issues_needs_human_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.needs_human_question IS NOT NULL OR NEW.human_answer IS NOT NULL THEN
            RAISE EXCEPTION 'issues: needs_human_question y human_answer nacen vacíos'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.state = 'blocked' AND NEW.block_reason = 'needs_human' AND OLD.state <> 'blocked'
        AND NEW.needs_human_question IS NULL THEN
        RAISE EXCEPTION 'issues: un bloqueo needs_human lleva la pregunta'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.needs_human_question IS DISTINCT FROM OLD.needs_human_question
        AND NOT (NEW.state = 'blocked' AND NEW.block_reason = 'needs_human'
                 AND OLD.state <> 'blocked' AND NEW.needs_human_question IS NOT NULL) THEN
        RAISE EXCEPTION 'issues: la pregunta solo se fija al bloquear con needs_human'
            USING ERRCODE = 'check_violation';
    END IF;
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NEW.human_answer IS DISTINCT FROM OLD.human_answer AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: la respuesta humana solo la escribe la reapertura con key'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER issues_needs_human_guard BEFORE INSERT OR UPDATE ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_needs_human_guard();

-- La pregunta la escribe la app al bloquear (la guarda acota cuándo); la respuesta, nunca.
GRANT UPDATE (needs_human_question) ON issues TO agentkernel_app;

-- 3 -------------------------------------------------------------------------------------
-- Clase de falla: el `driver_outcome` de la última corrida (un token fijo del driver, nunca
-- texto libre); si el agente terminó bien, falló el verificador.
CREATE FUNCTION issues_emit_agent_state() RETURNS trigger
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
    SELECT r.id, r.driver_outcome, r.outcome::text INTO v_run, v_driver, v_outcome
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
        -- Un éxito del rol libera todas sus claves (ADR-0034 §1).
        DELETE FROM public.notification_fatigue
        WHERE tenant_id = NEW.tenant_id AND role = NEW.role;
    END IF;
    PERFORM public.append_event_core(
        gen_random_uuid(), NEW.tenant_id, 'internal', 'agent.state_changed',
        'agent.state_changed:' || NEW.id || ':' || gen_random_uuid(), NEW.correlation_id, now(),
        '{}'::jsonb, v_payload, 'internal:issues/' || NEW.id);
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION issues_emit_agent_state() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER issues_agent_state
    AFTER UPDATE OF state, pause_reason ON issues
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (OLD.state IS DISTINCT FROM NEW.state OR OLD.pause_reason IS DISTINCT FROM NEW.pause_reason)
    EXECUTE FUNCTION issues_emit_agent_state();

-- 5 -------------------------------------------------------------------------------------
CREATE TABLE worker_heartbeats (
    worker_id text PRIMARY KEY CHECK (char_length(worker_id) BETWEEN 1 AND 200),
    host text NOT NULL CHECK (char_length(host) <= 255),
    version text NOT NULL CHECK (char_length(version) <= 64),
    started_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX worker_heartbeats_last_seen ON worker_heartbeats (last_seen_at DESC);

-- El latido lo fecha la base: un worker no puede declararse vivo en el futuro.
CREATE FUNCTION worker_heartbeats_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.started_at := LEAST(NEW.started_at, now());
        NEW.last_seen_at := now();
        RETURN NEW;
    END IF;
    IF NEW.worker_id <> OLD.worker_id THEN
        RAISE EXCEPTION 'worker_heartbeats: el worker_id no cambia'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.started_at := LEAST(NEW.started_at, now());
    NEW.last_seen_at := GREATEST(OLD.last_seen_at, now());
    RETURN NEW;
END
$$;
CREATE TRIGGER worker_heartbeats_guard BEFORE INSERT OR UPDATE ON worker_heartbeats
    FOR EACH ROW EXECUTE FUNCTION worker_heartbeats_guard();

GRANT SELECT, INSERT, UPDATE ON worker_heartbeats TO agentkernel_app;

-- Episodios de `worker.missing`/`worker.back` por tenant: el último decide si hay uno abierto.
CREATE INDEX events_worker_episodes ON events (tenant_id, seq DESC)
    WHERE kind IN ('worker.missing', 'worker.back');

-- 6 -------------------------------------------------------------------------------------
ALTER TABLE runs
    ADD COLUMN last_activity_at timestamptz,
    -- Solo el nombre de la herramienta (`Bash`, `mcp__srv__tool`), nunca su entrada.
    ADD COLUMN current_tool text CHECK (current_tool ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    ADD COLUMN stalled_at timestamptz;
CREATE INDEX runs_open_activity ON runs (COALESCE(last_activity_at, started_at))
    WHERE ended_at IS NULL AND stalled_at IS NULL;

CREATE FUNCTION runs_liveness_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.last_activity_at IS NOT NULL OR NEW.current_tool IS NOT NULL
            OR NEW.stalled_at IS NOT NULL THEN
            RAISE EXCEPTION 'runs: la señal de vida nace vacía'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.stalled_at IS NOT NULL AND NEW.stalled_at IS DISTINCT FROM OLD.stalled_at THEN
        RAISE EXCEPTION 'runs: stalled_at se fija una sola vez'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.last_activity_at IS DISTINCT FROM OLD.last_activity_at THEN
        IF OLD.ended_at IS NOT NULL OR NEW.last_activity_at IS NULL THEN
            RAISE EXCEPTION 'runs: la actividad solo avanza en una corrida abierta'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.last_activity_at := GREATEST(COALESCE(OLD.last_activity_at, NEW.started_at), now());
    END IF;
    IF NEW.current_tool IS DISTINCT FROM OLD.current_tool AND OLD.ended_at IS NOT NULL THEN
        RAISE EXCEPTION 'runs: una corrida terminada no cambia su herramienta'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER runs_liveness_guard BEFORE INSERT OR UPDATE ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_liveness_guard();

-- 7 (reapertura con respuesta) ----------------------------------------------------------
-- Como `reopen_issue_with_key`, más la respuesta humana. La respuesta es dato: entra a la
-- próxima corrida en L2, cercada; no autoriza nada ni toca aprobaciones (ADR-0034 §4).
CREATE FUNCTION reopen_issue_with_key(
    p_issue_id uuid, p_prefix text, p_secret text, p_comment text
)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
    k public.api_keys%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
BEGIN
    IF p_comment IS NOT NULL AND char_length(p_comment) > 4000 THEN
        RAISE EXCEPTION 'reopen_issue_with_key: la respuesta supera 4000 caracteres'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL
        OR NOT ('operate' = ANY (k.scopes)) THEN
        RAISE EXCEPTION 'reopen_issue_with_key: la key no autoriza la reapertura'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND OR v.tenant_id <> k.tenant_id THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'blocked' THEN
        RAISE EXCEPTION 'solo se reabre un issue blocked (está %)', v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reopen', pending_reentries = 0,
        block_reason = NULL, human_answer = NULLIF(btrim(p_comment), ''), updated_at = now()
    WHERE id = p_issue_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.reopened',
        'issue.reopened:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'human', k.owner,
            'block_reason', v.block_reason, 'key_id', k.id, 'key_prefix', k.prefix,
            'answered', NULLIF(btrim(p_comment), '') IS NOT NULL),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

REVOKE ALL ON FUNCTION reopen_issue_with_key(uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reopen_issue_with_key(uuid, text, text, text) TO agentkernel_app;
