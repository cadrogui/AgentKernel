-- E6-S3 · Saga de aprobación R3 (ADR-0047, invariante 6).
--
-- 1. `approvals`: una fila por pedido del PEP, atada a la corrida que lo pidió (ya terminada, con
--    handoff) y al hash del artefacto. La app solo lee; escribe por funciones SECURITY DEFINER.
--    La guarda vale también para el dueño (L-067): aristas de ARCHITECTURE §6, columnas del
--    pedido inmutables, `expired` solo después de `expires_at`, sin DELETE ni TRUNCATE.
-- 2. `request_approval` (app): la corrida tiene que haber terminado `awaiting_approval` con
--    handoff y el issue estar en `waiting_approval`. Reemplaza (`superseded`) toda aprobación
--    viva del issue: el plan cambió.
-- 3. `decide_approval_with_key` (app): decisión humana probada con el SECRETO de la key, como
--    `reopen_issue_with_key` (ADR-0024, L-133). El humano es el `owner` de la key. Sin scope
--    `approve` (o de otro tenant con el mismo id) queda auditado (`approval.decision_denied`).
-- 4. `expire_approvals` (app): el reloj de la base vence lo pedido; `expired` = rechazo.
-- 5. Salir de `waiting_approval` es solo de estas funciones (trigger `issues_approval_guard`).
-- 6. `credential_approval_is_valid` deja de ser `false` (ADR-0043): aprobada, del mismo issue y
--    tenant que la corrida que pide, decidida antes de que esa corrida arrancara y sin vencer
--    su ventana de uso.
-- 7. `approval.*` pasa a ser kind/dedupe reservado (lista combinada de 20261016150000, L-390).

CREATE TYPE approval_state AS ENUM ('requested', 'approved', 'rejected', 'expired', 'superseded');

CREATE TABLE approvals (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    issue_id uuid NOT NULL REFERENCES issues (id),
    run_id uuid NOT NULL UNIQUE REFERENCES runs (id),
    role text NOT NULL,
    env text NOT NULL CHECK (char_length(env) BETWEEN 1 AND 64),
    tool text NOT NULL CHECK (char_length(tool) BETWEEN 1 AND 128),
    -- Entrada de la herramienta tal como la evaluó el PEP: lo que el humano aprueba.
    input jsonb NOT NULL CHECK (jsonb_typeof(input) = 'object' AND octet_length(input::text) <= 16384),
    subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 2000),
    risk_reason text NOT NULL CHECK (char_length(risk_reason) BETWEEN 1 AND 64),
    artifact_hash text NOT NULL CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
    -- Con valor, aprobar exige tipear exactamente este texto (destrucción de datos, E7-S2).
    confirm_text text CHECK (confirm_text IS NULL OR char_length(confirm_text) BETWEEN 1 AND 300),
    summary jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(summary) = 'object' AND octet_length(summary::text) <= 8192),
    state approval_state NOT NULL DEFAULT 'requested',
    requested_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    decided_at timestamptz,
    decided_by text,
    decided_key_id uuid,
    decision text CHECK (decision IN ('approve', 'reject', 'changes_requested')),
    comment text CHECK (comment IS NULL OR char_length(comment) <= 2000),
    -- Ventana de uso de una aprobación concedida (credenciales y PEP).
    use_by timestamptz,
    superseded_by uuid,
    -- COALESCE: un CHECK que da NULL pasa (L-290).
    CONSTRAINT approvals_decision_fields CHECK (COALESCE(
        CASE state
            WHEN 'requested' THEN decided_at IS NULL AND decision IS NULL AND use_by IS NULL
            WHEN 'expired' THEN decided_at IS NULL AND decision IS NULL AND use_by IS NULL
            WHEN 'approved' THEN decided_at IS NOT NULL AND decision = 'approve'
                AND use_by IS NOT NULL
            WHEN 'rejected' THEN decided_at IS NOT NULL
                AND decision IN ('reject', 'changes_requested') AND use_by IS NULL
            WHEN 'superseded' THEN true
        END, false)
    )
);
CREATE UNIQUE INDEX approvals_one_live_per_issue ON approvals (issue_id)
    WHERE state IN ('requested', 'approved');
CREATE INDEX approvals_requested_expiry ON approvals (expires_at) WHERE state = 'requested';
CREATE INDEX approvals_tenant_recent ON approvals (tenant_id, requested_at DESC, id DESC);

REVOKE ALL ON approvals FROM PUBLIC;
GRANT SELECT ON approvals TO agentkernel_app;

CREATE FUNCTION approval_state_edge_allowed(p_from approval_state, p_to approval_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'requested>approved', 'requested>rejected', 'requested>expired', 'requested>superseded',
        'approved>superseded'
    ])
$$;

CREATE FUNCTION approvals_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'approvals: una aprobación no se borra'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        NEW.requested_at := now();
        IF NEW.state <> 'requested' OR NEW.decided_at IS NOT NULL OR NEW.decided_by IS NOT NULL
            OR NEW.decided_key_id IS NOT NULL OR NEW.decision IS NOT NULL
            OR NEW.use_by IS NOT NULL OR NEW.superseded_by IS NOT NULL OR NEW.comment IS NOT NULL THEN
            RAISE EXCEPTION 'approvals: una aprobación nace requested y sin decisión'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.expires_at <= now() OR NEW.expires_at > now() + interval '7 days' THEN
            RAISE EXCEPTION 'approvals: expires_at fuera de rango (1 s .. 7 días)'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.issue_id, NEW.run_id, NEW.role, NEW.env, NEW.tool, NEW.input,
        NEW.subject, NEW.risk_reason, NEW.artifact_hash, NEW.confirm_text, NEW.summary,
        NEW.requested_at, NEW.expires_at)
        IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.issue_id, OLD.run_id, OLD.role, OLD.env, OLD.tool, OLD.input,
        OLD.subject, OLD.risk_reason, OLD.artifact_hash, OLD.confirm_text, OLD.summary,
        OLD.requested_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'approvals: el pedido es inmutable'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state = OLD.state THEN
        RAISE EXCEPTION 'approvals: % ya está en %', OLD.id, OLD.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT public.approval_state_edge_allowed(OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'approvals: transición % -> % inválida', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'expired' AND now() < OLD.expires_at THEN
        RAISE EXCEPTION 'approvals: no vence antes de expires_at'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state IN ('approved', 'rejected') AND now() >= OLD.expires_at THEN
        RAISE EXCEPTION 'approvals: la solicitud venció; el timeout rechaza'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'approved' AND (NEW.decided_at, NEW.decided_by, NEW.decided_key_id,
            NEW.decision, NEW.comment, NEW.use_by)
        IS DISTINCT FROM (OLD.decided_at, OLD.decided_by, OLD.decided_key_id, OLD.decision,
            OLD.comment, OLD.use_by) THEN
        RAISE EXCEPTION 'approvals: la decisión no cambia'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state IN ('approved', 'rejected') AND (NEW.decided_by IS NULL
        OR NEW.decided_key_id IS NULL OR NEW.decision IS NULL) THEN
        RAISE EXCEPTION 'approvals: una decisión lleva humano, key y decisión'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'approved' AND (NEW.decision <> 'approve' OR NEW.use_by IS NULL) THEN
        RAISE EXCEPTION 'approvals: aprobar lleva decision approve y ventana de uso'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'rejected' AND NEW.decision = 'approve' THEN
        RAISE EXCEPTION 'approvals: un rechazo no lleva decision approve'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'expired' AND (NEW.decided_at IS NOT NULL OR NEW.decision IS NOT NULL) THEN
        RAISE EXCEPTION 'approvals: el vencimiento no es una decisión humana'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER approvals_guard BEFORE INSERT OR UPDATE OR DELETE ON approvals
    FOR EACH ROW EXECUTE FUNCTION approvals_guard();
CREATE TRIGGER approvals_no_truncate BEFORE TRUNCATE ON approvals
    FOR EACH STATEMENT EXECUTE FUNCTION approvals_guard();

-- Salir de `waiting_approval` es solo de las funciones de la saga (dueño de la tabla). Trigger
-- propio y no una redefinición de `issues_guard` (L-340: un solo punto de contención menos).
CREATE FUNCTION issues_approval_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state = 'waiting_approval' AND NEW.state <> OLD.state
        AND NOT pg_has_role(
            current_user,
            (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
            'MEMBER'
        ) THEN
        RAISE EXCEPTION 'issues: salir de waiting_approval es de la saga de aprobación (decide_approval_with_key, expire_approvals)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER issues_approval_guard BEFORE UPDATE OF state ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_approval_guard();

-- Eventos de la saga: solo la base los emite (kind reservado).
CREATE FUNCTION approval_event(a approvals, p_kind text, p_extra jsonb) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_correlation uuid;
BEGIN
    SELECT i.correlation_id INTO v_correlation FROM public.issues i WHERE i.id = a.issue_id;
    PERFORM public.append_event_core(
        gen_random_uuid(), a.tenant_id, 'internal', p_kind,
        p_kind || ':' || a.id || ':' || gen_random_uuid(),
        COALESCE(v_correlation, a.id), now(), '{}'::jsonb,
        jsonb_build_object(
            'approval_id', a.id, 'issue_id', a.issue_id, 'run_id', a.run_id, 'role', a.role,
            'env', a.env, 'artifact_hash', a.artifact_hash
        ) || p_extra,
        'internal:approvals/' || a.id
    );
END
$$;
REVOKE ALL ON FUNCTION approval_event(approvals, text, jsonb) FROM PUBLIC;

-- Pedido del PEP, revalidado por el worker. La corrida ya terminó (`awaiting_approval`, con
-- handoff) y el issue espera en `waiting_approval`: pedir no gasta tokens.
CREATE FUNCTION request_approval(
    p_id uuid,
    p_run_id uuid,
    p_env text,
    p_tool text,
    p_input jsonb,
    p_subject text,
    p_risk_reason text,
    p_artifact_hash text,
    p_confirm_text text,
    p_summary jsonb,
    p_timeout_secs integer
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_issue public.issues%ROWTYPE;
    v_old public.approvals%ROWTYPE;
    v_new public.approvals%ROWTYPE;
BEGIN
    IF p_timeout_secs IS NULL OR p_timeout_secs NOT BETWEEN 1 AND 604800 THEN
        RAISE EXCEPTION 'request_approval: timeout fuera de rango (1 .. 604800 s)'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'request_approval: no existe la corrida %', p_run_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_run.state <> 'finished' OR v_run.outcome IS DISTINCT FROM 'awaiting_approval'
        OR v_run.handoff IS NULL THEN
        RAISE EXCEPTION 'request_approval: la corrida tiene que haber terminado awaiting_approval con handoff'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO v_issue FROM public.issues i WHERE i.id = v_run.issue_id FOR UPDATE;
    IF v_issue.state <> 'waiting_approval' THEN
        RAISE EXCEPTION 'request_approval: el issue no espera aprobación (está %)', v_issue.state
            USING ERRCODE = 'check_violation';
    END IF;
    FOR v_old IN
        SELECT * FROM public.approvals a
        WHERE a.issue_id = v_issue.id AND a.state IN ('requested', 'approved')
        ORDER BY a.requested_at, a.id
        FOR UPDATE
    LOOP
        UPDATE public.approvals SET state = 'superseded', superseded_by = p_id
        WHERE id = v_old.id;
        PERFORM public.approval_event(v_old, 'approval.superseded', jsonb_build_object(
            'previous_state', v_old.state, 'superseded_by', p_id,
            'new_artifact_hash', p_artifact_hash));
    END LOOP;
    INSERT INTO public.approvals (
        id, tenant_id, issue_id, run_id, role, env, tool, input, subject, risk_reason,
        artifact_hash, confirm_text, summary, expires_at
    ) VALUES (
        p_id, v_run.tenant_id, v_issue.id, v_run.id, v_run.role, p_env, p_tool, p_input,
        p_subject, p_risk_reason, p_artifact_hash, NULLIF(btrim(p_confirm_text), ''),
        COALESCE(p_summary, '{}'::jsonb), now() + make_interval(secs => p_timeout_secs)
    ) RETURNING * INTO v_new;
    PERFORM public.approval_event(v_new, 'approval.requested', jsonb_build_object(
        'tool', v_new.tool, 'command', v_new.subject, 'risk_reason', v_new.risk_reason,
        'requires_confirmation', v_new.confirm_text IS NOT NULL,
        'resource', v_new.confirm_text, 'expires_at', v_new.expires_at,
        'timeout_secs', p_timeout_secs, 'summary', v_new.summary));
    RETURN v_new.id;
END
$$;
REVOKE ALL ON FUNCTION request_approval(
    uuid, uuid, text, text, jsonb, text, text, text, text, jsonb, integer
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION request_approval(
    uuid, uuid, text, text, jsonb, text, text, text, text, jsonb, integer
) TO agentkernel_app;

-- Vencimiento de una solicitud bloqueada por el llamador: `expired` y el issue a `blocked`.
CREATE FUNCTION approval_expire_locked(a approvals) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    UPDATE public.approvals SET state = 'expired' WHERE id = a.id;
    UPDATE public.issues
    SET state = 'blocked', block_reason = 'approval_denied', updated_at = now()
    WHERE id = a.issue_id AND state = 'waiting_approval';
    PERFORM public.approval_event(a, 'approval.expired', jsonb_build_object(
        'expires_at', a.expires_at, 'decision', 'expired'));
END
$$;
REVOKE ALL ON FUNCTION approval_expire_locked(approvals) FROM PUBLIC;

-- Vence con la hora de la base (nunca antes de `expires_at`, la guarda lo impide). Devuelve los
-- ids vencidos. Concedida a la app: solo puede llevar hacia el rechazo.
CREATE FUNCTION expire_approvals(p_limit integer) RETURNS SETOF uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.approvals%ROWTYPE;
BEGIN
    FOR v IN
        SELECT * FROM public.approvals a
        WHERE a.state = 'requested' AND a.expires_at <= now()
        ORDER BY a.expires_at, a.id
        LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000))
        FOR UPDATE SKIP LOCKED
    LOOP
        PERFORM public.approval_expire_locked(v);
        RETURN NEXT v.id;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION expire_approvals(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION expire_approvals(integer) TO agentkernel_app;

-- Decisión humana. Recibe el SECRETO de la key del request y lo compara en tiempo constante; el
-- humano es el `owner` de la key (ADR-0024). Sin secreto válido: 42501 (nada que auditar en la
-- transacción). Con key válida pero sin scope `approve`: queda `approval.decision_denied` y
-- devuelve `forbidden`. Resultados: `approved`, `rejected`, `forbidden`, `hash_mismatch`,
-- `confirmation_mismatch`, `expired`, `not_requested`.
CREATE FUNCTION decide_approval_with_key(
    p_approval_id uuid,
    p_prefix text,
    p_secret text,
    p_decision text,
    p_artifact_hash text,
    p_confirmation text,
    p_comment text,
    p_via jsonb
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    k public.api_keys%ROWTYPE;
    a public.approvals%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
    v_via jsonb := COALESCE(p_via, '{}'::jsonb);
    v_comment text := NULLIF(btrim(p_comment), '');
BEGIN
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'decide_approval_with_key: la key no prueba la identidad'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_decision IS NULL OR p_decision NOT IN ('approve', 'reject', 'changes_requested') THEN
        RAISE EXCEPTION 'decide_approval_with_key: decisión inválida'
            USING ERRCODE = 'check_violation';
    END IF;
    IF jsonb_typeof(v_via) <> 'object' OR octet_length(v_via::text) > 1024 THEN
        RAISE EXCEPTION 'decide_approval_with_key: via debe ser un objeto de hasta 1 KiB'
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_comment IS NOT NULL AND char_length(v_comment) > 2000 THEN
        RAISE EXCEPTION 'decide_approval_with_key: el comentario supera 2000 caracteres'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO a FROM public.approvals WHERE id = p_approval_id FOR UPDATE;
    IF NOT FOUND OR a.tenant_id <> k.tenant_id THEN
        RAISE EXCEPTION 'no existe la aprobación %', p_approval_id USING ERRCODE = 'no_data_found';
    END IF;
    IF NOT ('approve' = ANY (k.scopes)) THEN
        PERFORM public.approval_event(a, 'approval.decision_denied', jsonb_build_object(
            'reason', 'missing_scope', 'decision', p_decision, 'human', k.owner,
            'key_id', k.id, 'key_prefix', k.prefix, 'via', v_via));
        RETURN 'forbidden';
    END IF;
    IF a.state <> 'requested' THEN
        RETURN 'not_requested';
    END IF;
    IF now() >= a.expires_at THEN
        PERFORM public.approval_expire_locked(a);
        RETURN 'expired';
    END IF;
    IF p_artifact_hash IS DISTINCT FROM a.artifact_hash THEN
        RETURN 'hash_mismatch';
    END IF;
    IF p_decision = 'approve' AND a.confirm_text IS NOT NULL
        AND p_confirmation IS DISTINCT FROM a.confirm_text THEN
        RETURN 'confirmation_mismatch';
    END IF;
    IF p_decision = 'approve' THEN
        UPDATE public.approvals
        SET state = 'approved', decided_at = now(), decided_by = k.owner, decided_key_id = k.id,
            decision = 'approve', comment = v_comment, use_by = now() + interval '1 hour'
        WHERE id = a.id;
        UPDATE public.issues
        SET state = 'queued', requeue_reason = 'approval_granted', updated_at = now()
        WHERE id = a.issue_id AND state = 'waiting_approval';
    ELSE
        UPDATE public.approvals
        SET state = 'rejected', decided_at = now(), decided_by = k.owner, decided_key_id = k.id,
            decision = p_decision, comment = v_comment
        WHERE id = a.id;
        UPDATE public.issues
        SET state = 'blocked', block_reason = 'approval_denied', updated_at = now()
        WHERE id = a.issue_id AND state = 'waiting_approval';
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'decide_approval_with_key: el issue % no espera aprobación', a.issue_id
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM public.approval_event(a,
        CASE WHEN p_decision = 'approve' THEN 'approval.granted' ELSE 'approval.rejected' END,
        jsonb_build_object('decision', p_decision, 'human', k.owner, 'key_id', k.id,
            'key_prefix', k.prefix, 'comment', v_comment, 'via', v_via));
    RETURN CASE WHEN p_decision = 'approve' THEN 'approved' ELSE 'rejected' END;
END
$$;
REVOKE ALL ON FUNCTION decide_approval_with_key(
    uuid, text, text, text, text, text, text, jsonb
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION decide_approval_with_key(
    uuid, text, text, text, text, text, text, jsonb
) TO agentkernel_app;

-- ADR-0043 dejó esta función en `false`. Ahora: aprobación `approved`, del mismo tenant e issue
-- que la corrida que pide la credencial, decidida antes de que esa corrida arrancara (un wake
-- posterior a la decisión) y dentro de su ventana de uso. La credencial no lleva hash: la
-- atadura al artefacto la hace el PEP; acá se ata al issue y al tiempo.
CREATE OR REPLACE FUNCTION credential_approval_is_valid(p_approval_id uuid, p_run_id uuid)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.approvals a
        JOIN public.runs r ON r.id = p_run_id
        WHERE a.id = p_approval_id
          AND a.state = 'approved'
          AND a.tenant_id = r.tenant_id
          AND a.issue_id = r.issue_id
          AND r.started_at >= a.decided_at
          AND now() < a.use_by
    )
$$;
REVOKE ALL ON FUNCTION credential_approval_is_valid(uuid, uuid) FROM PUBLIC;

-- Lista combinada de kinds reservados (L-390): la de 20261016150000 más `approval.*`.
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
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%'
        OR p_dedupe_key LIKE 'approval.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;
