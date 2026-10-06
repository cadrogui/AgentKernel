-- E7-S1, corrección de QA (D2, ADR-0027): el mapeo hilo↔issue solo apunta a conversaciones de
-- la allowlist del tenant y cada alta deja `channel.thread_bound` en el log.
--
-- La app pierde el INSERT directo sobre `channel_threads`: crear un mapeo va por
-- `bind_channel_thread` (SECURITY DEFINER), que exige la allowlist y escribe el evento. La
-- allowlist la administra el rol administrativo (ADR-0024), nunca la app: una key comprometida
-- no puede mandar las actualizaciones de un issue a un canal arbitrario.

REVOKE INSERT ON channel_threads FROM agentkernel_app;

CREATE TABLE channel_allowlist (
    tenant_id uuid NOT NULL,
    channel text NOT NULL CHECK (channel IN ('slack', 'teams')),
    -- Slack: id del canal (`C…`); Teams: id de la conversación.
    conversation text NOT NULL CHECK (conversation ~ '^[A-Za-z0-9._:@-]{1,200}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, channel, conversation)
);

REVOKE ALL ON channel_allowlist FROM PUBLIC;
GRANT SELECT ON channel_allowlist TO agentkernel_app;
GRANT SELECT, INSERT, DELETE ON channel_allowlist TO agentkernel_admin;

-- Resultado: 'created', 'existing' (mismo mapeo, reintento), 'conflict' (otro hilo para el
-- issue, o el hilo es de otro issue), 'issue_not_found' (no existe en el tenant) o
-- 'not_allowed' (la conversación no está en la allowlist del tenant).
CREATE FUNCTION bind_channel_thread(
    p_tenant_id uuid,
    p_issue_id uuid,
    p_channel text,
    p_conversation text,
    p_thread text,
    p_by text
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_correlation uuid;
    v_existing public.channel_threads%ROWTYPE;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'bind_channel_thread: falta quién' USING ERRCODE = 'check_violation';
    END IF;
    SELECT i.correlation_id INTO v_correlation FROM public.issues i
    WHERE i.id = p_issue_id AND i.tenant_id = p_tenant_id;
    IF NOT FOUND THEN
        RETURN 'issue_not_found';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.channel_allowlist a
        WHERE a.tenant_id = p_tenant_id AND a.channel = p_channel
            AND a.conversation = p_conversation
    ) THEN
        RETURN 'not_allowed';
    END IF;

    INSERT INTO public.channel_threads (tenant_id, issue_id, channel, conversation, thread)
    VALUES (p_tenant_id, p_issue_id, p_channel, p_conversation, p_thread)
    ON CONFLICT DO NOTHING;
    IF FOUND THEN
        PERFORM public.append_event(
            gen_random_uuid(), p_tenant_id, 'internal', 'channel.thread_bound',
            'channel.thread_bound:' || p_issue_id || ':' || p_channel, v_correlation, now(),
            '{}'::jsonb,
            jsonb_build_object('issue_id', p_issue_id, 'channel', p_channel,
                'conversation', p_conversation, 'thread', p_thread, 'by', p_by),
            'internal:channel_threads/' || p_issue_id
        );
        RETURN 'created';
    END IF;

    SELECT * INTO v_existing FROM public.channel_threads t
    WHERE t.tenant_id = p_tenant_id AND t.issue_id = p_issue_id AND t.channel = p_channel;
    IF FOUND AND v_existing.conversation = p_conversation AND v_existing.thread = p_thread THEN
        RETURN 'existing';
    END IF;
    RETURN 'conflict';
END
$$;

REVOKE ALL ON FUNCTION bind_channel_thread(uuid, uuid, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bind_channel_thread(uuid, uuid, text, text, text, text)
    TO agentkernel_app;
