-- QA de ADR-0031 (D2, D3): los kinds y dedupe `bus.*` y `router.*` son reservados. La app no
-- los puede escribir con `append_event`: así no fabrica una auditoría `bus.consumed` ni ocupa de
-- antemano el dedupe de una alerta del reconciliador. Solo los emiten funciones SECURITY DEFINER
-- propias (`consume_event`, `emit_router_mismatch`), que llaman a `append_event_core`, sin
-- grant para la app.
--
-- D1: índice para que el reconciliador verifique el efecto (fila de `issue_events` del evento).

-- Mismo cuerpo que `append_event` de 20261007110000, sin chequeos de reserva.
CREATE FUNCTION append_event_core(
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
DECLARE
    v_last bigint;
BEGIN
    -- Orden de locks: el contador siempre es el último lock de la transacción (ADR-0014).
    SELECT c.last_seq INTO v_last FROM public.event_seq c FOR UPDATE;

    RETURN QUERY
        SELECT e.id, e.seq, false FROM public.events e
        WHERE e.tenant_id = p_tenant_id AND e.dedupe_key = p_dedupe_key;
    IF FOUND THEN
        RETURN;
    END IF;

    INSERT INTO public.events (
        id, tenant_id, seq, source, kind, dedupe_key, correlation_id, occurred_at,
        subject, payload, raw_ref
    ) VALUES (
        p_id, p_tenant_id, v_last + 1, p_source, p_kind, p_dedupe_key, p_correlation_id,
        p_occurred_at, p_subject, p_payload, p_raw_ref
    );
    INSERT INTO public.outbox (event_id, tenant_id, seq) VALUES (p_id, p_tenant_id, v_last + 1);
    UPDATE public.event_seq SET last_seq = v_last + 1;

    RETURN QUERY SELECT p_id, v_last + 1, true;
END
$$;
REVOKE ALL ON FUNCTION append_event_core(
    uuid, uuid, event_source, text, text, uuid, timestamptz, jsonb, jsonb, text
) FROM PUBLIC;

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
    IF p_kind LIKE 'bus.%' OR p_kind LIKE 'router.%'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;

-- Alerta del reconciliador (ADR-0031): una por evento consumido. La arma la base a partir del
-- evento (tenant, correlación) y del detalle que pasa el reconciliador. `true` si es nueva.
CREATE FUNCTION emit_router_mismatch(p_event_id uuid, p_details jsonb) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_event public.events%ROWTYPE;
    v_inserted boolean;
BEGIN
    IF p_details IS NULL OR jsonb_typeof(p_details) <> 'object' THEN
        RAISE EXCEPTION 'emit_router_mismatch exige el detalle'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v_event FROM public.events e WHERE e.id = p_event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'emit_router_mismatch: evento % inexistente', p_event_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    SELECT c.out_inserted INTO v_inserted FROM public.append_event_core(
        gen_random_uuid(), v_event.tenant_id, 'internal', 'router.decision_mismatch',
        'router.decision_mismatch:' || p_event_id::text, v_event.correlation_id, now(), '{}',
        p_details || jsonb_build_object('event_id', p_event_id, 'seq', v_event.seq,
            'kind', v_event.kind, 'source', v_event.source),
        'internal:router-reconcile/' || p_event_id::text) c;
    RETURN v_inserted;
END
$$;
REVOKE ALL ON FUNCTION emit_router_mismatch(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION emit_router_mismatch(uuid, jsonb) TO agentkernel_app;

CREATE INDEX issue_events_by_event ON issue_events (event_id);
