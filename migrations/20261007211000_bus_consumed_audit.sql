-- Deuda del riesgo 3a (ADR-0020, ADR-0031): todo consumo deja un evento de auditoría
-- `bus.consumed` en el event log (append-only también para el dueño) con el resultado y la
-- decisión del consumidor, en la misma transacción que el consumo.
--
-- El evento de auditoría NO lleva fila de outbox: no se publica ni se entrega a los
-- consumidores. Publicarlo haría que cada consumo genere otro consumo (y otra auditoría). Es la
-- única excepción a "todo evento nace con su outbox", y por eso no pasa por `append_event`.
-- Consumir un `bus.consumed` (solo posible llamando a la función a mano) no audita otra vez.
--
-- Orden de locks: el contador `event_seq` es el último lock de la transacción (ADR-0014);
-- `consume_event` es lo último que hace `bus::process_in`.

CREATE OR REPLACE FUNCTION consume_event(p_consumer text, p_event_id uuid, p_outcome jsonb)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_inserted integer;
    v_event public.events%ROWTYPE;
    v_last bigint;
BEGIN
    IF p_outcome IS NULL OR jsonb_typeof(p_outcome) = 'null' THEN
        RAISE EXCEPTION 'consume_event exige el resultado del consumo'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO public.event_consumptions (consumer, event_id, outcome)
    VALUES (p_consumer, p_event_id, p_outcome)
    ON CONFLICT (consumer, event_id) DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted = 0 THEN
        RETURN false;
    END IF;

    SELECT * INTO v_event FROM public.events e WHERE e.id = p_event_id;
    IF v_event.kind = 'bus.consumed' THEN
        RETURN true;
    END IF;
    SELECT c.last_seq INTO v_last FROM public.event_seq c FOR UPDATE;
    INSERT INTO public.events (
        id, tenant_id, seq, source, kind, dedupe_key, correlation_id, occurred_at,
        subject, payload, raw_ref
    ) VALUES (
        gen_random_uuid(), v_event.tenant_id, v_last + 1, 'internal', 'bus.consumed',
        'bus.consumed:' || p_consumer || ':' || p_event_id::text, v_event.correlation_id, now(),
        '{}',
        jsonb_build_object(
            'consumer', p_consumer,
            'event_id', p_event_id,
            'seq', v_event.seq,
            'kind', v_event.kind,
            'source', v_event.source,
            'decision', p_outcome -> 'decision',
            'rule', p_outcome -> 'rule',
            'outcome', p_outcome
        ),
        'internal:bus/' || p_consumer || '/' || p_event_id::text
    )
    ON CONFLICT (tenant_id, dedupe_key) DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted = 1 THEN
        UPDATE public.event_seq SET last_seq = v_last + 1;
    END IF;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION consume_event(text, uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION consume_event(text, uuid, jsonb) TO agentkernel_app;

-- El reconciliador muestrea lo consumido reciente por consumidor.
CREATE INDEX event_consumptions_recent ON event_consumptions (consumer, consumed_at);
