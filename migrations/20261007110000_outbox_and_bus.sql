-- E1-S5 · Outbox transaccional y bus interno (ADR-0002, ADR-0020).
--
-- 1. `outbox`: una fila por evento, escrita por `append_event` en la MISMA transacción que el
--    evento. Si el evento se confirma, su fila de outbox también; ningún evento confirmado queda
--    sin publicar.
-- 2. Relay: `publish_outbox(n)` (SECURITY DEFINER) toma lo no publicado en orden de `seq`, hace
--    `pg_notify('ak_events', ...)` y marca `published_at` en una sola transacción. NOTIFY se
--    entrega al confirmar, junto con la marca: si el relay muere antes del commit no queda nada
--    marcado ni notificado, y el próximo arranque lo publica.
-- 3. `event_consumptions`: idempotencia de los consumidores por `(consumer, event_id)`. El
--    consumidor reclama el evento en la transacción donde actúa; una segunda entrega no actúa.
--
-- Los eventos anteriores a esta migración no tienen fila de outbox: no se publican ni se
-- entregan a los consumidores (no se re-enrutan pedidos viejos).
--
-- Permisos de la aplicación: SELECT sobre `outbox` (escribe solo por funciones), y SELECT,
-- INSERT y UPDATE(outcome) sobre `event_consumptions`, con guardas de INSERT y UPDATE (L-067).

CREATE TABLE outbox (
    event_id uuid PRIMARY KEY REFERENCES events (id),
    tenant_id uuid NOT NULL,
    seq bigint NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    publish_count integer NOT NULL DEFAULT 0 CHECK (publish_count >= 0),
    CONSTRAINT outbox_published_counted CHECK ((published_at IS NULL) = (publish_count = 0))
);
CREATE INDEX outbox_unpublished ON outbox (seq) WHERE published_at IS NULL;

-- Defensa también frente al dueño: la fila no cambia de evento y una publicación no se deshace.
CREATE FUNCTION outbox_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.event_id <> OLD.event_id OR NEW.tenant_id <> OLD.tenant_id OR NEW.seq <> OLD.seq
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'outbox: solo cambian published_at y publish_count'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.published_at IS NOT NULL AND NEW.published_at IS NULL
        OR NEW.publish_count < OLD.publish_count THEN
        RAISE EXCEPTION 'outbox: una publicación no se deshace'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER outbox_guard BEFORE UPDATE ON outbox
    FOR EACH ROW EXECUTE FUNCTION outbox_guard();

CREATE FUNCTION outbox_no_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'outbox: % rechazado', TG_OP USING ERRCODE = 'restrict_violation';
END
$$;
CREATE TRIGGER outbox_no_delete BEFORE DELETE ON outbox
    FOR EACH ROW EXECUTE FUNCTION outbox_no_delete();
CREATE TRIGGER outbox_no_truncate BEFORE TRUNCATE ON outbox
    FOR EACH STATEMENT EXECUTE FUNCTION outbox_no_delete();

-- Misma firma y mismo cuerpo que 20261006180000, más la fila de outbox en la misma transacción.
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

-- Relay: publica hasta `p_limit` eventos pendientes, en orden de seq. `SKIP LOCKED`: dos relays
-- en paralelo no publican la misma fila en la misma vuelta (y si lo hicieran, los
-- consumidores son idempotentes).
CREATE FUNCTION publish_outbox(p_limit integer)
RETURNS TABLE (out_event_id uuid, out_seq bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    r record;
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10000 THEN
        RAISE EXCEPTION 'publish_outbox: límite fuera de rango (1..10000)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    FOR r IN
        SELECT o.event_id, o.seq FROM public.outbox o
        WHERE o.published_at IS NULL
        ORDER BY o.seq
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    LOOP
        PERFORM pg_notify(
            'ak_events',
            json_build_object('event_id', r.event_id, 'seq', r.seq)::text
        );
        UPDATE public.outbox
        SET published_at = now(), publish_count = publish_count + 1
        WHERE event_id = r.event_id;
        out_event_id := r.event_id;
        out_seq := r.seq;
        RETURN NEXT;
    END LOOP;
END
$$;

REVOKE ALL ON FUNCTION publish_outbox(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION publish_outbox(integer) TO agentkernel_app;
GRANT SELECT ON outbox TO agentkernel_app;

CREATE TABLE event_consumptions (
    consumer text NOT NULL CHECK (consumer ~ '^[a-z][a-z0-9_.-]{0,62}$'),
    event_id uuid NOT NULL REFERENCES events (id),
    consumed_at timestamptz NOT NULL DEFAULT now(),
    -- Qué hizo el consumidor (p. ej. la decisión del router). Se escribe una sola vez.
    outcome jsonb,
    PRIMARY KEY (consumer, event_id)
);

CREATE FUNCTION event_consumptions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- La fecha la pone la base: no se fabrican consumos con otra hora.
        NEW.consumed_at := now();
        RETURN NEW;
    END IF;
    IF NEW.consumer <> OLD.consumer OR NEW.event_id <> OLD.event_id
        OR NEW.consumed_at <> OLD.consumed_at THEN
        RAISE EXCEPTION 'event_consumptions: solo cambia outcome'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.outcome IS NOT NULL THEN
        RAISE EXCEPTION 'event_consumptions: outcome se escribe una sola vez'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER event_consumptions_guard BEFORE INSERT OR UPDATE ON event_consumptions
    FOR EACH ROW EXECUTE FUNCTION event_consumptions_guard();

GRANT SELECT, INSERT ON event_consumptions TO agentkernel_app;
GRANT UPDATE (outcome) ON event_consumptions TO agentkernel_app;
