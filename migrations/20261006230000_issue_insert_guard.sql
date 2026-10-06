-- Re-QA ronda 4: `issues_guard` cubría solo UPDATE. Con INSERT se podía clonar un issue
-- bloqueado como uno nuevo ya en `queued` (o en `leased` con `attempts = 5`) y saltarse
-- `reopen_issue`. Un issue nace siempre `open`, sin historia y con topes dentro del CHECK;
-- `last_event_seq` es el `seq` del evento que lo originó (o 0).

CREATE FUNCTION issues_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_origin_seq bigint;
BEGIN
    IF NEW.state <> 'open' THEN
        RAISE EXCEPTION 'issues: un issue nace en open (llegó %)', NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.attempts <> 0 OR NEW.pending_reentries <> 0 OR NEW.handled_seq <> 0 THEN
        RAISE EXCEPTION 'issues: attempts, pending_reentries y handled_seq nacen en 0'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.requeue_reason IS NOT NULL OR NEW.block_reason IS NOT NULL THEN
        RAISE EXCEPTION 'issues: requeue_reason y block_reason nacen vacíos'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.max_attempts NOT BETWEEN 1 AND 20
        OR NEW.max_pending_reentries NOT BETWEEN 0 AND 20 THEN
        RAISE EXCEPTION 'issues: topes fuera de rango (max_attempts 1..20, max_pending_reentries 0..20)'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT e.seq INTO v_origin_seq FROM public.events e WHERE e.id = NEW.created_from_event;
    IF NEW.last_event_seq <> COALESCE(v_origin_seq, 0) THEN
        RAISE EXCEPTION 'issues: last_event_seq al crear debe ser el seq del evento de origen'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_insert_guard BEFORE INSERT ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_insert_guard();
