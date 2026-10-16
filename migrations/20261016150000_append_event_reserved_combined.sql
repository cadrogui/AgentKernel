-- QA de E6-S4 (L-390): E7-S5 (20261015150100) agregó `agent.*` a los kinds reservados y E6-S4
-- (20261016110000) redefinió `append_event` partiendo de 20261007213000, con `credential.*` y
-- `broker.*` pero sin `agent.*`. Por timestamp, la de E6-S4 se aplica después y borraba la
-- reserva de `agent.*`. Esta versión combina todos los prefijos reservados; quien agregue uno,
-- lo agrega acá y en `app_cannot_append_reserved_kinds_or_dedupe_keys` (crates/rules/tests).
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
        OR p_kind LIKE 'credential.%' OR p_kind LIKE 'broker.%'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;
