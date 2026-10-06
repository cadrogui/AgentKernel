-- Correcciones de QA sobre E1-S5/E2-S1/E2-S2 (ADR-0020).
--
-- 1. A lo sumo un issue activo (ni done ni failed) por (tenant, huella): con 20 alertas de la
--    misma huella enrutadas en paralelo nacían 20 issues. El router inserta con
--    ON CONFLICT DO NOTHING contra este índice y, si pierde, se suma al issue que ganó.
-- 2. `event_consumptions`: la aplicación ya no inserta ni actualiza directo. Consumir es
--    `consume_event(consumer, event_id, outcome)` (SECURITY DEFINER), que exige el resultado en
--    la misma llamada: no hay reclamos sin outcome.
-- 3. `issue_events.job_id` solo apunta a un job `queued` o `leased` del mismo issue (un INSERT o
--    UPDATE que lo ate a un job terminado no silencia el evento). Sigue pudiendo dejar un job
--    cancelado (absorbido o abortado) para pasar al siguiente.
-- 4. Índice para que el router reconozca el evento que ya creó su issue (`issues::request`).

CREATE UNIQUE INDEX issues_one_active_per_fingerprint ON issues (tenant_id, fingerprint)
    WHERE fingerprint IS NOT NULL AND state NOT IN ('done', 'failed');
CREATE INDEX issues_created_from_event ON issues (created_from_event)
    WHERE created_from_event IS NOT NULL;

REVOKE INSERT, UPDATE ON event_consumptions FROM agentkernel_app;

CREATE FUNCTION consume_event(p_consumer text, p_event_id uuid, p_outcome jsonb)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_inserted integer;
BEGIN
    IF p_outcome IS NULL OR jsonb_typeof(p_outcome) = 'null' THEN
        RAISE EXCEPTION 'consume_event exige el resultado del consumo'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO public.event_consumptions (consumer, event_id, outcome)
    VALUES (p_consumer, p_event_id, p_outcome)
    ON CONFLICT (consumer, event_id) DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    RETURN v_inserted = 1;
END
$$;

REVOKE ALL ON FUNCTION consume_event(text, uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION consume_event(text, uuid, jsonb) TO agentkernel_app;

CREATE OR REPLACE FUNCTION issue_events_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_event public.events%ROWTYPE;
    v_issue_tenant uuid;
    v_check boolean;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT * INTO v_event FROM public.events e WHERE e.id = NEW.event_id;
        SELECT i.tenant_id INTO v_issue_tenant FROM public.issues i WHERE i.id = NEW.issue_id;
        IF NEW.seq <> v_event.seq OR NEW.tenant_id <> v_event.tenant_id
            OR NEW.tenant_id <> v_issue_tenant THEN
            RAISE EXCEPTION 'issue_events: seq y tenant deben coincidir con el evento y el issue'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.attached_at := now();
    ELSE
        IF NEW.issue_id <> OLD.issue_id OR NEW.event_id <> OLD.event_id
            OR NEW.tenant_id <> OLD.tenant_id OR NEW.seq <> OLD.seq OR NEW.action <> OLD.action
            OR NEW.rule <> OLD.rule OR NEW.coalesce_key IS DISTINCT FROM OLD.coalesce_key
            OR NEW.window_secs <> OLD.window_secs OR NEW.summary <> OLD.summary
            OR NEW.attached_at <> OLD.attached_at THEN
            RAISE EXCEPTION 'issue_events: solo se asigna job_id'
                USING ERRCODE = 'check_violation';
        END IF;
        -- Solo cambia si el job que lo cubría fue cancelado (absorbido por otro, abortado por
        -- presupuesto o por un humano): pasa al job siguiente del issue.
        IF OLD.job_id IS NOT NULL AND NEW.job_id IS DISTINCT FROM OLD.job_id AND (
            NEW.job_id IS NULL OR NOT EXISTS (
                SELECT 1 FROM public.jobs j WHERE j.id = OLD.job_id AND j.state = 'cancelled'
            )
        ) THEN
            RAISE EXCEPTION 'issue_events: el job que cubre un evento no cambia'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    IF NEW.job_id IS NOT NULL THEN
        IF TG_OP = 'INSERT' THEN
            v_check := true;
        ELSE
            v_check := NEW.job_id IS DISTINCT FROM OLD.job_id;
        END IF;
        IF v_check AND NOT EXISTS (
            SELECT 1 FROM public.jobs j
            WHERE j.id = NEW.job_id AND j.issue_id = NEW.issue_id
              AND j.state IN ('queued', 'leased')
        ) THEN
            RAISE EXCEPTION 'issue_events: el job debe ser un job activo (queued o leased) del mismo issue'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
