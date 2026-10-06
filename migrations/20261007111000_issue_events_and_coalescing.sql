-- E2-S1 (router) y E2-S2 (coalescing por ventanas), ADR-0020. Paga la deuda de ADR-0003.
--
-- 1. `issue_events`: relación explícita evento ↔ issue (y job que lo cubrió). La escribe el
--    router: `create` (evento que originó el issue), `update` (trabajo nuevo para el issue) o
--    `annotate` (queda registrado, no despierta a nadie: p. ej. el eco del propio agente).
--    Un `create`/`update` sin `job_id` es trabajo pendiente: hace accionable al issue aunque su
--    `seq` sea menor que `handled_seq` (asociación fuera de orden, deuda de ADR-0003).
-- 2. Ventana de coalescing: cada fila lleva su ventana en segundos (0 = urgente). El job que la
--    cubre no arranca antes de `received_at + ventana` del primer evento pendiente; si alguno es
--    urgente, arranca ya.
-- 3. Un issue puede tener a la vez un job `leased` y uno `queued` que espera (eventos que llegan
--    durante la corrida). Reemplaza al índice único de un solo job activo.
--
-- Permisos de la aplicación sobre `issue_events`: SELECT, INSERT y UPDATE(job_id), con guardas
-- de INSERT (coherencia con `events`, `issues` y `jobs`) y de UPDATE (job_id se asigna una sola
-- vez y a un job del mismo issue; solo cambia si ese job fue absorbido por otro). Sin DELETE ni
-- TRUNCATE.

CREATE TYPE issue_event_action AS ENUM ('create', 'update', 'annotate');

CREATE TABLE issue_events (
    issue_id uuid NOT NULL REFERENCES issues (id),
    event_id uuid NOT NULL REFERENCES events (id),
    tenant_id uuid NOT NULL,
    seq bigint NOT NULL,
    action issue_event_action NOT NULL,
    -- Regla del router que decidió la asociación.
    rule text NOT NULL CHECK (rule <> ''),
    coalesce_key text,
    window_secs integer NOT NULL CHECK (window_secs BETWEEN 0 AND 86400),
    -- Resumen normalizado del evento para el job (nunca el payload crudo).
    summary jsonb NOT NULL DEFAULT '{}',
    job_id uuid REFERENCES jobs (id),
    attached_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issue_id, event_id),
    CONSTRAINT issue_events_annotate_has_no_job CHECK (action <> 'annotate' OR job_id IS NULL)
);
CREATE INDEX issue_events_pending ON issue_events (issue_id)
    WHERE job_id IS NULL AND action <> 'annotate';
CREATE INDEX issue_events_by_job ON issue_events (job_id) WHERE job_id IS NOT NULL;

CREATE FUNCTION issue_events_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_event public.events%ROWTYPE;
    v_issue_tenant uuid;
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
        -- Solo cambia si el job que lo cubría fue absorbido (cancelado) por otro del issue.
        IF OLD.job_id IS NOT NULL AND NEW.job_id IS DISTINCT FROM OLD.job_id AND (
            NEW.job_id IS NULL OR NOT EXISTS (
                SELECT 1 FROM public.jobs j WHERE j.id = OLD.job_id AND j.state = 'cancelled'
            )
        ) THEN
            RAISE EXCEPTION 'issue_events: el job que cubre un evento no cambia'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    IF NEW.job_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.jobs j WHERE j.id = NEW.job_id AND j.issue_id = NEW.issue_id
    ) THEN
        RAISE EXCEPTION 'issue_events: el job debe ser del mismo issue'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER issue_events_guard BEFORE INSERT OR UPDATE ON issue_events
    FOR EACH ROW EXECUTE FUNCTION issue_events_guard();

GRANT SELECT, INSERT ON issue_events TO agentkernel_app;
GRANT UPDATE (job_id) ON issue_events TO agentkernel_app;

-- Un job arrendado y, detrás, a lo sumo uno en cola por issue (E2-S2, ADR-0014 revisada).
DROP INDEX jobs_one_active_per_issue;
CREATE UNIQUE INDEX jobs_one_queued_per_issue ON jobs (issue_id) WHERE state = 'queued';
CREATE UNIQUE INDEX jobs_one_leased_per_issue ON jobs (issue_id) WHERE state = 'leased';

-- Accionable = sin job activo y con motivo: evento nuevo por contador (open o queued), evento
-- asociado sin job que lo cubra (aunque haya llegado fuera de orden), o reencolado con motivo.
CREATE OR REPLACE FUNCTION issue_is_actionable(i issues) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT (
        (i.state IN ('open', 'queued') AND (
            i.last_event_seq > i.handled_seq
            OR EXISTS (
                SELECT 1 FROM issue_events ie
                WHERE ie.issue_id = i.id AND ie.job_id IS NULL AND ie.action <> 'annotate'
            )
        ))
        OR (i.state = 'queued' AND i.requeue_reason IS NOT NULL)
    )
    AND NOT EXISTS (
        SELECT 1 FROM jobs j
        WHERE j.issue_id = i.id AND j.state IN ('queued', 'leased')
    )
$$;
