-- E2-S4 · Prioridad y bulkheads (ADR-0031).
--
-- 1. Cada asociación evento ↔ issue guarda la severidad (0 baja, 1 normal, 2 alta, 3 crítica) y
--    si el evento es una mención humana. Las decide el router (regla de la tabla de ruteo).
-- 2. La prioridad efectiva de un job la calcula SQL en el checkout, con datos de la base:
--      severidad × 1000 + mención humana × 500 + prioridad del issue/objetivo (0..100)
--      + aging (puntos por minuto de espera desde que el job está listo).
--    Los pesos dan el orden lexicográfico (severidad, mención, objetivo) y el aging, sin tope,
--    garantiza que nada espere para siempre.
-- 3. `job_dispatchable(job, ahora)`: punto de composición del checkout. Hoy siempre es true;
--    otras historias (presupuestos y breaker, E5-S2/E5-S3) lo reemplazan con
--    CREATE OR REPLACE en una migración posterior para excluir roles o issues no despachables.
-- 4. Índices para la cola por rol y para contar corridas por rol y por tenant (bulkheads).

ALTER TABLE issue_events
    ADD COLUMN severity smallint NOT NULL DEFAULT 1 CHECK (severity BETWEEN 0 AND 3),
    ADD COLUMN human_mention boolean NOT NULL DEFAULT false;

-- Misma guarda que 20261007112000, más severidad y mención inmutables (también frente al dueño;
-- la aplicación solo tiene UPDATE(job_id)).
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
            OR NEW.attached_at <> OLD.attached_at OR NEW.severity <> OLD.severity
            OR NEW.human_mention <> OLD.human_mention THEN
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

-- Severidad del issue del job: la mayor que trajo alguno de sus eventos (una alerta que escala
-- a critical sube la de todos sus jobs; un reintento conserva la del incidente). Sin eventos
-- asociados (pedido de un operador), normal.
CREATE FUNCTION job_severity(j jobs) RETURNS integer
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(max(ie.severity), 1)::integer
    FROM issue_events ie
    WHERE ie.issue_id = j.issue_id AND ie.action <> 'annotate'
$$;

-- Mención humana: algún evento que cubre el job (o pendiente del issue) la trae, o el issue lo
-- pidió un operador (`issues::request` crea el issue con su `issue.requested` interno).
CREATE FUNCTION job_human_mention(j jobs) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM issue_events ie
        WHERE ie.issue_id = j.issue_id AND ie.action <> 'annotate' AND ie.human_mention
          AND (ie.job_id = j.id OR ie.job_id IS NULL)
    ) OR EXISTS (
        SELECT 1 FROM issues i JOIN events e ON e.id = i.created_from_event
        WHERE i.id = j.issue_id AND e.source = 'internal' AND e.kind = 'issue.requested'
    )
$$;

CREATE FUNCTION job_base_priority(j jobs) RETURNS integer
LANGUAGE sql STABLE AS $$
    SELECT job_severity(j) * 1000
        + CASE WHEN job_human_mention(j) THEN 500 ELSE 0 END
        + LEAST(GREATEST(j.priority, 0), 100)
$$;

-- Aging: puntos por minuto completo de espera desde que el job está listo (creado y con su
-- ventana de coalescing cerrada). Nunca negativo.
CREATE FUNCTION job_effective_priority(j jobs, p_now timestamptz, p_aging_per_minute integer)
RETURNS bigint
LANGUAGE sql STABLE AS $$
    SELECT job_base_priority(j)::bigint
        + GREATEST(p_aging_per_minute, 0)::bigint * floor(GREATEST(0, extract(epoch FROM
            p_now - GREATEST(j.created_at, j.not_before))) / 60)::bigint
$$;

-- Punto de composición del checkout (ver cabecera).
CREATE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT true
$$;

CREATE INDEX jobs_queue_by_role ON jobs (role, created_at) WHERE state = 'queued';
CREATE INDEX jobs_leased_by_role ON jobs (role) WHERE state = 'leased';
CREATE INDEX jobs_leased_by_tenant ON jobs (tenant_id) WHERE state = 'leased';
