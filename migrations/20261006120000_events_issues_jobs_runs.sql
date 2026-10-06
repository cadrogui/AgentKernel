-- E1-S1 (event log), E2-S3 (cola con leases) y E2-S5 (cero wakes sin trabajo).
-- Tablas mínimas de docs/ARCHITECTURE.md §7: events, issues, jobs y runs. Los estados son
-- enums de Postgres que espejan los de ak-domain; la transición la valida el dominio en Rust.

CREATE TYPE event_source AS ENUM (
    'github', 'gitlab', 'alertmanager', 'grafana', 'hook', 'slack', 'teams', 'internal'
);
CREATE TYPE issue_state AS ENUM (
    'open', 'queued', 'leased', 'verifying', 'waiting_approval', 'blocked', 'paused', 'done', 'failed'
);
CREATE TYPE job_state AS ENUM ('queued', 'leased', 'completed', 'failed', 'cancelled');
CREATE TYPE run_state AS ENUM (
    'starting', 'running', 'awaiting_tool', 'finished', 'failed', 'aborted_budget'
);
CREATE TYPE risk_class AS ENUM ('R0', 'R1', 'R2', 'R3');
-- Motivo por el que existe un job (E2-S5): un evento nuevo o un issue que volvió a la cola.
CREATE TYPE job_trigger AS ENUM ('event', 'requeued');
CREATE TYPE run_outcome AS ENUM (
    'completed', 'awaiting_approval', 'failed', 'aborted_budget', 'infra_failure',
    'lease_expired', 'cancelled'
);

-- Contador único de seq. Su lock de fila serializa los appends hasta el commit, así que el
-- orden de commit coincide con el de seq y un lector por seq confirmado no ve huecos.
CREATE TABLE event_seq (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    last_seq bigint NOT NULL DEFAULT 0
);
INSERT INTO event_seq DEFAULT VALUES;

CREATE TABLE events (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    seq bigint NOT NULL UNIQUE CHECK (seq > 0),
    source event_source NOT NULL,
    kind text NOT NULL,
    dedupe_key text NOT NULL,
    correlation_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    subject jsonb NOT NULL DEFAULT '{}',
    payload jsonb NOT NULL,
    raw_ref text NOT NULL,
    CONSTRAINT events_tenant_dedupe_key UNIQUE (tenant_id, dedupe_key)
);

-- Defensa en profundidad: además de los permisos del rol, ni el dueño puede reescribir el log.
CREATE FUNCTION events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'events es append-only: % rechazado', TG_OP;
END
$$;
CREATE TRIGGER events_no_update_delete BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION events_append_only();
CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION events_append_only();

-- Idempotent Receiver: devuelve el evento existente si (tenant_id, dedupe_key) ya está.
-- Requiere READ COMMITTED (el default): la verificación de duplicado toma un snapshot nuevo
-- después de esperar el lock del contador.
CREATE FUNCTION append_event(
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
LANGUAGE plpgsql AS $$
DECLARE
    v_last bigint;
BEGIN
    SELECT c.last_seq INTO v_last FROM event_seq c FOR UPDATE;

    RETURN QUERY
        SELECT e.id, e.seq, false FROM events e
        WHERE e.tenant_id = p_tenant_id AND e.dedupe_key = p_dedupe_key;
    IF FOUND THEN
        RETURN;
    END IF;

    INSERT INTO events (
        id, tenant_id, seq, source, kind, dedupe_key, correlation_id, occurred_at,
        subject, payload, raw_ref
    ) VALUES (
        p_id, p_tenant_id, v_last + 1, p_source, p_kind, p_dedupe_key, p_correlation_id,
        p_occurred_at, p_subject, p_payload, p_raw_ref
    );
    UPDATE event_seq SET last_seq = v_last + 1;

    RETURN QUERY SELECT p_id, v_last + 1, true;
END
$$;

CREATE TABLE issues (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    objective_id uuid,
    title text NOT NULL,
    body text NOT NULL DEFAULT '',
    state issue_state NOT NULL DEFAULT 'open',
    priority integer NOT NULL DEFAULT 0,
    risk_class risk_class NOT NULL,
    fingerprint text,
    role text NOT NULL,
    -- Corridas verificadas (ADR-0014); los leases vencidos se cuentan en jobs.attempts.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_from_event uuid REFERENCES events (id),
    correlation_id uuid NOT NULL,
    -- E2-S5: último evento asociado al issue y último que ya generó un job.
    last_event_seq bigint NOT NULL DEFAULT 0,
    handled_seq bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT issues_handled_le_last CHECK (handled_seq <= last_event_seq)
);
CREATE INDEX issues_schedulable ON issues (priority DESC, created_at)
    WHERE state IN ('open', 'queued');

CREATE TABLE jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    issue_id uuid NOT NULL REFERENCES issues (id),
    role text NOT NULL,
    state job_state NOT NULL DEFAULT 'queued',
    priority integer NOT NULL DEFAULT 0,
    lease_until timestamptz,
    worker_id text,
    -- Leases vencidos. Con attempts = max_attempts, el próximo vencimiento falla el job.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL CHECK (max_attempts >= 0),
    not_before timestamptz,
    coalesce_key text,
    -- NULL = job creado sin motivo registrado; el checkout lo cuenta en wakes_idle_total.
    trigger job_trigger,
    trigger_seq bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT jobs_lease_fields CHECK (
        (state = 'leased') = (lease_until IS NOT NULL AND worker_id IS NOT NULL)
    )
);
-- ADR-0014: un issue tiene a lo sumo un job arrendado a la vez.
CREATE UNIQUE INDEX jobs_one_leased_per_issue ON jobs (issue_id) WHERE state = 'leased';
CREATE INDEX jobs_checkout ON jobs (priority DESC, created_at, id) WHERE state = 'queued';
CREATE INDEX jobs_lease_expiry ON jobs (lease_until) WHERE state = 'leased';
CREATE INDEX jobs_issue_active ON jobs (issue_id) WHERE state IN ('queued', 'leased');

CREATE TABLE runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    job_id uuid NOT NULL REFERENCES jobs (id),
    issue_id uuid NOT NULL REFERENCES issues (id),
    role text NOT NULL,
    worker_id text NOT NULL,
    profile jsonb,
    state run_state NOT NULL DEFAULT 'starting',
    session_ref text,
    l0_hash text,
    handoff jsonb,
    trace_ref text,
    -- E2-S5: progreso = el issue terminó la corrida en un estado distinto del inicial.
    issue_state_at_start issue_state NOT NULL,
    progressed boolean,
    started_at timestamptz NOT NULL,
    ended_at timestamptz,
    outcome run_outcome,
    CONSTRAINT runs_end_fields CHECK (
        (ended_at IS NULL) = (outcome IS NULL) AND (ended_at IS NULL) = (progressed IS NULL)
    )
);
CREATE UNIQUE INDEX runs_one_active_per_job ON runs (job_id) WHERE ended_at IS NULL;

-- E2-S5 / ADR-0003: la decisión de despertar es esta consulta, nunca el modelo.
-- Accionable = sin job activo y, o bien `open` con un evento nuevo, o bien `queued` (volvió a la
-- cola por aprobación, falla recuperable, reset o reapertura). Aprobaciones, dependencias y KR
-- entran como eventos asociados al issue cuando existan sus tablas.
CREATE FUNCTION issue_is_actionable(i issues) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT (
        (i.state = 'open' AND i.last_event_seq > i.handled_seq)
        OR i.state = 'queued'
    )
    AND NOT EXISTS (
        SELECT 1 FROM jobs j
        WHERE j.issue_id = i.id AND j.state IN ('queued', 'leased')
    )
$$;

-- Rol de la aplicación (E1-S1): sin UPDATE, DELETE ni TRUNCATE sobre events. Los roles son
-- globales al servidor; la creación tolera que exista (otra base o un test en paralelo).
DO $$
BEGIN
    CREATE ROLE agentkernel_app NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

GRANT USAGE ON SCHEMA public TO agentkernel_app;
GRANT SELECT, INSERT ON events TO agentkernel_app;
GRANT SELECT, UPDATE ON event_seq TO agentkernel_app;
GRANT SELECT, INSERT, UPDATE ON issues, jobs, runs TO agentkernel_app;
