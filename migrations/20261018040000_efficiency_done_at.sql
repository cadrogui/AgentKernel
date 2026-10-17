-- E5-S4, QA (ADR-0056 §1): el día de una entrega es el de la transición a `done`, no el de la
-- última corrida. Un issue que se verifica o se mergea después de medianoche (E8-S5, `merging`)
-- no contaba en ningún digest, y el digest es idempotente: quedaba mal para siempre. Lo mismo con
-- `runs.progressed`, que se fija al salir de `verifying`, no al terminar la corrida.
--
-- `issues.done_at` y `runs.progressed_at` los fija la base con su reloj, en un trigger que pisa
-- lo que mande cualquiera: la app no tiene GRANT sobre `issues.done_at` y su UPDATE de `runs`
-- no cambia `progressed_at`; el dueño tampoco las puede falsificar. `done_at` se fija en cada entrada a `done` (también tras reabrir) y no cambia
-- en ningún otro UPDATE. `progressed_at` se fija cuando `progressed` deja de ser NULL.

ALTER TABLE issues ADD COLUMN done_at timestamptz;
ALTER TABLE runs ADD COLUMN progressed_at timestamptz;

-- Lo que ya estaba cerrado: la mejor estimación es el fin de la última corrida (o el último
-- cambio del issue si no tuvo corridas). Antes de crear los triggers, que lo impedirían.
UPDATE issues i SET done_at = COALESCE(
    (SELECT max(r.ended_at) FROM runs r WHERE r.issue_id = i.id), i.updated_at)
WHERE i.state = 'done';
UPDATE runs SET progressed_at = ended_at WHERE progressed IS NOT NULL;

CREATE FUNCTION issues_stamp_done_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.done_at := CASE WHEN NEW.state = 'done' THEN now() END;
    ELSIF NEW.state = 'done' AND OLD.state <> 'done' THEN
        NEW.done_at := now();
    ELSE
        NEW.done_at := OLD.done_at;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER issues_stamp_done_at BEFORE INSERT OR UPDATE ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_stamp_done_at();

CREATE FUNCTION runs_stamp_progressed_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.progressed_at := CASE WHEN NEW.progressed IS NOT NULL THEN now() END;
    ELSIF OLD.progressed IS NULL AND NEW.progressed IS NOT NULL THEN
        NEW.progressed_at := now();
    ELSE
        NEW.progressed_at := OLD.progressed_at;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER runs_stamp_progressed_at BEFORE INSERT OR UPDATE ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_stamp_progressed_at();

-- Ventanas por fecha: con tenant (role_efficiency) y sin tenant (tenants_with_activity).
CREATE INDEX issues_done_at ON issues (done_at) WHERE done_at IS NOT NULL;
CREATE INDEX runs_progressed_at ON runs (progressed_at) WHERE progressed_at IS NOT NULL;
CREATE INDEX runs_started_at ON runs (started_at);
CREATE INDEX ledger_entries_recorded_at ON ledger_entries (recorded_at);

-- Misma firma y columnas que en 20261018000000; cambian `delivered` (por `done_at`, sin mirar el
-- estado actual) y `runs_without_progress` (por `progressed_at`), y cada parte filtra su ventana
-- antes de agrupar.
CREATE OR REPLACE FUNCTION role_efficiency(p_tenant uuid, p_since timestamptz, p_until timestamptz)
RETURNS TABLE (
    role text,
    weighted_tokens bigint,
    prompt_tokens bigint,
    cache_read_tokens bigint,
    rtk_bytes_saved bigint,
    delivered_issues bigint,
    runs bigint,
    runs_without_progress bigint,
    wakes_idle bigint
)
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    WITH ledger AS (
        SELECT le.role,
            sum(le.weighted_tokens)::bigint AS weighted_tokens,
            sum(le.input_tokens + le.cache_write_tokens + le.cache_read_tokens)::bigint AS prompt_tokens,
            sum(le.cache_read_tokens)::bigint AS cache_read_tokens,
            COALESCE(sum(le.rtk_bytes_saved), 0)::bigint AS rtk_bytes_saved
        FROM ledger_entries le
        WHERE le.tenant_id = p_tenant
          AND le.recorded_at >= COALESCE(p_since, '-infinity')
          AND le.recorded_at < p_until
        GROUP BY le.role
    ),
    delivered AS (
        SELECT i.role, count(*)::bigint AS delivered_issues
        FROM issues i
        WHERE i.tenant_id = p_tenant
          AND i.done_at >= COALESCE(p_since, '-infinity')
          AND i.done_at < p_until
        GROUP BY i.role
    ),
    started AS (
        SELECT r.role,
            count(*)::bigint AS runs,
            count(*) FILTER (WHERE j.requeue_reason IS NULL
                             AND NOT COALESCE(j.trigger_seq > j.handled_seq_before, false)
                             AND NOT EXISTS (
                                 SELECT 1 FROM issue_events ie WHERE ie.job_id = j.id
                             ))::bigint AS wakes_idle
        FROM runs r
        JOIN jobs j ON j.id = r.job_id
        WHERE r.tenant_id = p_tenant
          AND r.started_at >= COALESCE(p_since, '-infinity')
          AND r.started_at < p_until
        GROUP BY r.role
    ),
    settled AS (
        SELECT r.role, count(*)::bigint AS runs_without_progress
        FROM runs r
        WHERE r.tenant_id = p_tenant
          AND r.progressed = false
          AND r.progressed_at >= COALESCE(p_since, '-infinity')
          AND r.progressed_at < p_until
        GROUP BY r.role
    )
    SELECT role,
        COALESCE(l.weighted_tokens, 0),
        COALESCE(l.prompt_tokens, 0),
        COALESCE(l.cache_read_tokens, 0),
        COALESCE(l.rtk_bytes_saved, 0),
        COALESCE(d.delivered_issues, 0),
        COALESCE(s.runs, 0),
        COALESCE(p.runs_without_progress, 0),
        COALESCE(s.wakes_idle, 0)
    FROM ledger l
    FULL JOIN delivered d USING (role)
    FULL JOIN started s USING (role)
    FULL JOIN settled p USING (role)
    WHERE COALESCE(l.weighted_tokens, 0) + COALESCE(l.prompt_tokens, 0)
        + COALESCE(l.rtk_bytes_saved, 0) + COALESCE(d.delivered_issues, 0)
        + COALESCE(s.runs, 0) + COALESCE(p.runs_without_progress, 0) > 0
    ORDER BY role
$$;
