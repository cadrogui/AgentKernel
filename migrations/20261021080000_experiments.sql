-- E13-S2 (ADR-0073): experimentos A/B por rol.
--
-- `runs.experiment` y `runs.experiment_arm`: el experimento y el brazo con que corrió la corrida.
-- Los escribe el worker tras `start_run` (la asignación es un hash del issue, en Rust, sin LLM),
-- los dos juntos y una sola vez: nacen vacíos y no se reescriben. Corridas sin experimento los
-- dejan en NULL.
--
-- `experiment_issues`: hechos por issue de un experimento para el análisis (la decisión es pura,
-- `ak_ledger::experiments`). No es SECURITY DEFINER: la app ya lee `runs`, `issues` y
-- `ledger_entries`. No redefine ninguna función existente.

ALTER TABLE runs
    ADD COLUMN experiment text,
    ADD COLUMN experiment_arm text;

ALTER TABLE runs ADD CONSTRAINT runs_experiment_format CHECK (
    (experiment IS NULL AND experiment_arm IS NULL)
    OR (experiment ~ '^[a-z][a-z0-9_-]{0,47}$' AND experiment_arm ~ '^[a-z][a-z0-9_-]{0,47}$')
);

CREATE FUNCTION runs_experiment_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.experiment IS NOT NULL OR NEW.experiment_arm IS NOT NULL THEN
            RAISE EXCEPTION 'runs: experiment y experiment_arm nacen vacíos'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.experiment IS NOT NULL
       AND (NEW.experiment IS DISTINCT FROM OLD.experiment
            OR NEW.experiment_arm IS DISTINCT FROM OLD.experiment_arm) THEN
        RAISE EXCEPTION 'runs.experiment es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runs_experiment_write_once
    BEFORE INSERT OR UPDATE OF experiment, experiment_arm ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_experiment_write_once();

CREATE INDEX runs_tenant_experiment ON runs (tenant_id, experiment, started_at)
    WHERE experiment IS NOT NULL;

-- Un issue entra en la muestra si su primera corrida del experimento empezó en [since, until).
-- Por issue: los brazos vistos (más de uno = mezclado, el análisis lo excluye), las corridas del
-- issue fuera del experimento (empezó antes de activarlo o cambió de experimento: también se
-- excluye), su estado actual, los tokens de los asientos de sus corridas del experimento y los
-- `l0_hash` con que corrieron (un brazo que cambia L0 parte el cache del rol, ADR-0064).
CREATE FUNCTION experiment_issues(
    p_tenant uuid,
    p_experiment text,
    p_since timestamptz,
    p_until timestamptz
)
RETURNS TABLE (
    issue_id uuid,
    arms text[],
    runs_outside bigint,
    state text,
    runs bigint,
    weighted_tokens bigint,
    prompt_tokens bigint,
    cache_read_tokens bigint,
    l0_hashes text[]
)
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    WITH sample AS (
        SELECT r.issue_id
        FROM runs r
        WHERE r.tenant_id = p_tenant
          AND r.experiment = p_experiment
        GROUP BY r.issue_id
        HAVING min(r.started_at) >= COALESCE(p_since, '-infinity')
           AND min(r.started_at) < p_until
    ),
    exp_runs AS (
        SELECT r.issue_id,
            array_agg(DISTINCT r.experiment_arm ORDER BY r.experiment_arm) AS arms,
            count(*)::bigint AS runs,
            array_remove(array_agg(DISTINCT r.l0_hash ORDER BY r.l0_hash), NULL) AS l0_hashes
        FROM runs r
        JOIN sample s USING (issue_id)
        WHERE r.tenant_id = p_tenant AND r.experiment = p_experiment
        GROUP BY r.issue_id
    ),
    outside AS (
        SELECT r.issue_id, count(*)::bigint AS runs_outside
        FROM runs r
        JOIN sample s USING (issue_id)
        WHERE r.experiment IS DISTINCT FROM p_experiment
        GROUP BY r.issue_id
    ),
    ledger AS (
        SELECT r.issue_id,
            sum(le.weighted_tokens)::bigint AS weighted_tokens,
            sum(le.input_tokens + le.cache_write_tokens + le.cache_read_tokens)::bigint
                AS prompt_tokens,
            sum(le.cache_read_tokens)::bigint AS cache_read_tokens
        FROM runs r
        JOIN sample s USING (issue_id)
        JOIN ledger_entries le ON le.run_id = r.id
        WHERE r.tenant_id = p_tenant AND r.experiment = p_experiment
        GROUP BY r.issue_id
    )
    SELECT e.issue_id,
        e.arms,
        COALESCE(o.runs_outside, 0),
        i.state::text,
        e.runs,
        COALESCE(l.weighted_tokens, 0),
        COALESCE(l.prompt_tokens, 0),
        COALESCE(l.cache_read_tokens, 0),
        e.l0_hashes
    FROM exp_runs e
    JOIN issues i ON i.id = e.issue_id AND i.tenant_id = p_tenant
    LEFT JOIN outside o USING (issue_id)
    LEFT JOIN ledger l USING (issue_id)
    ORDER BY e.issue_id
$$;

REVOKE ALL ON FUNCTION experiment_issues(uuid, text, timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION experiment_issues(uuid, text, timestamptz, timestamptz) TO agentkernel_app;

-- Experimentos con datos del tenant (para listarlos): id, brazos y corridas.
CREATE FUNCTION experiment_list(p_tenant uuid)
RETURNS TABLE (experiment text, role text, arms text[], runs bigint, first_run timestamptz, last_run timestamptz)
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT r.experiment,
        min(r.role),
        array_agg(DISTINCT r.experiment_arm ORDER BY r.experiment_arm),
        count(*)::bigint,
        min(r.started_at),
        max(r.started_at)
    FROM runs r
    WHERE r.tenant_id = p_tenant AND r.experiment IS NOT NULL
    GROUP BY r.experiment
    ORDER BY r.experiment
$$;

REVOKE ALL ON FUNCTION experiment_list(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION experiment_list(uuid) TO agentkernel_app;
