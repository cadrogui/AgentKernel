-- E5-S4 (ADR-0056): métricas de eficiencia por rol. Modelo de lectura (CQRS) sobre el ledger,
-- las corridas y los issues: una función de solo lectura con la ventana [p_since, p_until).
-- No es una vista materializada: se calcula al leer, así que nunca está vieja ni necesita una
-- tarea de refresco (ADR-0056 §1). Sin escritura ni SECURITY DEFINER: corre con los permisos de
-- quien llama (la app ya puede leer las cuatro tablas).
--
-- Columnas, por rol:
--   weighted_tokens, prompt_tokens (input + cache write + cache read), cache_read_tokens y
--     rtk_bytes_saved: asientos de ledger_entries registrados en la ventana.
--   delivered_issues: issues `done` cuya última corrida terminó en la ventana (con p_since NULL,
--     todos los `done`); el mismo criterio que `reports::stats`.
--   runs y wakes_idle: corridas que empezaron en la ventana; ociosa = su job no tenía motivo
--     en los datos (espejo de `Job::has_actionable_reason`, test en crates/store).
--   runs_without_progress: corridas que terminaron en la ventana con progressed = false.
CREATE FUNCTION role_efficiency(p_tenant uuid, p_since timestamptz, p_until timestamptz)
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
          AND (p_since IS NULL OR le.recorded_at >= p_since)
          AND le.recorded_at < p_until
        GROUP BY le.role
    ),
    delivered AS (
        SELECT d.role, count(*)::bigint AS delivered_issues
        FROM (
            SELECT i.role, (SELECT max(r.ended_at) FROM runs r WHERE r.issue_id = i.id) AS last_end
            FROM issues i
            WHERE i.tenant_id = p_tenant AND i.state = 'done'
        ) d
        WHERE p_since IS NULL OR (d.last_end >= p_since AND d.last_end < p_until)
        GROUP BY d.role
    ),
    run_counts AS (
        SELECT r.role,
            count(*) FILTER (WHERE r.started_at >= COALESCE(p_since, '-infinity')
                             AND r.started_at < p_until)::bigint AS runs,
            count(*) FILTER (WHERE r.progressed = false
                             AND r.ended_at >= COALESCE(p_since, '-infinity')
                             AND r.ended_at < p_until)::bigint AS runs_without_progress,
            count(*) FILTER (WHERE r.started_at >= COALESCE(p_since, '-infinity')
                             AND r.started_at < p_until
                             AND j.requeue_reason IS NULL
                             AND NOT COALESCE(j.trigger_seq > j.handled_seq_before, false)
                             AND NOT EXISTS (
                                 SELECT 1 FROM issue_events ie WHERE ie.job_id = j.id
                             ))::bigint AS wakes_idle
        FROM runs r
        JOIN jobs j ON j.id = r.job_id
        WHERE r.tenant_id = p_tenant
        GROUP BY r.role
    )
    SELECT role,
        COALESCE(l.weighted_tokens, 0),
        COALESCE(l.prompt_tokens, 0),
        COALESCE(l.cache_read_tokens, 0),
        COALESCE(l.rtk_bytes_saved, 0),
        COALESCE(d.delivered_issues, 0),
        COALESCE(rc.runs, 0),
        COALESCE(rc.runs_without_progress, 0),
        COALESCE(rc.wakes_idle, 0)
    FROM ledger l
    FULL JOIN delivered d USING (role)
    FULL JOIN run_counts rc USING (role)
    WHERE COALESCE(l.weighted_tokens, 0) + COALESCE(l.prompt_tokens, 0)
        + COALESCE(l.rtk_bytes_saved, 0) + COALESCE(d.delivered_issues, 0)
        + COALESCE(rc.runs, 0) + COALESCE(rc.runs_without_progress, 0) > 0
    ORDER BY role
$$;

REVOKE ALL ON FUNCTION role_efficiency(uuid, timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION role_efficiency(uuid, timestamptz, timestamptz) TO agentkernel_app;
