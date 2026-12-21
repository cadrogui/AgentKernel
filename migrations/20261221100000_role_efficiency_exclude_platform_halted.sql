-- T-13a (ADR-0075 §5): `role_efficiency` excluye de `runs_without_progress` las corridas
-- cortadas por la parada de emergencia (`driver_outcome = 'platform_halted'`).
-- Parte de la última versión vigente (`20261018040000_efficiency_done_at.sql`) y conserva
-- `started` (`runs`) y `ledger` sin cambios para seguir reflejando la corrida iniciada y su
-- gasto real.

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
          AND r.driver_outcome IS DISTINCT FROM 'platform_halted'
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
