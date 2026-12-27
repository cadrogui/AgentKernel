-- RH-25 (ADR-0059 §2): el tope `max_runs_per_hold` de failover a la API cuenta por caída
-- (episodio de cuota agotada), no por cadena temporal de holds solapados.
--
-- Antes (`20261019070000_quota_failover.sql`), `role_hold_stretch_seq` cortaba el tramo cuando
-- `v_prev.until <= v_cur.created_at`. Eso hacía que una sonda lanzada tras vencer el hold y
-- rechazada de nuevo por cuota abriera un tramo nuevo y renovara el cupo durante la misma caída.
--
-- Ahora el tramo empieza en el primer hold `exhausted` posterior al último hold no `exhausted`
-- (`release` tras una observación `allowed`/`allowed_warning` o hold parcial `min_priority < 4`),
-- o en el primero de la historia del rol si nunca hubo uno. Sin tope artificial de pasos.

CREATE OR REPLACE FUNCTION role_hold_stretch_seq(p_tenant_id uuid, p_role text) RETURNS bigint
LANGUAGE sql STABLE AS $$
    WITH last_hold AS (
        SELECT h.seq, role_hold_exhausted(h) AS exhausted
        FROM role_holds h
        WHERE h.tenant_id = p_tenant_id AND h.role = p_role
        ORDER BY h.seq DESC
        LIMIT 1
    ), exhausted_last AS (
        SELECT seq FROM last_hold WHERE exhausted
    ), last_break AS (
        SELECT h.seq
        FROM role_holds h
        JOIN exhausted_last e ON h.seq < e.seq
        WHERE h.tenant_id = p_tenant_id AND h.role = p_role
          AND NOT role_hold_exhausted(h)
        ORDER BY h.seq DESC
        LIMIT 1
    )
    SELECT min(h.seq)
    FROM role_holds h
    CROSS JOIN exhausted_last e
    LEFT JOIN last_break b ON true
    WHERE h.tenant_id = p_tenant_id AND h.role = p_role
      AND h.seq <= e.seq
      AND (b.seq IS NULL OR h.seq > b.seq)
$$;
