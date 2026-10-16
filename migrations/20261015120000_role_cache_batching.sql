-- E2-S6 · Agrupación por TTL de rol (ADR-0005, ADR-0041).
--
-- 1. `role_cache_policies`: política de TTL del cache de prompts por rol (`5m`, `1h`, `auto`) y
--    parámetros de la ráfaga (`batch_window_secs`, `batch_min`). La publica el worker desde su
--    configuración (`Scheduler::publish_cache_policies`). Un rol sin fila no se agrupa.
-- 2. `role_wake_stats`: EWMA de la separación entre wakes por rol. La mantiene un trigger sobre
--    `runs` (un wake = una corrida abierta por el checkout); la app solo la lee.
-- 3. `job_batch_released(job, ahora)`: un job no urgente de un rol frío espera en cola hasta
--    cumplir `batch_window_secs` desde que está listo o hasta que haya `batch_min` jobs listos
--    del rol. Entra en `job_dispatchable`, el predicado único del checkout: el job retenido
--    sigue `queued`, sin corrida (no es un wake).

CREATE TABLE role_cache_policies (
    role text PRIMARY KEY CHECK (role <> ''),
    ttl_policy text NOT NULL CHECK (ttl_policy IN ('5m', '1h', 'auto')),
    batch_window_secs integer NOT NULL CHECK (batch_window_secs BETWEEN 0 AND 3600),
    batch_min integer NOT NULL CHECK (batch_min BETWEEN 1 AND 1000),
    updated_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON role_cache_policies FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON role_cache_policies TO agentkernel_app;

CREATE TABLE role_wake_stats (
    role text PRIMARY KEY,
    wakes bigint NOT NULL CHECK (wakes > 0),
    last_wake_at timestamptz NOT NULL,
    -- NULL hasta que haya una separación medible (la segunda corrida fuera de ráfaga).
    ewma_gap_secs double precision CHECK (ewma_gap_secs IS NULL OR ewma_gap_secs >= 0)
);

REVOKE ALL ON role_wake_stats FROM PUBLIC;
GRANT SELECT ON role_wake_stats TO agentkernel_app;

-- EWMA con alfa 0,3. Las separaciones menores a 60 s son corridas de una misma ráfaga: si
-- entraran, una ráfaga cada 3 h daría una media de segundos y `auto` elegiría 1 h sin que el
-- cache sobreviva entre ráfagas. Una corrida fuera de orden (separación negativa) tampoco cuenta.
CREATE FUNCTION runs_track_role_wake() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    INSERT INTO public.role_wake_stats AS s (role, wakes, last_wake_at)
    VALUES (NEW.role, 1, NEW.started_at)
    ON CONFLICT (role) DO UPDATE SET
        wakes = s.wakes + 1,
        last_wake_at = GREATEST(s.last_wake_at, EXCLUDED.last_wake_at),
        ewma_gap_secs = CASE
            WHEN extract(epoch FROM EXCLUDED.last_wake_at - s.last_wake_at) < 60
                THEN s.ewma_gap_secs
            WHEN s.ewma_gap_secs IS NULL
                THEN extract(epoch FROM EXCLUDED.last_wake_at - s.last_wake_at)
            ELSE 0.3 * extract(epoch FROM EXCLUDED.last_wake_at - s.last_wake_at)
                + 0.7 * s.ewma_gap_secs
        END;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION runs_track_role_wake() FROM PUBLIC;

CREATE TRIGGER runs_track_role_wake AFTER INSERT ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_track_role_wake();

-- TTL efectivo del rol en segundos (Strategy): `5m` y `1h` fijos; `auto` (y un rol sin
-- política) elige 1 h si la separación media es menor a 60 min y 5 min si no o si aún no hay
-- media.
CREATE FUNCTION role_cache_ttl_secs(p_role text) RETURNS integer
LANGUAGE sql STABLE AS $$
    SELECT CASE COALESCE(
            (SELECT p.ttl_policy FROM role_cache_policies p WHERE p.role = p_role), 'auto')
        WHEN '5m' THEN 300
        WHEN '1h' THEN 3600
        ELSE CASE WHEN (SELECT s.ewma_gap_secs FROM role_wake_stats s WHERE s.role = p_role)
                < 3600 THEN 3600 ELSE 300 END
    END
$$;

-- Rol caliente: una corrida suya en curso, o una que registró `l0_hash` (compiló y mandó el
-- prefijo, E10-S1) y terminó dentro del TTL. Una corrida sin `l0_hash` no escribió el cache.
CREATE FUNCTION role_cache_warm(p_role text, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (SELECT 1 FROM jobs l WHERE l.state = 'leased' AND l.role = p_role)
        OR EXISTS (
            SELECT 1 FROM runs r
            WHERE r.role = p_role AND r.l0_hash IS NOT NULL
              AND (r.ended_at IS NULL
                   OR r.ended_at > p_now - make_interval(secs => role_cache_ttl_secs(p_role)))
        )
$$;

CREATE INDEX runs_cache_use_by_role ON runs (role, ended_at) WHERE l0_hash IS NOT NULL;

-- Urgente: severidad alta o crítica, o mención humana (incluye el pedido de un operador). No
-- espera la ventana.
CREATE FUNCTION job_urgent(j jobs) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT job_severity(j) >= 2 OR job_human_mention(j)
$$;

CREATE FUNCTION job_batch_released(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT p.role IS NULL
        OR job_urgent(j)
        OR GREATEST(j.created_at, j.not_before)
            + make_interval(secs => p.batch_window_secs) <= p_now
        OR role_cache_warm(j.role, p_now)
        OR (SELECT count(*) FROM jobs q JOIN issues qi ON qi.id = q.issue_id
            WHERE q.state = 'queued' AND qi.state = 'queued' AND q.role = j.role
              AND (q.not_before IS NULL OR q.not_before <= p_now)) >= p.batch_min
    FROM (SELECT 1) AS one LEFT JOIN role_cache_policies p ON p.role = j.role
$$;

CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT role_is_paused(j.tenant_id, j.role, p_now)
        AND issue_exhausted_budget(j.issue_id, p_now) IS NULL
        AND job_batch_released(j, p_now)
$$;
