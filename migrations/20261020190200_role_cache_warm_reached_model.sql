-- H26 (ADR-0041, L-770): `role_cache_warm` ya no toma como caliente una corrida que nunca llegó
-- al modelo. `l0_hash` se fija al compilar, antes de mandar nada; una corrida que falló después
-- (sandbox, presupuesto, credenciales) no escribió el cache. Como en el diagnóstico de E10-S4,
-- "escribió el cache" se prueba con el ledger: un asiento con prompt > 0.
-- Una corrida en curso no tiene asientos todavía (se asientan al terminar): la cubre el job
-- `leased` de la primera condición, así que la corrida solo cuenta por su asiento.
-- Redefine la función partiendo de su única versión (20261015120000, L-340); `job_batch_released`
-- la llama y `job_dispatchable` llama a esa, sin cambios en ninguna de las dos.

CREATE OR REPLACE FUNCTION role_cache_warm(p_role text, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (SELECT 1 FROM jobs l WHERE l.state = 'leased' AND l.role = p_role)
        OR EXISTS (
            SELECT 1 FROM runs r
            WHERE r.role = p_role AND r.l0_hash IS NOT NULL
              AND (r.ended_at IS NULL
                   OR r.ended_at > p_now - make_interval(secs => role_cache_ttl_secs(p_role)))
              AND EXISTS (
                  SELECT 1 FROM ledger_entries le
                  WHERE le.run_id = r.id
                    AND le.input_tokens + le.cache_write_tokens + le.cache_read_tokens > 0
              )
        )
$$;
