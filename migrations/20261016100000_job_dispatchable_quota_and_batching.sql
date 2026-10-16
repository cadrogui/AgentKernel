-- E4-S6 + E2-S6 (L-340): las dos historias redefinieron `job_dispatchable` con
-- `CREATE OR REPLACE` en ramas paralelas. En una base nueva la última migración aplicada
-- (20261015120000_role_cache_batching) pisaba la de 20261015110000_provider_quota_and_role_holds
-- y se perdían los holds de cuota. Esta versión reúne todas las condiciones; cada una conserva
-- su propia noción de urgencia:
-- - pausas y presupuestos (E5): sin excepción por urgencia;
-- - holds de cuota (E4-S6): pasa lo que tiene `job_severity` >= `min_priority` del hold;
-- - sonda tras un hold vencido (E4-S6): un solo job arrendado por perfil;
-- - agrupación por TTL (E2-S6): no espera lo `job_urgent` (severidad alta o mención humana).
-- Quien vuelva a redefinir esta función parte de esta versión y la mantiene completa; el test
-- `job_dispatchable_keeps_every_condition` lo verifica.
CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT role_is_paused(j.tenant_id, j.role, p_now)
        AND issue_exhausted_budget(j.issue_id, p_now) IS NULL
        AND NOT role_held(j.tenant_id, j.role, job_severity(j), p_now)
        AND NOT quota_probe_busy(j.tenant_id, j.role, p_now)
        AND job_batch_released(j, p_now)
$$;
