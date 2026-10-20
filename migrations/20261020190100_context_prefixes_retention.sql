-- H26 (E10-S4, ADR-0064): retención de `context_prefixes`.
-- Cada prefijo distinto repite L0 entero (hasta 256 KiB por fila) y la tabla no tenía tope. Se
-- conservan las 64 instantáneas usadas más recientemente por `(tenant, rol)` (LRU):
-- - `last_used_at`: la toca `record_prefix` cada vez que una corrida registra un prefijo que ya
--   estaba (`ON CONFLICT DO UPDATE`). La app solo puede actualizar esa columna; el cuerpo, los
--   rangos y los hashes siguen inmutables.
-- - El trigger `AFTER INSERT` (SECURITY DEFINER: la app no tiene DELETE) borra lo que quede fuera
--   de las 64 del `(tenant, rol)` de la fila nueva. La fila nueva nunca se borra.
-- El diagnóstico de la corrida anterior no se rompe: su prefijo se usó hace poco y está entre los
-- más recientes. Si una instantánea ya no está, el diagnóstico da el motivo sin el diff por byte
-- (`divergence` vacío), como con una corrida previa a E10-S4.

ALTER TABLE context_prefixes ADD COLUMN last_used_at timestamptz NOT NULL DEFAULT now();

UPDATE context_prefixes SET last_used_at = created_at;

GRANT UPDATE (last_used_at) ON context_prefixes TO agentkernel_app;

CREATE INDEX context_prefixes_role_last_used
    ON context_prefixes (tenant_id, role, last_used_at DESC);

CREATE FUNCTION context_prefixes_retention() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    DELETE FROM public.context_prefixes c
    WHERE c.tenant_id = NEW.tenant_id
      AND c.role = NEW.role
      AND c.hash <> NEW.hash
      AND c.hash NOT IN (
          SELECT k.hash FROM public.context_prefixes k
          WHERE k.tenant_id = NEW.tenant_id AND k.role = NEW.role
          ORDER BY (k.hash = NEW.hash) DESC, k.last_used_at DESC, k.created_at DESC, k.hash
          LIMIT 64
      );
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION context_prefixes_retention() FROM PUBLIC;

CREATE TRIGGER context_prefixes_retention AFTER INSERT ON context_prefixes
    FOR EACH ROW EXECUTE FUNCTION context_prefixes_retention();
