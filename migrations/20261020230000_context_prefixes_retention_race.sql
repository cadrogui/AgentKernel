-- QA de H26 (L-880): la retención de `context_prefixes` podía borrar un prefijo que otra corrida
-- acababa de reusar. Si la corrida B inserta un prefijo nuevo mientras A marca `last_used_at` de
-- uno que en la foto de B está fuera de los 64, el DELETE de B espera el lock de A y, cuando A
-- confirma, Postgres revisa la fila nueva contra el WHERE pero la subconsulta `NOT IN (top 64)`
-- sigue con la foto vieja: la borra, y la corrida A queda con `prefix_hash` sin instantánea.
-- Arreglo: el corte se calcula una vez (el `last_used_at` del puesto 64) y entra como condición
-- simple sobre la columna, que sí se revisa contra la versión nueva: la fila recién tocada tiene
-- `last_used_at = now()` > corte y sobrevive. Bajo esa carrera el rol puede quedar con 65 filas
-- hasta la próxima inserción (tope blando).
-- Redefine `context_prefixes_retention` partiendo de su única versión (20261020190100, L-340).

CREATE OR REPLACE FUNCTION context_prefixes_retention() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    cutoff timestamptz;
BEGIN
    SELECT k.last_used_at INTO cutoff
    FROM public.context_prefixes k
    WHERE k.tenant_id = NEW.tenant_id AND k.role = NEW.role
    ORDER BY (k.hash = NEW.hash) DESC, k.last_used_at DESC, k.created_at DESC, k.hash
    OFFSET 63 LIMIT 1;
    IF cutoff IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM public.context_prefixes c
    WHERE c.tenant_id = NEW.tenant_id
      AND c.role = NEW.role
      AND c.hash <> NEW.hash
      AND c.last_used_at <= cutoff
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
