-- H28 (E10-S3 + E10-S4, ADR-0064/ADR-0066): huella del plan de herramientas en la corrida.
-- Las definiciones de herramientas (`--tools`) van antes del system prompt en el prefijo que
-- cachea el modelo, pero no forman parte del texto de `context_prefixes`: `prefix_hash` sigue
-- siendo el SHA-256 de ese texto (su diff por byte depende de eso) y la huella va en una columna
-- propia que el diagnóstico compara contra la corrida anterior (`tools_changed`).
-- Redefine `runs_cache_diagnosis_write_once` partiendo de su única versión (20261020130000,
-- L-340) y recrea su trigger para que cubra la columna nueva.

ALTER TABLE runs ADD COLUMN tools_fingerprint text;

ALTER TABLE runs ADD CONSTRAINT runs_tools_fingerprint_format
    CHECK (tools_fingerprint IS NULL OR tools_fingerprint ~ '^[0-9a-f]{64}$');

CREATE OR REPLACE FUNCTION runs_cache_diagnosis_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.prefix_hash IS NOT NULL OR NEW.l0_drift IS NOT NULL
            OR NEW.tools_fingerprint IS NOT NULL THEN
            RAISE EXCEPTION 'runs: prefix_hash, l0_drift y tools_fingerprint nacen vacíos'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.prefix_hash IS NOT NULL AND NEW.prefix_hash IS DISTINCT FROM OLD.prefix_hash THEN
        RAISE EXCEPTION 'runs.prefix_hash es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.l0_drift IS NOT NULL AND NEW.l0_drift IS DISTINCT FROM OLD.l0_drift THEN
        RAISE EXCEPTION 'runs.l0_drift es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.tools_fingerprint IS NOT NULL
        AND NEW.tools_fingerprint IS DISTINCT FROM OLD.tools_fingerprint THEN
        RAISE EXCEPTION 'runs.tools_fingerprint es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER runs_cache_diagnosis_write_once ON runs;

CREATE TRIGGER runs_cache_diagnosis_write_once
    BEFORE INSERT OR UPDATE OF prefix_hash, l0_drift, tools_fingerprint ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_cache_diagnosis_write_once();
