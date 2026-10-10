-- E10-S1 (ADR-0025): `runs.l0_hash` (columna de 20261006120000) lo escribe el worker con el
-- SHA-256 en hex de los bytes de L0 que compiló para la corrida. Formato fijo y escritura única:
-- una vez registrado, el hash de una corrida no cambia (es la evidencia del invariante 4 y la
-- base del diagnóstico de cache de E10-S4). La aplicación ya tiene UPDATE sobre `runs`.

ALTER TABLE runs ADD CONSTRAINT runs_l0_hash_format
    CHECK (l0_hash IS NULL OR l0_hash ~ '^[0-9a-f]{64}$');

CREATE FUNCTION runs_l0_hash_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.l0_hash IS NOT NULL AND NEW.l0_hash IS DISTINCT FROM OLD.l0_hash THEN
        RAISE EXCEPTION 'runs.l0_hash es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runs_l0_hash_write_once
    BEFORE UPDATE OF l0_hash ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_l0_hash_write_once();

-- E10-S4 compara corridas consecutivas del mismo rol por hash.
CREATE INDEX runs_role_l0_hash_idx ON runs (role, started_at) WHERE l0_hash IS NOT NULL;
