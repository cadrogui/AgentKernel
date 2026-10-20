-- E10-S4 (ADR-0064): diagnóstico de cache.
-- - `context_prefixes`: instantánea del prefijo (system prompt L0+L1) por `(tenant, hash)`, con
--   los rangos de bytes de cada sección. Una fila por rol × proyecto × versión de L0, no por
--   corrida. Inmutable: la app solo inserta y lee.
-- - `runs.prefix_hash`: SHA-256 del prefijo que recibió la corrida (escritura única).
-- - `runs.l0_drift`: offset y sección de una deriva de L0 detectada al compilar (escritura única).
-- No redefine ninguna función existente (L-340/L-390).

CREATE TABLE context_prefixes (
    tenant_id  uuid        NOT NULL,
    hash       text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    role       text        NOT NULL CHECK (role <> ''),
    l0_hash    text        NOT NULL CHECK (l0_hash ~ '^[0-9a-f]{64}$'),
    body       text        NOT NULL CHECK (octet_length(body) <= 262144),
    spans      jsonb       NOT NULL CHECK (
        jsonb_typeof(spans) = 'array' AND jsonb_array_length(spans) <= 512
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, hash)
);

GRANT SELECT, INSERT ON context_prefixes TO agentkernel_app;

ALTER TABLE runs
    ADD COLUMN prefix_hash text,
    ADD COLUMN l0_drift jsonb;

ALTER TABLE runs ADD CONSTRAINT runs_prefix_hash_format
    CHECK (prefix_hash IS NULL OR prefix_hash ~ '^[0-9a-f]{64}$');
ALTER TABLE runs ADD CONSTRAINT runs_l0_drift_shape
    CHECK (l0_drift IS NULL OR (jsonb_typeof(l0_drift) = 'object'
        AND octet_length(l0_drift::text) <= 4096));

CREATE FUNCTION runs_cache_diagnosis_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.prefix_hash IS NOT NULL OR NEW.l0_drift IS NOT NULL THEN
            RAISE EXCEPTION 'runs: prefix_hash y l0_drift nacen vacíos'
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
    RETURN NEW;
END;
$$;

CREATE TRIGGER runs_cache_diagnosis_write_once
    BEFORE INSERT OR UPDATE OF prefix_hash, l0_drift ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_cache_diagnosis_write_once();

-- Corrida anterior del rol con prefijo, y racha de corridas medidas del rol.
CREATE INDEX runs_role_prefix_started ON runs (tenant_id, role, started_at DESC)
    WHERE prefix_hash IS NOT NULL;
