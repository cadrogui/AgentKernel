-- E6-S2 (ADR-0038): versión de políticas que cargó cada arranque de ak-server.
-- git_sha = commit del árbol de policies/ (o 'unknown' si no hay git), digest = sha256 del
-- contenido cargado (schema, risk.toml y *.cedar): identifica lo que corre aunque haya cambios
-- sin commit. Append-only (L-067): la app solo inserta y lee; los triggers son la segunda
-- barrera, y el INSERT no puede fabricar la fecha de carga.
CREATE TABLE policy_versions (
    id        uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    git_sha   text        NOT NULL CHECK (git_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64}|unknown)$'),
    digest    text        NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    policies  text[]      NOT NULL CHECK (cardinality(policies) > 0),
    loaded_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX policy_versions_loaded_idx ON policy_versions (loaded_at DESC);

CREATE FUNCTION policy_versions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.loaded_at := now();
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'policy_versions es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER policy_versions_guard
    BEFORE INSERT OR UPDATE OR DELETE ON policy_versions
    FOR EACH ROW EXECUTE FUNCTION policy_versions_guard();

CREATE TRIGGER policy_versions_no_truncate
    BEFORE TRUNCATE ON policy_versions
    FOR EACH STATEMENT EXECUTE FUNCTION policy_versions_guard();

REVOKE ALL ON policy_versions FROM PUBLIC;
GRANT SELECT, INSERT ON policy_versions TO agentkernel_app;
