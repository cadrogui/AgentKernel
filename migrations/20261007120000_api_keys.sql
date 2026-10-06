-- E9-S1 · API keys de la API HTTP (ADR-0021).
--
-- La key completa (`ak_<prefix>_<secreto>`) se muestra una sola vez al crearla; acá vive solo
-- el SHA-256 del secreto. `prefix` es público y sirve para buscar la key y para revocarla.
--
-- Frontera (L-045, L-067): la aplicación solo tiene SELECT. Crear y revocar van por funciones
-- SECURITY DEFINER que además dejan el evento de auditoría (`api_key.created`,
-- `api_key.revoked`). Dos guardas sobre la tabla: al insertar, la key nace vigente y con scopes
-- válidos; al actualizar, lo único que cambia es la revocación, y nunca se deshace.

CREATE TABLE api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    prefix text NOT NULL UNIQUE CHECK (prefix ~ '^[0-9a-f]{16}$'),
    secret_sha256 text NOT NULL CHECK (secret_sha256 ~ '^[0-9a-f]{64}$'),
    -- Humano dueño de la key: es la identidad que queda en los eventos (p. ej. `issue.reopened`).
    owner text NOT NULL CHECK (btrim(owner) <> '' AND length(owner) <= 200),
    label text NOT NULL DEFAULT '' CHECK (length(label) <= 200),
    scopes text[] NOT NULL CHECK (
        cardinality(scopes) > 0 AND scopes <@ ARRAY['read', 'operate', 'approve']::text[]
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    revoked_by text
);

CREATE FUNCTION api_keys_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.revoked_at IS NOT NULL OR NEW.revoked_by IS NOT NULL THEN
            RAISE EXCEPTION 'api_keys: una key nace vigente' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.prefix <> OLD.prefix
        OR NEW.secret_sha256 <> OLD.secret_sha256 OR NEW.owner <> OLD.owner
        OR NEW.label <> OLD.label OR NEW.scopes <> OLD.scopes
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'api_keys: solo se puede revocar una key' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'api_keys: una key revocada no vuelve' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL OR btrim(NEW.revoked_by) = '' THEN
        RAISE EXCEPTION 'api_keys: revocar exige momento y quién' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER api_keys_guard BEFORE INSERT OR UPDATE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION api_keys_guard();

REVOKE ALL ON api_keys FROM PUBLIC;
GRANT SELECT ON api_keys TO agentkernel_app;

CREATE FUNCTION create_api_key(
    p_tenant_id uuid,
    p_prefix text,
    p_secret_sha256 text,
    p_owner text,
    p_label text,
    p_scopes text[]
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid := gen_random_uuid();
BEGIN
    INSERT INTO public.api_keys (id, tenant_id, prefix, secret_sha256, owner, label, scopes)
    VALUES (v_id, p_tenant_id, p_prefix, p_secret_sha256, p_owner, COALESCE(p_label, ''),
        (SELECT array_agg(DISTINCT s ORDER BY s) FROM unnest(p_scopes) s));
    -- Contador del log al final (orden de locks, ADR-0014). Nunca el hash.
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'api_key.created',
        'api_key.created:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('key_id', v_id, 'prefix', p_prefix, 'owner', p_owner,
            'scopes', to_jsonb(p_scopes)),
        'internal:api_keys/' || v_id
    );
    RETURN v_id;
END
$$;

-- Devuelve false si no existe una key vigente con ese prefijo (inexistente o ya revocada).
CREATE FUNCTION revoke_api_key(p_prefix text, p_by text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.api_keys%ROWTYPE;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'revoke_api_key exige quién revoca'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE public.api_keys SET revoked_at = now(), revoked_by = p_by
    WHERE prefix = p_prefix AND revoked_at IS NULL
    RETURNING * INTO v;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'api_key.revoked',
        'api_key.revoked:' || v.id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('key_id', v.id, 'prefix', v.prefix, 'owner', v.owner, 'by', p_by),
        'internal:api_keys/' || v.id
    );
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION create_api_key(uuid, text, text, text, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION create_api_key(uuid, text, text, text, text, text[]) TO agentkernel_app;
REVOKE ALL ON FUNCTION revoke_api_key(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION revoke_api_key(text, text) TO agentkernel_app;
