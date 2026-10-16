-- E6-S4 (ADR-0043): registro de credenciales emitidas por el broker. Nunca el secreto: el
-- secreto lo produce el proveedor en memoria del broker y va directo al sandbox (E3-S2).
--
-- El catálogo (`credential_catalog`) lo escribe solo el rol administrativo; la emisión toma de
-- ahí el riesgo, el scope y el TTL (QA D1: el que pide no se autoclasifica).
--
-- La app no inserta ni actualiza la tabla: emite con `issue_credential` y revoca con
-- `revoke_credential`/`revoke_run_credentials` (SECURITY DEFINER). La guarda vale también para
-- el dueño (L-067): nace vigente, para una corrida activa, con vencimiento dentro de la vida de
-- la corrida y de 60 minutos, R3 solo con una aprobación válida; después solo se revoca.

CREATE TABLE credentials_issued (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid        NOT NULL,
    run_id        uuid        NOT NULL REFERENCES runs (id),
    approval_id   uuid,
    name          text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    kind          text        NOT NULL CHECK (kind ~ '^[a-z0-9_]{1,64}$'),
    provider      text        NOT NULL CHECK (provider ~ '^[a-z0-9_]{1,64}$'),
    scope         jsonb       NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    risk          smallint    NOT NULL CHECK (risk BETWEEN 0 AND 3),
    policy_digest text        NOT NULL CHECK (policy_digest ~ '^[0-9a-f]{64}$'),
    policies      text[]      NOT NULL CHECK (cardinality(policies) > 0),
    issued_at     timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    revoke_reason text CHECK (revoke_reason IN ('run_ended', 'provider_error', 'catalog_changed', 'manual')),
    CONSTRAINT credentials_issued_ttl CHECK (
        expires_at > issued_at AND expires_at <= issued_at + interval '60 minutes'
    ),
    CONSTRAINT credentials_issued_revocation CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL)),
    CONSTRAINT credentials_issued_r3_approval CHECK (risk < 3 OR approval_id IS NOT NULL)
);

CREATE INDEX credentials_issued_run ON credentials_issued (run_id);
CREATE INDEX credentials_issued_active ON credentials_issued (expires_at) WHERE revoked_at IS NULL;

-- Aprobación R3 vigente para la corrida. E6-S3 (saga) la reemplaza con CREATE OR REPLACE
-- contra `approvals` (estado `approved`, sin vencer, atada al hash). Hasta entonces ninguna
-- aprobación es válida: toda credencial R3 se niega.
CREATE FUNCTION credential_approval_is_valid(p_approval_id uuid, p_run_id uuid)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT false
$$;
REVOKE ALL ON FUNCTION credential_approval_is_valid(uuid, uuid) FROM PUBLIC;

CREATE FUNCTION credentials_issued_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.issued_at := now();
        IF NEW.revoked_at IS NOT NULL OR NEW.revoke_reason IS NOT NULL THEN
            RAISE EXCEPTION 'credentials_issued: una credencial nace vigente'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.run_id FOR SHARE;
        IF NOT FOUND OR v_run.ended_at IS NOT NULL THEN
            RAISE EXCEPTION 'credentials_issued: la corrida % no está activa', NEW.run_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.tenant_id <> v_run.tenant_id THEN
            RAISE EXCEPTION 'credentials_issued: el tenant no es el de la corrida'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.policy_versions p WHERE p.digest = NEW.policy_digest) THEN
            RAISE EXCEPTION 'credentials_issued: política % no cargada', NEW.policy_digest
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.risk = 3 AND (NEW.approval_id IS NULL
            OR NOT public.credential_approval_is_valid(NEW.approval_id, NEW.run_id)) THEN
            RAISE EXCEPTION 'credentials_issued: R3 exige una aprobación vigente'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'credentials_issued: una credencial revocada no cambia'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.revoked_at IS NULL
            OR (to_jsonb(NEW) - 'revoked_at' - 'revoke_reason')
               IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at' - 'revoke_reason') THEN
            RAISE EXCEPTION 'credentials_issued: solo se puede revocar'
                USING ERRCODE = 'restrict_violation';
        END IF;
        NEW.revoked_at := now();
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'credentials_issued es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER credentials_issued_guard
    BEFORE INSERT OR UPDATE OR DELETE ON credentials_issued
    FOR EACH ROW EXECUTE FUNCTION credentials_issued_guard();
CREATE TRIGGER credentials_issued_no_truncate
    BEFORE TRUNCATE ON credentials_issued
    FOR EACH STATEMENT EXECUTE FUNCTION credentials_issued_guard();

-- Los kinds `credential.*` y `broker.*` los emite solo la base (como `bus.*` y `router.*`): la
-- app no fabrica una emisión ni una revocación en el log. Mismo cuerpo que en
-- 20261007213000_reserved_kinds.sql, con los dos prefijos nuevos.
CREATE OR REPLACE FUNCTION append_event(
    p_id uuid,
    p_tenant_id uuid,
    p_source event_source,
    p_kind text,
    p_dedupe_key text,
    p_correlation_id uuid,
    p_occurred_at timestamptz,
    p_subject jsonb,
    p_payload jsonb,
    p_raw_ref text
) RETURNS TABLE (out_id uuid, out_seq bigint, out_inserted boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_kind LIKE 'bus.%' OR p_kind LIKE 'router.%'
        OR p_kind LIKE 'credential.%' OR p_kind LIKE 'broker.%'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;

-- Evento del broker con la correlación de la corrida (la de su issue).
CREATE FUNCTION broker_event(p_run_id uuid, p_kind text, p_payload jsonb) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_tenant uuid;
    v_correlation uuid;
    v_id uuid := gen_random_uuid();
BEGIN
    SELECT r.tenant_id, i.correlation_id INTO v_tenant, v_correlation
    FROM public.runs r JOIN public.issues i ON i.id = r.issue_id
    WHERE r.id = p_run_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'broker: corrida % inexistente', p_run_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    PERFORM public.append_event_core(
        v_id, v_tenant, 'internal', p_kind, p_kind || ':' || v_id::text, v_correlation, now(),
        '{}', p_payload || jsonb_build_object('run_id', p_run_id),
        'internal:broker/' || v_id::text);
END
$$;
REVOKE ALL ON FUNCTION broker_event(uuid, text, jsonb) FROM PUBLIC;

-- Catálogo de credenciales (QA D1): lo escribe un humano con el rol administrativo, como los
-- destinos de hooks (ADR-0032, L-077), a partir de `policies/credentials.toml` revisado por PR
-- (`akctl credentials sync`). La app solo lee. `issue_credential` toma de acá tipo, proveedor,
-- scope, riesgo y TTL: quien pide una credencial no declara su propio riesgo ni su alcance.
CREATE TABLE credential_catalog (
    name       text        PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    kind       text        NOT NULL CHECK (kind ~ '^[a-z0-9_]{1,64}$'),
    provider   text        NOT NULL CHECK (provider ~ '^[a-z0-9_]{1,64}$'),
    risk       smallint    NOT NULL CHECK (risk BETWEEN 0 AND 3),
    reason     text        NOT NULL CHECK (reason ~ '^[a-z0-9_]{1,64}$'),
    ttl_secs   integer     NOT NULL CHECK (ttl_secs BETWEEN 60 AND 3600),
    env_var    text        NOT NULL CHECK (env_var ~ '^[A-Z][A-Z0-9_]{0,127}$'),
    scope      jsonb       NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    updated_by text        NOT NULL CHECK (btrim(updated_by) <> ''),
    updated_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON credential_catalog FROM PUBLIC;
GRANT SELECT ON credential_catalog TO agentkernel_app;
-- El rol administrativo la lee para `credentials sync` (bajas); escribe solo por las funciones.
GRANT SELECT ON credential_catalog TO agentkernel_admin;

-- Alta o cambio de una entrada. `false` si ya estaba igual (sin evento). El evento
-- `credential.catalog_set` (reservado: solo lo emite la base) va al tenant interno.
CREATE FUNCTION set_credential_spec(
    p_name text,
    p_kind text,
    p_provider text,
    p_risk smallint,
    p_reason text,
    p_ttl_secs integer,
    p_env_var text,
    p_scope jsonb,
    p_by text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_old public.credential_catalog%ROWTYPE;
    v_id uuid := gen_random_uuid();
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'set_credential_spec exige quién la registra'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v_old FROM public.credential_catalog c WHERE c.name = p_name FOR UPDATE;
    IF FOUND AND v_old.kind = p_kind AND v_old.provider = p_provider AND v_old.risk = p_risk
        AND v_old.reason = p_reason AND v_old.ttl_secs = p_ttl_secs
        AND v_old.env_var = p_env_var AND v_old.scope = p_scope THEN
        RETURN false;
    END IF;
    INSERT INTO public.credential_catalog (
        name, kind, provider, risk, reason, ttl_secs, env_var, scope, updated_by, updated_at
    ) VALUES (
        p_name, p_kind, p_provider, p_risk, p_reason, p_ttl_secs, p_env_var, p_scope, p_by, now()
    ) ON CONFLICT (name) DO UPDATE SET
        kind = EXCLUDED.kind, provider = EXCLUDED.provider, risk = EXCLUDED.risk,
        reason = EXCLUDED.reason, ttl_secs = EXCLUDED.ttl_secs, env_var = EXCLUDED.env_var,
        scope = EXCLUDED.scope, updated_by = EXCLUDED.updated_by, updated_at = now();
    PERFORM public.append_event_core(
        v_id, '00000000-0000-0000-0000-000000000001', 'internal', 'credential.catalog_set',
        'credential.catalog_set:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('name', p_name, 'kind', p_kind, 'provider', p_provider,
            'risk', p_risk, 'reason', p_reason, 'ttl_secs', p_ttl_secs, 'scope', p_scope,
            'previous_risk', v_old.risk, 'by', p_by),
        'internal:credential_catalog/' || p_name);
    RETURN true;
END
$$;

-- Baja: `false` si no existía.
CREATE FUNCTION remove_credential_spec(p_name text, p_by text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid := gen_random_uuid();
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'remove_credential_spec exige quién la quita'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    DELETE FROM public.credential_catalog c WHERE c.name = p_name;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.append_event_core(
        v_id, '00000000-0000-0000-0000-000000000001', 'internal', 'credential.catalog_removed',
        'credential.catalog_removed:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('name', p_name, 'by', p_by),
        'internal:credential_catalog/' || p_name);
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION set_credential_spec(
    text, text, text, smallint, text, integer, text, jsonb, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION remove_credential_spec(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION set_credential_spec(
    text, text, text, smallint, text, integer, text, jsonb, text
) TO agentkernel_admin;
GRANT EXECUTE ON FUNCTION remove_credential_spec(text, text) TO agentkernel_admin;

-- Emisión: el broker ya decidió con el PDP (`p_policy_digest`, `p_policies`). Tipo, proveedor,
-- scope, riesgo y TTL salen del catálogo, no del llamador; la base fija además el tenant (el de
-- la corrida), la hora y el vencimiento: el menor entre el TTL del catálogo, el fin máximo de
-- la corrida (`started_at + p_run_max_secs`) y 60 minutos. Devuelve lo que registró: el broker
-- arma el `Grant` con eso y no con su propia lectura del catálogo.
CREATE FUNCTION issue_credential(
    p_run_id uuid,
    p_name text,
    p_policy_digest text,
    p_policies text[],
    p_run_max_secs integer,
    p_approval_id uuid
) RETURNS TABLE (
    out_id uuid,
    out_issued_at timestamptz,
    out_expires_at timestamptz,
    out_kind text,
    out_provider text,
    out_scope jsonb,
    out_risk smallint,
    out_env_var text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_spec public.credential_catalog%ROWTYPE;
    v_row public.credentials_issued%ROWTYPE;
    v_expires timestamptz;
BEGIN
    IF p_run_max_secs IS NULL OR p_run_max_secs <= 0 THEN
        RAISE EXCEPTION 'issue_credential: la vida máxima de la corrida es obligatoria'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_credential: corrida % inexistente', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT * INTO v_spec FROM public.credential_catalog c WHERE c.name = p_name FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_credential: % no está en el catálogo', p_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_expires := least(
        now() + make_interval(secs => v_spec.ttl_secs),
        v_run.started_at + make_interval(secs => p_run_max_secs),
        now() + interval '60 minutes');
    IF v_expires <= now() THEN
        RAISE EXCEPTION 'issue_credential: la corrida % ya superó su vida máxima', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.credentials_issued (
        tenant_id, run_id, approval_id, name, kind, provider, scope, risk, policy_digest,
        policies, expires_at
    ) VALUES (
        v_run.tenant_id, p_run_id, p_approval_id, v_spec.name, v_spec.kind, v_spec.provider,
        v_spec.scope, v_spec.risk, p_policy_digest, p_policies, v_expires
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(p_run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'approval_id', v_row.approval_id, 'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at, v_row.kind, v_row.provider,
        v_row.scope, v_row.risk, v_spec.env_var;
END
$$;
REVOKE ALL ON FUNCTION issue_credential(uuid, text, text, text[], integer, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION issue_credential(uuid, text, text, text[], integer, uuid)
    TO agentkernel_app;

-- Rechazo auditado (`broker.denied`). El motivo es un código, no texto libre.
CREATE FUNCTION deny_credential(p_run_id uuid, p_name text, p_reason text, p_details jsonb)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_reason IS NULL OR p_reason !~ '^[a-z0-9_]{1,64}$'
        OR p_name IS NULL OR length(p_name) > 64
        OR p_details IS NULL OR jsonb_typeof(p_details) <> 'object' THEN
        RAISE EXCEPTION 'deny_credential: motivo, nombre o detalle inválidos'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM public.broker_event(p_run_id, 'broker.denied',
        p_details || jsonb_build_object('name', p_name, 'reason', p_reason));
END
$$;
REVOKE ALL ON FUNCTION deny_credential(uuid, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deny_credential(uuid, text, text, jsonb) TO agentkernel_app;

-- Revocación: solo quita poder, así que la app puede pedirla. Devuelve las que revocó ahora.
CREATE FUNCTION revoke_credential(p_id uuid, p_reason text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_row public.credentials_issued%ROWTYPE;
BEGIN
    UPDATE public.credentials_issued c SET revoked_at = now(), revoke_reason = p_reason
    WHERE c.id = p_id AND c.revoked_at IS NULL
    RETURNING * INTO v_row;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.broker_event(v_row.run_id, 'credential.revoked', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'reason', p_reason));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION revoke_credential(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION revoke_credential(uuid, text) TO agentkernel_app;

CREATE FUNCTION revoke_run_credentials(p_run_id uuid, p_reason text) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid;
    v_count integer := 0;
BEGIN
    FOR v_id IN
        SELECT c.id FROM public.credentials_issued c
        WHERE c.run_id = p_run_id AND c.revoked_at IS NULL
        ORDER BY c.issued_at
    LOOP
        IF public.revoke_credential(v_id, p_reason) THEN
            v_count := v_count + 1;
        END IF;
    END LOOP;
    RETURN v_count;
END
$$;
REVOKE ALL ON FUNCTION revoke_run_credentials(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION revoke_run_credentials(uuid, text) TO agentkernel_app;

-- Al terminar la corrida, la base revoca sus credenciales en la misma transacción: aunque el
-- broker no llegue a hacerlo, el registro no queda vigente.
CREATE FUNCTION runs_revoke_credentials_on_end() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    PERFORM public.revoke_run_credentials(NEW.id, 'run_ended');
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION runs_revoke_credentials_on_end() FROM PUBLIC;

CREATE TRIGGER runs_revoke_credentials_on_end
    AFTER UPDATE OF ended_at ON runs
    FOR EACH ROW WHEN (OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL)
    EXECUTE FUNCTION runs_revoke_credentials_on_end();

REVOKE ALL ON credentials_issued FROM PUBLIC;
GRANT SELECT ON credentials_issued TO agentkernel_app;
