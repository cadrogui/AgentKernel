-- E6-S4 (ADR-0043): registro de credenciales emitidas por el broker. Nunca el secreto: el
-- secreto lo produce el proveedor en memoria del broker y va directo al sandbox (E3-S2).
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
    revoke_reason text CHECK (revoke_reason IN ('run_ended', 'provider_error', 'manual')),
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

-- Emisión: el broker ya decidió con el PDP (`p_policy_digest`, `p_policies`); la base fija el
-- tenant (el de la corrida), la hora y el vencimiento: el menor entre `p_ttl_secs`, el fin
-- máximo de la corrida (`started_at + p_run_max_secs`) y 60 minutos.
CREATE FUNCTION issue_credential(
    p_run_id uuid,
    p_name text,
    p_kind text,
    p_provider text,
    p_scope jsonb,
    p_risk smallint,
    p_policy_digest text,
    p_policies text[],
    p_ttl_secs integer,
    p_run_max_secs integer,
    p_approval_id uuid
) RETURNS TABLE (out_id uuid, out_issued_at timestamptz, out_expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_row public.credentials_issued%ROWTYPE;
    v_expires timestamptz;
BEGIN
    IF p_ttl_secs IS NULL OR p_ttl_secs <= 0 OR p_run_max_secs IS NULL OR p_run_max_secs <= 0 THEN
        RAISE EXCEPTION 'issue_credential: ttl y vida máxima de la corrida son obligatorios'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_credential: corrida % inexistente', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_expires := least(
        now() + make_interval(secs => p_ttl_secs),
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
        v_run.tenant_id, p_run_id, p_approval_id, p_name, p_kind, p_provider, p_scope, p_risk,
        p_policy_digest, p_policies, v_expires
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(p_run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'approval_id', v_row.approval_id, 'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at;
END
$$;
REVOKE ALL ON FUNCTION issue_credential(
    uuid, text, text, text, jsonb, smallint, text, text[], integer, integer, uuid
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION issue_credential(
    uuid, text, text, text, jsonb, smallint, text, text[], integer, integer, uuid
) TO agentkernel_app;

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
