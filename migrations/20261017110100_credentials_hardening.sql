-- E3-S2 (ADR-0048): riesgos de QA de E6-S4 (D12).
--
-- 1. Endurecer o quitar una entrada del catálogo revoca en la misma transacción lo vigente con
--    ese nombre (`catalog_changed`): un cambio rige ya, no cuando vence lo emitido.
-- 2. Tope de emisiones por corrida en `issue_credential` (incluidas las revocadas), con
--    SQLSTATE 54000 para que el broker lo distinga (`run_cap_exceeded`).
-- 3. Lista negra de `env_var`: una credencial no puede ocupar PATH, HOME, la identidad de la
--    CLI, las variables de la plataforma ni las que cambian cómo arranca un proceso. La misma
--    lista vive en `ak_broker` (`env_var_allowed`); un test comprueba que coinciden.
--
-- Parte de las definiciones de 20261016110000 (ninguna migración posterior las redefine).

CREATE FUNCTION credential_env_var_allowed(p_name text) RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT p_name IS NOT NULL
        AND p_name ~ '^[A-Z][A-Z0-9_]{0,127}$'
        AND NOT (p_name = ANY (ARRAY[
            'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'PWD', 'OLDPWD', 'HOSTNAME', 'TMPDIR',
            'TMP', 'TEMP', 'TZ', 'LANG', 'LANGUAGE', 'TERM', 'NO_COLOR', 'IFS', 'ENV', 'PS4',
            'PROMPT_COMMAND', 'SHELLOPTS', 'BASHOPTS', 'CDPATH', 'GLOBIGNORE', 'EDITOR', 'VISUAL',
            'PAGER', 'SSH_AUTH_SOCK', 'SSH_ASKPASS', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
            'CURL_CA_BUNDLE', 'REQUESTS_CA_BUNDLE']))
        AND NOT EXISTS (
            SELECT 1 FROM unnest(ARRAY[
                'AK_', 'LD_', 'DYLD_', 'CLAUDE_', 'ANTHROPIC_', 'RTK_', 'XDG_', 'LC_', 'BASH_',
                'DOCKER_', 'GIT_', 'NODE_', 'NPM_CONFIG_', 'PYTHON', 'PERL', 'RUBY', 'JAVA_',
                'OTEL_']) AS p(prefix)
            WHERE starts_with(p_name, p.prefix))
        AND strpos(p_name, 'PROXY') = 0
$$;

ALTER TABLE credential_catalog
    ADD CONSTRAINT credential_catalog_env_var_allowed
    CHECK (credential_env_var_allowed(env_var));

-- Alta o cambio: si algo cambió, revoca lo vigente con ese nombre (`catalog_changed`) antes de
-- emitir el evento, que lleva cuántas revocó.
CREATE OR REPLACE FUNCTION set_credential_spec(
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
    v_cred uuid;
    v_revoked integer := 0;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'set_credential_spec exige quién la registra'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF NOT public.credential_env_var_allowed(p_env_var) THEN
        RAISE EXCEPTION 'set_credential_spec: env_var % inválida o reservada', p_env_var
            USING ERRCODE = 'check_violation';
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
    FOR v_cred IN
        SELECT c.id FROM public.credentials_issued c
        WHERE c.name = p_name AND c.revoked_at IS NULL
        ORDER BY c.issued_at
    LOOP
        IF public.revoke_credential(v_cred, 'catalog_changed') THEN
            v_revoked := v_revoked + 1;
        END IF;
    END LOOP;
    PERFORM public.append_event_core(
        v_id, '00000000-0000-0000-0000-000000000001', 'internal', 'credential.catalog_set',
        'credential.catalog_set:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('name', p_name, 'kind', p_kind, 'provider', p_provider,
            'risk', p_risk, 'reason', p_reason, 'ttl_secs', p_ttl_secs, 'scope', p_scope,
            'previous_risk', v_old.risk, 'by', p_by, 'revoked', v_revoked),
        'internal:credential_catalog/' || p_name);
    RETURN true;
END
$$;

-- Baja: revoca lo vigente con ese nombre y deja la cuenta en el evento.
CREATE OR REPLACE FUNCTION remove_credential_spec(p_name text, p_by text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid := gen_random_uuid();
    v_cred uuid;
    v_revoked integer := 0;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'remove_credential_spec exige quién la quita'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    DELETE FROM public.credential_catalog c WHERE c.name = p_name;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    FOR v_cred IN
        SELECT c.id FROM public.credentials_issued c
        WHERE c.name = p_name AND c.revoked_at IS NULL
        ORDER BY c.issued_at
    LOOP
        IF public.revoke_credential(v_cred, 'catalog_changed') THEN
            v_revoked := v_revoked + 1;
        END IF;
    END LOOP;
    PERFORM public.append_event_core(
        v_id, '00000000-0000-0000-0000-000000000001', 'internal', 'credential.catalog_removed',
        'credential.catalog_removed:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('name', p_name, 'by', p_by, 'revoked', v_revoked),
        'internal:credential_catalog/' || p_name);
    RETURN true;
END
$$;

-- Emisión con tope por corrida: la fila de la corrida se bloquea primero (orden de locks:
-- run → `event_seq`, ADR-0014) para que dos emisiones simultáneas no pasen las dos el conteo.
CREATE OR REPLACE FUNCTION issue_credential(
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
    v_issued bigint;
    -- Tope de emisiones por corrida (ak_broker::MAX_ISSUES_PER_RUN).
    c_max_issues CONSTANT bigint := 16;
BEGIN
    IF p_run_max_secs IS NULL OR p_run_max_secs <= 0 THEN
        RAISE EXCEPTION 'issue_credential: la vida máxima de la corrida es obligatoria'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_credential: corrida % inexistente', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT count(*) INTO v_issued FROM public.credentials_issued c WHERE c.run_id = p_run_id;
    IF v_issued >= c_max_issues THEN
        RAISE EXCEPTION 'issue_credential: la corrida % ya emitió % credenciales (tope %)',
            p_run_id, v_issued, c_max_issues
            USING ERRCODE = 'program_limit_exceeded';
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
