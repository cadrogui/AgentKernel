-- T-11 (ADR-0075 §3 y §8): parada de emergencia de la plataforma por tenant.
--
-- 1. Tabla append-only `platform_halts` (inmutable también para el dueño) y función de lectura
--    `platform_is_halted(tenant_id)` (STABLE, accesible para la app y el operador).
-- 2. Funciones de escritura `halt_platform_with_key`, `resume_platform_with_key`,
--    `halt_platform` y `resume_platform` (SECURITY DEFINER, concedidas únicamente a
--    `agentkernel_operator`, nunca a `agentkernel_app`), serializadas por tenant con advisory
--    lock e idempotentes. Emiten `platform.halted` / `platform.resumed` por `append_event_core`
--    con `notify = "realtime"` (orden de locks: advisory lock → tabla → contador `event_seq`).
-- 3. Redefinición de `append_event` desde su última versión vigente
--    (`20261020200000_memory_entries.sql`) reservando `platform.*` (L-390).

DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;
GRANT USAGE ON SCHEMA public TO agentkernel_operator;

-- 1 ---------------------------------------------------------------------------------------
CREATE TABLE platform_halts (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    -- El esquema no tiene tabla `tenants` (igual que `role_holds`, `role_pauses` y `api_keys`).
    tenant_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('halt', 'resume')),
    reason text CHECK (reason IS NULL OR (length(btrim(reason)) >= 1 AND length(reason) <= 500)),
    human text NOT NULL CHECK (length(btrim(human)) BETWEEN 1 AND 200),
    key_id uuid REFERENCES api_keys(id),
    key_prefix text,
    via jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(via) = 'object' AND length(via::text) <= 1024),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (action <> 'halt' OR reason IS NOT NULL),
    CHECK ((key_id IS NULL) = (key_prefix IS NULL))
);

CREATE INDEX platform_halts_latest ON platform_halts (tenant_id, seq DESC);

CREATE FUNCTION platform_halts_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'platform_halts es append-only: no se permiten UPDATE ni DELETE'
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER platform_halts_no_mutate
    BEFORE UPDATE OR DELETE ON platform_halts
    FOR EACH ROW EXECUTE FUNCTION platform_halts_immutable();

REVOKE ALL ON TABLE platform_halts FROM PUBLIC;
GRANT SELECT ON TABLE platform_halts TO agentkernel_app, agentkernel_operator;

CREATE FUNCTION platform_is_halted(p_tenant_id uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        (SELECT action = 'halt'
         FROM public.platform_halts
         WHERE tenant_id = p_tenant_id
         ORDER BY seq DESC
         LIMIT 1),
        false
    )
$$;
REVOKE ALL ON FUNCTION platform_is_halted(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_is_halted(uuid) TO agentkernel_app, agentkernel_operator;

-- 2 ---------------------------------------------------------------------------------------
-- Validación estructural común (mismo criterio que `manual_pause_check_args` para `human` y `via`).
CREATE FUNCTION platform_halt_check_args(
    p_action text,
    p_human text,
    p_reason text,
    p_via jsonb
) RETURNS void
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' OR length(p_human) > 200 THEN
        RAISE EXCEPTION 'la parada de emergencia exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_action = 'halt' THEN
        IF p_reason IS NULL OR length(btrim(p_reason)) < 1 OR length(p_reason) > 500 THEN
            RAISE EXCEPTION 'halt_platform exige un motivo no vacío de hasta 500 caracteres'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    ELSE
        IF p_reason IS NOT NULL AND (length(btrim(p_reason)) < 1 OR length(p_reason) > 500) THEN
            RAISE EXCEPTION 'el motivo de reanudación debe tener entre 1 y 500 caracteres'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    END IF;
    IF p_via IS NOT NULL AND (jsonb_typeof(p_via) <> 'object' OR length(p_via::text) > 1024) THEN
        RAISE EXCEPTION 'via debe ser un objeto JSON de hasta 1 KiB'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION platform_halt_check_args(text, text, text, jsonb) FROM PUBLIC;

-- Lógica interna compartida para parar el tenant (con o sin key).
CREATE FUNCTION platform_halt_apply(
    p_tenant_id uuid,
    p_human text,
    p_reason text,
    p_via jsonb,
    p_key_id uuid,
    p_key_prefix text
) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, halted_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_last public.platform_halts%ROWTYPE;
    v_row public.platform_halts%ROWTYPE;
    v_via jsonb := COALESCE(p_via, '{}'::jsonb);
BEGIN
    PERFORM public.platform_halt_check_args('halt', p_human, p_reason, p_via);
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'halt_platform exige tenant_id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('platform_halt:' || p_tenant_id::text, 0));
    SELECT * INTO v_last
    FROM public.platform_halts
    WHERE tenant_id = p_tenant_id
    ORDER BY platform_halts.seq DESC
    LIMIT 1;
    IF FOUND AND v_last.action = 'halt' THEN
        RETURN QUERY SELECT false, v_last.id, v_last.seq, v_last.created_at;
        RETURN;
    END IF;
    INSERT INTO public.platform_halts (
        tenant_id, action, reason, human, key_id, key_prefix, via
    ) VALUES (
        p_tenant_id, 'halt', p_reason, p_human, p_key_id, p_key_prefix, v_via
    ) RETURNING * INTO v_row;
    PERFORM public.append_event_core(
        gen_random_uuid(),
        p_tenant_id,
        'internal',
        'platform.halted',
        'platform.halted:' || v_row.id,
        gen_random_uuid(),
        v_row.created_at,
        '{}'::jsonb,
        jsonb_build_object(
            'halt_id', v_row.id,
            'seq', v_row.seq,
            'human', v_row.human,
            'key_id', v_row.key_id,
            'key_prefix', v_row.key_prefix,
            'reason', v_row.reason,
            'via', v_row.via,
            'notify', 'realtime'
        ),
        'internal:platform/halt'
    );
    RETURN QUERY SELECT true, v_row.id, v_row.seq, v_row.created_at;
END
$$;
REVOKE ALL ON FUNCTION platform_halt_apply(uuid, text, text, jsonb, uuid, text) FROM PUBLIC;

-- Lógica interna compartida para reanudar el tenant (con o sin key).
CREATE FUNCTION platform_resume_apply(
    p_tenant_id uuid,
    p_human text,
    p_reason text,
    p_via jsonb,
    p_key_id uuid,
    p_key_prefix text
) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, resumed_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_last public.platform_halts%ROWTYPE;
    v_row public.platform_halts%ROWTYPE;
    v_via jsonb := COALESCE(p_via, '{}'::jsonb);
BEGIN
    PERFORM public.platform_halt_check_args('resume', p_human, p_reason, p_via);
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'resume_platform exige tenant_id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('platform_halt:' || p_tenant_id::text, 0));
    SELECT * INTO v_last
    FROM public.platform_halts
    WHERE tenant_id = p_tenant_id
    ORDER BY platform_halts.seq DESC
    LIMIT 1;
    IF NOT FOUND OR v_last.action = 'resume' THEN
        RETURN QUERY SELECT false, v_last.id, v_last.seq, v_last.created_at;
        RETURN;
    END IF;
    INSERT INTO public.platform_halts (
        tenant_id, action, reason, human, key_id, key_prefix, via
    ) VALUES (
        p_tenant_id, 'resume', p_reason, p_human, p_key_id, p_key_prefix, v_via
    ) RETURNING * INTO v_row;
    PERFORM public.append_event_core(
        gen_random_uuid(),
        p_tenant_id,
        'internal',
        'platform.resumed',
        'platform.resumed:' || v_row.id,
        gen_random_uuid(),
        v_row.created_at,
        '{}'::jsonb,
        jsonb_build_object(
            'halt_id', v_row.id,
            'seq', v_row.seq,
            'human', v_row.human,
            'key_id', v_row.key_id,
            'key_prefix', v_row.key_prefix,
            'reason', v_row.reason,
            'via', v_row.via,
            'notify', 'realtime'
        ),
        'internal:platform/resume'
    );
    RETURN QUERY SELECT true, v_row.id, v_row.seq, v_row.created_at;
END
$$;
REVOKE ALL ON FUNCTION platform_resume_apply(uuid, text, text, jsonb, uuid, text) FROM PUBLIC;

-- Camino principal por API: prueba el secreto de la key en tiempo constante (patrón de
-- `purge_memory_with_key`), exige scope `operate` y toma tenant y humano de la key.
CREATE FUNCTION halt_platform_with_key(
    p_prefix text,
    p_secret text,
    p_reason text,
    p_via jsonb
) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, halted_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    k public.api_keys%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
BEGIN
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'halt_platform_with_key: la key no prueba la identidad'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ('operate' = ANY (k.scopes)) THEN
        RAISE EXCEPTION 'halt_platform_with_key: la key no tiene el scope operate'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.platform_halt_apply(
        k.tenant_id, k.owner, p_reason, p_via, k.id, k.prefix);
END
$$;

CREATE FUNCTION resume_platform_with_key(
    p_prefix text,
    p_secret text,
    p_reason text,
    p_via jsonb
) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, resumed_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    k public.api_keys%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
BEGIN
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'resume_platform_with_key: la key no prueba la identidad'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ('operate' = ANY (k.scopes)) THEN
        RAISE EXCEPTION 'resume_platform_with_key: la key no tiene el scope operate'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.platform_resume_apply(
        k.tenant_id, k.owner, p_reason, p_via, k.id, k.prefix);
END
$$;

-- Camino de respaldo directo a la base (cuando `ak-server` está caído).
CREATE FUNCTION halt_platform(
    p_tenant_id uuid,
    p_human text,
    p_reason text,
    p_via jsonb
) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, halted_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY SELECT * FROM public.platform_halt_apply(
        p_tenant_id, p_human, p_reason, p_via, NULL, NULL);
END
$$;

CREATE FUNCTION resume_platform(
    p_tenant_id uuid,
    p_human text,
    p_reason text,
    p_via jsonb
) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, resumed_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY SELECT * FROM public.platform_resume_apply(
        p_tenant_id, p_human, p_reason, p_via, NULL, NULL);
END
$$;

REVOKE ALL ON FUNCTION halt_platform_with_key(text, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION resume_platform_with_key(text, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION halt_platform(uuid, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION resume_platform(uuid, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION halt_platform_with_key(text, text, text, jsonb) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION resume_platform_with_key(text, text, text, jsonb) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION halt_platform(uuid, text, text, jsonb) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION resume_platform(uuid, text, text, jsonb) TO agentkernel_operator;

-- 3 ---------------------------------------------------------------------------------------
-- Lista combinada de kinds reservados (L-390): la de `20261020200000_memory_entries.sql` más
-- `platform.*`.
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
    IF p_kind LIKE 'bus.%' OR p_kind LIKE 'router.%' OR p_kind LIKE 'agent.%'
        OR p_kind LIKE 'credential.%' OR p_kind LIKE 'broker.%' OR p_kind LIKE 'approval.%'
        OR p_kind LIKE 'tool.%' OR p_kind = 'memory.purged' OR p_kind LIKE 'platform.%'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%'
        OR p_dedupe_key LIKE 'approval.%' OR p_dedupe_key LIKE 'tool.%'
        OR p_dedupe_key LIKE 'memory.purged%' OR p_dedupe_key LIKE 'platform.%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;
