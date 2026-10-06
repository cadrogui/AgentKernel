-- QA de E9-S2 (ADR-0024): la autoría de una reapertura era falsificable.
--
-- La aplicación tiene SELECT sobre `api_keys` (id, prefijo, owner y hasta el hash), así que
-- `reopen_issue(issue, 'ana', key_id_de_ana)` dejaba un evento idéntico al legítimo sin conocer
-- el secreto, y la firma de dos argumentos aceptaba cualquier humano.
--
-- Ahora la única reapertura que puede ejecutar la aplicación es `reopen_issue_with_key`, que
-- recibe el SECRETO de la key del request (no su hash: el hash la app lo puede leer) y lo
-- verifica dentro de la base contra `secret_sha256` con comparación de tiempo constante. El
-- humano registrado es el `owner` de la key, nunca un parámetro. La firma de dos argumentos
-- queda solo para el dueño (tests y operación manual); la de tres se borra.

DROP FUNCTION reopen_issue(uuid, text, uuid);
REVOKE EXECUTE ON FUNCTION reopen_issue(uuid, text) FROM agentkernel_app;

-- La de dos argumentos delegaba en la de tres (las funciones SQL no registran dependencias, así
-- que el DROP no lo impide): vuelve a tener su cuerpo propio.
CREATE OR REPLACE FUNCTION reopen_issue(p_issue_id uuid, p_human text) RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' THEN
        RAISE EXCEPTION 'reopen_issue exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'blocked' THEN
        RAISE EXCEPTION 'solo se reabre un issue blocked (está %)', v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reopen', pending_reentries = 0,
        block_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.reopened',
        'issue.reopened:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'human', p_human,
            'block_reason', v.block_reason),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

CREATE FUNCTION reopen_issue_with_key(p_issue_id uuid, p_prefix text, p_secret text)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
    k public.api_keys%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
BEGIN
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    -- Se calcula siempre (aunque no exista la key) para no distinguir casos por tiempo.
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL
        OR NOT ('operate' = ANY (k.scopes)) THEN
        RAISE EXCEPTION 'reopen_issue_with_key: la key no autoriza la reapertura'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND OR v.tenant_id <> k.tenant_id THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'blocked' THEN
        RAISE EXCEPTION 'solo se reabre un issue blocked (está %)', v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reopen', pending_reentries = 0,
        block_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;
    -- Contador del log al final (orden de locks, ADR-0014). Nunca el secreto ni el hash.
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.reopened',
        'issue.reopened:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'human', k.owner,
            'block_reason', v.block_reason, 'key_id', k.id, 'key_prefix', k.prefix),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

REVOKE ALL ON FUNCTION reopen_issue_with_key(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reopen_issue_with_key(uuid, text, text) TO agentkernel_app;
