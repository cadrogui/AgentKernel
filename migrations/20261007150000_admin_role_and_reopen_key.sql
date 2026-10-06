-- QA de E9-S1 (ADR-0024, L-077).
--
-- 1. Rol administrativo `agentkernel_admin`: el único con EXECUTE sobre `create_api_key` y
--    `revoke_api_key`. Crear una key `approve` es otorgar poder humano; con esas funciones
--    concedidas a `agentkernel_app`, un agente comprometido podía fabricarse una key de cualquier
--    tenant y con cualquier owner. El rol es LOGIN propio (su contraseña la fija el
--    aprovisionamiento: en dev, `scripts/db-app-user.sh`) y no tiene ningún otro privilegio:
--    ni tablas ni otras funciones. `ak-server` y `ak-worker` nunca reciben su URL.
-- 2. `issue.reopened` registra además la key con la que se reabrió (`key_id` y `key_prefix`).
--    La función valida que la key exista, esté vigente, sea del tenant del issue, tenga
--    `operate` y que su dueño sea el humano declarado.

DO $$
BEGIN
    CREATE ROLE agentkernel_admin NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

GRANT USAGE ON SCHEMA public TO agentkernel_admin;

REVOKE EXECUTE ON FUNCTION create_api_key(uuid, text, text, text, text, text[])
    FROM agentkernel_app;
REVOKE EXECUTE ON FUNCTION revoke_api_key(text, text) FROM agentkernel_app;
GRANT EXECUTE ON FUNCTION create_api_key(uuid, text, text, text, text, text[])
    TO agentkernel_admin;
GRANT EXECUTE ON FUNCTION revoke_api_key(text, text) TO agentkernel_admin;

CREATE FUNCTION reopen_issue(p_issue_id uuid, p_human text, p_key_id uuid)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
    k public.api_keys%ROWTYPE;
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' THEN
        RAISE EXCEPTION 'reopen_issue exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF p_key_id IS NOT NULL THEN
        SELECT * INTO k FROM public.api_keys WHERE id = p_key_id;
        IF NOT FOUND OR k.revoked_at IS NOT NULL OR k.tenant_id <> v.tenant_id
            OR k.owner <> p_human OR NOT ('operate' = ANY (k.scopes)) THEN
            RAISE EXCEPTION 'reopen_issue: la key no autoriza a % a reabrir este issue', p_human
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    IF v.state <> 'blocked' THEN
        RAISE EXCEPTION 'solo se reabre un issue blocked (está %)', v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reopen', pending_reentries = 0,
        block_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;
    -- Contador del log al final (orden de locks, ADR-0014).
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.reopened',
        'issue.reopened:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'human', p_human,
            'block_reason', v.block_reason, 'key_id', p_key_id, 'key_prefix', k.prefix),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

-- La firma de dos argumentos se mantiene (reapertura sin key, p. ej. tests o canales futuros)
-- y delega en la de tres.
CREATE OR REPLACE FUNCTION reopen_issue(p_issue_id uuid, p_human text) RETURNS issue_state
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT public.reopen_issue(p_issue_id, p_human, NULL::uuid)
$$;

REVOKE ALL ON FUNCTION reopen_issue(uuid, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reopen_issue(uuid, text, uuid) TO agentkernel_app;
