-- E8-S2 (ADR-0058): credencial del canary, emitida por el broker para el verificador.
--
-- El canary corre con la corrida ya terminada (la verificación tiene su propio lease, E8-S7),
-- así que la credencial no se puede atar a una corrida activa (ADR-0043). Se ata a la
-- verificación en curso: lease vivo de esa corrida, issue en `verifying`, nunca R3, vida
-- <= 60 min y tope de emisiones por verificación. Al consumirse o borrarse el lease, la base
-- revoca lo que quede vigente (`verification_done`).
--
-- 1. `credentials_issued.verification` y el motivo `verification_done`.
-- 2. `credentials_issued_guard`, desde la última versión (20261017170100_merge_requests, L-340/L-390), con la
--    rama de verificación.
-- 3. `issue_verification_credential` (SECURITY DEFINER, solo identificadores, L-350).
-- 4. Trigger AFTER DELETE en `verification_leases` que revoca.

-- 1 -------------------------------------------------------------------------------------
ALTER TABLE credentials_issued ADD COLUMN verification boolean NOT NULL DEFAULT false;
CREATE INDEX credentials_issued_verification ON credentials_issued (run_id)
    WHERE verification;
ALTER TABLE credentials_issued DROP CONSTRAINT credentials_issued_revoke_reason_check;
ALTER TABLE credentials_issued ADD CONSTRAINT credentials_issued_revoke_reason_check CHECK (
    revoke_reason IN ('run_ended', 'provider_error', 'catalog_changed', 'manual', 'merge_done',
                      'verification_done'));
ALTER TABLE credentials_issued ADD CONSTRAINT credentials_issued_one_binding CHECK (
    NOT (verification AND merge_request_id IS NOT NULL));

-- 2 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION credentials_issued_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_mr public.merge_requests%ROWTYPE;
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.issued_at := now();
        IF NEW.revoked_at IS NOT NULL OR NEW.revoke_reason IS NOT NULL THEN
            RAISE EXCEPTION 'credentials_issued: una credencial nace vigente'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.run_id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'credentials_issued: la corrida % no existe', NEW.run_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.verification THEN
            -- E8-S2: credencial del canary. Solo con la verificación de esa corrida en curso
            -- (lease vivo, issue en `verifying`), nunca R3 y con vida acotada.
            IF v_run.ended_at IS NULL
                OR NOT EXISTS (SELECT 1 FROM public.verification_leases l
                               WHERE l.run_id = NEW.run_id AND l.lease_until > now())
                OR NOT EXISTS (SELECT 1 FROM public.issues i
                               WHERE i.id = v_run.issue_id AND i.state = 'verifying') THEN
                RAISE EXCEPTION 'credentials_issued: la verificación de la corrida % no está en curso', NEW.run_id
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.risk >= 3 THEN
                RAISE EXCEPTION 'credentials_issued: un verificador nunca recibe una credencial R3'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.expires_at > NEW.issued_at + interval '60 minutes' THEN
                RAISE EXCEPTION 'credentials_issued: la credencial de un verificador vive a lo sumo 60 minutos'
                    USING ERRCODE = 'check_violation';
            END IF;
        ELSIF NEW.merge_request_id IS NULL THEN
            IF v_run.ended_at IS NOT NULL THEN
                RAISE EXCEPTION 'credentials_issued: la corrida % no está activa', NEW.run_id
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        ELSE
            -- E8-S5: credencial del merge, después de la corrida. Solo para un pedido vivo de
            -- un issue en `merging`, de esa corrida, nunca R3 y con vida corta.
            SELECT * INTO v_mr FROM public.merge_requests m WHERE m.id = NEW.merge_request_id;
            IF NOT FOUND OR v_mr.state NOT IN ('pending', 'awaiting_review')
                OR v_mr.run_id <> NEW.run_id
                OR NOT EXISTS (SELECT 1 FROM public.issues i
                               WHERE i.id = v_mr.issue_id AND i.state = 'merging') THEN
                RAISE EXCEPTION 'credentials_issued: el pedido de merge % no está vivo', NEW.merge_request_id
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.risk >= 3 THEN
                RAISE EXCEPTION 'credentials_issued: un merge nunca recibe una credencial R3'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.expires_at > NEW.issued_at + interval '10 minutes' THEN
                RAISE EXCEPTION 'credentials_issued: la credencial de un merge vive a lo sumo 10 minutos'
                    USING ERRCODE = 'check_violation';
            END IF;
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

-- 3 -------------------------------------------------------------------------------------
-- Emisión de la credencial de un verificador (ak_broker::Broker::issue_for_verification).
-- Recibe solo identificadores (L-350): tipo, proveedor, scope, riesgo y TTL salen del
-- catálogo. Tope por verificación (ak_broker::MAX_ISSUES_PER_VERIFICATION), con el lease
-- bloqueado primero (orden: lease → `event_seq`).
CREATE FUNCTION issue_verification_credential(
    p_run_id uuid,
    p_name text,
    p_policy_digest text,
    p_policies text[]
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
    v_lease public.verification_leases%ROWTYPE;
    v_spec public.credential_catalog%ROWTYPE;
    v_row public.credentials_issued%ROWTYPE;
    v_issued bigint;
    -- Tope de emisiones por verificación (ak_broker::MAX_ISSUES_PER_VERIFICATION).
    c_max_issues CONSTANT bigint := 4;
BEGIN
    SELECT * INTO v_lease FROM public.verification_leases l WHERE l.run_id = p_run_id FOR UPDATE;
    IF NOT FOUND OR v_lease.lease_until <= now() THEN
        RAISE EXCEPTION 'issue_verification_credential: la verificación de % no está en curso', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT count(*) INTO v_issued FROM public.credentials_issued c
    WHERE c.run_id = p_run_id AND c.verification;
    IF v_issued >= c_max_issues THEN
        RAISE EXCEPTION 'issue_verification_credential: la verificación de % ya emitió % credenciales (tope %)',
            p_run_id, v_issued, c_max_issues
            USING ERRCODE = 'program_limit_exceeded';
    END IF;
    SELECT * INTO v_spec FROM public.credential_catalog c WHERE c.name = p_name FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_verification_credential: % no está en el catálogo', p_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.credentials_issued (
        tenant_id, run_id, approval_id, name, kind, provider, scope, risk, policy_digest,
        policies, expires_at, verification
    ) VALUES (
        v_lease.tenant_id, p_run_id, NULL, v_spec.name, v_spec.kind, v_spec.provider,
        v_spec.scope, v_spec.risk, p_policy_digest, p_policies,
        least(now() + make_interval(secs => v_spec.ttl_secs), now() + interval '60 minutes'),
        true
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(p_run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'verification', true, 'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at, v_row.kind, v_row.provider,
        v_row.scope, v_row.risk, v_spec.env_var;
END
$$;
REVOKE ALL ON FUNCTION issue_verification_credential(uuid, text, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION issue_verification_credential(uuid, text, text, text[]) TO agentkernel_app;

-- 4 -------------------------------------------------------------------------------------
-- Al cerrarse la verificación (`record_verification` consume el lease; el reaper también),
-- las credenciales del verificador de esa corrida se revocan en la misma transacción.
CREATE FUNCTION verification_leases_revoke_credentials() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid;
BEGIN
    FOR v_id IN
        SELECT c.id FROM public.credentials_issued c
        WHERE c.run_id = OLD.run_id AND c.verification AND c.revoked_at IS NULL
        ORDER BY c.issued_at
    LOOP
        PERFORM public.revoke_credential(v_id, 'verification_done');
    END LOOP;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION verification_leases_revoke_credentials() FROM PUBLIC;

CREATE TRIGGER verification_leases_revoke_credentials
    AFTER DELETE ON verification_leases
    FOR EACH ROW EXECUTE FUNCTION verification_leases_revoke_credentials();
