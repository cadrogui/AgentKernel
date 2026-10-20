-- H21 (ADR-0062): endurecimiento de la aprobación R3 (invariante 6).
--
-- D2 · Una aprobación es de un solo uso. Usarla = entregarla a UNA corrida: el worker, al
--      empezar el wake, la reclama (`claim_approval_for_run`) antes de escribir `pep.json` y
--      de pedir credenciales. Pasa a `consumed` atada a esa corrida y ya no vale para otra: el
--      próximo intento con el mismo hash pide aprobación nueva. No se consume leyendo el log
--      del PEP: lo escribe el uid del agente (ADR-0045) y borrarlo evitaría el consumo.
-- D1 · La credencial R3 se ata a la aprobación consumida por SU corrida, al hash del artefacto
--      aprobado (`credentials_issued.approval_hash`, igual al de la aprobación) y al mismo motivo
--      R3 (el `reason` del catálogo = `risk_reason` de la aprobación). La base no puede probar
--      que la acción que usa la credencial sea la aprobada (la credencial se inyecta al lanzar,
--      la acción llega después): eso lo cierra el PEP, que solo deja pasar ese hash.
-- D3 · Ninguna credencial R3 sobrevive a `use_by` (expires_at <= use_by); el PEP revisa
--      `use_by` en cada llamada (pep.json lo lleva).
--
-- Funciones redefinidas desde su última versión (L-340/L-390):
--   approval_state_edge_allowed, approvals_guard, credential_approval_is_valid
--     (20261017100000_approvals_saga)
--   credentials_issued_guard (20261019130000_canary_credentials)
--   issue_credential (20261017110100_credentials_hardening; firma nueva con el hash)

-- 1 · approvals: columnas del consumo -----------------------------------------------------
ALTER TABLE approvals ADD COLUMN consumed_at timestamptz;
ALTER TABLE approvals ADD COLUMN consumed_run_id uuid REFERENCES runs (id);
CREATE UNIQUE INDEX approvals_consumed_run ON approvals (consumed_run_id)
    WHERE consumed_run_id IS NOT NULL;

ALTER TABLE approvals DROP CONSTRAINT approvals_decision_fields;
ALTER TABLE approvals ADD CONSTRAINT approvals_decision_fields CHECK (COALESCE(
    CASE state
        WHEN 'requested' THEN decided_at IS NULL AND decision IS NULL AND use_by IS NULL
        WHEN 'expired' THEN decided_at IS NULL AND decision IS NULL AND use_by IS NULL
        WHEN 'approved' THEN decided_at IS NOT NULL AND decision = 'approve'
            AND use_by IS NOT NULL
        WHEN 'consumed' THEN decided_at IS NOT NULL AND decision = 'approve'
            AND use_by IS NOT NULL
        WHEN 'rejected' THEN decided_at IS NOT NULL
            AND decision IN ('reject', 'changes_requested') AND use_by IS NULL
        WHEN 'superseded' THEN true
    END, false)
);
-- Sin NULL posible en el resultado (L-290): `IS NOT NULL` nunca da NULL.
ALTER TABLE approvals ADD CONSTRAINT approvals_consumed_fields CHECK (
    (state = 'consumed') = (consumed_at IS NOT NULL AND consumed_run_id IS NOT NULL)
    AND (consumed_at IS NULL) = (consumed_run_id IS NULL)
);

-- 2 · aristas --------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION approval_state_edge_allowed(p_from approval_state, p_to approval_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'requested>approved', 'requested>rejected', 'requested>expired', 'requested>superseded',
        'approved>superseded', 'approved>consumed'
    ])
$$;

-- 3 · guarda (desde 20261017100000, con el consumo) ------------------------------------------
CREATE OR REPLACE FUNCTION approvals_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'approvals: una aprobación no se borra'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        NEW.requested_at := now();
        IF NEW.state <> 'requested' OR NEW.decided_at IS NOT NULL OR NEW.decided_by IS NOT NULL
            OR NEW.decided_key_id IS NOT NULL OR NEW.decision IS NOT NULL
            OR NEW.use_by IS NOT NULL OR NEW.superseded_by IS NOT NULL OR NEW.comment IS NOT NULL
            OR NEW.consumed_at IS NOT NULL OR NEW.consumed_run_id IS NOT NULL THEN
            RAISE EXCEPTION 'approvals: una aprobación nace requested y sin decisión'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.expires_at <= now() OR NEW.expires_at > now() + interval '7 days' THEN
            RAISE EXCEPTION 'approvals: expires_at fuera de rango (1 s .. 7 días)'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.issue_id, NEW.run_id, NEW.role, NEW.env, NEW.tool, NEW.input,
        NEW.subject, NEW.risk_reason, NEW.artifact_hash, NEW.confirm_text, NEW.summary,
        NEW.requested_at, NEW.expires_at)
        IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.issue_id, OLD.run_id, OLD.role, OLD.env, OLD.tool, OLD.input,
        OLD.subject, OLD.risk_reason, OLD.artifact_hash, OLD.confirm_text, OLD.summary,
        OLD.requested_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'approvals: el pedido es inmutable'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state = OLD.state THEN
        RAISE EXCEPTION 'approvals: % ya está en %', OLD.id, OLD.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT public.approval_state_edge_allowed(OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'approvals: transición % -> % inválida', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'expired' AND now() < OLD.expires_at THEN
        RAISE EXCEPTION 'approvals: no vence antes de expires_at'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state IN ('approved', 'rejected') AND now() >= OLD.expires_at THEN
        RAISE EXCEPTION 'approvals: la solicitud venció; el timeout rechaza'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'approved' AND (NEW.decided_at, NEW.decided_by, NEW.decided_key_id,
            NEW.decision, NEW.comment, NEW.use_by)
        IS DISTINCT FROM (OLD.decided_at, OLD.decided_by, OLD.decided_key_id, OLD.decision,
            OLD.comment, OLD.use_by) THEN
        RAISE EXCEPTION 'approvals: la decisión no cambia'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state IN ('approved', 'rejected') AND (NEW.decided_by IS NULL
        OR NEW.decided_key_id IS NULL OR NEW.decision IS NULL) THEN
        RAISE EXCEPTION 'approvals: una decisión lleva humano, key y decisión'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'approved' AND (NEW.decision <> 'approve' OR NEW.use_by IS NULL) THEN
        RAISE EXCEPTION 'approvals: aprobar lleva decision approve y ventana de uso'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'rejected' AND NEW.decision = 'approve' THEN
        RAISE EXCEPTION 'approvals: un rechazo no lleva decision approve'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'expired' AND (NEW.decided_at IS NOT NULL OR NEW.decision IS NOT NULL) THEN
        RAISE EXCEPTION 'approvals: el vencimiento no es una decisión humana'
            USING ERRCODE = 'check_violation';
    END IF;
    -- D2: el consumo solo lo fija la arista approved -> consumed, una vez y para una corrida
    -- viva del mismo issue y tenant, arrancada después de la decisión y dentro de `use_by`.
    IF NEW.state = 'consumed' THEN
        IF now() >= OLD.use_by THEN
            RAISE EXCEPTION 'approvals: la ventana de uso venció; hace falta una aprobación nueva'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.consumed_run_id;
        IF NOT FOUND OR v_run.ended_at IS NOT NULL OR v_run.issue_id <> OLD.issue_id
            OR v_run.tenant_id <> OLD.tenant_id OR v_run.started_at < OLD.decided_at THEN
            RAISE EXCEPTION 'approvals: solo la consume una corrida viva del issue, posterior a la decisión'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        NEW.consumed_at := now();
    ELSIF (NEW.consumed_at, NEW.consumed_run_id) IS DISTINCT FROM
          (OLD.consumed_at, OLD.consumed_run_id) THEN
        RAISE EXCEPTION 'approvals: el consumo solo lo fija approved -> consumed'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

-- 4 · reclamo por la corrida -----------------------------------------------------------------
-- La aprobación concedida y vigente del issue de la corrida pasa a `consumed` atada a ella. La
-- llama el worker al empezar el wake (antes de `pep.json` y de las credenciales). Devuelve los
-- ids reclamados (0 o 1: hay una sola viva por issue). Concedida a la app: solo puede gastar
-- una aprobación en una corrida de su issue, nunca crearla ni alargarla.
-- Orden de locks: run -> approvals -> `event_seq`.
CREATE FUNCTION claim_approval_for_run(p_run_id uuid) RETURNS SETOF uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v public.approvals%ROWTYPE;
BEGIN
    SELECT * INTO v_run FROM public.runs r WHERE r.id = p_run_id FOR SHARE;
    IF NOT FOUND OR v_run.ended_at IS NOT NULL THEN
        RAISE EXCEPTION 'claim_approval_for_run: la corrida % no está activa', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    FOR v IN
        SELECT * FROM public.approvals a
        WHERE a.issue_id = v_run.issue_id AND a.tenant_id = v_run.tenant_id
          AND a.state = 'approved' AND now() < a.use_by AND a.decided_at <= v_run.started_at
        ORDER BY a.decided_at, a.id
        FOR UPDATE
    LOOP
        UPDATE public.approvals SET state = 'consumed', consumed_run_id = p_run_id
        WHERE id = v.id;
        PERFORM public.approval_event(v, 'approval.consumed', jsonb_build_object(
            'consumed_run_id', p_run_id, 'use_by', v.use_by, 'decision', 'consumed'));
        RETURN NEXT v.id;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION claim_approval_for_run(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_approval_for_run(uuid) TO agentkernel_app;

-- 5 · validez de la aprobación de una credencial R3 ------------------------------------------
-- Consumida por ESTA corrida (D2), mismo tenant e issue, corrida posterior a la decisión y
-- dentro de `use_by`. El hash y el motivo los compara la guarda de `credentials_issued`.
CREATE OR REPLACE FUNCTION credential_approval_is_valid(p_approval_id uuid, p_run_id uuid)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.approvals a
        JOIN public.runs r ON r.id = p_run_id
        WHERE a.id = p_approval_id
          AND a.state = 'consumed'
          AND a.consumed_run_id = p_run_id
          AND a.tenant_id = r.tenant_id
          AND a.issue_id = r.issue_id
          AND r.ended_at IS NULL
          AND r.started_at >= a.decided_at
          AND now() < a.use_by
    )
$$;
REVOKE ALL ON FUNCTION credential_approval_is_valid(uuid, uuid) FROM PUBLIC;

-- 6 · credentials_issued: hash del artefacto aprobado ----------------------------------------
ALTER TABLE credentials_issued ADD COLUMN approval_hash text
    CHECK (approval_hash IS NULL OR approval_hash ~ '^[0-9a-f]{64}$');

-- 7 · guarda de credentials_issued (desde 20261019130000, con D1 y D3) -----------------------
CREATE OR REPLACE FUNCTION credentials_issued_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_mr public.merge_requests%ROWTYPE;
    v_approval public.approvals%ROWTYPE;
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
        IF NEW.risk = 3 THEN
            IF NEW.approval_id IS NULL OR NEW.approval_hash IS NULL
                OR NOT public.credential_approval_is_valid(NEW.approval_id, NEW.run_id) THEN
                RAISE EXCEPTION 'credentials_issued: R3 exige una aprobación vigente'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            -- D1: el artefacto y el motivo R3 son los que aprobó el humano.
            SELECT * INTO v_approval FROM public.approvals a WHERE a.id = NEW.approval_id;
            IF v_approval.artifact_hash <> NEW.approval_hash THEN
                RAISE EXCEPTION 'credentials_issued: el hash no es el del artefacto aprobado'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM public.credential_catalog c
                           WHERE c.name = NEW.name AND c.reason = v_approval.risk_reason) THEN
                RAISE EXCEPTION 'credentials_issued: el motivo R3 de la credencial no es el aprobado (%)', v_approval.risk_reason
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            -- D3: la credencial no sobrevive a la ventana de uso de la aprobación.
            IF NEW.expires_at > v_approval.use_by THEN
                RAISE EXCEPTION 'credentials_issued: una credencial R3 vence a más tardar en use_by'
                    USING ERRCODE = 'check_violation';
            END IF;
        ELSIF NEW.approval_id IS NOT NULL OR NEW.approval_hash IS NOT NULL THEN
            RAISE EXCEPTION 'credentials_issued: solo una credencial R3 lleva aprobación'
                USING ERRCODE = 'check_violation';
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

-- 8 · emisión con el hash (desde 20261017110100) ---------------------------------------------
-- Firma nueva: la vieja se borra para que nadie emita una R3 sin hash. La aprobación y el hash
-- se guardan solo en una R3 (la guarda rechaza el par en otra clase); su vencimiento se acota
-- también a `use_by` (D3).
DROP FUNCTION issue_credential(uuid, text, text, text[], integer, uuid);
CREATE FUNCTION issue_credential(
    p_run_id uuid,
    p_name text,
    p_policy_digest text,
    p_policies text[],
    p_run_max_secs integer,
    p_approval_id uuid,
    p_approval_hash text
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
    v_approval_id uuid;
    v_approval_hash text;
    v_use_by timestamptz;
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
    IF v_spec.risk = 3 THEN
        v_approval_id := p_approval_id;
        v_approval_hash := p_approval_hash;
        SELECT a.use_by INTO v_use_by FROM public.approvals a WHERE a.id = p_approval_id;
    END IF;
    v_expires := least(
        now() + make_interval(secs => v_spec.ttl_secs),
        v_run.started_at + make_interval(secs => p_run_max_secs),
        now() + interval '60 minutes',
        v_use_by);
    IF v_expires <= now() THEN
        RAISE EXCEPTION 'issue_credential: la corrida % ya superó su vida máxima', p_run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.credentials_issued (
        tenant_id, run_id, approval_id, approval_hash, name, kind, provider, scope, risk,
        policy_digest, policies, expires_at
    ) VALUES (
        v_run.tenant_id, p_run_id, v_approval_id, v_approval_hash, v_spec.name, v_spec.kind,
        v_spec.provider, v_spec.scope, v_spec.risk, p_policy_digest, p_policies, v_expires
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(p_run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'approval_id', v_row.approval_id, 'approval_hash', v_row.approval_hash,
        'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at, v_row.kind, v_row.provider,
        v_row.scope, v_row.risk, v_spec.env_var;
END
$$;
REVOKE ALL ON FUNCTION issue_credential(uuid, text, text, text[], integer, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION issue_credential(uuid, text, text, text[], integer, uuid, text)
    TO agentkernel_app;
