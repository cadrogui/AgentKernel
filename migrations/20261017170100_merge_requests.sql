-- E8-S5 (ADR-0052): cierre autónomo y merge.
--
-- Un issue de un rol que mergea solo pasa de `verifying` a `merging` (no a `done`) cuando sus
-- verificadores están en verde. El merge lo decide código (PDP, `policies/merge.cedar`) y lo
-- hace el worker en la forja con una credencial del broker; el issue pasa a `done` solo cuando
-- llega el webhook firmado de la forja (`pr.closed` con `merged = true`) del mismo PR y commit.
--
-- 1. Aristas del estado nuevo (redefine 20261006220000, única definición).
-- 2. `issues_guard` (parte de 20261007130000, la última): `merging → done` exige el merge
--    confirmado, `verifying → merging` un veredicto en verde, y `merging → done` reinicia
--    `pending_reentries` como `verifying → done`.
-- 3. `agent_visible_state` (parte de 20261015150100): `merging` es `waiting/merge`.
-- 4. `merge_requests`: una fila por intento de merge de un issue, con guardas de las dos caras
--    (L-067).
-- 5. Credenciales de merge: `credentials_issued.merge_request_id` y `issue_merge_credential`
--    (la corrida ya terminó cuando se mergea; ADR-0043 exigía corrida activa). La guarda parte
--    de 20261016110000 (única definición).

-- 1 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issue_state_edge_allowed(p_from issue_state, p_to issue_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'open>queued',
        'queued>leased', 'queued>paused',
        'leased>verifying', 'leased>queued', 'leased>waiting_approval', 'leased>blocked',
        'leased>paused',
        'waiting_approval>queued', 'waiting_approval>blocked',
        'verifying>done', 'verifying>queued', 'verifying>failed', 'verifying>blocked',
        'verifying>merging',
        'merging>done', 'merging>blocked', 'merging>queued',
        'paused>queued',
        'blocked>queued'
    ])
$$;

-- 4 (antes que las guardas que la leen) ---------------------------------------------------
CREATE TYPE merge_request_state AS ENUM (
    -- Falta decidir (PDP + forja) o reintentar tras una falla de la forja.
    'pending',
    -- El PDP pidió revisión humana (rutas `human_review`); se reevalúa con eventos nuevos del PR.
    'awaiting_review',
    -- La forja aceptó el merge; falta su webhook firmado.
    'requested',
    -- Terminales.
    'merged', 'blocked', 'superseded'
);

CREATE TABLE merge_requests (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid        NOT NULL,
    issue_id         uuid        NOT NULL REFERENCES issues (id),
    -- Corrida cuyo veredicto en verde habilitó el merge.
    run_id           uuid        NOT NULL REFERENCES runs (id),
    -- Repo y commit que verificó `github_checks` (evidencia del veredicto, nunca del agente).
    repo             text        NOT NULL CHECK (repo ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
    head_sha         text        NOT NULL CHECK (head_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    -- PR abierto con ese commit como cabeza, según la forja.
    pr_number        bigint      CHECK (pr_number > 0),
    state            merge_request_state NOT NULL DEFAULT 'pending',
    reason           text        CHECK (reason ~ '^[a-z0-9_]{1,64}$'),
    attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 20),
    next_attempt_at  timestamptz NOT NULL DEFAULT now(),
    -- `seq` del último evento que se tuvo en cuenta para reevaluar una espera de revisión.
    event_cursor     bigint      NOT NULL DEFAULT 0 CHECK (event_cursor >= 0),
    decision         jsonb       CHECK (decision IS NULL OR COALESCE(
        jsonb_typeof(decision) = 'object' AND octet_length(decision::text) <= 16384, false)),
    requested_at     timestamptz,
    confirm_event_id uuid        REFERENCES events (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT merge_requests_blocked_has_reason CHECK (state <> 'blocked' OR reason IS NOT NULL),
    CONSTRAINT merge_requests_merged_iff_confirmed CHECK (
        (state = 'merged') = (confirm_event_id IS NOT NULL)),
    CONSTRAINT merge_requests_requested_has_time CHECK (
        state NOT IN ('requested', 'merged') OR requested_at IS NOT NULL OR confirm_event_id IS NOT NULL)
);

CREATE UNIQUE INDEX merge_requests_one_active_per_issue ON merge_requests (issue_id)
    WHERE state IN ('pending', 'awaiting_review', 'requested');
CREATE INDEX merge_requests_due ON merge_requests (next_attempt_at)
    WHERE state IN ('pending', 'awaiting_review', 'requested');
-- La confirmación y la reevaluación buscan eventos de GitHub de un PR.
CREATE INDEX events_github_pr ON events (tenant_id, (subject ->> 'repo'), (subject -> 'pr'))
    WHERE source = 'github';

-- Evento de la forja que confirma el merge de `p_mr`: webhook de GitHub (firmado en ingress)
-- `pr.closed` con `merged = true` del mismo tenant, repo, PR y commit cabeza.
CREATE FUNCTION merge_confirmation_matches(p_event_id uuid, p_mr merge_requests)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.events e
        WHERE e.id = p_event_id
          AND e.tenant_id = p_mr.tenant_id
          AND e.source = 'github'
          AND e.kind = 'pr.closed'
          AND e.payload -> 'merged' = 'true'::jsonb
          AND e.subject ->> 'repo' = p_mr.repo
          AND p_mr.pr_number IS NOT NULL
          AND e.subject -> 'pr' = to_jsonb(p_mr.pr_number)
          AND e.payload ->> 'head_sha' = p_mr.head_sha
    )
$$;

CREATE FUNCTION merge_requests_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
    v_run_issue uuid;
    v_run_ended timestamptz;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NEW.pr_number IS NOT NULL OR NEW.reason IS NOT NULL
            OR NEW.attempts <> 0 OR NEW.requested_at IS NOT NULL
            OR NEW.confirm_event_id IS NOT NULL OR NEW.decision IS NOT NULL THEN
            RAISE EXCEPTION 'merge_requests: un pedido de merge nace pendiente y vacío'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_issue FROM public.issues i WHERE i.id = NEW.issue_id;
        IF NOT FOUND OR v_issue.state <> 'merging' THEN
            RAISE EXCEPTION 'merge_requests: el issue % no está en merging', NEW.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT r.issue_id, r.ended_at INTO v_run_issue, v_run_ended
        FROM public.runs r WHERE r.id = NEW.run_id;
        IF NOT FOUND OR v_run_issue <> NEW.issue_id OR v_run_ended IS NULL
            OR NOT EXISTS (SELECT 1 FROM public.verifications v
                           WHERE v.run_id = NEW.run_id AND v.passed) THEN
            RAISE EXCEPTION 'merge_requests: la corrida % no es una corrida verificada en verde del issue',
                NEW.run_id
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.tenant_id := v_issue.tenant_id;
        NEW.created_at := now();
        NEW.updated_at := NEW.created_at;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.state IN ('merged', 'blocked', 'superseded') THEN
            RAISE EXCEPTION 'merge_requests: un pedido terminado (%) no cambia', OLD.state
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.issue_id <> OLD.issue_id
            OR NEW.run_id <> OLD.run_id OR NEW.repo <> OLD.repo
            OR NEW.head_sha <> OLD.head_sha OR NEW.created_at <> OLD.created_at THEN
            RAISE EXCEPTION 'merge_requests: el pedido (issue, corrida, repo, commit) no cambia'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.pr_number IS NOT NULL AND NEW.pr_number IS DISTINCT FROM OLD.pr_number THEN
            RAISE EXCEPTION 'merge_requests: el PR se fija una vez'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF (OLD.state::text || '>' || NEW.state::text) <> ALL (ARRAY[
            'pending>pending', 'pending>awaiting_review', 'pending>requested', 'pending>merged',
            'pending>blocked', 'pending>superseded',
            'awaiting_review>awaiting_review', 'awaiting_review>pending',
            'awaiting_review>requested', 'awaiting_review>merged', 'awaiting_review>blocked',
            'awaiting_review>superseded',
            'requested>requested', 'requested>merged', 'requested>blocked'
        ]) THEN
            RAISE EXCEPTION 'merge_requests: transición % -> % inválida', OLD.state, NEW.state
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.attempts NOT IN (OLD.attempts, OLD.attempts + 1)
            OR NEW.event_cursor < OLD.event_cursor THEN
            RAISE EXCEPTION 'merge_requests: los intentos suben de a uno y el cursor no retrocede'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.state = 'requested' AND OLD.state <> 'requested' THEN
            NEW.requested_at := now();
        ELSIF NEW.requested_at IS DISTINCT FROM OLD.requested_at THEN
            RAISE EXCEPTION 'merge_requests: requested_at lo fija la base al pedir el merge'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.state = 'merged' THEN
            IF NOT public.merge_confirmation_matches(NEW.confirm_event_id, NEW) THEN
                RAISE EXCEPTION 'merge_requests: el merge se confirma solo con el webhook de la forja (pr.closed merged del mismo PR y commit)'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        ELSIF NEW.confirm_event_id IS NOT NULL THEN
            RAISE EXCEPTION 'merge_requests: confirm_event_id solo con state = merged'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.updated_at := now();
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'merge_requests es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER merge_requests_guard
    BEFORE INSERT OR UPDATE OR DELETE ON merge_requests
    FOR EACH ROW EXECUTE FUNCTION merge_requests_guard();
CREATE TRIGGER merge_requests_no_truncate
    BEFORE TRUNCATE ON merge_requests
    FOR EACH STATEMENT EXECUTE FUNCTION merge_requests_guard();

REVOKE ALL ON merge_requests FROM PUBLIC;
GRANT SELECT, INSERT ON merge_requests TO agentkernel_app;
GRANT UPDATE (pr_number, state, reason, attempts, next_attempt_at, event_cursor, decision,
              requested_at, confirm_event_id, updated_at)
    ON merge_requests TO agentkernel_app;

-- 2 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issues_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
    v_reset boolean;
BEGIN
    -- Dueño de la tabla (migraciones, funciones SECURITY DEFINER) frente a la aplicación.
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NEW.state <> OLD.state AND NOT issue_state_edge_allowed(OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'issues: transición % -> % inválida', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'blocked' AND NEW.state = 'queued' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: reabrir un issue bloqueado es una acción humana (reopen_issue)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'paused' AND NEW.state = 'queued' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: salir de paused es del presupuesto o de un humano (resume_budget_paused_issue, reset_issue_breaker)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- E8-S5: a `merging` solo con el último veredicto del issue en verde, y de ahí a `done`
    -- solo con el merge confirmado por la forja (vale también para el dueño).
    IF OLD.state = 'verifying' AND NEW.state = 'merging' AND NOT COALESCE((
        SELECT v.passed FROM public.verifications v WHERE v.issue_id = NEW.id
        ORDER BY v.created_at DESC, v.id DESC LIMIT 1), false) THEN
        RAISE EXCEPTION 'issues: a merging solo con la verificación en verde'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'merging' AND NEW.state = 'done' AND NOT EXISTS (
        SELECT 1 FROM public.merge_requests mr
        WHERE mr.issue_id = NEW.id AND mr.state = 'merged') THEN
        RAISE EXCEPTION 'issues: merging -> done exige el merge confirmado por la forja'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'paused' AND NEW.state = 'paused'
        AND NEW.pause_reason IS DISTINCT FROM OLD.pause_reason THEN
        RAISE EXCEPTION 'issues: el motivo de una pausa no cambia mientras dura'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.breaker_reset_at IS DISTINCT FROM OLD.breaker_reset_at AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: breaker_reset_at solo lo fija reset_issue_breaker'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.attempts < OLD.attempts
        OR NEW.handled_seq < OLD.handled_seq
        OR NEW.last_event_seq < OLD.last_event_seq THEN
        RAISE EXCEPTION 'issues: attempts, handled_seq y last_event_seq solo suben'
            USING ERRCODE = 'check_violation';
    END IF;
    v_reset := (OLD.state IN ('verifying', 'merging') AND NEW.state = 'done')
        OR (OLD.state = 'blocked' AND NEW.state = 'queued');
    IF NEW.pending_reentries < OLD.pending_reentries AND NOT v_reset THEN
        RAISE EXCEPTION 'issues: pending_reentries solo se reinicia al cerrar o al reabrir'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- 3 -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent_visible_state(
    p_state issue_state,
    p_pause issue_pause_reason,
    OUT agent_state text,
    OUT agent_reason text
)
LANGUAGE sql IMMUTABLE AS $$
    SELECT
        CASE p_state
            WHEN 'open' THEN NULL
            WHEN 'queued' THEN 'queued'
            WHEN 'leased' THEN 'working'
            WHEN 'verifying' THEN 'working'
            WHEN 'waiting_approval' THEN 'waiting'
            WHEN 'blocked' THEN 'waiting'
            WHEN 'paused' THEN 'waiting'
            WHEN 'merging' THEN 'waiting'
            WHEN 'done' THEN 'done'
            WHEN 'failed' THEN 'failed'
        END,
        CASE p_state
            WHEN 'waiting_approval' THEN 'approval'
            WHEN 'blocked' THEN 'human'
            WHEN 'paused' THEN CASE WHEN p_pause = 'budget_hard' THEN 'budget' ELSE 'breaker' END
            WHEN 'merging' THEN 'merge'
            ELSE NULL
        END
$$;

-- 5 -------------------------------------------------------------------------------------
ALTER TABLE credentials_issued ADD COLUMN merge_request_id uuid REFERENCES merge_requests (id);
CREATE INDEX credentials_issued_merge ON credentials_issued (merge_request_id)
    WHERE merge_request_id IS NOT NULL;
ALTER TABLE credentials_issued DROP CONSTRAINT credentials_issued_revoke_reason_check;
ALTER TABLE credentials_issued ADD CONSTRAINT credentials_issued_revoke_reason_check CHECK (
    revoke_reason IN ('run_ended', 'provider_error', 'catalog_changed', 'manual', 'merge_done'));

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
        IF NEW.merge_request_id IS NULL THEN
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

-- Emisión de la credencial del merge (ak_broker::Broker::issue_for_merge). Recibe solo
-- identificadores (L-350): tipo, proveedor, scope, riesgo y TTL salen del catálogo. Tope de
-- emisiones por pedido (ak_broker::MAX_ISSUES_PER_MERGE), con el pedido bloqueado primero.
CREATE FUNCTION issue_merge_credential(
    p_merge_request_id uuid,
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
    v_mr public.merge_requests%ROWTYPE;
    v_spec public.credential_catalog%ROWTYPE;
    v_row public.credentials_issued%ROWTYPE;
    v_issued bigint;
    -- Tope de emisiones por pedido de merge (ak_broker::MAX_ISSUES_PER_MERGE).
    c_max_issues CONSTANT bigint := 6;
BEGIN
    SELECT * INTO v_mr FROM public.merge_requests m WHERE m.id = p_merge_request_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_merge_credential: pedido % inexistente', p_merge_request_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_mr.state NOT IN ('pending', 'awaiting_review') THEN
        RAISE EXCEPTION 'issue_merge_credential: el pedido % no está vivo (%)', p_merge_request_id, v_mr.state
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT count(*) INTO v_issued FROM public.credentials_issued c
    WHERE c.merge_request_id = p_merge_request_id;
    IF v_issued >= c_max_issues THEN
        RAISE EXCEPTION 'issue_merge_credential: el pedido % ya emitió % credenciales (tope %)',
            p_merge_request_id, v_issued, c_max_issues
            USING ERRCODE = 'program_limit_exceeded';
    END IF;
    SELECT * INTO v_spec FROM public.credential_catalog c WHERE c.name = p_name FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'issue_merge_credential: % no está en el catálogo', p_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.credentials_issued (
        tenant_id, run_id, approval_id, name, kind, provider, scope, risk, policy_digest,
        policies, expires_at, merge_request_id
    ) VALUES (
        v_mr.tenant_id, v_mr.run_id, NULL, v_spec.name, v_spec.kind, v_spec.provider,
        v_spec.scope, v_spec.risk, p_policy_digest, p_policies,
        least(now() + make_interval(secs => v_spec.ttl_secs), now() + interval '10 minutes'),
        p_merge_request_id
    ) RETURNING * INTO v_row;
    PERFORM public.broker_event(v_mr.run_id, 'credential.issued', jsonb_build_object(
        'credential_id', v_row.id, 'name', v_row.name, 'kind', v_row.kind,
        'provider', v_row.provider, 'scope', v_row.scope, 'risk', v_row.risk,
        'merge_request_id', p_merge_request_id, 'policies', to_jsonb(v_row.policies),
        'policy_digest', v_row.policy_digest, 'expires_at', v_row.expires_at));
    RETURN QUERY SELECT v_row.id, v_row.issued_at, v_row.expires_at, v_row.kind, v_row.provider,
        v_row.scope, v_row.risk, v_spec.env_var;
END
$$;
REVOKE ALL ON FUNCTION issue_merge_credential(uuid, text, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION issue_merge_credential(uuid, text, text, text[]) TO agentkernel_app;
