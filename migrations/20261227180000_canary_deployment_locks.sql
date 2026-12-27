-- RH-26 (H24): candado por deployment para verificadores canary y recuperación tras muerte del
-- worker durante la ventana.
--
-- 1. `canary_deployments` registra cada ventana canary activa (o pendiente de rollback) con la
--    revisión y el `pod-template-hash` fijados antes de la corrida.
-- 2. El índice único parcial `canary_deployments_active_lock` impide que dos canarios del mismo
--    `(tenant_id, platform, server, namespace, deployment)` corran en paralelo entre workers,
--    mientras deployments distintos corren en paralelo sin contención. `server` se canoniza
--    (esquema/host en minúsculas, sin `:443` por defecto ni `/` final) para cerrar evasiones.
-- 3. Si el worker muere en medio de la ventana (su `verification_leases` vence), la fila queda
--    abierta (`active` → `rollback_pending`), el candado permanece tomado y otro worker la
--    reclama para ejecutar el rollback idempotente al `pod-template-hash` fijado antes de cerrar
--    la verificación y liberar el candado.
-- 4. Guardas de las dos caras (L-067): la tabla es append-only en filas (no DELETE/TRUNCATE),
--    nace solo en `active` para una corrida terminada con lease de verificación e issue en
--    `verifying` (bloqueados `FOR UPDATE` contra write-skew MVCC), rechaza abrir otro canary con
--    una base distinta tras `rollback_failed`, e impide que `issues` salga de `verifying` con un
--    canary abierto en `active`/`rollback_pending`.

CREATE FUNCTION canonicalize_canary_server(p_server text) RETURNS text
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_trimmed text;
    v_rest text;
    v_slash integer;
    v_authority text;
    v_path text;
BEGIN
    v_trimmed := regexp_replace(p_server, '/+$', '');
    IF lower(left(v_trimmed, 8)) <> 'https://' THEN
        RETURN v_trimmed;
    END IF;
    v_rest := substr(v_trimmed, 9);
    v_slash := strpos(v_rest, '/');
    IF v_slash > 0 THEN
        v_authority := lower(substr(v_rest, 1, v_slash - 1));
        v_path := substr(v_rest, v_slash);
    ELSE
        v_authority := lower(v_rest);
        v_path := '';
    END IF;
    IF right(v_authority, 4) = ':443' THEN
        v_authority := left(v_authority, length(v_authority) - 4);
    END IF;
    RETURN 'https://' || v_authority || v_path;
END
$$;

REVOKE ALL ON FUNCTION canonicalize_canary_server(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION canonicalize_canary_server(text) TO agentkernel_app;

CREATE TABLE canary_deployments (
    id                       uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                uuid        NOT NULL,
    run_id                   uuid        NOT NULL REFERENCES runs (id),
    issue_id                 uuid        NOT NULL REFERENCES issues (id),
    verifier_name            text        NOT NULL CHECK (verifier_name <> '' AND length(verifier_name) <= 128),
    platform                 text        NOT NULL DEFAULT 'kubernetes' CHECK (platform IN ('kubernetes')),
    server                   text        NOT NULL CHECK (
                                             server <> ''
                                             AND length(server) <= 512
                                             AND left(server, 8) = 'https://'
                                             AND length(server) > 8
                                             AND strpos(server, '?') = 0
                                             AND strpos(server, '#') = 0
                                             AND server = public.canonicalize_canary_server(server)
                                         ),
    namespace                text        NOT NULL CHECK (namespace <> '' AND length(namespace) <= 253),
    deployment               text        NOT NULL CHECK (deployment <> '' AND length(deployment) <= 253),
    credential               text        NOT NULL CHECK (credential <> '' AND length(credential) <= 128),
    ca_data                  text,
    pinned_revision          bigint      NOT NULL CHECK (pinned_revision >= 1),
    pinned_hash              text        NOT NULL CHECK (pinned_hash <> '' AND length(pinned_hash) <= 63),
    rollout_timeout_secs     bigint      NOT NULL DEFAULT 300 CHECK (rollout_timeout_secs > 0 AND rollout_timeout_secs <= 3600),
    timeout_secs             bigint      NOT NULL DEFAULT 60 CHECK (timeout_secs > 0 AND timeout_secs <= 3600),
    state                    text        NOT NULL CHECK (state IN (
                                             'active',
                                             'rollback_pending',
                                             'healthy',
                                             'rolled_back',
                                             'rollback_failed',
                                             'released'
                                         )),
    recovery_worker_id       text        CHECK (recovery_worker_id IS NULL OR (recovery_worker_id <> '' AND length(recovery_worker_id) <= 200)),
    recovery_lease_until     timestamptz,
    recovery_attempts        integer     NOT NULL DEFAULT 0 CHECK (recovery_attempts >= 0),
    recovery_next_attempt_at timestamptz,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    closed_at                timestamptz,
    UNIQUE (run_id, verifier_name)
);

CREATE UNIQUE INDEX canary_deployments_active_lock
    ON canary_deployments (tenant_id, platform, server, namespace, deployment)
    WHERE state IN ('active', 'rollback_pending');

CREATE INDEX canary_deployments_open_idx
    ON canary_deployments (state, updated_at)
    WHERE state IN ('active', 'rollback_pending');

CREATE INDEX canary_deployments_latest_idx
    ON canary_deployments (tenant_id, platform, server, namespace, deployment, created_at DESC, id DESC)
    WHERE state <> 'released';

CREATE FUNCTION canary_deployments_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run_issue uuid;
    v_run_tenant uuid;
    v_run_started timestamptz;
    v_run_ended timestamptz;
    v_issue_state public.issue_state;
    v_last_state text;
    v_last_pinned_hash text;
    v_last_closed_at timestamptz;
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.server := public.canonicalize_canary_server(NEW.server);
        IF NEW.state <> 'active'
            OR NEW.closed_at IS NOT NULL
            OR NEW.recovery_worker_id IS NOT NULL
            OR NEW.recovery_lease_until IS NOT NULL
            OR NEW.recovery_attempts <> 0
            OR NEW.recovery_next_attempt_at IS NOT NULL THEN
            RAISE EXCEPTION 'canary_deployments: nace solo en estado active y sin cierre'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT r.issue_id, r.tenant_id, r.started_at, r.ended_at
        INTO v_run_issue, v_run_tenant, v_run_started, v_run_ended
        FROM public.runs r WHERE r.id = NEW.run_id;
        IF NOT FOUND OR v_run_issue <> NEW.issue_id OR v_run_ended IS NULL THEN
            RAISE EXCEPTION 'canary_deployments: la corrida % no es una corrida terminada del issue %',
                NEW.run_id, NEW.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        -- Orden global ADR-0014: `issues` (FOR UPDATE) → `canary_deployments` → `verification_leases`.
        SELECT i.state INTO v_issue_state
        FROM public.issues i
        WHERE i.id = NEW.issue_id
        FOR UPDATE;
        IF v_issue_state IS DISTINCT FROM 'verifying' THEN
            RAISE EXCEPTION 'canary_deployments: el issue % no está en verifying (%)',
                NEW.issue_id, v_issue_state
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT c.state, c.pinned_hash, c.closed_at
        INTO v_last_state, v_last_pinned_hash, v_last_closed_at
        FROM public.canary_deployments c
        WHERE c.tenant_id = v_run_tenant
          AND c.platform = NEW.platform
          AND c.server = NEW.server
          AND c.namespace = NEW.namespace
          AND c.deployment = NEW.deployment
          AND c.state <> 'released'
        ORDER BY c.created_at DESC, c.id DESC
        LIMIT 1;
        IF v_last_state = 'rollback_failed'
            AND (
                NEW.pinned_hash <> v_last_pinned_hash
                OR v_last_closed_at IS NULL
                OR v_run_started < v_last_closed_at
            ) THEN
            RAISE EXCEPTION 'canary_deployments: el deployment %/% quedó en rollback_failed (pinned_hash %); solo una corrida posterior al cierre con esa base puede abrir otro canary',
                NEW.namespace, NEW.deployment, v_last_pinned_hash
                USING ERRCODE = 'check_violation';
        END IF;
        PERFORM 1 FROM public.verification_leases l WHERE l.run_id = NEW.run_id FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'canary_deployments: la corrida % no tiene lease de verificación', NEW.run_id
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.tenant_id := v_run_tenant;
        NEW.created_at := now();
        NEW.updated_at := now();
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.id <> OLD.id
            OR NEW.tenant_id <> OLD.tenant_id
            OR NEW.run_id <> OLD.run_id
            OR NEW.issue_id <> OLD.issue_id
            OR NEW.verifier_name <> OLD.verifier_name
            OR NEW.platform <> OLD.platform
            OR NEW.server <> OLD.server
            OR NEW.namespace <> OLD.namespace
            OR NEW.deployment <> OLD.deployment
            OR NEW.credential <> OLD.credential
            OR NEW.ca_data IS DISTINCT FROM OLD.ca_data
            OR NEW.pinned_revision <> OLD.pinned_revision
            OR NEW.pinned_hash <> OLD.pinned_hash
            OR NEW.rollout_timeout_secs <> OLD.rollout_timeout_secs
            OR NEW.timeout_secs <> OLD.timeout_secs
            OR NEW.created_at <> OLD.created_at THEN
            RAISE EXCEPTION 'canary_deployments: columnas inmutables no pueden cambiar'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.state NOT IN ('active', 'rollback_pending') THEN
            RAISE EXCEPTION 'canary_deployments: estado terminal (%) no puede cambiar', OLD.state
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.state = 'rollback_pending' AND NEW.state NOT IN ('rollback_pending', 'rolled_back', 'rollback_failed') THEN
            RAISE EXCEPTION 'canary_deployments: transición inválida % → %', OLD.state, NEW.state
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.state = 'active' AND (
            NEW.recovery_worker_id IS NOT NULL
            OR NEW.recovery_lease_until IS NOT NULL
            OR NEW.recovery_attempts <> 0
            OR NEW.recovery_next_attempt_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'canary_deployments: active no admite campos de recuperación'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.recovery_attempts < OLD.recovery_attempts THEN
            RAISE EXCEPTION 'canary_deployments: recovery_attempts no puede decrecer'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.state = 'rollback_pending' AND (NEW.recovery_worker_id IS NULL OR NEW.recovery_lease_until IS NULL) THEN
            RAISE EXCEPTION 'canary_deployments: rollback_pending exige recovery_worker_id y recovery_lease_until'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.updated_at := now();
        IF NEW.state IN ('healthy', 'rolled_back', 'rollback_failed', 'released') THEN
            NEW.closed_at := now();
        ELSE
            NEW.closed_at := NULL;
        END IF;
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'canary_deployments no admite %', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER canary_deployments_guard
    BEFORE INSERT OR UPDATE OR DELETE ON canary_deployments
    FOR EACH ROW EXECUTE FUNCTION canary_deployments_guard();

CREATE TRIGGER canary_deployments_no_truncate
    BEFORE TRUNCATE ON canary_deployments
    FOR EACH STATEMENT EXECUTE FUNCTION canary_deployments_guard();

-- Impide salir de `verifying` (por reaper, veredicto tardío, halt o bloqueo) dejando un canary
-- abierto en `active` o `rollback_pending` (RH-26 B2).
CREATE FUNCTION issues_open_canary_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF OLD.state = 'verifying' AND NEW.state <> 'verifying' THEN
        IF EXISTS (
            SELECT 1 FROM public.canary_deployments c
            WHERE c.issue_id = NEW.id
              AND c.state IN ('active', 'rollback_pending')
        ) THEN
            RAISE EXCEPTION 'issues: el issue % no puede salir de verifying (%) con un canary abierto',
                NEW.id, NEW.state
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_open_canary_guard
    BEFORE UPDATE OF state ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_open_canary_guard();

REVOKE ALL ON canary_deployments FROM PUBLIC;
GRANT SELECT, INSERT ON canary_deployments TO agentkernel_app;
GRANT UPDATE (
    state,
    recovery_worker_id,
    recovery_lease_until,
    recovery_attempts,
    recovery_next_attempt_at,
    updated_at,
    closed_at
) ON canary_deployments TO agentkernel_app;

-- Orden global ADR-0014 (RH-26 B5): pre-bloquea `credentials_issued` vigentes de verificación/
-- publicación de `p_run_id` en orden `(issued_at, id)` antes de emitir eventos (`event_seq`),
-- evitando deadlocks `40P01` cuando `DELETE FROM verification_leases` corre al final de la
-- transacción tras `issues`/`jobs`/`runs`.
CREATE FUNCTION lock_run_verification_credentials(p_run_id uuid) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    PERFORM 1
    FROM public.credentials_issued c
    WHERE c.run_id = p_run_id
      AND (c.verification OR c.publish)
      AND c.revoked_at IS NULL
    ORDER BY c.issued_at, c.id
    FOR UPDATE;
END
$$;

REVOKE ALL ON FUNCTION lock_run_verification_credentials(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lock_run_verification_credentials(uuid) TO agentkernel_app;

-- Endurece `verification_leases_revoke_credentials` (definida en `20261222120000`) para
-- pre-bloquear todas las credenciales vigentes antes de emitir el primer `credential.revoked`
-- (ADR-0014: `credentials_issued` → `event_seq`).
CREATE OR REPLACE FUNCTION verification_leases_revoke_credentials() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ids uuid[];
    v_id uuid;
BEGIN
    SELECT array_agg(c.id ORDER BY c.issued_at, c.id) INTO v_ids
    FROM (
        SELECT c.id, c.issued_at
        FROM public.credentials_issued c
        WHERE c.run_id = OLD.run_id
          AND (c.verification OR c.publish)
          AND c.revoked_at IS NULL
        ORDER BY c.issued_at, c.id
        FOR UPDATE
    ) c;
    IF v_ids IS NOT NULL THEN
        FOREACH v_id IN ARRAY v_ids LOOP
            PERFORM public.revoke_credential(v_id, 'verification_done');
        END LOOP;
    END IF;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION verification_leases_revoke_credentials() FROM PUBLIC;
