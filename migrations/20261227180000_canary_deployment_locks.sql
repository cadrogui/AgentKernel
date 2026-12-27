-- RH-26 (H24): candado por deployment para verificadores canary y recuperación tras muerte del
-- worker durante la ventana.
--
-- 1. `canary_deployments` registra cada ventana canary activa (o pendiente de rollback) con la
--    revisión y el `pod-template-hash` fijados antes de la corrida.
-- 2. El índice único parcial `canary_deployments_active_lock` impide que dos canarios del mismo
--    `(tenant_id, platform, server, namespace, deployment)` corran en paralelo entre workers,
--    mientras deployments distintos corren en paralelo sin contención.
-- 3. Si el worker muere en medio de la ventana (su `verification_leases` vence), la fila queda
--    abierta (`active` → `rollback_pending`), el candado permanece tomado y otro worker la
--    reclama para ejecutar el rollback idempotente al `pod-template-hash` fijado antes de cerrar
--    la verificación y liberar el candado.
-- 4. Guardas de las dos caras (L-067): la tabla es append-only en filas (no DELETE/TRUNCATE),
--    nace solo en `active` para una corrida terminada con lease de verificación e issue en
--    `verifying`, y solo transiciona hacia estados terminales o `rollback_pending`.

CREATE TABLE canary_deployments (
    id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id            uuid        NOT NULL,
    run_id               uuid        NOT NULL REFERENCES runs (id),
    issue_id             uuid        NOT NULL REFERENCES issues (id),
    verifier_name        text        NOT NULL CHECK (verifier_name <> '' AND length(verifier_name) <= 128),
    platform             text        NOT NULL DEFAULT 'kubernetes' CHECK (platform IN ('kubernetes')),
    server               text        NOT NULL CHECK (server <> '' AND length(server) <= 512),
    namespace            text        NOT NULL CHECK (namespace <> '' AND length(namespace) <= 253),
    deployment           text        NOT NULL CHECK (deployment <> '' AND length(deployment) <= 253),
    credential           text        NOT NULL CHECK (credential <> '' AND length(credential) <= 128),
    ca_data              text,
    pinned_revision      bigint      NOT NULL CHECK (pinned_revision >= 0),
    pinned_hash          text        NOT NULL CHECK (pinned_hash <> '' AND length(pinned_hash) <= 63),
    rollout_timeout_secs bigint      NOT NULL DEFAULT 300 CHECK (rollout_timeout_secs > 0 AND rollout_timeout_secs <= 3600),
    timeout_secs         bigint      NOT NULL DEFAULT 60 CHECK (timeout_secs > 0 AND timeout_secs <= 3600),
    state                text        NOT NULL CHECK (state IN (
                                         'active',
                                         'rollback_pending',
                                         'healthy',
                                         'rolled_back',
                                         'rollback_failed',
                                         'released'
                                     )),
    recovery_worker_id   text        CHECK (recovery_worker_id IS NULL OR (recovery_worker_id <> '' AND length(recovery_worker_id) <= 200)),
    recovery_lease_until timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    closed_at            timestamptz,
    UNIQUE (run_id, verifier_name)
);

CREATE UNIQUE INDEX canary_deployments_active_lock
    ON canary_deployments (tenant_id, platform, server, namespace, deployment)
    WHERE state IN ('active', 'rollback_pending');

CREATE INDEX canary_deployments_open_idx
    ON canary_deployments (state, updated_at)
    WHERE state IN ('active', 'rollback_pending');

CREATE FUNCTION canary_deployments_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_run_issue uuid;
    v_run_tenant uuid;
    v_run_ended timestamptz;
    v_issue_state public.issue_state;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'active'
            OR NEW.closed_at IS NOT NULL
            OR NEW.recovery_worker_id IS NOT NULL
            OR NEW.recovery_lease_until IS NOT NULL THEN
            RAISE EXCEPTION 'canary_deployments: nace solo en estado active y sin cierre'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT r.issue_id, r.tenant_id, r.ended_at INTO v_run_issue, v_run_tenant, v_run_ended
        FROM public.runs r WHERE r.id = NEW.run_id;
        IF NOT FOUND OR v_run_issue <> NEW.issue_id OR v_run_ended IS NULL THEN
            RAISE EXCEPTION 'canary_deployments: la corrida % no es una corrida terminada del issue %',
                NEW.run_id, NEW.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT i.state INTO v_issue_state FROM public.issues i WHERE i.id = NEW.issue_id;
        IF v_issue_state IS DISTINCT FROM 'verifying' THEN
            RAISE EXCEPTION 'canary_deployments: el issue % no está en verifying (%)',
                NEW.issue_id, v_issue_state
                USING ERRCODE = 'check_violation';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM public.verification_leases l WHERE l.run_id = NEW.run_id) THEN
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

REVOKE ALL ON canary_deployments FROM PUBLIC;
GRANT SELECT, INSERT ON canary_deployments TO agentkernel_app;
GRANT UPDATE (state, recovery_worker_id, recovery_lease_until, updated_at, closed_at)
    ON canary_deployments TO agentkernel_app;
