-- E8-S6 (ADR-0042): la verificación de una corrida tiene lease. El job ya terminó cuando corren
-- los verificadores, así que su lease no cubre esa etapa: si el worker moría ahí, el issue
-- quedaba en `verifying` para siempre. La fila nace con la transición `leased → verifying`
-- (misma transacción que `finish`), el worker la renueva mientras verifica y la borra al
-- registrar el veredicto; el reaper del scheduler cierra las vencidas con un veredicto
-- `verification_lost` y el issue vuelve a la cola (cuenta un intento).
CREATE TABLE verification_leases (
    run_id      uuid        PRIMARY KEY REFERENCES runs (id),
    issue_id    uuid        NOT NULL REFERENCES issues (id),
    tenant_id   uuid        NOT NULL,
    worker_id   text        NOT NULL CHECK (worker_id <> '' AND length(worker_id) <= 200),
    lease_until timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX verification_leases_until ON verification_leases (lease_until);

-- La fila solo nace para una corrida terminada de un issue en `verifying`, y después solo
-- cambia `lease_until` (L-067: la guarda vale también para el dueño).
CREATE FUNCTION verification_leases_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run_issue uuid;
    v_run_tenant uuid;
    v_run_ended timestamptz;
    v_issue_state issue_state;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT r.issue_id, r.tenant_id, r.ended_at INTO v_run_issue, v_run_tenant, v_run_ended
        FROM runs r WHERE r.id = NEW.run_id;
        IF NOT FOUND OR v_run_issue <> NEW.issue_id OR v_run_ended IS NULL THEN
            RAISE EXCEPTION 'verification_leases: la corrida % no es una corrida terminada del issue %',
                NEW.run_id, NEW.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT i.state INTO v_issue_state FROM issues i WHERE i.id = NEW.issue_id;
        IF v_issue_state IS DISTINCT FROM 'verifying' THEN
            RAISE EXCEPTION 'verification_leases: el issue % no está en verifying (%)',
                NEW.issue_id, v_issue_state
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.tenant_id := v_run_tenant;
        NEW.created_at := now();
        RETURN NEW;
    END IF;
    IF NEW.run_id <> OLD.run_id OR NEW.issue_id <> OLD.issue_id
        OR NEW.tenant_id <> OLD.tenant_id OR NEW.worker_id <> OLD.worker_id
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'verification_leases: solo cambia lease_until'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER verification_leases_guard
    BEFORE INSERT OR UPDATE ON verification_leases
    FOR EACH ROW EXECUTE FUNCTION verification_leases_guard();

REVOKE ALL ON verification_leases FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON verification_leases TO agentkernel_app;
GRANT UPDATE (lease_until) ON verification_leases TO agentkernel_app;

-- `verifications::agent_pushes` se consulta en cada vuelta del sondeo de `github_checks`.
CREATE INDEX events_github_push ON events (tenant_id, received_at)
    WHERE source = 'github' AND kind = 'push';
