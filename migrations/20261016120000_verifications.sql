-- E8-S1 (ADR-0042): veredicto estructurado de los verificadores de cada corrida.
-- Una fila por corrida verificada; `verdict` es el JSON del framework (`passed` + `checks` con
-- motivo y evidencia recortada en origen). Append-only con guardas de las dos caras (L-067):
-- la app solo inserta y lee; el INSERT no puede fabricar historia (fecha, tenant, corrida de
-- otro issue, issue fuera de `verifying` o un `passed` que contradiga el veredicto).
CREATE TABLE verifications (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid        NOT NULL,
    run_id     uuid        NOT NULL UNIQUE REFERENCES runs (id),
    issue_id   uuid        NOT NULL REFERENCES issues (id),
    passed     boolean     NOT NULL,
    -- COALESCE: una clave ausente da NULL y un CHECK con NULL pasa.
    verdict    jsonb       NOT NULL CHECK (COALESCE(
        jsonb_typeof(verdict) = 'object'
        AND verdict -> 'passed' = to_jsonb(passed)
        AND jsonb_typeof(verdict -> 'checks') = 'array'
        AND octet_length(verdict::text) <= 65536, false)
    ),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX verifications_issue_idx ON verifications (issue_id, created_at DESC);

CREATE FUNCTION verifications_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run_issue uuid;
    v_run_tenant uuid;
    v_run_state run_state;
    v_issue_state issue_state;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'verifications es append-only: % no permitido', TG_OP
            USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT r.issue_id, r.tenant_id, r.state INTO v_run_issue, v_run_tenant, v_run_state
    FROM runs r WHERE r.id = NEW.run_id;
    IF NOT FOUND OR v_run_issue <> NEW.issue_id THEN
        RAISE EXCEPTION 'verifications: la corrida % no es del issue %', NEW.run_id, NEW.issue_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_run_state NOT IN ('finished', 'failed', 'aborted_budget') THEN
        RAISE EXCEPTION 'verifications: la corrida % sigue abierta (%)', NEW.run_id, v_run_state
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT i.state INTO v_issue_state FROM issues i WHERE i.id = NEW.issue_id;
    IF v_issue_state IS DISTINCT FROM 'verifying' THEN
        RAISE EXCEPTION 'verifications: el issue % no está en verifying (%)', NEW.issue_id, v_issue_state
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.tenant_id := v_run_tenant;
    NEW.created_at := now();
    RETURN NEW;
END
$$;

CREATE TRIGGER verifications_guard
    BEFORE INSERT OR UPDATE OR DELETE ON verifications
    FOR EACH ROW EXECUTE FUNCTION verifications_guard();

CREATE TRIGGER verifications_no_truncate
    BEFORE TRUNCATE ON verifications
    FOR EACH STATEMENT EXECUTE FUNCTION verifications_guard();

REVOKE ALL ON verifications FROM PUBLIC;
GRANT SELECT, INSERT ON verifications TO agentkernel_app;
