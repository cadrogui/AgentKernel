-- Re-QA de E2-S3/E2-S5 y vínculo con el ledger (E5-S1).
--
-- 1. La aplicación no puede desactivar sus propios topes:
--    - UPDATE por columna sobre `issues`: sin `max_attempts` ni `max_pending_reentries`.
--    - Trigger `issues_guard`: el estado solo cambia por aristas de ARCHITECTURE §6;
--      `attempts`, `handled_seq` y `last_event_seq` nunca bajan; `pending_reentries` solo baja
--      al cerrar (verifying → done) o al reabrir (blocked → queued); y reabrir un issue
--      bloqueado es una acción humana: solo por `reopen_issue` (SECURITY DEFINER).
--    - Topes razonables al crear (CHECK).
-- 2. `ledger_entries.run_id` referencia `runs`; la aplicación solo lee e inserta asientos.

REVOKE UPDATE ON issues FROM agentkernel_app;
GRANT UPDATE (
    state, requeue_reason, attempts, pending_reentries, block_reason, handled_seq,
    last_event_seq, updated_at
) ON issues TO agentkernel_app;

ALTER TABLE issues
    ADD CONSTRAINT issues_max_attempts_reasonable CHECK (max_attempts <= 20),
    ADD CONSTRAINT issues_max_pending_reentries_reasonable CHECK (max_pending_reentries <= 20);

-- Aristas del issue (ARCHITECTURE §6). Un test del store la compara con `ak-domain`.
CREATE FUNCTION issue_state_edge_allowed(p_from issue_state, p_to issue_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'open>queued',
        'queued>leased', 'queued>paused',
        'leased>verifying', 'leased>queued', 'leased>waiting_approval', 'leased>blocked',
        'leased>paused',
        'waiting_approval>queued', 'waiting_approval>blocked',
        'verifying>done', 'verifying>queued', 'verifying>failed', 'verifying>blocked',
        'paused>queued',
        'blocked>queued'
    ])
$$;

CREATE FUNCTION issues_guard() RETURNS trigger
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
    IF NEW.attempts < OLD.attempts
        OR NEW.handled_seq < OLD.handled_seq
        OR NEW.last_event_seq < OLD.last_event_seq THEN
        RAISE EXCEPTION 'issues: attempts, handled_seq y last_event_seq solo suben'
            USING ERRCODE = 'check_violation';
    END IF;
    v_reset := (OLD.state = 'verifying' AND NEW.state = 'done')
        OR (OLD.state = 'blocked' AND NEW.state = 'queued');
    IF NEW.pending_reentries < OLD.pending_reentries AND NOT v_reset THEN
        RAISE EXCEPTION 'issues: pending_reentries solo se reinicia al cerrar o al reabrir'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_guard BEFORE UPDATE ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_guard();

-- Reapertura humana: único camino de la aplicación para blocked → queued. Reinicia
-- `pending_reentries` y deja `issue.reopened` en el log con quién lo pidió.
CREATE FUNCTION reopen_issue(p_issue_id uuid, p_human text) RETURNS issue_state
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
    -- Contador del log al final (orden de locks, ADR-0014).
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

REVOKE ALL ON FUNCTION reopen_issue(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reopen_issue(uuid, text) TO agentkernel_app;

ALTER TABLE ledger_entries
    ADD CONSTRAINT ledger_entries_run_id_fkey FOREIGN KEY (run_id) REFERENCES runs (id);
REVOKE ALL ON ledger_entries FROM agentkernel_app;
GRANT SELECT, INSERT ON ledger_entries TO agentkernel_app;
