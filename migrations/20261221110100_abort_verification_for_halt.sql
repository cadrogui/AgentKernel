-- T-13b (ADR-0075 §5): corte limpio de una verificación viva por parada de emergencia.
--
-- 1. Trigger propio `issues_verifying_halt_guard` (L-340, sin redefinir `issues_guard`): impide
--    que `agentkernel_app` fije `requeue_reason = 'platform_halted'` o saque un issue de
--    `verifying` a `queued` sin contar intento (`RecoverableFailure`) ni reentrada por eventos
--    pendientes (`PendingEvents`) por fuera de la función SECURITY DEFINER.
--    Nota: la arista `verifying>queued` ya existe en `issue_state_edge_allowed`
--    (`20261218120000_tool_jobs_repo_save.sql`).
-- 2. Función `abort_verification_for_halt(p_run_id, p_issue_id)` (SECURITY DEFINER, concedida a
--    `agentkernel_app`): en una transacción toma el lock del issue, consume el lease de
--    verificación (lo que también dispara la revocación de credenciales de verificación), verifica
--    que el issue esté en `verifying` y que el tenant esté parado (o haya tenido una parada desde
--    que nació el lease), y transiciona `verifying -> queued` con `requeue_reason = 'platform_halted'`
--    sin tocar `attempts`, `pending_reentries`, `verifications` ni `runs.progressed`.

-- 1 -------------------------------------------------------------------------------------
CREATE FUNCTION issues_verifying_halt_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
BEGIN
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NOT v_owner_side THEN
        IF NEW.requeue_reason = 'platform_halted'
            AND OLD.requeue_reason IS DISTINCT FROM NEW.requeue_reason
        THEN
            RAISE EXCEPTION 'issues: requeue_reason platform_halted solo lo fija abort_verification_for_halt'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF OLD.state = 'verifying' AND NEW.state = 'queued'
            AND NEW.attempts = OLD.attempts
            AND NEW.pending_reentries = OLD.pending_reentries
        THEN
            RAISE EXCEPTION 'issues: salir de verifying a queued sin intento ni reentrada es de abort_verification_for_halt'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_verifying_halt_guard
    BEFORE UPDATE OF state, requeue_reason ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_verifying_halt_guard();

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION abort_verification_for_halt(
    p_run_id uuid,
    p_issue_id uuid
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
    v_lease public.verification_leases%ROWTYPE;
BEGIN
    -- Orden de locks: `issues` primero, `verification_leases` después (mismo orden que
    -- `record_verification`).
    SELECT * INTO v_issue FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;

    DELETE FROM public.verification_leases
    WHERE run_id = p_run_id AND issue_id = p_issue_id
    RETURNING * INTO v_lease;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF v_issue.state <> 'verifying' THEN
        RAISE EXCEPTION 'abort_verification_for_halt: el issue % no está en verifying (%)',
            p_issue_id, v_issue.state
            USING ERRCODE = 'check_violation';
    END IF;

    -- Exige una parada vigente o registrada desde que nació el lease de verificación (cubre la
    -- ventana en que un humano reanuda inmediatamente después del corte local del verificador).
    IF NOT public.platform_is_halted(v_issue.tenant_id)
        AND NOT EXISTS (
            SELECT 1 FROM public.platform_halts h
            WHERE h.tenant_id = v_issue.tenant_id
              AND h.action = 'halt'
              AND h.created_at >= v_lease.created_at
        )
    THEN
        RAISE EXCEPTION 'abort_verification_for_halt: el tenant % no tuvo parada de emergencia',
            v_issue.tenant_id
            USING ERRCODE = '55000';
    END IF;

    UPDATE public.issues
    SET state = 'queued',
        requeue_reason = 'platform_halted',
        updated_at = now()
    WHERE id = p_issue_id;

    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION abort_verification_for_halt(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION abort_verification_for_halt(uuid, uuid) TO agentkernel_app;
