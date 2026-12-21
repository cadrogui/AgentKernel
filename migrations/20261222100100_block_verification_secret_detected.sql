-- T-14 (ADR-0074 §5.2): bloqueo atómico desde `verifying` cuando el escaneo previo a publicar
-- detecta secretos o una entrada `.home` en la raíz de la rama del issue (H53).
--
-- 1. Trigger propio `issues_secret_detected_guard` (L-340, sin redefinir `issues_guard`): impide
--    que `agentkernel_app` fije `block_reason = 'secret_detected'` por fuera de la función
--    SECURITY DEFINER. La arista `verifying>blocked` ya existe en `issue_state_edge_allowed`
--    (`20261218120000_tool_jobs_repo_save.sql`).
-- 2. Función `block_verification_secret_detected(...)` (SECURITY DEFINER, concedida a
--    `agentkernel_app`): en una sola transacción toma el lock del issue, consume el lease de
--    verificación (revocando credenciales de verificación si hubiera), registra el veredicto en
--    `verifications`, pasa el issue `verifying -> blocked` con `block_reason = 'secret_detected'`,
--    fija `runs.progressed = false` (el trigger `runs_stamp_progressed_at` sella `progressed_at`)
--    y emite el evento de auditoría `repo.secret_detected` sin ningún contenido del secreto.

-- 1 -------------------------------------------------------------------------------------
CREATE FUNCTION issues_secret_detected_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
BEGIN
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NOT v_owner_side
        AND NEW.block_reason = 'secret_detected'
        AND OLD.block_reason IS DISTINCT FROM NEW.block_reason
    THEN
        RAISE EXCEPTION 'issues: block_reason secret_detected solo lo fija block_verification_secret_detected'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_secret_detected_guard
    BEFORE UPDATE OF state, block_reason ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_secret_detected_guard();

-- 2 -------------------------------------------------------------------------------------
CREATE FUNCTION block_verification_secret_detected(
    p_run_id uuid,
    p_issue_id uuid,
    p_verdict jsonb,
    p_repo text,
    p_classes text[],
    p_total_findings integer
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
    v_lease public.verification_leases%ROWTYPE;
    v_run public.runs%ROWTYPE;
    v_class text;
BEGIN
    IF p_verdict IS NULL
        OR jsonb_typeof(p_verdict) <> 'object'
        OR p_verdict ->> 'passed' IS DISTINCT FROM 'false'
    THEN
        RAISE EXCEPTION 'block_verification_secret_detected: el veredicto debe ser un objeto JSON con passed = false'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_repo IS NULL OR char_length(p_repo) NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'block_verification_secret_detected: repo inválido'
            USING ERRCODE = 'check_violation';
    END IF;
    IF p_classes IS NULL OR cardinality(p_classes) NOT BETWEEN 1 AND 32 THEN
        RAISE EXCEPTION 'block_verification_secret_detected: classes debe tener entre 1 y 32 clases'
            USING ERRCODE = 'check_violation';
    END IF;
    FOREACH v_class IN ARRAY p_classes LOOP
        IF v_class IS NULL OR v_class !~ '^[a-z][a-z0-9_]{0,39}$' THEN
            RAISE EXCEPTION 'block_verification_secret_detected: clase inválida %', v_class
                USING ERRCODE = 'check_violation';
        END IF;
    END LOOP;
    IF p_total_findings IS NULL OR p_total_findings < 1 THEN
        RAISE EXCEPTION 'block_verification_secret_detected: total_findings debe ser >= 1'
            USING ERRCODE = 'check_violation';
    END IF;

    -- Orden de locks: `issues` primero, `verification_leases` después, `runs` y `event_seq` al
    -- final (mismo orden que `record_verification` y `abort_verification_for_halt`).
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
        RAISE EXCEPTION 'block_verification_secret_detected: el issue % no está en verifying (%)',
            p_issue_id, v_issue.state
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT * INTO v_run FROM public.runs WHERE id = p_run_id AND issue_id = p_issue_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'block_verification_secret_detected: no existe la corrida % del issue %',
            p_run_id, p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;

    INSERT INTO public.verifications (run_id, issue_id, passed, verdict)
    VALUES (p_run_id, p_issue_id, false, p_verdict);

    UPDATE public.issues
    SET state = 'blocked',
        block_reason = 'secret_detected',
        requeue_reason = NULL,
        updated_at = now()
    WHERE id = p_issue_id;

    UPDATE public.runs
    SET progressed = false
    WHERE id = p_run_id AND progressed IS NULL;

    PERFORM public.append_event_core(
        gen_random_uuid(),
        v_issue.tenant_id,
        'internal',
        'repo.secret_detected',
        'repo.secret_detected:' || p_run_id,
        v_issue.correlation_id,
        now(),
        '{}'::jsonb,
        jsonb_build_object(
            'issue_id', p_issue_id,
            'run_id', p_run_id,
            'role', v_run.role,
            'repo', p_repo,
            'branch', 'ak/issue-' || p_issue_id,
            'classes', to_jsonb(p_classes),
            'total_findings', p_total_findings
        ),
        'internal:runs/' || p_run_id
    );

    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION block_verification_secret_detected(uuid, uuid, jsonb, text, text[], integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION block_verification_secret_detected(uuid, uuid, jsonb, text, text[], integer) TO agentkernel_app;
