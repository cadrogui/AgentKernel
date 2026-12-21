-- T-17a ronda 2 (H1, H2, H4; ADR-0074 §5.4):
--
-- 1. H2: `issue_fingerprints.linked_by` pasa a ser un identificador corto
--    `^[a-z][a-z0-9_.:-]{0,63}$` en la tabla y en la función.
-- 2. H4: guardas `BEFORE TRUNCATE` en `issue_fingerprints` e `issue_active_fingerprints`;
--    trigger `BEFORE INSERT` en `issue_fingerprints` que exige que el issue pertenezca al tenant
--    y que, si está activo, exista su reclamo en `issue_active_fingerprints` (un INSERT directo
--    del dueño no puede dejar una huella sin reclamo); e inmutabilidad de `issues.id` y
--    `issues.tenant_id` en `issues_sync_active_fingerprints`.
-- 3. H1: reemplaza `link_issue_fingerprint` con firma por identificadores
--    `(p_run_id, p_worker_id, p_fingerprint, p_linked_by)`. Tenant e issue salen de la corrida;
--    exige lease de verificación vivo de esa corrida y de ese worker, issue en `verifying`,
--    `runs.workspace_repo` no nulo y huella de PR (`github:pr:<repo>#<n>` o
--    `gitlab:pr:<repo>#<n>`) cuyo `<repo>` coincida con `runs.workspace_repo`.
--    Orden de locks: `issues (FOR UPDATE)` → `verification_leases (FOR SHARE)` →
--    `runs (FOR SHARE)` → `issue_active_fingerprints` → `issue_fingerprints` → `event_seq`.

-- 1 (H2) ----------------------------------------------------------------------------------
ALTER TABLE issue_fingerprints
    DROP CONSTRAINT issue_fingerprints_linked_by_check,
    ADD CONSTRAINT issue_fingerprints_linked_by_check
        CHECK (linked_by ~ '^[a-z][a-z0-9_.:-]{0,63}$');

-- 2 (H4) ----------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION issue_fingerprints_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'issue_fingerprints es append-only: % no permitido', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER issue_fingerprints_no_truncate
    BEFORE TRUNCATE ON issue_fingerprints
    FOR EACH STATEMENT EXECUTE FUNCTION issue_fingerprints_immutable();

CREATE FUNCTION issue_active_fingerprints_no_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'issue_active_fingerprints no admite TRUNCATE'
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER issue_active_fingerprints_no_truncate
    BEFORE TRUNCATE ON issue_active_fingerprints
    FOR EACH STATEMENT EXECUTE FUNCTION issue_active_fingerprints_no_truncate();

CREATE FUNCTION issue_fingerprints_insert_guard() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
BEGIN
    SELECT * INTO v_issue FROM public.issues WHERE id = NEW.issue_id;
    IF NOT FOUND OR v_issue.tenant_id <> NEW.tenant_id THEN
        RAISE EXCEPTION 'issue_fingerprints: el issue % no pertenece al tenant %',
            NEW.issue_id, NEW.tenant_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_issue.state NOT IN ('done', 'failed') AND NOT EXISTS (
        SELECT 1
        FROM public.issue_active_fingerprints a
        WHERE a.tenant_id = NEW.tenant_id
          AND a.fingerprint = NEW.fingerprint
          AND a.issue_id = NEW.issue_id
    ) THEN
        RAISE EXCEPTION 'issue_fingerprints: falta reclamo activo en issue_active_fingerprints para (%, %)',
            NEW.tenant_id, NEW.fingerprint
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION issue_fingerprints_insert_guard() FROM PUBLIC;

CREATE TRIGGER issue_fingerprints_require_claim
    BEFORE INSERT ON issue_fingerprints
    FOR EACH ROW EXECUTE FUNCTION issue_fingerprints_insert_guard();

CREATE OR REPLACE FUNCTION issues_sync_active_fingerprints() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.fingerprint IS NOT NULL AND NEW.state NOT IN ('done', 'failed') THEN
            INSERT INTO public.issue_active_fingerprints (tenant_id, fingerprint, issue_id)
            VALUES (NEW.tenant_id, NEW.fingerprint, NEW.id);
        END IF;
        RETURN NEW;
    END IF;

    -- `id` y `tenant_id` son inmutables: cambiarlos desincronizaría `issue_active_fingerprints`
    -- e `issue_fingerprints`.
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id THEN
        RAISE EXCEPTION 'issues: id y tenant_id son inmutables'
            USING ERRCODE = 'check_violation';
    END IF;

    -- UPDATE: transición a estado terminal libera todas las huellas activas del issue
    -- (conservando el histórico en `issue_fingerprints`).
    IF OLD.state NOT IN ('done', 'failed') AND NEW.state IN ('done', 'failed') THEN
        DELETE FROM public.issue_active_fingerprints WHERE issue_id = NEW.id;
        RETURN NEW;
    END IF;

    -- Reactivación (si algún camino futuro o el dueño reabre un issue terminal): reclama otra vez
    -- su huella original y sus huellas adicionales.
    IF OLD.state IN ('done', 'failed') AND NEW.state NOT IN ('done', 'failed') THEN
        IF NEW.fingerprint IS NOT NULL THEN
            INSERT INTO public.issue_active_fingerprints (tenant_id, fingerprint, issue_id)
            VALUES (NEW.tenant_id, NEW.fingerprint, NEW.id);
        END IF;
        INSERT INTO public.issue_active_fingerprints (tenant_id, fingerprint, issue_id)
        SELECT f.tenant_id, f.fingerprint, f.issue_id
        FROM public.issue_fingerprints f
        WHERE f.issue_id = NEW.id
          AND (NEW.fingerprint IS NULL OR f.fingerprint <> NEW.fingerprint);
        RETURN NEW;
    END IF;

    -- Issue activo cuyo `fingerprint` cambia (solo posible para el dueño).
    IF NEW.state NOT IN ('done', 'failed') AND NEW.fingerprint IS DISTINCT FROM OLD.fingerprint THEN
        IF OLD.fingerprint IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM public.issue_fingerprints f
            WHERE f.issue_id = OLD.id AND f.fingerprint = OLD.fingerprint
        ) THEN
            DELETE FROM public.issue_active_fingerprints
            WHERE tenant_id = OLD.tenant_id
              AND fingerprint = OLD.fingerprint
              AND issue_id = OLD.id;
        END IF;
        IF NEW.fingerprint IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM public.issue_active_fingerprints a
            WHERE a.tenant_id = NEW.tenant_id
              AND a.fingerprint = NEW.fingerprint
              AND a.issue_id = NEW.id
        ) THEN
            INSERT INTO public.issue_active_fingerprints (tenant_id, fingerprint, issue_id)
            VALUES (NEW.tenant_id, NEW.fingerprint, NEW.id);
        END IF;
    END IF;

    RETURN NEW;
END
$$;

DROP TRIGGER issues_sync_active_fingerprints ON issues;
CREATE TRIGGER issues_sync_active_fingerprints
    AFTER INSERT OR UPDATE OF state, fingerprint, tenant_id, id ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_sync_active_fingerprints();

-- 3 (H1, H2) ------------------------------------------------------------------------------
DROP FUNCTION link_issue_fingerprint(uuid, uuid, text, text, uuid);

CREATE FUNCTION link_issue_fingerprint(
    p_run_id uuid,
    p_worker_id text,
    p_fingerprint text,
    p_linked_by text
) RETURNS TABLE (changed boolean, fingerprint_id uuid, linked_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    -- Tope duro espejado en `ak_store::issues::MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE`.
    c_max_fingerprints CONSTANT integer := 8;
    v_run_issue_id uuid;
    v_issue public.issues%ROWTYPE;
    v_lease public.verification_leases%ROWTYPE;
    v_run public.runs%ROWTYPE;
    v_fp_repo text;
    v_existing_id uuid;
    v_existing_at timestamptz;
    v_count integer;
    v_row_id uuid;
    v_linked_at timestamptz;
BEGIN
    IF p_run_id IS NULL THEN
        RAISE EXCEPTION 'link_issue_fingerprint exige run_id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_worker_id IS NULL OR char_length(p_worker_id) NOT BETWEEN 1 AND 200 THEN
        RAISE EXCEPTION 'link_issue_fingerprint: worker_id inválido (1..200 caracteres)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_fingerprint IS NULL
        OR char_length(p_fingerprint) > 256
        OR octet_length(p_fingerprint) > 256
        OR p_fingerprint !~ '^(github|gitlab):pr:[^[:cntrl:][:space:]#]+#[1-9][0-9]*$' THEN
        RAISE EXCEPTION 'link_issue_fingerprint: huella inválida (solo se admite github:pr:<repo>#<n> o gitlab:pr:<repo>#<n>)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_linked_by IS NULL OR p_linked_by !~ '^[a-z][a-z0-9_.:-]{0,63}$' THEN
        RAISE EXCEPTION 'link_issue_fingerprint: disparador inválido (debe cumplir ^[a-z][a-z0-9_.:-]{0,63}$)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Lectura sin candado de `runs.issue_id` (inmutable) para tomar primero `issues (FOR UPDATE)`
    -- y respetar el orden global `issues` → `verification_leases` → `runs` →
    -- `issue_active_fingerprints` → `issue_fingerprints` → `event_seq`, sin invertir el de
    -- `record_verification`, `reap_stale_verifications`, `block_verification_push_failed`,
    -- `block_verification_secret_detected` ni `abort_verification_for_halt`.
    SELECT r.issue_id INTO v_run_issue_id
    FROM public.runs r
    WHERE r.id = p_run_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'link_issue_fingerprint: sin lease de verificación vivo para la corrida %',
            p_run_id
            USING ERRCODE = 'no_data_found';
    END IF;

    SELECT * INTO v_issue
    FROM public.issues
    WHERE id = v_run_issue_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'link_issue_fingerprint: sin lease de verificación vivo para la corrida %',
            p_run_id
            USING ERRCODE = 'no_data_found';
    END IF;

    SELECT * INTO v_lease
    FROM public.verification_leases l
    WHERE l.run_id = p_run_id
      AND l.issue_id = v_issue.id
      AND l.worker_id = p_worker_id
      AND l.lease_until > now()
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'link_issue_fingerprint: sin lease de verificación vivo para la corrida % y worker %',
            p_run_id, p_worker_id
            USING ERRCODE = 'no_data_found';
    END IF;

    IF v_issue.state <> 'verifying' THEN
        RAISE EXCEPTION 'link_issue_fingerprint: el issue % no está en verifying (%)',
            v_issue.id, v_issue.state
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;

    SELECT * INTO v_run
    FROM public.runs r
    WHERE r.id = p_run_id
      AND r.issue_id = v_issue.id
      AND r.tenant_id = v_issue.tenant_id
    FOR SHARE;
    IF NOT FOUND OR v_run.workspace_repo IS NULL THEN
        RAISE EXCEPTION 'link_issue_fingerprint: la corrida % no tiene workspace_repo', p_run_id
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    v_fp_repo := split_part(substring(p_fingerprint FROM position(':pr:' IN p_fingerprint) + 4), '#', 1);
    IF v_fp_repo IS DISTINCT FROM v_run.workspace_repo THEN
        RAISE EXCEPTION 'link_issue_fingerprint: el repo % no coincide con workspace_repo (%) de la corrida %',
            v_fp_repo, v_run.workspace_repo, p_run_id
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Vincular la propia `issues.fingerprint` es no-op: ya identifica a este issue activo.
    IF v_issue.fingerprint = p_fingerprint THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;

    -- Idempotencia: si ya está vinculada a este issue, no duplica ni emite otro evento.
    SELECT f.id, f.linked_at INTO v_existing_id, v_existing_at
    FROM public.issue_fingerprints f
    WHERE f.issue_id = v_issue.id AND f.fingerprint = p_fingerprint;
    IF FOUND THEN
        RETURN QUERY SELECT false, v_existing_id, v_existing_at;
        RETURN;
    END IF;

    SELECT count(*)::integer INTO v_count
    FROM public.issue_fingerprints f
    WHERE f.issue_id = v_issue.id;
    IF v_count >= c_max_fingerprints THEN
        RAISE EXCEPTION 'link_issue_fingerprint: el issue alcanzó el tope de % huellas adicionales',
            c_max_fingerprints
            USING ERRCODE = 'program_limit_exceeded';
    END IF;

    -- Reclama unicidad activa (23505 en `issue_active_fingerprints_pkey` si otro issue activo
    -- del tenant ya la posee).
    INSERT INTO public.issue_active_fingerprints (tenant_id, fingerprint, issue_id)
    VALUES (v_issue.tenant_id, p_fingerprint, v_issue.id);

    INSERT INTO public.issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by, run_id)
    VALUES (v_issue.tenant_id, v_issue.id, p_fingerprint, p_linked_by, p_run_id)
    RETURNING id, issue_fingerprints.linked_at INTO v_row_id, v_linked_at;

    PERFORM public.append_event_core(
        gen_random_uuid(),
        v_issue.tenant_id,
        'internal',
        'issue.fingerprint_linked',
        'issue.fingerprint_linked:' || v_row_id,
        v_issue.correlation_id,
        v_linked_at,
        '{}'::jsonb,
        jsonb_build_object(
            'issue_id', v_issue.id,
            'fingerprint_id', v_row_id,
            'fingerprint', p_fingerprint,
            'linked_by', p_linked_by,
            'run_id', p_run_id
        ),
        'internal:issue/fingerprint_linked'
    );

    RETURN QUERY SELECT true, v_row_id, v_linked_at;
END
$$;

REVOKE ALL ON FUNCTION link_issue_fingerprint(uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION link_issue_fingerprint(uuid, text, text, text) TO agentkernel_app;
