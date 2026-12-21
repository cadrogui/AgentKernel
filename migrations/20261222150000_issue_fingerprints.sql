-- T-17a (ADR-0074 §5.4): huellas adicionales por issue.
--
-- 1. Tabla append-only `issue_fingerprints` (inmutable también para el dueño; la app solo lee).
-- 2. Tabla interna de reclamos activos `issue_active_fingerprints` con clave primaria
--    `(tenant_id, fingerprint)` y trigger `SECURITY DEFINER` sobre `issues`: garantiza unicidad
--    global entre `issues.fingerprint` y las huellas adicionales de issues activos (`state NOT IN
--    ('done', 'failed')`) bajo concurrencia y libera las huellas al cerrarse el issue sin borrar
--    el histórico de `issue_fingerprints`.
-- 3. Función `SECURITY DEFINER` `link_issue_fingerprint` (única vía de escritura para la app):
--    valida formato/largo, exige issue activo del tenant, idempotente (vincular la huella propia
--    o una ya vinculada es no-op), impone el tope duro de 8 huellas adicionales por issue y emite
--    el evento reservado `issue.fingerprint_linked` vía `append_event_core`.
--    Orden de locks: `issues (FOR UPDATE)` → `runs (FOR SHARE, si hay run_id)` →
--    `issue_active_fingerprints` → `issue_fingerprints` → `event_seq` (`append_event_core`).
-- 4. Redefinición de `append_event` desde su última versión vigente
--    (`20261220100000_platform_halts.sql`) reservando el kind exacto `issue.fingerprint_linked`
--    y su prefijo de dedupe `issue.fingerprint_linked%` (L-390).

-- 1 ---------------------------------------------------------------------------------------
CREATE TABLE issue_fingerprints (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    issue_id uuid NOT NULL REFERENCES issues (id),
    fingerprint text NOT NULL CHECK (
        char_length(fingerprint) BETWEEN 1 AND 256
        AND octet_length(fingerprint) <= 256
        AND fingerprint !~ '[[:cntrl:][:space:]]'
    ),
    linked_by text NOT NULL CHECK (
        char_length(btrim(linked_by)) BETWEEN 1 AND 200
        AND linked_by !~ '[[:cntrl:]]'
    ),
    run_id uuid REFERENCES runs (id),
    linked_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issue_id, fingerprint)
);

CREATE INDEX issue_fingerprints_lookup
    ON issue_fingerprints (tenant_id, fingerprint) INCLUDE (issue_id);

CREATE FUNCTION issue_fingerprints_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'issue_fingerprints es append-only: no se permiten UPDATE ni DELETE'
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER issue_fingerprints_no_mutate
    BEFORE UPDATE OR DELETE ON issue_fingerprints
    FOR EACH ROW EXECUTE FUNCTION issue_fingerprints_immutable();

REVOKE ALL ON TABLE issue_fingerprints FROM PUBLIC;
GRANT SELECT ON TABLE issue_fingerprints TO agentkernel_app;

-- 2 ---------------------------------------------------------------------------------------
-- Índice único unificado de huellas activas (tanto `issues.fingerprint` como adicionales).
-- Solo la mantienen el trigger de `issues` y `link_issue_fingerprint`; la app no tiene acceso.
CREATE TABLE issue_active_fingerprints (
    tenant_id uuid NOT NULL,
    fingerprint text NOT NULL,
    issue_id uuid NOT NULL REFERENCES issues (id),
    PRIMARY KEY (tenant_id, fingerprint)
);

CREATE INDEX issue_active_fingerprints_issue ON issue_active_fingerprints (issue_id);

REVOKE ALL ON TABLE issue_active_fingerprints FROM PUBLIC;

INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
SELECT tenant_id, fingerprint, id
FROM issues
WHERE fingerprint IS NOT NULL AND state NOT IN ('done', 'failed');

CREATE FUNCTION issues_sync_active_fingerprints() RETURNS trigger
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

REVOKE ALL ON FUNCTION issues_sync_active_fingerprints() FROM PUBLIC;

CREATE TRIGGER issues_sync_active_fingerprints
    AFTER INSERT OR UPDATE OF state, fingerprint ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_sync_active_fingerprints();

-- 3 ---------------------------------------------------------------------------------------
CREATE FUNCTION link_issue_fingerprint(
    p_tenant_id uuid,
    p_issue_id uuid,
    p_fingerprint text,
    p_linked_by text,
    p_run_id uuid DEFAULT NULL
) RETURNS TABLE (changed boolean, fingerprint_id uuid, linked_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    -- Tope duro espejado en `ak_store::issues::MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE`.
    c_max_fingerprints CONSTANT integer := 8;
    v_issue public.issues%ROWTYPE;
    v_existing_id uuid;
    v_existing_at timestamptz;
    v_count integer;
    v_row_id uuid;
    v_linked_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_issue_id IS NULL THEN
        RAISE EXCEPTION 'link_issue_fingerprint exige tenant_id e issue_id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_fingerprint IS NULL
        OR char_length(p_fingerprint) < 1
        OR char_length(p_fingerprint) > 256
        OR octet_length(p_fingerprint) > 256
        OR p_fingerprint ~ '[[:cntrl:][:space:]]' THEN
        RAISE EXCEPTION 'link_issue_fingerprint: huella inválida (1..256 bytes, sin espacios ni controles)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_linked_by IS NULL
        OR char_length(btrim(p_linked_by)) < 1
        OR char_length(p_linked_by) > 200
        OR p_linked_by ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'link_issue_fingerprint: disparador inválido (1..200 caracteres, sin controles)'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Orden de locks: issue → run (si viene) → issue_active_fingerprints → issue_fingerprints → event_seq.
    SELECT * INTO v_issue
    FROM public.issues
    WHERE id = p_issue_id AND tenant_id = p_tenant_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'link_issue_fingerprint: issue no encontrado en el tenant'
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_issue.state IN ('done', 'failed') THEN
        RAISE EXCEPTION 'link_issue_fingerprint: el issue está cerrado (%)', v_issue.state
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;

    IF p_run_id IS NOT NULL THEN
        PERFORM 1
        FROM public.runs r
        WHERE r.id = p_run_id AND r.issue_id = p_issue_id AND r.tenant_id = p_tenant_id
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'link_issue_fingerprint: la corrida no pertenece al issue'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    END IF;

    -- Vincular la propia `issues.fingerprint` es no-op: ya identifica a este issue activo.
    IF v_issue.fingerprint = p_fingerprint THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;

    -- Idempotencia: si ya está vinculada a este issue, no duplica ni emite otro evento.
    SELECT f.id, f.linked_at INTO v_existing_id, v_existing_at
    FROM public.issue_fingerprints f
    WHERE f.issue_id = p_issue_id AND f.fingerprint = p_fingerprint;
    IF FOUND THEN
        RETURN QUERY SELECT false, v_existing_id, v_existing_at;
        RETURN;
    END IF;

    SELECT count(*)::integer INTO v_count
    FROM public.issue_fingerprints f
    WHERE f.issue_id = p_issue_id;
    IF v_count >= c_max_fingerprints THEN
        RAISE EXCEPTION 'link_issue_fingerprint: el issue alcanzó el tope de % huellas adicionales',
            c_max_fingerprints
            USING ERRCODE = 'program_limit_exceeded';
    END IF;

    -- Reclama unicidad activa (23505 si otro issue activo del tenant ya la posee).
    INSERT INTO public.issue_active_fingerprints (tenant_id, fingerprint, issue_id)
    VALUES (p_tenant_id, p_fingerprint, p_issue_id);

    INSERT INTO public.issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by, run_id)
    VALUES (p_tenant_id, p_issue_id, p_fingerprint, p_linked_by, p_run_id)
    RETURNING id, issue_fingerprints.linked_at INTO v_row_id, v_linked_at;

    PERFORM public.append_event_core(
        gen_random_uuid(),
        p_tenant_id,
        'internal',
        'issue.fingerprint_linked',
        'issue.fingerprint_linked:' || v_row_id,
        v_issue.correlation_id,
        v_linked_at,
        '{}'::jsonb,
        jsonb_build_object(
            'issue_id', p_issue_id,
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

REVOKE ALL ON FUNCTION link_issue_fingerprint(uuid, uuid, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION link_issue_fingerprint(uuid, uuid, text, text, uuid) TO agentkernel_app;

-- 4 ---------------------------------------------------------------------------------------
-- Lista combinada de kinds reservados (L-390): la de `20261220100000_platform_halts.sql` más
-- el kind exacto `issue.fingerprint_linked` (otros `issue.*` siguen permitidos a la app).
CREATE OR REPLACE FUNCTION append_event(
    p_id uuid,
    p_tenant_id uuid,
    p_source event_source,
    p_kind text,
    p_dedupe_key text,
    p_correlation_id uuid,
    p_occurred_at timestamptz,
    p_subject jsonb,
    p_payload jsonb,
    p_raw_ref text
) RETURNS TABLE (out_id uuid, out_seq bigint, out_inserted boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_kind LIKE 'bus.%' OR p_kind LIKE 'router.%' OR p_kind LIKE 'agent.%'
        OR p_kind LIKE 'credential.%' OR p_kind LIKE 'broker.%' OR p_kind LIKE 'approval.%'
        OR p_kind LIKE 'tool.%' OR p_kind = 'memory.purged' OR p_kind LIKE 'platform.%'
        OR p_kind = 'issue.fingerprint_linked'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%'
        OR p_dedupe_key LIKE 'approval.%' OR p_dedupe_key LIKE 'tool.%'
        OR p_dedupe_key LIKE 'memory.purged%' OR p_dedupe_key LIKE 'platform.%'
        OR p_dedupe_key LIKE 'issue.fingerprint_linked%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;
