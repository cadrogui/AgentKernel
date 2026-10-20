-- E10-S5 · Memoria sin LLM, con procedencia y recuperación en tres capas (ADR-0037, ADR-0068).
--
-- 1. `memory_entries`: lo que aprendió un rol en un proyecto (checkpoints, estado declarado,
--    veredictos, handoffs, preguntas a humanos y notas del outbox). La escribe el worker sin
--    LLM; la base acota largo, controles, procedencia de la corrida y vencimiento (que fija ella
--    con su reloj: 14 días para `progress`/`handoff`, 90 para el resto). Append-only salvo la
--    purga humana, que solo marca `purged_*` (la fila queda para la auditoría).
-- 2. `purge_memory_with_key`: purga humana con el SECRETO de la key (ADR-0024), scope `operate`
--    y evento `memory.purged` con el humano. La app no tiene UPDATE sobre la tabla.
-- 3. `append_event`: `memory.purged` pasa a ser reservado (solo lo emite la purga). Parte de la
--    última definición (20261019120100_tool_jobs.sql, L-340/L-390); `memory.rejected` lo sigue
--    emitiendo la app.

CREATE TYPE memory_kind AS ENUM (
    'progress', 'concern', 'blocker', 'verdict', 'handoff', 'qa', 'decision', 'bugfix', 'note'
);

CREATE TYPE memory_provenance AS ENUM ('agent', 'platform', 'agent+human');

CREATE FUNCTION memory_ttl(p_kind memory_kind) RETURNS interval
LANGUAGE sql IMMUTABLE
AS $$
    SELECT CASE WHEN p_kind IN ('progress', 'handoff') THEN interval '14 days'
                ELSE interval '90 days' END
$$;

CREATE TABLE memory_entries (
    id              uuid              PRIMARY KEY,
    -- Orden estable entre filas de una misma transacción (comparten `now()`, L-150).
    ord             bigint            GENERATED ALWAYS AS IDENTITY UNIQUE,
    tenant_id       uuid              NOT NULL,
    role            text              NOT NULL,
    -- El repo del `subject`, solo si pasó `is_safe_project_field` (el worker no escribe otro).
    project         text              NOT NULL CHECK (COALESCE(
        char_length(project) BETWEEN 1 AND 200 AND project !~ '[[:cntrl:][:space:]]', false)),
    kind            memory_kind       NOT NULL,
    provenance      memory_provenance NOT NULL,
    -- COALESCE: un CHECK que da NULL pasa (L-290).
    title           text              NOT NULL CHECK (COALESCE(
        char_length(title) BETWEEN 1 AND 120
        AND title !~ '[[:cntrl:]]'
        AND title = btrim(title), false)),
    body            text              NOT NULL CHECK (COALESCE(
        char_length(body) <= 2000 AND body !~ '[\x01-\x08\x0b-\x1f\x7f]', false)),
    source_run_id   uuid              NOT NULL REFERENCES runs (id),
    source_issue_id uuid              NOT NULL REFERENCES issues (id),
    -- Evento de origen, si la entrada lo referencia (nunca se copia su contenido).
    source_event_id uuid,
    -- Clave de la entrada dentro de su corrida (`progress`, `note:2`...): reintentar no duplica.
    slot            text              NOT NULL CHECK (slot ~ '^[a-z_]{1,16}(:[0-9]{1,2})?$'),
    created_at      timestamptz       NOT NULL,
    expires_at      timestamptz       NOT NULL,
    purged_at       timestamptz,
    purged_by       text,
    purged_key_id   uuid,
    search          tsvector          GENERATED ALWAYS AS (
        to_tsvector('simple', title || ' ' || body)) STORED,
    UNIQUE (source_run_id, slot),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'),
    CHECK ((purged_at IS NULL) = (purged_by IS NULL)
        AND (purged_at IS NULL) = (purged_key_id IS NULL))
);

-- Instantánea por (rol, proyecto): las vigentes más recientes.
CREATE INDEX memory_entries_snapshot
    ON memory_entries (tenant_id, role, project, created_at DESC, ord DESC)
    WHERE purged_at IS NULL;
CREATE INDEX memory_entries_search ON memory_entries USING gin (search);

CREATE FUNCTION memory_entries_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run public.runs%ROWTYPE;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.source_run_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'memory_entries: la corrida % no existe', NEW.source_run_id
                USING ERRCODE = 'check_violation';
        END IF;
        -- Tenant, rol, issue y fechas salen de la corrida y del reloj de la base: el que inserta
        -- no los elige.
        NEW.tenant_id := v_run.tenant_id;
        NEW.role := v_run.role;
        NEW.source_issue_id := v_run.issue_id;
        NEW.created_at := now();
        NEW.expires_at := now() + public.memory_ttl(NEW.kind);
        NEW.purged_at := NULL;
        NEW.purged_by := NULL;
        NEW.purged_key_id := NULL;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- Solo la purga: de vigente a purgada, sin tocar nada más.
        IF OLD.purged_at IS NULL AND NEW.purged_at IS NOT NULL
            AND (NEW.id, NEW.ord, NEW.tenant_id, NEW.role, NEW.project, NEW.kind, NEW.provenance,
                 NEW.title, NEW.body, NEW.source_run_id, NEW.source_issue_id,
                 NEW.source_event_id, NEW.slot, NEW.created_at, NEW.expires_at)
                IS NOT DISTINCT FROM
                (OLD.id, OLD.ord, OLD.tenant_id, OLD.role, OLD.project, OLD.kind, OLD.provenance,
                 OLD.title, OLD.body, OLD.source_run_id, OLD.source_issue_id,
                 OLD.source_event_id, OLD.slot, OLD.created_at, OLD.expires_at) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'memory_entries: solo se permite purgar una entrada vigente'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RAISE EXCEPTION 'memory_entries es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER memory_entries_guard
    BEFORE INSERT OR UPDATE OR DELETE ON memory_entries
    FOR EACH ROW EXECUTE FUNCTION memory_entries_guard();

CREATE TRIGGER memory_entries_no_truncate
    BEFORE TRUNCATE ON memory_entries
    FOR EACH STATEMENT EXECUTE FUNCTION memory_entries_guard();

REVOKE ALL ON memory_entries FROM PUBLIC;
GRANT SELECT ON memory_entries TO agentkernel_app;
GRANT INSERT (id, project, kind, provenance, title, body, source_run_id, source_event_id, slot)
    ON memory_entries TO agentkernel_app;

-- 2 ---------------------------------------------------------------------------------------
-- Purga humana. Recibe el SECRETO de la key y lo compara en tiempo constante; el humano es el
-- `owner` de la key. Sin secreto válido o sin `operate`: 42501. Con `p_id`, solo esa entrada
-- (del rol y proyecto dados); sin él, todas las vigentes de (rol, proyecto). Devuelve los ids
-- purgados; sin ninguno no emite evento.
CREATE FUNCTION purge_memory_with_key(
    p_prefix text,
    p_secret text,
    p_role text,
    p_project text,
    p_id uuid
) RETURNS SETOF uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    k public.api_keys%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
    v_ids uuid[];
BEGIN
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'purge_memory_with_key: la key no prueba la identidad'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ('operate' = ANY (k.scopes)) THEN
        RAISE EXCEPTION 'purge_memory_with_key: la key no tiene el scope operate'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_role IS NULL OR p_project IS NULL THEN
        RAISE EXCEPTION 'purge_memory_with_key: rol y proyecto son obligatorios'
            USING ERRCODE = 'check_violation';
    END IF;
    WITH purged AS (
        UPDATE public.memory_entries m
        SET purged_at = now(), purged_by = k.owner, purged_key_id = k.id
        WHERE m.tenant_id = k.tenant_id
          AND m.role = p_role
          AND m.project = p_project
          AND m.purged_at IS NULL
          AND (p_id IS NULL OR m.id = p_id)
        RETURNING m.id, m.ord
    )
    SELECT COALESCE(array_agg(id ORDER BY ord), '{}') INTO v_ids FROM purged;
    IF cardinality(v_ids) = 0 THEN
        RETURN;
    END IF;
    PERFORM public.append_event_core(
        gen_random_uuid(), k.tenant_id, 'internal', 'memory.purged',
        'memory.purged:' || gen_random_uuid(), gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object(
            'human', k.owner, 'key_id', k.id, 'key_prefix', k.prefix,
            'role', p_role, 'project', p_project, 'id', p_id,
            'count', cardinality(v_ids),
            -- Hasta 200 ids en el evento; `count` dice cuántas fueron.
            'ids', to_jsonb(v_ids[1:200])
        ),
        'internal:memory/purge'
    );
    RETURN QUERY SELECT unnest(v_ids);
END
$$;
REVOKE ALL ON FUNCTION purge_memory_with_key(text, text, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_memory_with_key(text, text, text, text, uuid) TO agentkernel_app;

-- 3 ---------------------------------------------------------------------------------------
-- Lista combinada de kinds reservados (L-390): la de 20261019120100 más `memory.purged`.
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
        OR p_kind LIKE 'tool.%' OR p_kind = 'memory.purged'
        OR p_dedupe_key LIKE 'bus.%' OR p_dedupe_key LIKE 'router.%'
        OR p_dedupe_key LIKE 'agent.%'
        OR p_dedupe_key LIKE 'credential.%' OR p_dedupe_key LIKE 'broker.%'
        OR p_dedupe_key LIKE 'approval.%' OR p_dedupe_key LIKE 'tool.%'
        OR p_dedupe_key LIKE 'memory.purged%' THEN
        RAISE EXCEPTION 'append_event: % / % es reservado de la plataforma', p_kind, p_dedupe_key
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY SELECT * FROM public.append_event_core(
        p_id, p_tenant_id, p_source, p_kind, p_dedupe_key, p_correlation_id, p_occurred_at,
        p_subject, p_payload, p_raw_ref);
END
$$;
