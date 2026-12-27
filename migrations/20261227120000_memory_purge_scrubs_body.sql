-- RH-23 · Memoria: la purga borra el cuerpo y `project` se cruza con el repo del issue.
--
-- 1. Purga (`purge_memory_with_key`, partiendo de `20261020200000_memory_entries.sql`):
--    al purgar una entrada se vacía `body = ''` además de fijar `purged_at`/`purged_by`/`purged_key_id`.
--    Al actualizar `body`, la columna generada `search` (`to_tsvector`) se recalcula y tampoco
--    conserva el cuerpo purgado. Se agrega un CHECK `purged_at IS NULL OR body = ''` y se
--    limpian filas purgadas previas si existieran.
-- 2. Trigger `memory_entries_guard` (partiendo de `20261020240000_memory_provenance_by_kind.sql`):
--    - En `UPDATE`: la purga exige `NEW.body = ''` además de mantener inmutables el resto de las
--      columnas.
--    - En `INSERT`: solo fuentes confiables (`github`, `gitlab`, `internal`) aportan
--      `subject->>'repo'`. Una fuente no confiable o una corrida sin repo confiable (`v_issue_repo`
--      y `runs.workspace_repo` ambos `NULL`) fallan cerrado con `23514` (`check_violation`); si
--      hay repo confiable, `NEW.project` tiene que coincidir exactamente.

-- Limpieza defensiva de filas purgadas antes de esta migración.
ALTER TABLE memory_entries DISABLE TRIGGER memory_entries_guard;
UPDATE memory_entries
SET body = ''
WHERE purged_at IS NOT NULL AND body <> '';
ALTER TABLE memory_entries ENABLE TRIGGER memory_entries_guard;

ALTER TABLE memory_entries
    ADD CONSTRAINT memory_entries_purged_body_empty
    CHECK (purged_at IS NULL OR body = '');

CREATE OR REPLACE FUNCTION memory_entries_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_provenance public.memory_provenance;
    v_slot text;
    v_origin_source public.event_source;
    v_issue_repo text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.source_run_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'memory_entries: la corrida % no existe', NEW.source_run_id
                USING ERRCODE = 'check_violation';
        END IF;
        v_provenance := CASE NEW.kind
            WHEN 'verdict' THEN 'platform'
            WHEN 'qa' THEN 'agent+human'
            ELSE 'agent' END;
        v_slot := CASE NEW.kind
            WHEN 'progress' THEN '^progress$'
            WHEN 'concern' THEN '^declared$'
            WHEN 'blocker' THEN '^declared$'
            WHEN 'handoff' THEN '^handoff$'
            WHEN 'verdict' THEN '^verdict$'
            WHEN 'qa' THEN '^qa$'
            ELSE '^note:[0-9]{1,2}$' END;
        IF NEW.provenance IS DISTINCT FROM v_provenance
            OR NEW.slot IS NULL OR NEW.slot !~ v_slot THEN
            RAISE EXCEPTION 'memory_entries: % no admite procedencia % ni slot %',
                NEW.kind, NEW.provenance, NEW.slot
                USING ERRCODE = 'check_violation';
        END IF;
        -- Cruce `project` ↔ repo del issue (RH-23): solo fuentes confiables (`github`, `gitlab`,
        -- `internal`) pueden aportar `subject.repo`; una fuente no confiable o una corrida sin
        -- repo confiable fallan cerrado (`23514`).
        SELECT e.source,
               CASE WHEN e.source IN ('github', 'gitlab', 'internal')
                    THEN NULLIF(btrim(e.subject->>'repo'), '')
                    ELSE NULL END
        INTO v_origin_source, v_issue_repo
        FROM public.issues i
        LEFT JOIN public.events e ON e.id = i.created_from_event
        WHERE i.id = v_run.issue_id;
        IF v_origin_source IS NOT NULL
            AND v_origin_source NOT IN ('github', 'gitlab', 'internal') THEN
            RAISE EXCEPTION 'memory_entries: el evento de origen de fuente % no puede escribir memoria del issue %',
                v_origin_source, v_run.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_issue_repo IS NULL AND v_run.workspace_repo IS NULL THEN
            RAISE EXCEPTION 'memory_entries: la corrida % no tiene repo confiable para el proyecto %',
                NEW.source_run_id, NEW.project
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_issue_repo IS NOT NULL AND NEW.project IS DISTINCT FROM v_issue_repo THEN
            RAISE EXCEPTION 'memory_entries: el proyecto % no coincide con el repo % del issue %',
                NEW.project, v_issue_repo, v_run.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_run.workspace_repo IS NOT NULL AND NEW.project IS DISTINCT FROM v_run.workspace_repo THEN
            RAISE EXCEPTION 'memory_entries: el proyecto % no coincide con workspace_repo % de la corrida %',
                NEW.project, v_run.workspace_repo, NEW.source_run_id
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
        -- Solo la purga: de vigente a purgada, vaciando `body`, sin tocar nada más.
        IF OLD.purged_at IS NULL AND NEW.purged_at IS NOT NULL
            AND NEW.body = ''
            AND (NEW.id, NEW.ord, NEW.tenant_id, NEW.role, NEW.project, NEW.kind, NEW.provenance,
                 NEW.title, NEW.source_run_id, NEW.source_issue_id,
                 NEW.source_event_id, NEW.slot, NEW.created_at, NEW.expires_at)
                IS NOT DISTINCT FROM
                (OLD.id, OLD.ord, OLD.tenant_id, OLD.role, OLD.project, OLD.kind, OLD.provenance,
                 OLD.title, OLD.source_run_id, OLD.source_issue_id,
                 OLD.source_event_id, OLD.slot, OLD.created_at, OLD.expires_at) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'memory_entries: solo se permite purgar una entrada vigente vaciando body'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RAISE EXCEPTION 'memory_entries es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE OR REPLACE FUNCTION purge_memory_with_key(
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
        SET body = '', purged_at = now(), purged_by = k.owner, purged_key_id = k.id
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
