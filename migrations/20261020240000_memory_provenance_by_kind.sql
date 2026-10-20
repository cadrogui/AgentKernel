-- E10-S5 (QA) · La procedencia y el slot de una entrada de memoria salen de su `kind`.
--
-- `memory_entries_guard` fijaba tenant, rol, issue y fechas desde la corrida, pero confiaba en
-- quien inserta para `provenance` y `slot`: un error del worker podía guardar texto del agente
-- como `platform` (la procedencia es lo que dice cuánto confiar en una entrada, ADR-0037 §2).
-- Ahora la base rechaza (23514) una combinación que no es la de ADR-0068 §3:
--   progress → slot `progress`, agent       · concern|blocker → `declared`, agent
--   handoff  → `handoff`, agent             · verdict → `verdict`, platform
--   qa       → `qa`, agent+human            · decision|bugfix|note → `note:<n>`, agent

CREATE OR REPLACE FUNCTION memory_entries_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_provenance public.memory_provenance;
    v_slot text;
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
