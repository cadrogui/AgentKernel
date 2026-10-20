-- E10-S2 (ADR-0065): skills cargadas bajo demanda por corrida.
--
-- Una fila por skill que el agente leyó en la corrida (el worker lo saca del stream: un `Read`
-- del archivo de esa skill en el directorio de skills de la corrida). Alimenta la regla de
-- promoción (> 80% de las corridas medidas del rol en 30 días pasa a L0 por PR en `roles/`,
-- `akctl skills promote --dry-run`). Append-only; tenant y rol salen de la corrida, nunca del
-- que inserta. Tope por corrida = `MAX_SKILLS_PER_ROLE` de `ak-context` (12).

CREATE TABLE run_skill_loads (
    run_id     uuid        NOT NULL REFERENCES runs (id),
    skill      text        NOT NULL CHECK (COALESCE(
        skill ~ '^[a-z0-9][a-z0-9-]{0,39}$', false)
    ),
    tenant_id  uuid        NOT NULL,
    role       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, skill)
);

CREATE INDEX run_skill_loads_role ON run_skill_loads (tenant_id, role, created_at);

CREATE FUNCTION run_skill_loads_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_count integer;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'run_skill_loads es append-only: % no permitido', TG_OP
            USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.run_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'run_skill_loads: la corrida % no existe', NEW.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT count(*) INTO v_count FROM public.run_skill_loads s WHERE s.run_id = NEW.run_id;
    IF v_count >= 12 THEN
        RAISE EXCEPTION 'run_skill_loads: la corrida % ya registró 12 skills', NEW.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.tenant_id := v_run.tenant_id;
    NEW.role := v_run.role;
    NEW.created_at := now();
    RETURN NEW;
END
$$;

CREATE TRIGGER run_skill_loads_guard
    BEFORE INSERT OR UPDATE OR DELETE ON run_skill_loads
    FOR EACH ROW EXECUTE FUNCTION run_skill_loads_guard();

CREATE TRIGGER run_skill_loads_no_truncate
    BEFORE TRUNCATE ON run_skill_loads
    FOR EACH STATEMENT EXECUTE FUNCTION run_skill_loads_guard();

REVOKE ALL ON run_skill_loads FROM PUBLIC;
GRANT SELECT, INSERT ON run_skill_loads TO agentkernel_app;
