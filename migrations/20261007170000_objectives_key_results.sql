-- E8-S3 · Objetivos y key results (ADR-0026).
--
-- Definir un objetivo es una decisión humana: crear, agregar KR y cerrar van por funciones
-- SECURITY DEFINER que NO se conceden a `agentkernel_app` (L-077), solo al rol de operador
-- humano `agentkernel_operator` (NOLOGIN; su usuario LOGIN lo aprovisiona la infraestructura y
-- el server lo usa por `AK_OPERATOR_DATABASE_URL`). La creación del rol es idempotente: otra
-- rama (presupuestos) crea el mismo.
--
-- Medir es del plano de control (código, sin LLM): la aplicación solo puede escribir las
-- columnas de medición y de progreso, y dos guardas (L-067) defienden la tabla:
--   - al insertar: el objetivo nace `active`, sin historia; el KR nace sin medición y solo en un
--     objetivo activo del mismo tenant;
--   - al actualizar: la definición es inmutable, un objetivo terminado no cambia más, `done`
--     exige todos los KR cumplidos y `closed` es solo del lado del dueño (función humana); los
--     contadores de progreso no se reinician sin progreso, y `last_progress_at` y
--     `measured_at` no pueden quedar en el futuro (más de 5 s): adelantarlos reiniciaría el
--     estancamiento o congelaría el objetivo.
-- `met` lo calcula el código; un CHECK verifica que coincida con `current`, `comparator` y
-- `target`.

DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;
GRANT USAGE ON SCHEMA public TO agentkernel_operator;

CREATE TYPE objective_status AS ENUM ('active', 'done', 'closed');
CREATE TYPE kr_source AS ENUM ('verifier', 'prometheus', 'forge');

CREATE TABLE objectives (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    title text NOT NULL CHECK (btrim(title) <> '' AND length(title) <= 500),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 20000),
    owner_role text NOT NULL CHECK (btrim(owner_role) <> '' AND length(owner_role) <= 200),
    status objective_status NOT NULL DEFAULT 'active',
    deadline timestamptz,
    -- Estancamiento: sin progreso en K corridas o T días (E8-S3).
    stall_after_runs integer NOT NULL DEFAULT 5 CHECK (stall_after_runs BETWEEN 1 AND 100),
    stall_after_days integer NOT NULL DEFAULT 7 CHECK (stall_after_days BETWEEN 1 AND 365),
    runs_without_progress integer NOT NULL DEFAULT 0 CHECK (runs_without_progress >= 0),
    last_progress_at timestamptz NOT NULL DEFAULT now(),
    -- Se fija al emitir `objective.stalled`; se limpia solo con progreso.
    stalled_at timestamptz,
    created_by text NOT NULL CHECK (btrim(created_by) <> '' AND length(created_by) <= 200),
    closed_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    CONSTRAINT objectives_closed_by CHECK ((status = 'closed') = (closed_by IS NOT NULL)),
    CONSTRAINT objectives_ended_at CHECK ((status = 'active') = (ended_at IS NULL))
);
CREATE INDEX objectives_page ON objectives (tenant_id, created_at DESC, id DESC);
CREATE INDEX objectives_active ON objectives (id) WHERE status = 'active';

CREATE TABLE key_results (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Orden de alta, estable aunque varios KR se creen en la misma transacción.
    position bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL,
    objective_id uuid NOT NULL REFERENCES objectives (id),
    metric text NOT NULL CHECK (btrim(metric) <> '' AND length(metric) <= 200),
    comparator text NOT NULL CHECK (comparator IN ('<', '<=', '>', '>=', '==')),
    target double precision NOT NULL
        CHECK (target NOT IN ('NaN'::float8, 'Infinity'::float8, '-Infinity'::float8)),
    source kr_source NOT NULL,
    -- verifier: nombre de la métrica local; prometheus: PromQL; forge: consulta a la forja.
    query text NOT NULL CHECK (btrim(query) <> '' AND length(query) <= 4000),
    current double precision
        CHECK (current NOT IN ('NaN'::float8, 'Infinity'::float8, '-Infinity'::float8)),
    met boolean NOT NULL DEFAULT false,
    measured_at timestamptz,
    -- Último error de la fuente (sin secretos); se limpia con una medición buena.
    last_error text CHECK (length(last_error) <= 2000),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT key_results_verifier_metric CHECK (
        source <> 'verifier' OR query IN ('issues_done', 'issues_done_pct')
    ),
    -- `met` lo calcula el código (ak-domain); la base verifica que no mienta.
    CONSTRAINT key_results_met_matches CHECK (
        met = COALESCE(CASE comparator
            WHEN '<' THEN current < target
            WHEN '<=' THEN current <= target
            WHEN '>' THEN current > target
            WHEN '>=' THEN current >= target
            WHEN '==' THEN current = target
        END, false)
    )
);
CREATE INDEX key_results_objective ON key_results (objective_id, position);

-- Vínculo issue → objetivo. La aplicación no tiene UPDATE sobre `issues.objective_id`: el
-- vínculo se fija al crear el issue y solo con un objetivo activo del mismo tenant.
ALTER TABLE issues
    ADD CONSTRAINT issues_objective_id_fkey FOREIGN KEY (objective_id) REFERENCES objectives (id);
CREATE INDEX issues_objective ON issues (objective_id) WHERE objective_id IS NOT NULL;

CREATE FUNCTION issues_objective_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.objective_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.objectives o
        WHERE o.id = NEW.objective_id AND o.tenant_id = NEW.tenant_id AND o.status = 'active'
    ) THEN
        RAISE EXCEPTION 'issues: el objetivo % no existe, es de otro tenant o no está activo',
            NEW.objective_id USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER issues_objective_guard BEFORE INSERT ON issues
    FOR EACH ROW EXECUTE FUNCTION issues_objective_guard();

CREATE FUNCTION objectives_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
    v_progress boolean;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.runs_without_progress <> 0 OR NEW.stalled_at IS NOT NULL
            OR NEW.closed_by IS NOT NULL OR NEW.ended_at IS NOT NULL
            OR NEW.last_progress_at > clock_timestamp() + interval '5 seconds' THEN
            RAISE EXCEPTION 'objectives: un objetivo nace activo y sin historia'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.status <> 'active' THEN
        RAISE EXCEPTION 'objectives: el objetivo % está % y no cambia más', OLD.id, OLD.status
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.title <> OLD.title
        OR NEW.description <> OLD.description OR NEW.owner_role <> OLD.owner_role
        OR NEW.deadline IS DISTINCT FROM OLD.deadline
        OR NEW.stall_after_runs <> OLD.stall_after_runs
        OR NEW.stall_after_days <> OLD.stall_after_days
        OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'objectives: la definición del objetivo es inmutable'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.status = 'done' AND (
        NOT EXISTS (SELECT 1 FROM public.key_results k WHERE k.objective_id = OLD.id)
        OR EXISTS (SELECT 1 FROM public.key_results k WHERE k.objective_id = OLD.id AND NOT k.met)
    ) THEN
        RAISE EXCEPTION 'objectives: done exige al menos un KR y todos cumplidos'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status = 'closed' THEN
        -- Dueño de la tabla: solo la función humana `close_objective` (SECURITY DEFINER).
        v_owner_side := pg_has_role(
            current_user,
            (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.objectives'::regclass),
            'MEMBER'
        );
        IF NOT v_owner_side OR btrim(COALESCE(NEW.closed_by, '')) = '' THEN
            RAISE EXCEPTION 'objectives: cerrar un objetivo es una acción humana (close_objective)'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    IF NEW.last_progress_at < OLD.last_progress_at THEN
        RAISE EXCEPTION 'objectives: last_progress_at no retrocede' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.last_progress_at > clock_timestamp() + interval '5 seconds'
        OR NEW.stalled_at > clock_timestamp() + interval '5 seconds'
        OR NEW.ended_at > clock_timestamp() + interval '5 seconds' THEN
        RAISE EXCEPTION 'objectives: last_progress_at, stalled_at y ended_at no van al futuro'
            USING ERRCODE = 'check_violation';
    END IF;
    v_progress := NEW.last_progress_at > OLD.last_progress_at;
    IF NEW.runs_without_progress < OLD.runs_without_progress
        AND NOT (v_progress AND NEW.runs_without_progress = 0) THEN
        RAISE EXCEPTION 'objectives: runs_without_progress solo se reinicia con progreso'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.stalled_at IS NOT NULL AND NEW.stalled_at IS DISTINCT FROM OLD.stalled_at
        AND NOT (NEW.stalled_at IS NULL AND v_progress) THEN
        RAISE EXCEPTION 'objectives: stalled_at solo se limpia con progreso'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER objectives_guard BEFORE INSERT OR UPDATE ON objectives
    FOR EACH ROW EXECUTE FUNCTION objectives_guard();

CREATE FUNCTION key_results_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_objective public.objectives%ROWTYPE;
BEGIN
    SELECT * INTO v_objective FROM public.objectives o WHERE o.id = NEW.objective_id;
    IF NOT FOUND OR v_objective.tenant_id <> NEW.tenant_id THEN
        RAISE EXCEPTION 'key_results: el objetivo % no existe o es de otro tenant',
            NEW.objective_id USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF v_objective.status <> 'active' THEN
        RAISE EXCEPTION 'key_results: el objetivo % está % y sus KR no cambian más',
            NEW.objective_id, v_objective.status USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.current IS NOT NULL OR NEW.met OR NEW.measured_at IS NOT NULL
            OR NEW.last_error IS NOT NULL THEN
            RAISE EXCEPTION 'key_results: un KR nace sin medición' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.objective_id <> OLD.objective_id
        OR NEW.metric <> OLD.metric OR NEW.comparator <> OLD.comparator
        OR NEW.target <> OLD.target OR NEW.source <> OLD.source OR NEW.query <> OLD.query
        OR NEW.position <> OLD.position OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'key_results: la definición del KR es inmutable'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.measured_at < OLD.measured_at THEN
        RAISE EXCEPTION 'key_results: measured_at no retrocede' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.measured_at > clock_timestamp() + interval '5 seconds' THEN
        RAISE EXCEPTION 'key_results: measured_at no va al futuro' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER key_results_guard BEFORE INSERT OR UPDATE ON key_results
    FOR EACH ROW EXECUTE FUNCTION key_results_guard();

REVOKE ALL ON objectives, key_results FROM PUBLIC;
GRANT SELECT ON objectives, key_results TO agentkernel_app;
GRANT UPDATE (
    status, runs_without_progress, last_progress_at, stalled_at, ended_at, updated_at
) ON objectives TO agentkernel_app;
GRANT UPDATE (current, met, measured_at, last_error, updated_at) ON key_results TO agentkernel_app;

-- Funciones humanas. Sin GRANT a la aplicación (L-077), solo a `agentkernel_operator`. Cada una
-- deja su evento de auditoría con quién la pidió.
CREATE FUNCTION create_objective(
    p_tenant_id uuid,
    p_title text,
    p_description text,
    p_owner_role text,
    p_deadline timestamptz,
    p_stall_after_runs integer,
    p_stall_after_days integer,
    p_created_by text
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid := gen_random_uuid();
BEGIN
    INSERT INTO public.objectives (
        id, tenant_id, title, description, owner_role, deadline, stall_after_runs,
        stall_after_days, created_by
    ) VALUES (
        v_id, p_tenant_id, btrim(p_title), COALESCE(p_description, ''), btrim(p_owner_role),
        p_deadline, COALESCE(p_stall_after_runs, 5), COALESCE(p_stall_after_days, 7),
        btrim(p_created_by)
    );
    -- Contador del log al final (orden de locks, ADR-0014).
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'objective.created',
        'objective.created:' || v_id, v_id, now(), '{}'::jsonb,
        jsonb_build_object('objective_id', v_id, 'title', btrim(p_title),
            'owner_role', btrim(p_owner_role), 'human', btrim(p_created_by)),
        'internal:objectives/' || v_id
    );
    RETURN v_id;
END
$$;

CREATE FUNCTION add_key_result(
    p_objective_id uuid,
    p_metric text,
    p_comparator text,
    p_target double precision,
    p_source kr_source,
    p_query text,
    p_added_by text
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid := gen_random_uuid();
    v_tenant uuid;
BEGIN
    IF p_added_by IS NULL OR btrim(p_added_by) = '' THEN
        RAISE EXCEPTION 'add_key_result exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT o.tenant_id INTO v_tenant FROM public.objectives o WHERE o.id = p_objective_id
        FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el objetivo %', p_objective_id USING ERRCODE = 'no_data_found';
    END IF;
    INSERT INTO public.key_results (id, tenant_id, objective_id, metric, comparator, target,
        source, query)
    VALUES (v_id, v_tenant, p_objective_id, btrim(p_metric), p_comparator, p_target, p_source,
        btrim(p_query));
    PERFORM public.append_event(
        gen_random_uuid(), v_tenant, 'internal', 'key_result.added',
        'key_result.added:' || v_id, p_objective_id, now(), '{}'::jsonb,
        jsonb_build_object('objective_id', p_objective_id, 'key_result_id', v_id,
            'metric', btrim(p_metric), 'comparator', p_comparator, 'target', p_target,
            'source', p_source, 'human', btrim(p_added_by)),
        'internal:objectives/' || p_objective_id
    );
    RETURN v_id;
END
$$;

-- Devuelve false si el objetivo ya no estaba activo (done o closed).
CREATE FUNCTION close_objective(p_objective_id uuid, p_by text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.objectives%ROWTYPE;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'close_objective exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v FROM public.objectives WHERE id = p_objective_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el objetivo %', p_objective_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.status <> 'active' THEN
        RETURN false;
    END IF;
    UPDATE public.objectives
    SET status = 'closed', closed_by = btrim(p_by), ended_at = now(), updated_at = now()
    WHERE id = p_objective_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'objective.closed',
        'objective.closed:' || p_objective_id, p_objective_id, now(), '{}'::jsonb,
        jsonb_build_object('objective_id', p_objective_id, 'human', btrim(p_by)),
        'internal:objectives/' || p_objective_id
    );
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION create_objective(
    uuid, text, text, text, timestamptz, integer, integer, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION add_key_result(
    uuid, text, text, double precision, kr_source, text, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION close_objective(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION create_objective(
    uuid, text, text, text, timestamptz, integer, integer, text
) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION add_key_result(
    uuid, text, text, double precision, kr_source, text, text
) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION close_objective(uuid, text) TO agentkernel_operator;
