-- E8-S4 · Planificación por objetivo (ADR-0054).
--
-- Una planificación es un issue más del rol planner, vinculado al objetivo (`issues.objective_id`,
-- así el ledger la atribuye al objetivo por run → issue). Estas tablas guardan qué la disparó y
-- qué issues creó, y son la defensa en la base de los topes duros de ADR-0034 §7, que el código
-- aplica con valores más bajos (`AK_PLANNING_*`):
--   - como mucho 20 planes por objetivo (`seq` lo numera la base);
--   - como mucho 25 issues por plan;
--   - profundidad 1: un issue planificado no es del rol del planner que lo propuso, y un issue
--     planificado nunca es a su vez el issue de un plan.
-- Un plan activo por objetivo lo garantiza la huella `plan:<objetivo>` del issue de
-- planificación (índice `issues_one_active_per_fingerprint`).
--
-- Escribe la aplicación (consumidor `planner` y worker). No toca `append_event`,
-- `job_dispatchable` ni `issues_guard`: los issues se crean por el camino de siempre.

CREATE TYPE plan_status AS ENUM ('pending', 'planned', 'failed');

CREATE TABLE objective_plans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    objective_id uuid NOT NULL REFERENCES objectives (id),
    -- El issue de planificación (rol planner).
    issue_id uuid NOT NULL UNIQUE REFERENCES issues (id),
    seq integer NOT NULL CHECK (seq BETWEEN 1 AND 20),
    trigger text NOT NULL CHECK (trigger IN (
        'objective_created', 'objective_stalled', 'key_result_added', 'key_result_regressed',
        'issues_exhausted'
    )),
    trigger_event_id uuid NOT NULL REFERENCES events (id),
    status plan_status NOT NULL DEFAULT 'pending',
    issues_created integer CHECK (issues_created BETWEEN 0 AND 25),
    created_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    UNIQUE (objective_id, seq),
    CONSTRAINT objective_plans_ended CHECK ((status = 'pending') = (ended_at IS NULL)),
    CONSTRAINT objective_plans_created CHECK ((status = 'planned') = (issues_created IS NOT NULL))
);
CREATE INDEX objective_plans_objective ON objective_plans (objective_id, created_at DESC);

CREATE TABLE planned_issues (
    issue_id uuid PRIMARY KEY REFERENCES issues (id),
    plan_id uuid NOT NULL REFERENCES objective_plans (id),
    position integer NOT NULL CHECK (position BETWEEN 0 AND 24),
    -- Issues del mismo plan que tienen que terminar `done` antes de que este despierte.
    depends_on uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(depends_on) <= 10),
    -- Se fija cuando la última dependencia queda `done` y el issue recibe su evento.
    released_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (plan_id, position)
);
CREATE INDEX planned_issues_depends_on ON planned_issues USING gin (depends_on);

CREATE FUNCTION objective_plans_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.objectives o
            WHERE o.id = NEW.objective_id AND o.tenant_id = NEW.tenant_id AND o.status = 'active'
        ) THEN
            RAISE EXCEPTION 'objective_plans: el objetivo % no existe, es de otro tenant o no está activo',
                NEW.objective_id USING ERRCODE = 'foreign_key_violation';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM public.issues i
            WHERE i.id = NEW.issue_id AND i.objective_id = NEW.objective_id
              AND i.tenant_id = NEW.tenant_id
        ) THEN
            RAISE EXCEPTION 'objective_plans: el issue % no es del objetivo %',
                NEW.issue_id, NEW.objective_id USING ERRCODE = 'check_violation';
        END IF;
        IF EXISTS (SELECT 1 FROM public.planned_issues p WHERE p.issue_id = NEW.issue_id) THEN
            RAISE EXCEPTION 'objective_plans: un issue planificado no planifica (profundidad 1)'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status <> 'pending' OR NEW.issues_created IS NOT NULL OR NEW.ended_at IS NOT NULL THEN
            RAISE EXCEPTION 'objective_plans: un plan nace pendiente' USING ERRCODE = 'check_violation';
        END IF;
        -- La base numera los planes del objetivo: el CHECK de `seq` es el techo de 20.
        PERFORM 1 FROM public.objectives o WHERE o.id = NEW.objective_id FOR UPDATE;
        NEW.seq := (SELECT count(*) + 1 FROM public.objective_plans p
                    WHERE p.objective_id = NEW.objective_id);
        NEW.created_at := now();
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.objective_id <> OLD.objective_id
        OR NEW.issue_id <> OLD.issue_id OR NEW.seq <> OLD.seq OR NEW.trigger <> OLD.trigger
        OR NEW.trigger_event_id <> OLD.trigger_event_id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'objective_plans: la definición del plan es inmutable'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status <> 'pending' THEN
        RAISE EXCEPTION 'objective_plans: el plan % ya terminó (%)', OLD.id, OLD.status
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status <> 'pending' THEN
        NEW.ended_at := now();
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER objective_plans_guard BEFORE INSERT OR UPDATE ON objective_plans
    FOR EACH ROW EXECUTE FUNCTION objective_plans_guard();

CREATE FUNCTION planned_issues_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_plan public.objective_plans%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.issue_id <> OLD.issue_id OR NEW.plan_id <> OLD.plan_id
            OR NEW.position <> OLD.position OR NEW.depends_on <> OLD.depends_on
            OR NEW.created_at <> OLD.created_at
            OR OLD.released_at IS NOT NULL OR NEW.released_at IS NULL THEN
            RAISE EXCEPTION 'planned_issues: solo se libera una vez' USING ERRCODE = 'check_violation';
        END IF;
        NEW.released_at := now();
        RETURN NEW;
    END IF;
    SELECT * INTO v_plan FROM public.objective_plans p WHERE p.id = NEW.plan_id FOR UPDATE;
    IF NOT FOUND OR v_plan.status <> 'pending' THEN
        RAISE EXCEPTION 'planned_issues: el plan % no existe o ya terminó', NEW.plan_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.issues i
        WHERE i.id = NEW.issue_id AND i.objective_id = v_plan.objective_id
          AND i.tenant_id = v_plan.tenant_id
          AND i.role <> (SELECT pi.role FROM public.issues pi WHERE pi.id = v_plan.issue_id)
    ) THEN
        RAISE EXCEPTION 'planned_issues: el issue % no es del objetivo o es del rol del planner',
            NEW.issue_id USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM public.objective_plans p WHERE p.issue_id = NEW.issue_id) THEN
        RAISE EXCEPTION 'planned_issues: un issue de planificación no se planifica'
            USING ERRCODE = 'check_violation';
    END IF;
    IF (SELECT count(*) FROM public.planned_issues p WHERE p.plan_id = NEW.plan_id) >= 25 THEN
        RAISE EXCEPTION 'planned_issues: más de 25 issues en el plan %', NEW.plan_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (
        SELECT 1 FROM unnest(NEW.depends_on) d
        WHERE NOT EXISTS (
            SELECT 1 FROM public.planned_issues p WHERE p.issue_id = d AND p.plan_id = NEW.plan_id
        )
    ) THEN
        RAISE EXCEPTION 'planned_issues: las dependencias son issues anteriores del mismo plan'
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.released_at := NULL;
    NEW.created_at := now();
    RETURN NEW;
END
$$;

CREATE TRIGGER planned_issues_guard BEFORE INSERT OR UPDATE ON planned_issues
    FOR EACH ROW EXECUTE FUNCTION planned_issues_guard();

CREATE FUNCTION planning_no_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%: no se borra', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER objective_plans_no_delete BEFORE DELETE ON objective_plans
    FOR EACH ROW EXECUTE FUNCTION planning_no_delete();
CREATE TRIGGER planned_issues_no_delete BEFORE DELETE ON planned_issues
    FOR EACH ROW EXECUTE FUNCTION planning_no_delete();

REVOKE ALL ON objective_plans, planned_issues FROM PUBLIC;
GRANT SELECT, INSERT ON objective_plans, planned_issues TO agentkernel_app;
GRANT UPDATE (status, issues_created, ended_at) ON objective_plans TO agentkernel_app;
GRANT UPDATE (released_at) ON planned_issues TO agentkernel_app;
