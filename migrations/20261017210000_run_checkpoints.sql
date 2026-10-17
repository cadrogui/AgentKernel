-- E7-S7 (ADR-0033 §4, ADR-0036 §1, ADR-0053): checkpoints de corrida y estado final declarado.
--
-- 1. `run_checkpoints`: una fila por `AK-CHECKPOINT` aceptado. El driver ya acotó (200
--    caracteres, uno cada 60 s, 20 por corrida) y redactó; la base vuelve a acotar lo que no
--    depende del reloj del worker: largo, controles, tope por corrida, orden (`seq` 1..20 sin
--    huecos) y que la corrida siga abierta. Append-only en las dos caras (L-067). El texto es
--    dato de terceros: nadie decide nada con él.
-- 2. `runs.declared_status` / `runs.declared_reason`: la línea `AK-STATUS` del texto final, de
--    escritura única y solo en una corrida abierta (se fija antes de cerrarla).

CREATE TABLE run_checkpoints (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  uuid        NOT NULL,
    run_id     uuid        NOT NULL REFERENCES runs (id),
    issue_id   uuid        NOT NULL REFERENCES issues (id),
    seq        smallint    NOT NULL CHECK (seq BETWEEN 1 AND 20),
    -- COALESCE: un CHECK que da NULL pasa (L-290).
    text       text        NOT NULL CHECK (COALESCE(
        char_length(text) BETWEEN 1 AND 200
        AND text !~ '[[:cntrl:]]'
        AND text = btrim(text), false)
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, seq)
);

CREATE INDEX run_checkpoints_issue ON run_checkpoints (issue_id, id DESC);

CREATE FUNCTION run_checkpoints_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_run public.runs%ROWTYPE;
    v_last smallint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'run_checkpoints es append-only: % no permitido', TG_OP
            USING ERRCODE = 'restrict_violation';
    END IF;
    -- El lock de la corrida serializa dos inserciones de la misma corrida (orden de locks:
    -- run antes que el contador del log, ADR-0014).
    SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.run_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'run_checkpoints: la corrida % no existe', NEW.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_run.ended_at IS NOT NULL
        OR v_run.state NOT IN ('starting', 'running', 'awaiting_tool') THEN
        RAISE EXCEPTION 'run_checkpoints: la corrida % ya terminó', NEW.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT max(c.seq) INTO v_last FROM public.run_checkpoints c WHERE c.run_id = NEW.run_id;
    IF NEW.seq <> COALESCE(v_last, 0) + 1 THEN
        RAISE EXCEPTION 'run_checkpoints: seq % fuera de orden (último %)', NEW.seq, v_last
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.tenant_id := v_run.tenant_id;
    NEW.issue_id := v_run.issue_id;
    NEW.created_at := now();
    RETURN NEW;
END
$$;

CREATE TRIGGER run_checkpoints_guard
    BEFORE INSERT OR UPDATE OR DELETE ON run_checkpoints
    FOR EACH ROW EXECUTE FUNCTION run_checkpoints_guard();

CREATE TRIGGER run_checkpoints_no_truncate
    BEFORE TRUNCATE ON run_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION run_checkpoints_guard();

REVOKE ALL ON run_checkpoints FROM PUBLIC;
GRANT SELECT, INSERT ON run_checkpoints TO agentkernel_app;

-- 2 ---------------------------------------------------------------------------------------
ALTER TABLE runs
    ADD COLUMN declared_status text CHECK (
        declared_status IN ('done', 'done_with_concerns', 'blocked', 'needs_context')
    ),
    -- Columna opcional: el COALESCE de L-290 va detrás del IS NULL, si no ninguna fila nace.
    ADD COLUMN declared_reason text CHECK (declared_reason IS NULL OR COALESCE(
        char_length(declared_reason) <= 300 AND declared_reason !~ '[[:cntrl:]]', false)
    );

CREATE FUNCTION runs_declared_status_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.declared_status IS NOT NULL OR NEW.declared_reason IS NOT NULL THEN
            RAISE EXCEPTION 'runs: el estado declarado nace vacío'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.declared_status IS DISTINCT FROM OLD.declared_status
        OR NEW.declared_reason IS DISTINCT FROM OLD.declared_reason THEN
        IF OLD.declared_status IS NOT NULL OR OLD.ended_at IS NOT NULL
            OR NEW.declared_status IS NULL OR NEW.declared_reason IS NULL THEN
            RAISE EXCEPTION 'runs: el estado declarado se fija una vez, completo y con la corrida abierta'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER runs_declared_status_guard BEFORE INSERT OR UPDATE ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_declared_status_guard();
