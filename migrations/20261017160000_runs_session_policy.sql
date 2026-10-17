-- E4-S4 (ADR-0051): política resume vs handoff. La decisión la toma el worker con código puro
-- (`ak_domain::decide_session`) antes de lanzar la corrida y queda en la corrida con su motivo.
-- La aplicación ya tiene UPDATE sobre `runs` (20261006120000); estas columnas son de escritura
-- única para que la evidencia de la decisión no cambie después.
--
-- - `wake_mode`/`wake_reason`: decisión y motivo (la lista espeja `SessionReason`).
-- - `workspace_run_id`: corrida dueña del directorio de trabajo que reanuda esta (NULL = el suyo).
--   Solo de una corrida del mismo issue y tenant.
-- - `session_ref` (columna de 20261006120000, sin uso hasta hoy): id de sesión de la CLI. Va a
--   `--resume` como argumento: formato acotado, nunca empieza con `-`.
-- - `context_tokens`: tokens de contexto del último turno del loop principal, salida incluida
--   (tope de la reanudación).
-- - `base_pins`: bases de los verificadores `diff` fijadas al crear el directorio (ADR-0042). Una
--   corrida que reanuda usa las de la dueña del directorio, nunca las vuelve a resolver sobre un
--   repo que ya tocó el agente.

ALTER TABLE runs
    ADD COLUMN wake_mode text,
    ADD COLUMN wake_reason text,
    ADD COLUMN workspace_run_id uuid REFERENCES runs (id),
    ADD COLUMN context_tokens bigint,
    ADD COLUMN base_pins jsonb;

ALTER TABLE runs ADD CONSTRAINT runs_wake_mode_check
    CHECK (wake_mode IS NULL OR wake_mode IN ('resume', 'fresh'));
ALTER TABLE runs ADD CONSTRAINT runs_wake_reason_check CHECK (
    wake_reason IS NULL OR wake_reason IN (
        'warm_same_task', 'disabled', 'no_session_store', 'first_run', 'reset',
        'previous_failed', 'no_session', 'profile_changed', 'l0_changed',
        'workspace_missing', 'cache_cold', 'context_too_large'
    )
);
-- Resume solo con su motivo y un directorio ajeno; fresh nunca con el motivo de resume.
ALTER TABLE runs ADD CONSTRAINT runs_wake_consistent CHECK (
    (wake_mode IS NULL) = (wake_reason IS NULL)
    AND (wake_mode IS NOT NULL OR workspace_run_id IS NULL)
    AND (wake_mode IS DISTINCT FROM 'resume'
         OR (wake_reason = 'warm_same_task' AND workspace_run_id IS NOT NULL))
    AND (wake_mode IS DISTINCT FROM 'fresh'
         OR (wake_reason <> 'warm_same_task' AND workspace_run_id IS NULL))
);
ALTER TABLE runs ADD CONSTRAINT runs_session_ref_format
    CHECK (session_ref IS NULL OR session_ref ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$');
ALTER TABLE runs ADD CONSTRAINT runs_context_tokens_range
    CHECK (context_tokens IS NULL OR context_tokens BETWEEN 0 AND 100000000);
ALTER TABLE runs ADD CONSTRAINT runs_base_pins_shape
    CHECK (base_pins IS NULL OR (jsonb_typeof(base_pins) = 'object'
                                 AND octet_length(base_pins::text) <= 16384));
-- El handoff se acota en el worker a 2.000 tokens estimados (≤ ~16 KiB); esto es la red.
ALTER TABLE runs ADD CONSTRAINT runs_handoff_size
    CHECK (handoff IS NULL OR (jsonb_typeof(handoff) = 'object'
                               AND octet_length(handoff::text) <= 65536));

CREATE FUNCTION runs_session_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    owner runs%ROWTYPE;
BEGIN
    IF (OLD.wake_mode IS NOT NULL AND NEW.wake_mode IS DISTINCT FROM OLD.wake_mode)
        OR (OLD.wake_reason IS NOT NULL AND NEW.wake_reason IS DISTINCT FROM OLD.wake_reason)
        OR (OLD.wake_mode IS NOT NULL
            AND NEW.workspace_run_id IS DISTINCT FROM OLD.workspace_run_id)
        OR (OLD.session_ref IS NOT NULL AND NEW.session_ref IS DISTINCT FROM OLD.session_ref)
        OR (OLD.context_tokens IS NOT NULL
            AND NEW.context_tokens IS DISTINCT FROM OLD.context_tokens)
        OR (OLD.base_pins IS NOT NULL AND NEW.base_pins IS DISTINCT FROM OLD.base_pins) THEN
        RAISE EXCEPTION 'runs: la decisión de sesión de la corrida % es de escritura única', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.workspace_run_id IS NOT NULL
        AND NEW.workspace_run_id IS DISTINCT FROM OLD.workspace_run_id THEN
        SELECT * INTO owner FROM runs WHERE id = NEW.workspace_run_id;
        IF owner.id IS NULL OR owner.id = NEW.id OR owner.issue_id <> NEW.issue_id
            OR owner.tenant_id <> NEW.tenant_id OR owner.workspace_run_id IS NOT NULL THEN
            RAISE EXCEPTION 'runs: el directorio de trabajo es de otra tarea (corrida %)', NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runs_session_write_once
    BEFORE UPDATE OF wake_mode, wake_reason, workspace_run_id, session_ref, context_tokens,
        base_pins ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_session_write_once();
