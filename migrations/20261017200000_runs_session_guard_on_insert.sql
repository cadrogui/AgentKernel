-- QA de E4-S4 (ADR-0051): la guarda de `runs_session_write_once` (el directorio que se reanuda
-- es de una corrida original del mismo issue y tenant) solo corría en UPDATE: la aplicación, que
-- tiene INSERT sobre `runs`, podía crear una corrida que ya naciera reanudando el directorio de
-- otro issue. La función ya trata OLD nulo (en INSERT, OLD es NULL y sus campos también).

CREATE TRIGGER runs_session_guard_on_insert
    BEFORE INSERT ON runs
    FOR EACH ROW
    WHEN (NEW.workspace_run_id IS NOT NULL)
    EXECUTE FUNCTION runs_session_write_once();
