-- T-09b (ADR-0074 §4): registro del repositorio clonado por la plataforma en la corrida y del
-- commit guardado en `refs/heads/ak/issue-<id>` del espejo al cerrar la corrida. Ambas columnas
-- nacen vacías y son de escritura única (trigger propio, sin redefinir ninguna función existente).
-- `agentkernel_app` ya tiene `SELECT, INSERT, UPDATE` sobre `runs` (20261006120000); las guardas
-- de escritura única impiden alterar los valores una vez fijados.

ALTER TABLE runs
    ADD COLUMN workspace_repo text,
    ADD COLUMN saved_commit text;

ALTER TABLE runs
    ADD CONSTRAINT runs_workspace_repo_len
        CHECK (workspace_repo IS NULL OR (char_length(workspace_repo) BETWEEN 1 AND 100)),
    ADD CONSTRAINT runs_saved_commit_format
        CHECK (saved_commit IS NULL OR saved_commit ~ '^[0-9a-f]{40}$');

CREATE FUNCTION runs_repo_save_write_once() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.workspace_repo IS NOT NULL OR NEW.saved_commit IS NOT NULL THEN
            RAISE EXCEPTION 'runs: workspace_repo y saved_commit nacen vacíos'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.workspace_repo IS NOT NULL
        AND NEW.workspace_repo IS DISTINCT FROM OLD.workspace_repo THEN
        RAISE EXCEPTION 'runs.workspace_repo es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.saved_commit IS NOT NULL
        AND NEW.saved_commit IS DISTINCT FROM OLD.saved_commit THEN
        RAISE EXCEPTION 'runs.saved_commit es de escritura única (corrida %)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runs_repo_save_write_once
    BEFORE INSERT OR UPDATE OF workspace_repo, saved_commit ON runs
    FOR EACH ROW EXECUTE FUNCTION runs_repo_save_write_once();
