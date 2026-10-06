-- Re-QA de E2-S3/E2-S5: los topes por issue los impone la base, no solo el scheduler.
--
-- - `max_attempts`: corridas verificadas fallidas toleradas (`attempts`). `issues::apply`
--   convierte la falla que llega al tope en `AttemptsExhausted`; el CHECK es la red.
-- - `pending_reentries`: vueltas verifying → queued por eventos llegados durante la corrida
--   (`PendingEvents`). Se reinicia al cerrar, al reabrir y con un evento que llega fuera de una
--   corrida. Al pasar `max_pending_reentries`, el issue va a `blocked` con motivo explícito.
-- - `block_reason`: por qué está bloqueado; existe si y solo si el estado es `blocked`.

CREATE TYPE block_reason AS ENUM (
    'approval_denied', 'human_cancel', 'lease_exhausted', 'pending_events_limit'
);

ALTER TABLE issues
    ADD COLUMN max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    ADD COLUMN pending_reentries integer NOT NULL DEFAULT 0 CHECK (pending_reentries >= 0),
    ADD COLUMN max_pending_reentries integer NOT NULL DEFAULT 3
        CHECK (max_pending_reentries >= 0),
    ADD COLUMN block_reason block_reason,
    ADD CONSTRAINT issues_attempts_capped CHECK (attempts <= max_attempts),
    ADD CONSTRAINT issues_reentries_capped CHECK (pending_reentries <= max_pending_reentries),
    ADD CONSTRAINT issues_block_reason_iff_blocked CHECK (
        (state = 'blocked') = (block_reason IS NOT NULL)
    );
