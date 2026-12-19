-- T-09b (ADR-0074 §4): un issue bloqueado porque no se pudo guardar la rama del issue al espejo
-- al cerrar una corrida. Va sola: un valor nuevo de enum no se puede usar en la misma transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'repo_save_failed';
