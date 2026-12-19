-- T-08 (ADR-0074 §3, H37): un issue bloqueado porque se agotaron los intentos al sincronizar
-- o clonar el repositorio registrado (origen caído o inaccesible). Va sola: un valor nuevo de
-- enum no se puede usar en la misma transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'repo_unavailable';
