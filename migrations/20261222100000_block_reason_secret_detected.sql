-- T-14 (ADR-0074 §5.2): un issue bloqueado porque el escaneo previo a publicar encontró secretos
-- o una entrada `.home` en la raíz de la rama del issue (H53). Va sola: un valor nuevo de enum no
-- se puede usar en la misma transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'secret_detected';
