-- T-16b (ADR-0074 §5.3): un issue bloqueado porque falló la publicación (`git push`) de la rama
-- del issue desde el espejo (falla permanente, reintentos agotados o credencial denegada). Va sola:
-- un valor nuevo de enum no se puede usar en la misma transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'push_failed';
