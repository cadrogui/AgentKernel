-- T-13b (ADR-0075 §5): valor nuevo de `requeue_reason` en su propia migración.
-- En Postgres un valor recién agregado a un enum no puede usarse en la misma transacción.
--   requeue_reason 'platform_halted'  la verificación se cortó por parada de emergencia.
ALTER TYPE requeue_reason ADD VALUE IF NOT EXISTS 'platform_halted';
