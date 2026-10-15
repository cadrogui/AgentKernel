-- E7-S5 (ADR-0034 §4): un issue bloqueado porque la corrida pidió criterio humano
-- (`AK-NEEDS-HUMAN`). Va sola: un valor nuevo de enum no se puede usar en la misma transacción.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'needs_human';
