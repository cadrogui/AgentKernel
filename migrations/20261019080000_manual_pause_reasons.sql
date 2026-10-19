-- E7-S4 (ADR-0060): pausa manual de un rol o de un issue, pedida por un humano (`/ak pause`,
-- `akctl pause`). Va sola en su migración: un valor nuevo de un enum no se puede usar en la misma
-- transacción en la que se agrega.
ALTER TYPE role_pause_reason ADD VALUE IF NOT EXISTS 'manual';
ALTER TYPE issue_pause_reason ADD VALUE IF NOT EXISTS 'manual';
