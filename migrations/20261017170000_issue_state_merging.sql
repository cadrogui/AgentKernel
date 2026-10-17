-- E8-S5 (ADR-0052): estado `merging` (verificado, espera el merge en la forja) y motivo de
-- bloqueo `merge_blocked`. Van solos: un valor nuevo de enum no se puede usar en la misma
-- transacción en la que se agrega.
ALTER TYPE issue_state ADD VALUE IF NOT EXISTS 'merging' BEFORE 'done';
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'merge_blocked';
