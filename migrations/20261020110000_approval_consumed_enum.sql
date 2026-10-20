-- H21 (ADR-0062): aprobación R3 de un solo uso. Valor de enum nuevo, solo en su migración: un
-- valor nuevo no se puede usar en la misma transacción en la que se agrega.
--   approval_state 'consumed'   la aprobación se entregó a una corrida (pep.json y credencial R3).
ALTER TYPE approval_state ADD VALUE IF NOT EXISTS 'consumed';
