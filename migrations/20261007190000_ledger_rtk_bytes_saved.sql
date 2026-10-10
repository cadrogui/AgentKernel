-- E3-S3 (ADR-0029): ahorro de RTK por corrida en el ledger. `rtk gain` corre dentro del sandbox
-- al terminar la CLI; el valor va en el PRIMER asiento de la corrida y NULL en el resto (o en
-- todos si el sandbox no lo informó: modo host, corrida cortada). Sumar por `run_id` da el total.
-- Son bytes aproximados: RTK estima tokens como ceil(caracteres / 4) y se multiplica por 4.
-- La aplicación ya tiene INSERT/SELECT sobre ledger_entries; la tabla sigue append-only.
ALTER TABLE ledger_entries
    ADD COLUMN rtk_bytes_saved bigint CHECK (rtk_bytes_saved >= 0);
