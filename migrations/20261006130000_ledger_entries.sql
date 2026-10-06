-- Ledger de uso (E5-S1, docs/ARCHITECTURE.md §7 y §8.2, ADR-0010).
-- Cada asiento congela su price_version: los reportes históricos no cambian al
-- actualizar policies/prices.toml. Append-only: un trigger rechaza UPDATE y DELETE.
--
-- PENDIENTE AL INTEGRAR: run_id queda sin FK porque la tabla runs la crea otra
-- rama en paralelo. El coordinador agrega
--   ALTER TABLE ledger_entries ADD CONSTRAINT ledger_entries_run_id_fkey
--     FOREIGN KEY (run_id) REFERENCES runs (id);
-- en una migración posterior a la de runs.
--
-- PERMISOS: el usuario de la aplicación solo debe tener INSERT y SELECT sobre
-- ledger_entries (nunca UPDATE, DELETE ni TRUNCATE). Los GRANT los agrega el
-- coordinador al integrar con el rol de aplicación de store; el trigger de abajo
-- es la segunda barrera.
--
-- unpriced: asiento de respaldo para un modelo sin precio en la tabla (nunca se
-- descarta un uso, invariante 3). Tokens crudos completos, weighted_tokens con el
-- r_out máximo de la tabla y cost_micros NULL salvo que el proveedor lo informe.
CREATE TABLE ledger_entries (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          uuid        NOT NULL,
    run_id             uuid        NOT NULL,
    role               text        NOT NULL,
    profile            text        NOT NULL,
    provider           text        NOT NULL,
    model              text        NOT NULL,
    input_tokens       bigint      NOT NULL CHECK (input_tokens >= 0),
    cache_write_tokens bigint      NOT NULL CHECK (cache_write_tokens >= 0),
    cache_write_ttl    text        NOT NULL CHECK (cache_write_ttl IN ('5m', '1h', 'none')),
    cache_read_tokens  bigint      NOT NULL CHECK (cache_read_tokens >= 0),
    output_tokens      bigint      NOT NULL CHECK (output_tokens >= 0),
    weighted_tokens    bigint      NOT NULL CHECK (weighted_tokens >= 0),
    cost_micros        bigint      CHECK (cost_micros >= 0),
    unpriced           boolean     NOT NULL DEFAULT false,
    price_version      text        NOT NULL CHECK (price_version <> ''),
    recorded_at        timestamptz NOT NULL DEFAULT now(),
    CHECK (cache_write_ttl <> 'none' OR cache_write_tokens = 0),
    CHECK (unpriced OR cost_micros IS NOT NULL)
);

CREATE INDEX ledger_entries_tenant_recorded_idx ON ledger_entries (tenant_id, recorded_at);
CREATE INDEX ledger_entries_run_idx ON ledger_entries (run_id);
CREATE INDEX ledger_entries_role_recorded_idx ON ledger_entries (tenant_id, role, recorded_at);

CREATE FUNCTION ledger_entries_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ledger_entries es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER ledger_entries_no_update_delete
    BEFORE UPDATE OR DELETE ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();

CREATE TRIGGER ledger_entries_no_truncate
    BEFORE TRUNCATE ON ledger_entries
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_entries_immutable();
