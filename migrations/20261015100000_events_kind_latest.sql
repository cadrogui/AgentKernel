-- E5-S5 (ADR-0036 §3): el chequeo de retiro de modelos pregunta cada hora por el último evento
-- de un kind del tenant (`events::latest_of_kind`). Sin índice, eso recorre el log entero.
CREATE INDEX events_tenant_kind_seq ON events (tenant_id, kind, seq DESC);
