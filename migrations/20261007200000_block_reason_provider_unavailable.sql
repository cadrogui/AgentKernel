-- E4-S3 (ADR-0030): un issue que agota sus intentos por fallas transitorias del proveedor
-- (529, 5xx) queda bloqueado con un motivo propio, distinto del lease agotado por
-- infraestructura del worker.
ALTER TYPE block_reason ADD VALUE IF NOT EXISTS 'provider_unavailable';
