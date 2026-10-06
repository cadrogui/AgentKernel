-- E1-S3: ingress busca el último evento de una alerta por su fingerprint estable para marcar
-- `alert.repeated` y `escalated`. Solo un índice: `events` se sigue escribiendo únicamente con
-- `append_event`, sin columnas ni grants nuevos.
CREATE INDEX events_subject_fingerprint
    ON events (tenant_id, source, (subject->>'fingerprint'), seq DESC)
    WHERE subject ? 'fingerprint';
