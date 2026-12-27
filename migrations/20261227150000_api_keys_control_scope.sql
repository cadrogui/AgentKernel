-- RH-20 (H23) · Scope propio `control` para pausar, reanudar y resetear el breaker.
--
-- Separa el control operativo de pausa/reset del scope `operate` (que usa el adaptador de Slack
-- para comentarios y asociación de hilos). Una key solo con `operate` ya no puede pausar,
-- reanudar ni resetear breakers.

ALTER TABLE api_keys DROP CONSTRAINT api_keys_scopes_check;

ALTER TABLE api_keys ADD CONSTRAINT api_keys_scopes_check CHECK (
    cardinality(scopes) > 0
    AND scopes <@ ARRAY['read', 'operate', 'approve', 'control']::text[]
);
