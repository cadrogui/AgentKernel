-- E12-S5 · Modelo del mundo v1 (ADR-0067, patrón CQRS read model).
--
-- Grafo tipado proyectado desde `events` por el consumidor del bus `worldmodel` (ak-worldmodel).
-- Es una proyección: se puede borrar y reconstruir desde el log (`ak_worldmodel::rebuild`), y la
-- reconstrucción da el mismo digest que la proyección incremental. Por eso:
--   - toda columna sale del evento (procedencia `event_id`, `seq`, `occurred_at`, `via` = kind);
--     ninguna tiene `DEFAULT now()` ni ids generados;
--   - un nodo guarda lo del evento de mayor `seq` que lo nombró (último escritor por `seq`) y una
--     arista guarda la primera evidencia (menor `seq`): el resultado no depende del orden de
--     entrega del bus.
-- Los topes de tamaño (deploys e incidentes por servicio, decisiones y procedimientos por
-- tenant, nodos por tipo) viven en el código del consumidor y se aplican igual al reconstruir.
-- La app escribe y borra aquí (es una proyección, no la fuente de verdad); el log no se toca.

CREATE TYPE world_node_kind AS ENUM (
    'service', 'repo', 'env', 'deploy', 'incident', 'decision', 'procedure'
);

CREATE TYPE world_rel AS ENUM (
    'of',          -- deploy -> service
    'in',          -- deploy -> env
    'runs_in',     -- service -> env
    'affects',     -- incident -> service
    'deploys_to',  -- repo -> env
    'depends_on',  -- service -> service
    'built_from',  -- service -> repo
    'about',       -- decision -> service | repo | env
    'applies_to'   -- procedure -> service
);

CREATE TABLE world_nodes (
    tenant_id uuid NOT NULL,
    kind world_node_kind NOT NULL,
    key text NOT NULL CHECK (char_length(key) BETWEEN 1 AND 200),
    attrs jsonb NOT NULL CHECK (jsonb_typeof(attrs) = 'object' AND octet_length(attrs::text) <= 4096),
    event_id uuid NOT NULL,
    seq bigint NOT NULL,
    occurred_at timestamptz NOT NULL,
    via text NOT NULL,
    PRIMARY KEY (tenant_id, kind, key)
);

-- Último deploy sano de un servicio (criterio 2: < 50 ms con 50 deploys) y los deploys e
-- incidentes de un servicio, por orden del log.
CREATE INDEX world_nodes_scoped ON world_nodes (tenant_id, kind, (attrs->>'service'), seq DESC);
CREATE INDEX world_nodes_healthy_deploys ON world_nodes (tenant_id, (attrs->>'service'), seq DESC)
    WHERE kind = 'deploy' AND attrs->>'outcome' = 'healthy';

CREATE TABLE world_edges (
    tenant_id uuid NOT NULL,
    from_kind world_node_kind NOT NULL,
    from_key text NOT NULL,
    rel world_rel NOT NULL,
    to_kind world_node_kind NOT NULL,
    to_key text NOT NULL,
    event_id uuid NOT NULL,
    seq bigint NOT NULL,
    occurred_at timestamptz NOT NULL,
    via text NOT NULL,
    PRIMARY KEY (tenant_id, from_kind, from_key, rel, to_kind, to_key)
);
CREATE INDEX world_edges_to ON world_edges (tenant_id, to_kind, to_key);

GRANT SELECT, INSERT, UPDATE, DELETE ON world_nodes, world_edges TO agentkernel_app;
