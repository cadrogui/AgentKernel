-- E7-S1 · Mapeo hilo↔issue de los canales (ADR-0027).
--
-- Un issue tiene a lo sumo un hilo por canal y un hilo pertenece a un solo issue. El mapeo es
-- inmutable: la aplicación (el adaptador, vía la API) solo lo lee y lo crea. Cambiar o borrar
-- un mapeo es una operación del dueño de la base.

CREATE TABLE channel_threads (
    tenant_id uuid NOT NULL,
    issue_id uuid NOT NULL REFERENCES issues (id),
    channel text NOT NULL CHECK (channel IN ('slack', 'teams')),
    -- Slack: id del canal (`C…`); Teams: id de la conversación.
    conversation text NOT NULL CHECK (conversation ~ '^[A-Za-z0-9._:@-]{1,200}$'),
    -- Slack: `ts` del mensaje raíz del hilo.
    thread text NOT NULL CHECK (thread ~ '^[A-Za-z0-9._:@-]{1,200}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, issue_id, channel),
    UNIQUE (tenant_id, channel, conversation, thread)
);

REVOKE ALL ON channel_threads FROM PUBLIC;
GRANT SELECT, INSERT ON channel_threads TO agentkernel_app;
