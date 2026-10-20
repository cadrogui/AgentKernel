-- Paquete de incidente (E12-S2, ADR-0070): lo arma el worker en el primer wake de un issue que
-- nació de una alerta y lo reusa en los siguientes. Uno por issue; nadie lo actualiza.
CREATE TABLE incident_packages (
    issue_id uuid PRIMARY KEY REFERENCES issues (id),
    tenant_id uuid NOT NULL,
    origin_event_id uuid NOT NULL,
    package jsonb NOT NULL CHECK (jsonb_typeof(package) = 'object' AND octet_length(package::text) <= 65536),
    tokens integer NOT NULL CHECK (tokens >= 0 AND tokens <= 4000),
    build_ms integer NOT NULL CHECK (build_ms >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- El tenant es el del issue: la app no puede adjuntar un paquete a un issue de otro tenant.
CREATE FUNCTION incident_packages_tenant() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    SELECT i.tenant_id INTO STRICT NEW.tenant_id FROM issues i WHERE i.id = NEW.issue_id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER incident_packages_tenant
    BEFORE INSERT ON incident_packages
    FOR EACH ROW EXECUTE FUNCTION incident_packages_tenant();

GRANT SELECT, INSERT ON incident_packages TO agentkernel_app;
