-- E12-S4 · Hooks salientes (ADR-0032).
--
-- 1. `hook_subscriptions`: destinos que registra un humano con el rol administrativo
--    (`create_hook_subscription` / `disable_hook_subscription`, SECURITY DEFINER). La app solo
--    lee (L-077): un agente con la credencial de la app no da de alta destinos. El secreto de
--    firma no vive acá (`AK_OUTHOOK_SECRET_<NOMBRE>`).
-- 2. `hook_deliveries`: una fila por (suscripción, evento), creada por el consumidor
--    `hooks.outbound` en la transacción en que reclama el evento. La guarda de INSERT verifica
--    que el evento le corresponda a la suscripción (tenant, kind, seq) y el estado inicial; la de
--    UPDATE, que `delivered` y `dead` son finales y que los intentos suben de a uno (L-067).

CREATE FUNCTION hook_kinds_valid(p_kinds text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE
AS $$
    SELECT p_kinds IS NOT NULL
        AND cardinality(p_kinds) BETWEEN 1 AND 32
        AND NOT EXISTS (
            SELECT 1 FROM unnest(p_kinds) k
            WHERE k IS NULL
               OR k !~ '^(issue|run|approval|objective)(\.[a-z0-9_]+)*\.(\*|[a-z0-9_]+)$'
        )
$$;

-- Patrón exacto o `prefijo.*` (todo lo que empieza con `prefijo.`).
CREATE FUNCTION hook_kind_matches(p_kinds text[], p_kind text) RETURNS boolean
LANGUAGE sql IMMUTABLE
AS $$
    SELECT EXISTS (
        SELECT 1 FROM unnest(p_kinds) k
        WHERE k = p_kind
           OR (right(k, 2) = '.*' AND starts_with(p_kind, left(k, -1)))
    )
$$;

CREATE TABLE hook_subscriptions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    -- Nombre estable: de él sale la variable del secreto (`AK_OUTHOOK_SECRET_<NOMBRE>`).
    name text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
    -- Sin userinfo (credenciales en la URL) ni fragmento.
    url text NOT NULL CHECK (
        length(url) <= 2048 AND url ~ '^https?://[^/?#@[:space:]]+(/[^#[:space:]]*)?$'
    ),
    kinds text[] NOT NULL CHECK (hook_kinds_valid(kinds)),
    -- Solo se entregan eventos posteriores al alta: una suscripción nueva no recibe la historia.
    from_seq bigint NOT NULL CHECK (from_seq >= 0),
    created_by text NOT NULL CHECK (btrim(created_by) <> '' AND length(created_by) <= 200),
    created_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    disabled_by text,
    CONSTRAINT hook_subscriptions_disabled_with_who
        CHECK ((disabled_at IS NULL) = (disabled_by IS NULL))
);

CREATE FUNCTION hook_subscriptions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.disabled_at IS NOT NULL OR NEW.disabled_by IS NOT NULL THEN
            RAISE EXCEPTION 'hook_subscriptions: una suscripción nace habilitada'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.name <> OLD.name
        OR NEW.url <> OLD.url OR NEW.kinds <> OLD.kinds OR NEW.from_seq <> OLD.from_seq
        OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'hook_subscriptions: solo se puede deshabilitar'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.disabled_at IS NOT NULL THEN
        RAISE EXCEPTION 'hook_subscriptions: una suscripción deshabilitada no vuelve'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.disabled_at IS NULL OR NEW.disabled_by IS NULL OR btrim(NEW.disabled_by) = '' THEN
        RAISE EXCEPTION 'hook_subscriptions: deshabilitar exige momento y quién'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER hook_subscriptions_guard BEFORE INSERT OR UPDATE ON hook_subscriptions
    FOR EACH ROW EXECUTE FUNCTION hook_subscriptions_guard();

REVOKE ALL ON hook_subscriptions FROM PUBLIC;
GRANT SELECT ON hook_subscriptions TO agentkernel_app;

CREATE FUNCTION create_hook_subscription(
    p_tenant_id uuid,
    p_name text,
    p_url text,
    p_kinds text[],
    p_by text
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id uuid := gen_random_uuid();
    v_from bigint;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'create_hook_subscription exige quién la registra'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT c.last_seq INTO v_from FROM public.event_seq c;
    INSERT INTO public.hook_subscriptions (id, tenant_id, name, url, kinds, from_seq, created_by)
    VALUES (v_id, p_tenant_id, p_name, p_url,
        (SELECT array_agg(DISTINCT k ORDER BY k) FROM unnest(p_kinds) k), v_from, p_by);
    -- Contador del log al final (orden de locks, ADR-0014). Nunca la URL: puede llevar un token.
    PERFORM public.append_event(
        gen_random_uuid(), p_tenant_id, 'internal', 'hook_subscription.created',
        'hook_subscription.created:' || v_id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('subscription_id', v_id, 'name', p_name, 'kinds', to_jsonb(p_kinds),
            'by', p_by),
        'internal:hook_subscriptions/' || v_id
    );
    RETURN v_id;
END
$$;

-- `false` si no hay una suscripción habilitada con ese nombre.
CREATE FUNCTION disable_hook_subscription(p_name text, p_by text) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.hook_subscriptions%ROWTYPE;
BEGIN
    IF p_by IS NULL OR btrim(p_by) = '' THEN
        RAISE EXCEPTION 'disable_hook_subscription exige quién la deshabilita'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE public.hook_subscriptions SET disabled_at = now(), disabled_by = p_by
    WHERE name = p_name AND disabled_at IS NULL
    RETURNING * INTO v;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'hook_subscription.disabled',
        'hook_subscription.disabled:' || v.id, gen_random_uuid(), now(), '{}'::jsonb,
        jsonb_build_object('subscription_id', v.id, 'name', v.name, 'by', p_by),
        'internal:hook_subscriptions/' || v.id
    );
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION create_hook_subscription(uuid, text, text, text[], text) FROM PUBLIC;
REVOKE ALL ON FUNCTION disable_hook_subscription(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION create_hook_subscription(uuid, text, text, text[], text)
    TO agentkernel_admin;
GRANT EXECUTE ON FUNCTION disable_hook_subscription(text, text) TO agentkernel_admin;

CREATE TYPE hook_delivery_state AS ENUM ('pending', 'delivered', 'dead');

CREATE TABLE hook_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subscription_id uuid NOT NULL REFERENCES hook_subscriptions (id),
    event_id uuid NOT NULL REFERENCES events (id),
    tenant_id uuid NOT NULL,
    seq bigint NOT NULL,
    state hook_delivery_state NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    -- Arriendo del intento en curso: si el despachador muere, vence y otro reintenta.
    leased_until timestamptz,
    last_status integer CHECK (last_status BETWEEN 100 AND 599),
    -- Sin URL ni cuerpo: lo escribe el despachador, acotado.
    last_error text CHECK (length(last_error) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    UNIQUE (subscription_id, event_id),
    CONSTRAINT hook_deliveries_finished CHECK ((state = 'pending') = (finished_at IS NULL))
);
CREATE INDEX hook_deliveries_queue ON hook_deliveries (subscription_id, seq)
    WHERE state = 'pending';
CREATE INDEX hook_deliveries_dead ON hook_deliveries (tenant_id, finished_at DESC, id DESC)
    WHERE state = 'dead';

CREATE FUNCTION hook_deliveries_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    s public.hook_subscriptions%ROWTYPE;
    e record;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NEW.attempts <> 0 OR NEW.leased_until IS NOT NULL
            OR NEW.last_status IS NOT NULL OR NEW.last_error IS NOT NULL
            OR NEW.finished_at IS NOT NULL THEN
            RAISE EXCEPTION 'hook_deliveries: una entrega nace pendiente y sin intentos'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.created_at := now();
        NEW.next_attempt_at := now();
        SELECT * INTO s FROM public.hook_subscriptions WHERE id = NEW.subscription_id;
        SELECT ev.tenant_id, ev.seq, ev.kind INTO e FROM public.events ev
        WHERE ev.id = NEW.event_id;
        IF s.id IS NULL OR s.disabled_at IS NOT NULL OR e.seq IS NULL
            OR s.tenant_id <> NEW.tenant_id OR e.tenant_id <> NEW.tenant_id
            OR e.seq <> NEW.seq OR e.seq <= s.from_seq
            OR NOT public.hook_kind_matches(s.kinds, e.kind) THEN
            RAISE EXCEPTION 'hook_deliveries: el evento no corresponde a la suscripción'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.subscription_id <> OLD.subscription_id
        OR NEW.event_id <> OLD.event_id OR NEW.tenant_id <> OLD.tenant_id
        OR NEW.seq <> OLD.seq OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'hook_deliveries: solo cambia el estado de la entrega'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'hook_deliveries: una entrega % es final', OLD.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.attempts <> OLD.attempts AND NEW.attempts <> OLD.attempts + 1 THEN
        RAISE EXCEPTION 'hook_deliveries: los intentos suben de a uno'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state <> 'pending' THEN
        IF NEW.attempts <> OLD.attempts + 1 THEN
            RAISE EXCEPTION 'hook_deliveries: cerrar una entrega es un intento'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.finished_at := now();
        NEW.leased_until := NULL;
    ELSIF NEW.finished_at IS NOT NULL THEN
        RAISE EXCEPTION 'hook_deliveries: una entrega pendiente no termina'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER hook_deliveries_guard BEFORE INSERT OR UPDATE ON hook_deliveries
    FOR EACH ROW EXECUTE FUNCTION hook_deliveries_guard();

REVOKE ALL ON hook_deliveries FROM PUBLIC;
GRANT SELECT ON hook_deliveries TO agentkernel_app;
GRANT INSERT (subscription_id, event_id, tenant_id, seq) ON hook_deliveries TO agentkernel_app;
GRANT UPDATE (state, attempts, next_attempt_at, leased_until, last_status, last_error,
    finished_at) ON hook_deliveries TO agentkernel_app;
