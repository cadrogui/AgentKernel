-- E4-S6, QA D1/D5: como vale la última fila del rol, una fila nueva no puede servir para
-- levantar ni acortar un hold a voluntad de la app.
-- - `release`: solo si el hold vigente del rol ya venció y hay una observación `allowed` del
--   perfil posterior al vencimiento.
-- - Un hold nuevo no acorta ni afloja un `usage_limit` vigente (mismo `until` o más tarde y
--   `min_priority` igual o mayor).
-- - La sonda cuenta los jobs arrendados de todo rol que alguna vez tuvo un hold del perfil.

CREATE OR REPLACE FUNCTION role_holds_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_last role_holds%ROWTYPE;
BEGIN
    NEW.created_at := now();
    SELECT * INTO v_last FROM role_holds h
    WHERE h.tenant_id = NEW.tenant_id AND h.role = NEW.role
    ORDER BY h.seq DESC LIMIT 1;
    IF NEW.reason = 'release' THEN
        NEW.until := now();
        IF v_last.id IS NULL OR v_last.min_priority = 0 OR v_last.until > now()
            OR NOT EXISTS (
                SELECT 1 FROM provider_quota q
                WHERE q.tenant_id = NEW.tenant_id AND q.profile = v_last.profile
                  AND q.status IN ('allowed', 'allowed_warning')
                  AND q.observed_at > v_last.until
            ) THEN
            RAISE EXCEPTION 'role_holds: release sin hold vencido ni observación allowed posterior'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.until <= now() OR NEW.until > now() + interval '8 days' THEN
        RAISE EXCEPTION 'role_holds: until fuera de rango (futuro, hasta 8 días)'
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_last.reason = 'usage_limit' AND v_last.until > now()
        AND (NEW.until < v_last.until OR NEW.min_priority < v_last.min_priority) THEN
        RAISE EXCEPTION 'role_holds: no se acorta ni afloja un hold usage_limit vigente'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION quota_probe_busy(p_tenant_id uuid, p_role text, p_now timestamptz)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    WITH last AS (
        SELECT h.profile, h.until, h.min_priority FROM role_holds h
        WHERE h.tenant_id = p_tenant_id AND h.role = p_role
        ORDER BY h.seq DESC LIMIT 1
    )
    SELECT EXISTS (
        SELECT 1 FROM last l
        WHERE l.min_priority > 0 AND l.until <= p_now
          AND NOT EXISTS (
              SELECT 1 FROM provider_quota q
              WHERE q.tenant_id = p_tenant_id AND q.profile = l.profile
                AND q.observed_at > l.until
          )
          AND EXISTS (
              SELECT 1 FROM jobs j2
              WHERE j2.tenant_id = p_tenant_id AND j2.state = 'leased'
                AND EXISTS (
                    SELECT 1 FROM role_holds h2
                    WHERE h2.tenant_id = p_tenant_id AND h2.role = j2.role
                      AND h2.profile = l.profile
                )
          )
    )
$$;
