-- Correcciones de QA sobre E1-S1, E2-S3 y E2-S5.
--
-- 1. Frontera real del rol de la aplicación: `agentkernel_app` es un usuario LOGIN propio
--    (su contraseña la fija el aprovisionamiento: en dev, `scripts/db-app-user.sh`), no un
--    `SET ROLE` sobre la sesión del dueño. No escribe `events` ni `event_seq` directamente:
--    el único camino es `append_event`, SECURITY DEFINER con search_path fijo.
-- 2. Motivo de reencolado registrado en el issue y copiado al job (E2-S5): un wake ocioso
--    es un lease cuyo job no tiene ni evento nuevo ni motivo de reencolado.
-- 3. A lo sumo un job activo (queued o leased) por issue, garantizado por índice.

REVOKE INSERT ON events FROM agentkernel_app;
REVOKE UPDATE ON event_seq FROM agentkernel_app;
-- Defensa: nadie salvo el dueño crea objetos en public (default desde Postgres 15).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE OR REPLACE FUNCTION append_event(
    p_id uuid,
    p_tenant_id uuid,
    p_source event_source,
    p_kind text,
    p_dedupe_key text,
    p_correlation_id uuid,
    p_occurred_at timestamptz,
    p_subject jsonb,
    p_payload jsonb,
    p_raw_ref text
) RETURNS TABLE (out_id uuid, out_seq bigint, out_inserted boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_last bigint;
BEGIN
    -- Orden de locks: el contador siempre es el último lock de la transacción (ADR-0014).
    SELECT c.last_seq INTO v_last FROM public.event_seq c FOR UPDATE;

    RETURN QUERY
        SELECT e.id, e.seq, false FROM public.events e
        WHERE e.tenant_id = p_tenant_id AND e.dedupe_key = p_dedupe_key;
    IF FOUND THEN
        RETURN;
    END IF;

    INSERT INTO public.events (
        id, tenant_id, seq, source, kind, dedupe_key, correlation_id, occurred_at,
        subject, payload, raw_ref
    ) VALUES (
        p_id, p_tenant_id, v_last + 1, p_source, p_kind, p_dedupe_key, p_correlation_id,
        p_occurred_at, p_subject, p_payload, p_raw_ref
    );
    UPDATE public.event_seq SET last_seq = v_last + 1;

    RETURN QUERY SELECT p_id, v_last + 1, true;
END
$$;

REVOKE ALL ON FUNCTION append_event(
    uuid, uuid, event_source, text, text, uuid, timestamptz, jsonb, jsonb, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION append_event(
    uuid, uuid, event_source, text, text, uuid, timestamptz, jsonb, jsonb, text
) TO agentkernel_app;

CREATE TYPE requeue_reason AS ENUM ('approval_granted', 'recoverable_failure', 'reset', 'reopen');

-- Se fija al volver a `queued` por una de esas razones y se consume al crear el job.
ALTER TABLE issues ADD COLUMN requeue_reason requeue_reason;

ALTER TABLE jobs
    ADD COLUMN requeue_reason requeue_reason,
    -- `issues.handled_seq` en el momento de crear el job: el job tiene evento nuevo si
    -- `trigger_seq > handled_seq_before`.
    ADD COLUMN handled_seq_before bigint NOT NULL DEFAULT 0;
COMMENT ON COLUMN jobs.trigger IS 'Motivo declarado al crear el job; el wake ocioso se mide con trigger_seq, handled_seq_before y requeue_reason.';

DROP INDEX jobs_one_leased_per_issue;
DROP INDEX jobs_issue_active;
CREATE UNIQUE INDEX jobs_one_active_per_issue ON jobs (issue_id)
    WHERE state IN ('queued', 'leased');

-- Accionable = sin job activo y con motivo: evento nuevo (open o queued) o reencolado con
-- motivo registrado. Un issue `queued` sin motivo no despierta a nadie.
CREATE OR REPLACE FUNCTION issue_is_actionable(i issues) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT (
        (i.state IN ('open', 'queued') AND i.last_event_seq > i.handled_seq)
        OR (i.state = 'queued' AND i.requeue_reason IS NOT NULL)
    )
    AND NOT EXISTS (
        SELECT 1 FROM jobs j
        WHERE j.issue_id = i.id AND j.state IN ('queued', 'leased')
    )
$$;
