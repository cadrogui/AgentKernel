-- T-18c-1 (ADR-0077 §4.2, §4.5 y §6): estado `awaiting_pr`, tabla `pr_watches`, índices,
-- topes de vueltas de revisión en `issues`, guardas y función `settle_pr_closure_for_issue`.
--
-- Redefiniciones a partir de la última versión vigente de cada función:
-- - `issue_state_edge_allowed`: `20261218120000_tool_jobs_repo_save.sql`
-- - `issues_insert_guard`:      `20261007130000_budgets_and_breaker.sql`
-- - `issues_guard`:             `20261017170100_merge_requests.sql`
-- - `reopen_issue`:             `20261007150100_reopen_proves_the_key.sql`
-- - `reopen_issue_with_key`:    `20261015150100_agent_state_and_notifications.sql`
-- - `agent_visible_state`:      `20261019120100_tool_jobs.sql`

-- 1. Columnas de tope de vueltas de revisión en `issues` (permiso aditivo) --------------------
ALTER TABLE issues
    ADD COLUMN pr_review_rounds integer NOT NULL DEFAULT 0
        CHECK (pr_review_rounds >= 0),
    ADD COLUMN max_pr_review_rounds integer NOT NULL DEFAULT 5
        CHECK (max_pr_review_rounds BETWEEN 1 AND 20);

GRANT UPDATE (pr_review_rounds) ON issues TO agentkernel_app;

-- 2. Índices parciales en tablas existentes ---------------------------------------------------
CREATE INDEX events_github_pr_ci
    ON events (tenant_id, lower(subject ->> 'repo'), (subject -> 'pr'), seq DESC)
    WHERE source = 'github' AND kind IN ('pr.closed', 'pr.reopened');

CREATE INDEX issues_blocked_pr_closed
    ON issues (tenant_id, updated_at)
    WHERE state = 'blocked' AND block_reason = 'pr_closed';

-- 3. Tabla `pr_watches` -----------------------------------------------------------------------
CREATE TABLE pr_watches (
    id                uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         uuid           NOT NULL,
    issue_id          uuid           NOT NULL REFERENCES issues (id),
    run_id            uuid           NOT NULL REFERENCES runs (id),
    source            text           NOT NULL DEFAULT 'github'
        CHECK (source IN ('github')),
    repo              text           NOT NULL
        CHECK (repo ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
    pr_number         bigint         NOT NULL CHECK (pr_number > 0),
    head_sha          text           NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}$'),
    state             pr_watch_state NOT NULL DEFAULT 'waiting',
    reason            text           CHECK (reason ~ '^[a-z0-9_]{1,64}$'),
    next_check_at     timestamptz    NOT NULL DEFAULT now(),
    stale_notified_at timestamptz,
    confirm_event_id  uuid           REFERENCES events (id),
    close_event_id    uuid           REFERENCES events (id),
    created_at        timestamptz    NOT NULL DEFAULT now(),
    updated_at        timestamptz    NOT NULL DEFAULT now(),
    CONSTRAINT pr_watches_merged_iff_confirmed CHECK (
        (state = 'merged') = (confirm_event_id IS NOT NULL)),
    CONSTRAINT pr_watches_closed_iff_close_event CHECK (
        (state = 'closed') = (close_event_id IS NOT NULL)),
    CONSTRAINT pr_watches_terminal_reason CHECK (
        state NOT IN ('blocked', 'superseded', 'closed') OR reason IS NOT NULL)
);

CREATE UNIQUE INDEX pr_watches_one_active_per_issue
    ON pr_watches (issue_id)
    WHERE state = 'waiting';
CREATE UNIQUE INDEX pr_watches_unique_confirm_event
    ON pr_watches (confirm_event_id)
    WHERE confirm_event_id IS NOT NULL;
CREATE INDEX pr_watches_due
    ON pr_watches (next_check_at)
    WHERE state = 'waiting';

REVOKE ALL ON pr_watches FROM PUBLIC;
GRANT SELECT, INSERT ON pr_watches TO agentkernel_app;
GRANT UPDATE (state, reason, next_check_at, stale_notified_at, confirm_event_id,
              close_event_id, updated_at)
    ON pr_watches TO agentkernel_app;

-- 4. Funciones de coincidencia de cierre y merge de PR ----------------------------------------
CREATE FUNCTION pr_watch_confirmation_matches(p_event_id uuid, p_watch pr_watches)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.events e
        WHERE e.id = p_event_id
          AND e.tenant_id = p_watch.tenant_id
          AND e.source = p_watch.source::public.event_source
          AND e.kind = 'pr.closed'
          AND e.payload -> 'merged' = 'true'::jsonb
          AND lower(e.subject ->> 'repo') = lower(p_watch.repo)
          AND e.subject -> 'pr' = to_jsonb(p_watch.pr_number)
          AND COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false
          AND NOT EXISTS (
              SELECT 1
              FROM public.events r
              WHERE r.tenant_id = e.tenant_id
                AND r.source = e.source
                AND r.kind = 'pr.reopened'
                AND lower(r.subject ->> 'repo') = lower(p_watch.repo)
                AND r.subject -> 'pr' = to_jsonb(p_watch.pr_number)
                AND r.seq > e.seq
          )
    )
$$;

CREATE FUNCTION pr_watch_closure_matches(p_event_id uuid, p_watch pr_watches)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.events e
        WHERE e.id = p_event_id
          AND e.tenant_id = p_watch.tenant_id
          AND e.source = p_watch.source::public.event_source
          AND e.kind = 'pr.closed'
          AND COALESCE(e.payload -> 'merged' = 'true'::jsonb, false) = false
          AND lower(e.subject ->> 'repo') = lower(p_watch.repo)
          AND e.subject -> 'pr' = to_jsonb(p_watch.pr_number)
          AND NOT EXISTS (
              SELECT 1
              FROM public.events r
              WHERE r.tenant_id = e.tenant_id
                AND r.source = e.source
                AND r.kind = 'pr.reopened'
                AND lower(r.subject ->> 'repo') = lower(p_watch.repo)
                AND r.subject -> 'pr' = to_jsonb(p_watch.pr_number)
                AND r.seq > e.seq
          )
    )
$$;

-- 5. Guardas de `pr_watches` ------------------------------------------------------------------
CREATE FUNCTION pr_watches_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_owner_side boolean;
    v_issue public.issues%ROWTYPE;
    v_run public.runs%ROWTYPE;
    v_confirm_seq bigint;
    v_max_prev_close_seq bigint;
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_owner_side := pg_has_role(
            current_user,
            (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.pr_watches'::regclass),
            'MEMBER'
        );

        IF NEW.state = 'waiting' THEN
            IF NEW.reason IS NOT NULL OR NEW.confirm_event_id IS NOT NULL
                OR NEW.close_event_id IS NOT NULL OR NEW.stale_notified_at IS NOT NULL THEN
                RAISE EXCEPTION 'pr_watches: una espera nace en waiting y vacía'
                    USING ERRCODE = 'check_violation';
            END IF;
            SELECT * INTO v_issue FROM public.issues i WHERE i.id = NEW.issue_id;
            IF NOT FOUND OR v_issue.state <> 'awaiting_pr' THEN
                RAISE EXCEPTION 'pr_watches: el issue % no está en awaiting_pr', NEW.issue_id
                    USING ERRCODE = 'check_violation';
            END IF;
            SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.run_id;
            IF NOT FOUND OR v_run.issue_id <> NEW.issue_id OR v_run.tenant_id <> v_issue.tenant_id
                OR v_run.ended_at IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM public.verifications v
                    WHERE v.run_id = NEW.run_id AND v.passed
                ) THEN
                RAISE EXCEPTION 'pr_watches: la corrida % no es una corrida verificada en verde del issue',
                    NEW.run_id
                    USING ERRCODE = 'check_violation';
            END IF;
            IF v_run.published_commit IS DISTINCT FROM NEW.head_sha THEN
                RAISE EXCEPTION 'pr_watches: head_sha debe coincidir con runs.published_commit'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF v_run.workspace_repo IS NULL
                OR lower(NEW.repo) <> lower(v_run.workspace_repo) THEN
                RAISE EXCEPTION 'pr_watches: repo debe coincidir con runs.workspace_repo'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NOT EXISTS (
                SELECT 1
                FROM public.issue_fingerprints f
                WHERE f.tenant_id = v_issue.tenant_id
                  AND f.issue_id = NEW.issue_id
                  AND lower(f.fingerprint) = lower(NEW.source || ':pr:' || NEW.repo || '#' || NEW.pr_number)
            ) THEN
                RAISE EXCEPTION 'pr_watches: el PR %#% no está vinculado al issue en issue_fingerprints',
                    NEW.repo, NEW.pr_number
                    USING ERRCODE = 'check_violation';
            END IF;
            NEW.tenant_id := v_issue.tenant_id;
            NEW.created_at := now();
            NEW.updated_at := NEW.created_at;
            RETURN NEW;
        END IF;

        -- Camino de cierre directo fuera de `awaiting_pr` (ADR-0077 §4.2.3 y §4.2.4): solo lado
        -- dueño vía `settle_pr_closure_for_issue`.
        IF NOT v_owner_side THEN
            RAISE EXCEPTION 'pr_watches: el INSERT directo en estado % requiere settle_pr_closure_for_issue',
                NEW.state
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.state NOT IN ('merged', 'closed', 'blocked') THEN
            RAISE EXCEPTION 'pr_watches: INSERT directo inválido en estado %', NEW.state
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.stale_notified_at IS NOT NULL THEN
            RAISE EXCEPTION 'pr_watches: stale_notified_at nace vacío'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_issue FROM public.issues i WHERE i.id = NEW.issue_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'pr_watches: no existe el issue %', NEW.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_issue.state = 'blocked' THEN
            IF v_issue.block_reason IS DISTINCT FROM 'pr_closed' OR NEW.state <> 'merged' THEN
                RAISE EXCEPTION 'pr_watches: desde blocked solo se admite confirmación merged con block_reason = pr_closed'
                    USING ERRCODE = 'check_violation';
            END IF;
        ELSIF v_issue.state NOT IN ('leased', 'verifying') THEN
            RAISE EXCEPTION 'pr_watches: cierre directo inválido con issue en %', v_issue.state
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_run FROM public.runs r WHERE r.id = NEW.run_id;
        IF NOT FOUND OR v_run.issue_id <> NEW.issue_id OR v_run.tenant_id <> v_issue.tenant_id THEN
            RAISE EXCEPTION 'pr_watches: la corrida % no pertenece al issue %',
                NEW.run_id, NEW.issue_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_run.published_commit IS DISTINCT FROM NEW.head_sha THEN
            RAISE EXCEPTION 'pr_watches: head_sha debe coincidir con runs.published_commit'
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_run.workspace_repo IS NULL
            OR lower(NEW.repo) <> lower(v_run.workspace_repo) THEN
            RAISE EXCEPTION 'pr_watches: repo debe coincidir con runs.workspace_repo'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NOT EXISTS (
            SELECT 1
            FROM public.issue_fingerprints f
            WHERE f.tenant_id = v_issue.tenant_id
              AND f.issue_id = NEW.issue_id
              AND lower(f.fingerprint) = lower(NEW.source || ':pr:' || NEW.repo || '#' || NEW.pr_number)
        ) THEN
            RAISE EXCEPTION 'pr_watches: el PR %#% no está vinculado al issue en issue_fingerprints',
                NEW.repo, NEW.pr_number
                USING ERRCODE = 'check_violation';
        END IF;

        NEW.tenant_id := v_issue.tenant_id;
        NEW.created_at := now();
        NEW.updated_at := NEW.created_at;

        IF NEW.state = 'merged' THEN
            IF NEW.close_event_id IS NOT NULL THEN
                RAISE EXCEPTION 'pr_watches: close_event_id solo con state = closed'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NOT public.pr_watch_confirmation_matches(NEW.confirm_event_id, NEW) THEN
                RAISE EXCEPTION 'pr_watches: el merge se confirma solo con pr.closed merged humano sin pr.reopened posterior'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF v_issue.state = 'blocked' THEN
                SELECT e.seq INTO v_confirm_seq
                FROM public.events e
                WHERE e.id = NEW.confirm_event_id;
                SELECT COALESCE(max(ce.seq), 0) INTO v_max_prev_close_seq
                FROM public.pr_watches pw
                JOIN public.events ce ON ce.id = pw.close_event_id
                WHERE pw.issue_id = NEW.issue_id;
                IF v_confirm_seq <= v_max_prev_close_seq THEN
                    RAISE EXCEPTION 'pr_watches: la confirmación desde blocked/pr_closed debe ser posterior al cierre previo'
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;
        ELSIF NEW.state = 'closed' THEN
            IF NEW.confirm_event_id IS NOT NULL THEN
                RAISE EXCEPTION 'pr_watches: confirm_event_id solo con state = merged'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NOT public.pr_watch_closure_matches(NEW.close_event_id, NEW) THEN
                RAISE EXCEPTION 'pr_watches: closed exige un pr.closed sin mergear y sin pr.reopened posterior'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        ELSIF NEW.state = 'blocked' THEN
            IF NEW.confirm_event_id IS NOT NULL OR NEW.close_event_id IS NOT NULL THEN
                RAISE EXCEPTION 'pr_watches: blocked no lleva confirm_event_id ni close_event_id'
                    USING ERRCODE = 'check_violation';
            END IF;
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF OLD.state IN ('merged', 'closed', 'superseded', 'blocked') THEN
            RAISE EXCEPTION 'pr_watches: una espera terminada (%) no cambia', OLD.state
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.issue_id <> OLD.issue_id
            OR NEW.run_id <> OLD.run_id OR NEW.source <> OLD.source OR NEW.repo <> OLD.repo
            OR NEW.pr_number <> OLD.pr_number OR NEW.head_sha <> OLD.head_sha
            OR NEW.created_at <> OLD.created_at THEN
            RAISE EXCEPTION 'pr_watches: la identidad de la espera no cambia'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.stale_notified_at IS NOT NULL
            AND NEW.stale_notified_at IS DISTINCT FROM OLD.stale_notified_at THEN
            RAISE EXCEPTION 'pr_watches: stale_notified_at es de escritura única'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.state = 'merged' THEN
            IF NEW.close_event_id IS NOT NULL THEN
                RAISE EXCEPTION 'pr_watches: close_event_id solo con state = closed'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NOT public.pr_watch_confirmation_matches(NEW.confirm_event_id, NEW) THEN
                RAISE EXCEPTION 'pr_watches: el merge se confirma solo con pr.closed merged humano sin pr.reopened posterior'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        ELSIF NEW.confirm_event_id IS NOT NULL THEN
            RAISE EXCEPTION 'pr_watches: confirm_event_id solo con state = merged'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.state = 'closed' THEN
            IF NOT public.pr_watch_closure_matches(NEW.close_event_id, NEW) THEN
                RAISE EXCEPTION 'pr_watches: closed exige un pr.closed sin mergear y sin pr.reopened posterior'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        ELSIF NEW.close_event_id IS NOT NULL THEN
            RAISE EXCEPTION 'pr_watches: close_event_id solo con state = closed'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.updated_at := now();
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'pr_watches es append-only: % no permitido', TG_OP
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER pr_watches_guard
    BEFORE INSERT OR UPDATE OR DELETE ON pr_watches
    FOR EACH ROW EXECUTE FUNCTION pr_watches_guard();
CREATE TRIGGER pr_watches_no_truncate
    BEFORE TRUNCATE ON pr_watches
    FOR EACH STATEMENT EXECUTE FUNCTION pr_watches_guard();

-- 6. Redefiniciones de funciones sobre `issues` y estado visible ------------------------------
-- Desde `20261218120000_tool_jobs_repo_save.sql`.
CREATE OR REPLACE FUNCTION issue_state_edge_allowed(p_from issue_state, p_to issue_state)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT (p_from::text || '>' || p_to::text) = ANY (ARRAY[
        'open>queued',
        'queued>leased', 'queued>paused',
        'leased>verifying', 'leased>queued', 'leased>waiting_approval', 'leased>blocked',
        'leased>paused', 'leased>awaiting_tool', 'leased>done',
        'waiting_approval>queued', 'waiting_approval>blocked',
        'verifying>done', 'verifying>queued', 'verifying>failed', 'verifying>blocked',
        'verifying>merging', 'verifying>awaiting_pr',
        'merging>done', 'merging>blocked', 'merging>queued',
        'awaiting_tool>queued', 'awaiting_tool>blocked',
        'awaiting_pr>done', 'awaiting_pr>blocked', 'awaiting_pr>queued',
        'paused>queued',
        'blocked>queued', 'blocked>done'
    ])
$$;

-- Desde `20261007130000_budgets_and_breaker.sql`.
CREATE OR REPLACE FUNCTION issues_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_origin_seq bigint;
BEGIN
    IF NEW.state <> 'open' THEN
        RAISE EXCEPTION 'issues: un issue nace en open (llegó %)', NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.attempts <> 0 OR NEW.pending_reentries <> 0 OR NEW.pr_review_rounds <> 0
        OR NEW.handled_seq <> 0 THEN
        RAISE EXCEPTION 'issues: attempts, pending_reentries, pr_review_rounds y handled_seq nacen en 0'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.requeue_reason IS NOT NULL OR NEW.block_reason IS NOT NULL
        OR NEW.pause_reason IS NOT NULL OR NEW.breaker_reset_at IS NOT NULL THEN
        RAISE EXCEPTION 'issues: requeue_reason, block_reason, pause_reason y breaker_reset_at nacen vacíos'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.max_attempts NOT BETWEEN 1 AND 20
        OR NEW.max_pending_reentries NOT BETWEEN 0 AND 20 THEN
        RAISE EXCEPTION 'issues: topes fuera de rango (max_attempts 1..20, max_pending_reentries 0..20)'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT e.seq INTO v_origin_seq FROM public.events e WHERE e.id = NEW.created_from_event;
    IF NEW.last_event_seq <> COALESCE(v_origin_seq, 0) THEN
        RAISE EXCEPTION 'issues: last_event_seq al crear debe ser el seq del evento de origen'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- Desde `20261017170100_merge_requests.sql`.
CREATE OR REPLACE FUNCTION issues_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_owner_side boolean;
    v_reset boolean;
BEGIN
    -- Dueño de la tabla (migraciones, funciones SECURITY DEFINER) frente a la aplicación.
    v_owner_side := pg_has_role(
        current_user,
        (SELECT c.relowner FROM pg_class c WHERE c.oid = 'public.issues'::regclass),
        'MEMBER'
    );
    IF NEW.state <> OLD.state AND NOT issue_state_edge_allowed(OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'issues: transición % -> % inválida', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'blocked' AND NEW.state = 'queued' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: reabrir un issue bloqueado es una acción humana (reopen_issue)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'paused' AND NEW.state = 'queued' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: salir de paused es del presupuesto o de un humano (resume_budget_paused_issue, reset_issue_breaker)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- E8-S5: a `merging` solo con el último veredicto del issue en verde, y de ahí a `done`
    -- solo con el merge confirmado por la forja (vale también para el dueño).
    IF OLD.state = 'verifying' AND NEW.state = 'merging' AND NOT COALESCE((
        SELECT v.passed FROM public.verifications v WHERE v.issue_id = NEW.id
        ORDER BY v.created_at DESC, v.id DESC LIMIT 1), false) THEN
        RAISE EXCEPTION 'issues: a merging solo con la verificación en verde'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'merging' AND NEW.state = 'done' AND NOT EXISTS (
        SELECT 1 FROM public.merge_requests mr
        WHERE mr.issue_id = NEW.id AND mr.state = 'merged') THEN
        RAISE EXCEPTION 'issues: merging -> done exige el merge confirmado por la forja'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- T-18c (ADR-0077): a `awaiting_pr` solo con el último veredicto del issue en verde;
    -- `awaiting_pr|leased -> done` y `blocked -> done` exigen confirmación en `pr_watches`
    -- (vale también para el dueño).
    IF OLD.state = 'verifying' AND NEW.state = 'awaiting_pr' AND NOT COALESCE((
        SELECT v.passed FROM public.verifications v WHERE v.issue_id = NEW.id
        ORDER BY v.created_at DESC, v.id DESC LIMIT 1), false) THEN
        RAISE EXCEPTION 'issues: a awaiting_pr solo con la verificación en verde'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state IN ('awaiting_pr', 'leased') AND NEW.state = 'done' AND NOT EXISTS (
        SELECT 1 FROM public.pr_watches w
        WHERE w.issue_id = NEW.id AND w.state = 'merged') THEN
        RAISE EXCEPTION 'issues: % -> done exige una espera confirmada en pr_watches', OLD.state
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'blocked' AND NEW.state = 'done' AND (
        OLD.block_reason IS DISTINCT FROM 'pr_closed'
        OR NOT EXISTS (
            SELECT 1 FROM public.pr_watches w
            WHERE w.issue_id = NEW.id
              AND w.state = 'merged'
              AND w.confirm_event_id IS NOT NULL
        )
    ) THEN
        RAISE EXCEPTION 'issues: blocked -> done exige block_reason = pr_closed y merge humano confirmado'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state = 'awaiting_pr' AND NEW.state = 'queued' THEN
        IF NEW.pr_review_rounds <> OLD.pr_review_rounds + 1
            OR NEW.pr_review_rounds > NEW.max_pr_review_rounds THEN
            RAISE EXCEPTION 'issues: awaiting_pr -> queued exige pr_review_rounds + 1 sin superar max_pr_review_rounds'
                USING ERRCODE = 'check_violation';
        END IF;
        IF EXISTS (
            SELECT 1 FROM public.pr_watches w
            WHERE w.issue_id = NEW.id AND w.state = 'waiting'
        ) THEN
            RAISE EXCEPTION 'issues: awaiting_pr -> queued exige cerrar la espera activa en pr_watches'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    IF OLD.state = 'paused' AND NEW.state = 'paused'
        AND NEW.pause_reason IS DISTINCT FROM OLD.pause_reason THEN
        RAISE EXCEPTION 'issues: el motivo de una pausa no cambia mientras dura'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.breaker_reset_at IS DISTINCT FROM OLD.breaker_reset_at AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: breaker_reset_at solo lo fija reset_issue_breaker'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.attempts < OLD.attempts
        OR NEW.handled_seq < OLD.handled_seq
        OR NEW.last_event_seq < OLD.last_event_seq THEN
        RAISE EXCEPTION 'issues: attempts, handled_seq y last_event_seq solo suben'
            USING ERRCODE = 'check_violation';
    END IF;
    v_reset := (OLD.state IN ('verifying', 'merging', 'awaiting_pr', 'blocked', 'leased') AND NEW.state = 'done')
        OR (OLD.state = 'blocked' AND NEW.state = 'queued');
    IF NEW.pending_reentries < OLD.pending_reentries AND NOT v_reset THEN
        RAISE EXCEPTION 'issues: pending_reentries solo se reinicia al cerrar o al reabrir'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT (OLD.state = 'awaiting_pr' AND NEW.state = 'queued') THEN
        IF v_reset THEN
            IF NEW.pr_review_rounds NOT IN (0, OLD.pr_review_rounds) THEN
                RAISE EXCEPTION 'issues: pr_review_rounds solo se reinicia a 0 al cerrar o al reabrir'
                    USING ERRCODE = 'check_violation';
            END IF;
        ELSIF NEW.pr_review_rounds <> OLD.pr_review_rounds THEN
            RAISE EXCEPTION 'issues: pr_review_rounds no cambia en la transición % -> %',
                OLD.state, NEW.state
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

-- Desde `20261007150100_reopen_proves_the_key.sql`.
CREATE OR REPLACE FUNCTION reopen_issue(p_issue_id uuid, p_human text) RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
BEGIN
    IF p_human IS NULL OR btrim(p_human) = '' THEN
        RAISE EXCEPTION 'reopen_issue exige la identidad del humano'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'blocked' THEN
        RAISE EXCEPTION 'solo se reabre un issue blocked (está %)', v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reopen', pending_reentries = 0,
        pr_review_rounds = 0, block_reason = NULL, updated_at = now()
    WHERE id = p_issue_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.reopened',
        'issue.reopened:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'human', p_human,
            'block_reason', v.block_reason),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

-- Desde `20261015150100_agent_state_and_notifications.sql`.
CREATE OR REPLACE FUNCTION reopen_issue_with_key(
    p_issue_id uuid, p_prefix text, p_secret text, p_comment text
)
RETURNS issue_state
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v public.issues%ROWTYPE;
    k public.api_keys%ROWTYPE;
    v_given bytea;
    v_stored bytea;
    v_diff int := 0;
BEGIN
    IF p_comment IS NOT NULL AND char_length(p_comment) > 4000 THEN
        RAISE EXCEPTION 'reopen_issue_with_key: la respuesta supera 4000 caracteres'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO k FROM public.api_keys WHERE prefix = p_prefix;
    v_given := sha256(convert_to(COALESCE(p_secret, ''), 'UTF8'));
    v_stored := CASE WHEN k.id IS NOT NULL THEN decode(k.secret_sha256, 'hex')
                     ELSE sha256('\x00'::bytea) END;
    FOR i IN 0 .. 31 LOOP
        v_diff := v_diff | (get_byte(v_given, i) # get_byte(v_stored, i));
    END LOOP;
    IF k.id IS NULL OR v_diff <> 0 OR k.revoked_at IS NOT NULL
        OR NOT ('operate' = ANY (k.scopes)) THEN
        RAISE EXCEPTION 'reopen_issue_with_key: la key no autoriza la reapertura'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT * INTO v FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND OR v.tenant_id <> k.tenant_id THEN
        RAISE EXCEPTION 'no existe el issue %', p_issue_id USING ERRCODE = 'no_data_found';
    END IF;
    IF v.state <> 'blocked' THEN
        RAISE EXCEPTION 'solo se reabre un issue blocked (está %)', v.state
            USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.issues
    SET state = 'queued', requeue_reason = 'reopen', pending_reentries = 0,
        pr_review_rounds = 0, block_reason = NULL,
        human_answer = NULLIF(btrim(p_comment), ''), updated_at = now()
    WHERE id = p_issue_id;
    PERFORM public.append_event(
        gen_random_uuid(), v.tenant_id, 'internal', 'issue.reopened',
        'issue.reopened:' || p_issue_id || ':' || gen_random_uuid(), v.correlation_id, now(),
        '{}'::jsonb,
        jsonb_build_object('issue_id', p_issue_id, 'human', k.owner,
            'block_reason', v.block_reason, 'key_id', k.id, 'key_prefix', k.prefix,
            'answered', NULLIF(btrim(p_comment), '') IS NOT NULL),
        'internal:issues/' || p_issue_id
    );
    RETURN 'queued';
END
$$;

-- Desde `20261019120100_tool_jobs.sql`.
CREATE OR REPLACE FUNCTION agent_visible_state(
    p_state issue_state,
    p_pause issue_pause_reason,
    OUT agent_state text,
    OUT agent_reason text
)
LANGUAGE sql IMMUTABLE AS $$
    SELECT
        CASE p_state
            WHEN 'open' THEN NULL
            WHEN 'queued' THEN 'queued'
            WHEN 'leased' THEN 'working'
            WHEN 'verifying' THEN 'working'
            WHEN 'awaiting_tool' THEN 'working'
            WHEN 'waiting_approval' THEN 'waiting'
            WHEN 'blocked' THEN 'waiting'
            WHEN 'paused' THEN 'waiting'
            WHEN 'merging' THEN 'waiting'
            WHEN 'awaiting_pr' THEN 'waiting'
            WHEN 'done' THEN 'done'
            WHEN 'failed' THEN 'failed'
        END,
        CASE p_state
            WHEN 'waiting_approval' THEN 'approval'
            WHEN 'blocked' THEN 'human'
            WHEN 'paused' THEN CASE p_pause
                WHEN 'budget_hard' THEN 'budget'
                WHEN 'manual' THEN 'human'
                ELSE 'breaker' END
            WHEN 'merging' THEN 'merge'
            WHEN 'awaiting_pr' THEN 'review'
            ELSE NULL
        END
$$;

-- 7. Cierre de PR fuera de `awaiting_pr` (ADR-0077 §4.2.3, §4.2.4 y §6) -----------------------
-- Orden de candados: `issues (FOR UPDATE)` → `jobs` (si aplica) → `pr_watches` → `event_seq`.
CREATE FUNCTION settle_pr_closure_for_issue(
    p_issue_id uuid,
    p_run_id uuid,
    p_source text,
    p_repo text,
    p_pr_number bigint,
    p_head_sha text,
    p_event_id uuid
) RETURNS TABLE (
    watch_id uuid,
    watch_state pr_watch_state,
    issue_state issue_state
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_issue public.issues%ROWTYPE;
    v_run public.runs%ROWTYPE;
    v_event public.events%ROWTYPE;
    v_merged boolean;
    v_self_actor boolean;
    v_max_settled_close_seq bigint;
    v_watch_id uuid;
    v_watch_state public.pr_watch_state;
    v_watch_reason text;
    v_confirm_id uuid;
    v_close_id uuid;
    v_next_issue_state public.issue_state;
    v_watch_event_kind text;
    v_watch_payload jsonb;
BEGIN
    IF p_issue_id IS NULL OR p_run_id IS NULL OR p_event_id IS NULL THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue exige issue_id, run_id y event_id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_source IS NULL OR p_source <> 'github' THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: source inválido (%)' , p_source
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_repo IS NULL OR p_repo !~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$' THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: repo inválido'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_pr_number IS NULL OR p_pr_number <= 0 THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: pr_number inválido'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_head_sha IS NULL OR p_head_sha !~ '^[0-9a-f]{40}$' THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: head_sha inválido'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT * INTO v_issue FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: no existe el issue %', p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;

    IF v_issue.state = 'blocked' THEN
        IF v_issue.block_reason IS DISTINCT FROM 'pr_closed' THEN
            RAISE EXCEPTION 'settle_pr_closure_for_issue: issue blocked requiere block_reason = pr_closed (tiene %)',
                v_issue.block_reason
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF v_issue.state NOT IN ('leased', 'verifying') THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: estado % no admitido (solo blocked/pr_closed, leased o verifying)',
            v_issue.state
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT * INTO v_run
    FROM public.runs r
    WHERE r.id = p_run_id AND r.issue_id = p_issue_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: la corrida % no pertenece al issue %',
            p_run_id, p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_run.workspace_repo IS NULL OR lower(p_repo) <> lower(v_run.workspace_repo) THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: repo no coincide con runs.workspace_repo'
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_run.published_commit IS DISTINCT FROM p_head_sha THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: head_sha no coincide con runs.published_commit'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.issue_fingerprints f
        WHERE f.tenant_id = v_issue.tenant_id
          AND f.issue_id = p_issue_id
          AND lower(f.fingerprint) = lower(p_source || ':pr:' || p_repo || '#' || p_pr_number)
    ) THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: el PR %#% no está vinculado al issue en issue_fingerprints',
            p_repo, p_pr_number
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT * INTO v_event FROM public.events e WHERE e.id = p_event_id;
    IF NOT FOUND
        OR v_event.tenant_id <> v_issue.tenant_id
        OR v_event.source <> p_source::public.event_source
        OR v_event.kind <> 'pr.closed'
        OR lower(v_event.subject ->> 'repo') IS DISTINCT FROM lower(p_repo)
        OR v_event.subject -> 'pr' IS DISTINCT FROM to_jsonb(p_pr_number) THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: evento % no es un pr.closed válido del PR %#%',
            p_event_id, p_repo, p_pr_number
            USING ERRCODE = 'check_violation';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.events r
        WHERE r.tenant_id = v_event.tenant_id
          AND r.source = v_event.source
          AND r.kind = 'pr.reopened'
          AND lower(r.subject ->> 'repo') = lower(p_repo)
          AND r.subject -> 'pr' = to_jsonb(p_pr_number)
          AND r.seq > v_event.seq
    ) THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: el PR %#% fue reabierto después del cierre %',
            p_repo, p_pr_number, p_event_id
            USING ERRCODE = 'check_violation';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.pr_watches pw
        WHERE pw.issue_id = p_issue_id
          AND (pw.confirm_event_id = p_event_id OR pw.close_event_id = p_event_id)
    ) THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: el evento % ya fue asentado para el issue %',
            p_event_id, p_issue_id
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT COALESCE(max(ce.seq), 0) INTO v_max_settled_close_seq
    FROM public.pr_watches pw
    JOIN public.events ce ON ce.id = pw.close_event_id
    WHERE pw.issue_id = p_issue_id
      AND (
          v_issue.state = 'blocked'
          OR (lower(pw.repo) = lower(p_repo) AND pw.pr_number = p_pr_number)
      );
    IF v_event.seq <= v_max_settled_close_seq THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: el evento % no es posterior al último cierre asentado',
            p_event_id
            USING ERRCODE = 'check_violation';
    END IF;

    v_merged := COALESCE(v_event.payload -> 'merged' = 'true'::jsonb, false);
    v_self_actor := COALESCE(v_event.subject -> 'self_actor' = 'true'::jsonb, false);

    IF v_merged AND NOT v_self_actor THEN
        v_watch_state := 'merged';
        v_watch_reason := NULL;
        v_confirm_id := p_event_id;
        v_close_id := NULL;
        v_next_issue_state := 'done';
        v_watch_event_kind := 'pr_watch.merged';
    ELSIF v_merged AND v_self_actor THEN
        IF v_issue.state = 'blocked' THEN
            RAISE EXCEPTION 'settle_pr_closure_for_issue: un merge con self_actor no cierra un issue blocked/pr_closed'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        v_watch_state := 'blocked';
        v_watch_reason := 'merged_outside_platform';
        v_confirm_id := NULL;
        v_close_id := NULL;
        v_next_issue_state := 'blocked';
        v_watch_event_kind := 'pr_watch.blocked';
    ELSE
        IF v_issue.state = 'blocked' THEN
            RAISE EXCEPTION 'settle_pr_closure_for_issue: desde blocked/pr_closed solo se admite un merge humano'
                USING ERRCODE = 'check_violation';
        END IF;
        v_watch_state := 'closed';
        v_watch_reason := 'pr_closed';
        v_confirm_id := NULL;
        v_close_id := p_event_id;
        v_next_issue_state := 'blocked';
        v_watch_event_kind := 'pr_watch.closed';
    END IF;

    -- Candado sobre `jobs` (y limpieza de lease de verificación y corrida abierta si aplica).
    IF v_issue.state IN ('leased', 'verifying') THEN
        UPDATE public.jobs
        SET state = 'cancelled',
            lease_until = NULL,
            worker_id = NULL,
            updated_at = now()
        WHERE issue_id = p_issue_id
          AND state IN ('leased', 'queued');

        DELETE FROM public.verification_leases
        WHERE issue_id = p_issue_id;

        UPDATE public.runs
        SET state = 'failed',
            outcome = 'cancelled',
            ended_at = now(),
            progressed = false
        WHERE issue_id = p_issue_id
          AND ended_at IS NULL;

        UPDATE public.runs
        SET progressed = (v_next_issue_state = 'done')
        WHERE issue_id = p_issue_id
          AND ended_at IS NOT NULL
          AND progressed IS NULL;
    END IF;

    INSERT INTO public.pr_watches (
        tenant_id, issue_id, run_id, source, repo, pr_number, head_sha,
        state, reason, confirm_event_id, close_event_id
    )
    VALUES (
        v_issue.tenant_id, p_issue_id, p_run_id, p_source, p_repo, p_pr_number, p_head_sha,
        v_watch_state, v_watch_reason, v_confirm_id, v_close_id
    )
    RETURNING id INTO v_watch_id;

    IF v_next_issue_state = 'done' THEN
        UPDATE public.issues
        SET state = 'done',
            block_reason = NULL,
            requeue_reason = NULL,
            pending_reentries = 0,
            pr_review_rounds = 0,
            updated_at = now()
        WHERE id = p_issue_id;
    ELSE
        UPDATE public.issues
        SET state = 'blocked',
            block_reason = 'pr_closed',
            requeue_reason = NULL,
            updated_at = now()
        WHERE id = p_issue_id;
    END IF;

    -- Eventos al final (candado de `event_seq` siempre último).
    v_watch_payload := jsonb_build_object(
        'pr_watch_id', v_watch_id,
        'issue_id', p_issue_id,
        'run_id', p_run_id,
        'role', v_issue.role,
        'repo', p_repo,
        'pr', p_pr_number,
        'head_sha', p_head_sha
    );
    IF v_watch_state = 'merged' THEN
        v_watch_payload := v_watch_payload || jsonb_build_object(
            'merged_head_sha', v_event.payload ->> 'head_sha',
            'confirm_event_id', p_event_id
        );
    ELSIF v_watch_state = 'closed' THEN
        v_watch_payload := v_watch_payload || jsonb_build_object(
            'reason', v_watch_reason,
            'close_event_id', p_event_id
        );
    ELSE
        v_watch_payload := v_watch_payload || jsonb_build_object(
            'reason', v_watch_reason,
            'event_id', p_event_id
        );
    END IF;

    PERFORM public.append_event(
        gen_random_uuid(),
        v_issue.tenant_id,
        'internal',
        v_watch_event_kind,
        v_watch_event_kind || ':' || v_watch_id,
        v_issue.correlation_id,
        now(),
        '{}'::jsonb,
        v_watch_payload,
        'internal:pr_watches/' || v_watch_id
    );

    IF v_next_issue_state = 'done' THEN
        PERFORM public.append_event(
            gen_random_uuid(),
            v_issue.tenant_id,
            'internal',
            'issue.done',
            'issue.done:' || p_issue_id,
            v_issue.correlation_id,
            now(),
            '{}'::jsonb,
            jsonb_build_object(
                'issue_id', p_issue_id,
                'role', v_issue.role,
                'attempts', v_issue.attempts
            ),
            'internal:issues/' || p_issue_id
        );
    ELSE
        PERFORM public.append_event(
            gen_random_uuid(),
            v_issue.tenant_id,
            'internal',
            'issue.blocked',
            'issue.blocked:' || p_issue_id || ':' || gen_random_uuid(),
            v_issue.correlation_id,
            now(),
            '{}'::jsonb,
            jsonb_build_object(
                'issue_id', p_issue_id,
                'role', v_issue.role,
                'reason', 'pr_closed',
                'pending_reentries', v_issue.pending_reentries,
                'attempts', v_issue.attempts
            ),
            'internal:issues/' || p_issue_id
        );
    END IF;

    RETURN QUERY SELECT v_watch_id, v_watch_state, v_next_issue_state;
END
$$;

REVOKE ALL ON FUNCTION settle_pr_closure_for_issue(uuid, uuid, text, text, bigint, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION settle_pr_closure_for_issue(uuid, uuid, text, text, bigint, text, uuid) TO agentkernel_app;
