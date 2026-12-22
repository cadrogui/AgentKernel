-- T-18c-1 ronda 2 (ADR-0077 §4.2, §4.5 y §6): endurecimiento de `pr_watches`, `issues_guard`,
-- `settle_pr_closure_for_issue`, `role_efficiency` y `experiment_issues`.
--
-- Redefiniciones a partir de la última versión vigente de cada función:
-- - `pr_watch_confirmation_matches`: `20261222190100_pr_watches.sql`
-- - `pr_watch_closure_matches`:      `20261222190100_pr_watches.sql`
-- - `issues_guard`:                  `20261222190100_pr_watches.sql`
-- - `settle_pr_closure_for_issue`:   `20261222190100_pr_watches.sql`
-- - `role_efficiency`:               `20261221100000_role_efficiency_exclude_platform_halted.sql`
-- - `experiment_issues`:             `20261021080000_experiments.sql`

-- 1. Restricción simétrica de `reason` e índice único parcial sobre `close_event_id` (H7) -----
ALTER TABLE pr_watches DROP CONSTRAINT pr_watches_terminal_reason;
ALTER TABLE pr_watches ADD CONSTRAINT pr_watches_terminal_reason CHECK (
    (state IN ('blocked', 'superseded', 'closed')) = (reason IS NOT NULL)
);

CREATE UNIQUE INDEX pr_watches_unique_close_event
    ON pr_watches (close_event_id)
    WHERE close_event_id IS NOT NULL;

-- 2. Trigger de restricción diferido: espera `merged` ⇒ issue `done` (H1) ---------------------
CREATE FUNCTION pr_watches_merged_requires_done() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_state public.issue_state;
BEGIN
    SELECT i.state INTO v_state
    FROM public.issues i
    WHERE i.id = NEW.issue_id;
    IF v_state IS DISTINCT FROM 'done' THEN
        RAISE EXCEPTION 'pr_watches: una espera merged (%) exige que el issue % termine en done en la misma transacción (está en %)',
            NEW.id, NEW.issue_id, v_state
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER pr_watches_merged_requires_done
    AFTER INSERT OR UPDATE ON pr_watches
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (NEW.state = 'merged')
    EXECUTE FUNCTION pr_watches_merged_requires_done();

-- 3. Funciones de coincidencia con constante `'github'` para aprovechar `events_github_pr_ci` (H4)
-- Desde `20261222190100_pr_watches.sql`.
CREATE OR REPLACE FUNCTION pr_watch_confirmation_matches(p_event_id uuid, p_watch pr_watches)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.events e
        WHERE e.id = p_event_id
          AND e.tenant_id = p_watch.tenant_id
          AND p_watch.source = 'github'
          -- Constante literal para que el planificador pueda usar el índice parcial `events_github_pr_ci`.
          AND e.source = 'github'
          AND e.kind = 'pr.closed'
          AND e.payload -> 'merged' = 'true'::jsonb
          AND lower(e.subject ->> 'repo') = lower(p_watch.repo)
          AND e.subject -> 'pr' = to_jsonb(p_watch.pr_number)
          AND COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false
          AND NOT EXISTS (
              SELECT 1
              FROM public.events r
              WHERE r.tenant_id = e.tenant_id
                -- Constante literal para que el planificador pueda usar `events_github_pr_ci`.
                AND r.source = 'github'
                AND r.kind = 'pr.reopened'
                AND lower(r.subject ->> 'repo') = lower(p_watch.repo)
                AND r.subject -> 'pr' = to_jsonb(p_watch.pr_number)
                AND r.seq > e.seq
          )
    )
$$;

-- Desde `20261222190100_pr_watches.sql`.
CREATE OR REPLACE FUNCTION pr_watch_closure_matches(p_event_id uuid, p_watch pr_watches)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.events e
        WHERE e.id = p_event_id
          AND e.tenant_id = p_watch.tenant_id
          AND p_watch.source = 'github'
          -- Constante literal para que el planificador pueda usar el índice parcial `events_github_pr_ci`.
          AND e.source = 'github'
          AND e.kind = 'pr.closed'
          AND COALESCE(e.payload -> 'merged' = 'true'::jsonb, false) = false
          AND lower(e.subject ->> 'repo') = lower(p_watch.repo)
          AND e.subject -> 'pr' = to_jsonb(p_watch.pr_number)
          AND NOT EXISTS (
              SELECT 1
              FROM public.events r
              WHERE r.tenant_id = e.tenant_id
                -- Constante literal para que el planificador pueda usar `events_github_pr_ci`.
                AND r.source = 'github'
                AND r.kind = 'pr.reopened'
                AND lower(r.subject ->> 'repo') = lower(p_watch.repo)
                AND r.subject -> 'pr' = to_jsonb(p_watch.pr_number)
                AND r.seq > e.seq
          )
    )
$$;

-- 4. Redefinición de `issues_guard` (H1) ------------------------------------------------------
-- Desde `20261222190100_pr_watches.sql`.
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
    -- `leased|blocked -> done` solo del lado dueño (`settle_pr_closure_for_issue`);
    -- `awaiting_pr|leased|blocked -> done` exigen confirmación en `pr_watches` (también para el
    -- dueño); y toda salida de `awaiting_pr` exige cerrar la espera activa en `waiting`.
    IF OLD.state = 'verifying' AND NEW.state = 'awaiting_pr' AND NOT COALESCE((
        SELECT v.passed FROM public.verifications v WHERE v.issue_id = NEW.id
        ORDER BY v.created_at DESC, v.id DESC LIMIT 1), false) THEN
        RAISE EXCEPTION 'issues: a awaiting_pr solo con la verificación en verde'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state IN ('leased', 'blocked') AND NEW.state = 'done' AND NOT v_owner_side THEN
        RAISE EXCEPTION 'issues: % -> done requiere settle_pr_closure_for_issue', OLD.state
            USING ERRCODE = 'insufficient_privilege';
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
    IF OLD.state = 'awaiting_pr' AND NEW.state <> 'awaiting_pr' AND EXISTS (
        SELECT 1 FROM public.pr_watches w
        WHERE w.issue_id = NEW.id AND w.state = 'waiting'
    ) THEN
        RAISE EXCEPTION 'issues: salir de awaiting_pr (% -> %) exige cerrar la espera activa en pr_watches',
            OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'awaiting_pr' AND NEW.state = 'queued' THEN
        IF NEW.pr_review_rounds <> OLD.pr_review_rounds + 1
            OR NEW.pr_review_rounds > NEW.max_pr_review_rounds THEN
            RAISE EXCEPTION 'issues: awaiting_pr -> queued exige pr_review_rounds + 1 sin superar max_pr_review_rounds'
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

-- 5. Redefinición de `settle_pr_closure_for_issue` (H2, H3, H4, H5, H7.3) ---------------------
-- Desde `20261222190100_pr_watches.sql`.
-- Orden de candados: `jobs (FOR UPDATE ORDER BY id)` → `issues (FOR UPDATE)` →
-- `runs (FOR UPDATE ORDER BY id)` → `pr_watches` → `event_seq` (las escrituras que disparan
-- revocación de credenciales van al final, justo antes de los `append_event`).
CREATE OR REPLACE FUNCTION settle_pr_closure_for_issue(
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
    v_latest_pr_fp text;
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
    v_block_event_id uuid;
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

    -- Candados en orden determinista (ADR-0014): jobs → issue → corridas → pr_watches → event_seq.
    PERFORM 1
    FROM public.jobs j
    WHERE j.issue_id = p_issue_id
      AND j.state IN ('leased', 'queued')
    ORDER BY j.id
    FOR UPDATE;

    SELECT * INTO v_issue FROM public.issues WHERE id = p_issue_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'settle_pr_closure_for_issue: no existe el issue %', p_issue_id
            USING ERRCODE = 'no_data_found';
    END IF;

    -- Revalidación del estado del issue tras tomar los candados de jobs e issue.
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

    IF v_issue.state IN ('leased', 'verifying') THEN
        PERFORM 1
        FROM public.runs r
        WHERE r.issue_id = p_issue_id
          AND (r.ended_at IS NULL OR r.progressed IS NULL)
        ORDER BY r.id
        FOR UPDATE;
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

    -- En `leased`/`verifying` (ADR-0077 §4.2.4) solo vale el último PR vinculado al issue;
    -- en `blocked/pr_closed` (§4.2.3) vale cualquier PR vinculado.
    IF v_issue.state IN ('leased', 'verifying') THEN
        SELECT f.fingerprint INTO v_latest_pr_fp
        FROM public.issue_fingerprints f
        WHERE f.tenant_id = v_issue.tenant_id
          AND f.issue_id = p_issue_id
          AND f.fingerprint ~ '^github:pr:[^[:cntrl:][:space:]#]+#[1-9][0-9]*$'
        ORDER BY f.seq DESC
        LIMIT 1;
        IF v_latest_pr_fp IS NULL
            OR lower(v_latest_pr_fp) <> lower(p_source || ':pr:' || p_repo || '#' || p_pr_number) THEN
            RAISE EXCEPTION 'settle_pr_closure_for_issue: en % solo vale el cierre del último PR vinculado al issue',
                v_issue.state
                USING ERRCODE = 'check_violation';
        END IF;
    ELSE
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
    END IF;

    SELECT * INTO v_event FROM public.events e WHERE e.id = p_event_id;
    IF NOT FOUND
        OR v_event.tenant_id <> v_issue.tenant_id
        -- Constante literal para coherencia con el índice parcial `events_github_pr_ci`.
        OR v_event.source <> 'github'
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
          -- Constante literal para que el planificador pueda usar `events_github_pr_ci`.
          AND r.source = 'github'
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

    -- Primero las escrituras que no emiten eventos (no toman `event_seq`): jobs, pr_watches, issue.
    IF v_issue.state IN ('leased', 'verifying') THEN
        UPDATE public.jobs
        SET state = 'cancelled',
            lease_until = NULL,
            worker_id = NULL,
            updated_at = now()
        WHERE issue_id = p_issue_id
          AND state IN ('leased', 'queued');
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

    -- Al final, justo antes de los `append_event`, las escrituras que disparan triggers de
    -- revocación de credenciales (y por lo tanto toman `event_seq`).
    IF v_issue.state IN ('leased', 'verifying') THEN
        DELETE FROM public.verification_leases
        WHERE issue_id = p_issue_id;

        UPDATE public.runs
        SET state = 'failed',
            outcome = 'cancelled',
            driver_outcome = 'pr_settled',
            ended_at = now(),
            progressed = false
        WHERE issue_id = p_issue_id
          AND ended_at IS NULL;

        UPDATE public.runs
        SET progressed = (issue_state_at_start <> v_next_issue_state)
        WHERE issue_id = p_issue_id
          AND ended_at IS NOT NULL
          AND progressed IS NULL;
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
        v_block_event_id := gen_random_uuid();
        PERFORM public.append_event(
            v_block_event_id,
            v_issue.tenant_id,
            'internal',
            'issue.blocked',
            'issue.blocked:' || p_issue_id || ':' || v_block_event_id,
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

-- 6. Redefinición de `role_efficiency` (H2) ---------------------------------------------------
-- Desde `20261221100000_role_efficiency_exclude_platform_halted.sql`.
-- Excluye `driver_outcome = 'pr_settled'` tanto de `started` (`runs`, nunca lanzó al agente)
-- como de `settled` (`runs_without_progress`), conservando la exclusión de `platform_halted`
-- en `settled`.
CREATE OR REPLACE FUNCTION role_efficiency(p_tenant uuid, p_since timestamptz, p_until timestamptz)
RETURNS TABLE (
    role text,
    weighted_tokens bigint,
    prompt_tokens bigint,
    cache_read_tokens bigint,
    rtk_bytes_saved bigint,
    delivered_issues bigint,
    runs bigint,
    runs_without_progress bigint,
    wakes_idle bigint
)
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    WITH ledger AS (
        SELECT le.role,
            sum(le.weighted_tokens)::bigint AS weighted_tokens,
            sum(le.input_tokens + le.cache_write_tokens + le.cache_read_tokens)::bigint AS prompt_tokens,
            sum(le.cache_read_tokens)::bigint AS cache_read_tokens,
            COALESCE(sum(le.rtk_bytes_saved), 0)::bigint AS rtk_bytes_saved
        FROM ledger_entries le
        WHERE le.tenant_id = p_tenant
          AND le.recorded_at >= COALESCE(p_since, '-infinity')
          AND le.recorded_at < p_until
        GROUP BY le.role
    ),
    delivered AS (
        SELECT i.role, count(*)::bigint AS delivered_issues
        FROM issues i
        WHERE i.tenant_id = p_tenant
          AND i.done_at >= COALESCE(p_since, '-infinity')
          AND i.done_at < p_until
        GROUP BY i.role
    ),
    started AS (
        SELECT r.role,
            count(*)::bigint AS runs,
            count(*) FILTER (WHERE j.requeue_reason IS NULL
                             AND NOT COALESCE(j.trigger_seq > j.handled_seq_before, false)
                             AND NOT EXISTS (
                                 SELECT 1 FROM issue_events ie WHERE ie.job_id = j.id
                             ))::bigint AS wakes_idle
        FROM runs r
        JOIN jobs j ON j.id = r.job_id
        WHERE r.tenant_id = p_tenant
          AND r.driver_outcome IS DISTINCT FROM 'pr_settled'
          AND r.started_at >= COALESCE(p_since, '-infinity')
          AND r.started_at < p_until
        GROUP BY r.role
    ),
    settled AS (
        SELECT r.role, count(*)::bigint AS runs_without_progress
        FROM runs r
        WHERE r.tenant_id = p_tenant
          AND r.progressed = false
          AND r.driver_outcome IS DISTINCT FROM 'platform_halted'
          AND r.driver_outcome IS DISTINCT FROM 'pr_settled'
          AND r.progressed_at >= COALESCE(p_since, '-infinity')
          AND r.progressed_at < p_until
        GROUP BY r.role
    )
    SELECT role,
        COALESCE(l.weighted_tokens, 0),
        COALESCE(l.prompt_tokens, 0),
        COALESCE(l.cache_read_tokens, 0),
        COALESCE(l.rtk_bytes_saved, 0),
        COALESCE(d.delivered_issues, 0),
        COALESCE(s.runs, 0),
        COALESCE(p.runs_without_progress, 0),
        COALESCE(s.wakes_idle, 0)
    FROM ledger l
    FULL JOIN delivered d USING (role)
    FULL JOIN started s USING (role)
    FULL JOIN settled p USING (role)
    WHERE COALESCE(l.weighted_tokens, 0) + COALESCE(l.prompt_tokens, 0)
        + COALESCE(l.rtk_bytes_saved, 0) + COALESCE(d.delivered_issues, 0)
        + COALESCE(s.runs, 0) + COALESCE(p.runs_without_progress, 0) > 0
    ORDER BY role
$$;

-- 7. Redefinición de `experiment_issues` (H2) -------------------------------------------------
-- Desde `20261021080000_experiments.sql`.
-- Excluye de `outside` las corridas cortadas por la plataforma sin culpa del agente
-- (`pr_settled`, `platform_halted`, `usage_limit`) para no sacar el issue de su experimento.
CREATE OR REPLACE FUNCTION experiment_issues(
    p_tenant uuid,
    p_experiment text,
    p_since timestamptz,
    p_until timestamptz
)
RETURNS TABLE (
    issue_id uuid,
    arms text[],
    runs_outside bigint,
    state text,
    runs bigint,
    weighted_tokens bigint,
    prompt_tokens bigint,
    cache_read_tokens bigint,
    l0_hashes text[]
)
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    WITH sample AS (
        SELECT r.issue_id
        FROM runs r
        WHERE r.tenant_id = p_tenant
          AND r.experiment = p_experiment
        GROUP BY r.issue_id
        HAVING min(r.started_at) >= COALESCE(p_since, '-infinity')
           AND min(r.started_at) < p_until
    ),
    exp_runs AS (
        SELECT r.issue_id,
            array_agg(DISTINCT r.experiment_arm ORDER BY r.experiment_arm) AS arms,
            count(*)::bigint AS runs,
            array_remove(array_agg(DISTINCT r.l0_hash ORDER BY r.l0_hash), NULL) AS l0_hashes
        FROM runs r
        JOIN sample s USING (issue_id)
        WHERE r.tenant_id = p_tenant AND r.experiment = p_experiment
        GROUP BY r.issue_id
    ),
    outside AS (
        SELECT r.issue_id, count(*)::bigint AS runs_outside
        FROM runs r
        JOIN sample s USING (issue_id)
        WHERE r.experiment IS DISTINCT FROM p_experiment
          AND r.driver_outcome IS DISTINCT FROM 'pr_settled'
          AND r.driver_outcome IS DISTINCT FROM 'platform_halted'
          AND r.driver_outcome IS DISTINCT FROM 'usage_limit'
        GROUP BY r.issue_id
    ),
    ledger AS (
        SELECT r.issue_id,
            sum(le.weighted_tokens)::bigint AS weighted_tokens,
            sum(le.input_tokens + le.cache_write_tokens + le.cache_read_tokens)::bigint
                AS prompt_tokens,
            sum(le.cache_read_tokens)::bigint AS cache_read_tokens
        FROM runs r
        JOIN sample s USING (issue_id)
        JOIN ledger_entries le ON le.run_id = r.id
        WHERE r.tenant_id = p_tenant AND r.experiment = p_experiment
        GROUP BY r.issue_id
    )
    SELECT e.issue_id,
        e.arms,
        COALESCE(o.runs_outside, 0),
        i.state::text,
        e.runs,
        COALESCE(l.weighted_tokens, 0),
        COALESCE(l.prompt_tokens, 0),
        COALESCE(l.cache_read_tokens, 0),
        e.l0_hashes
    FROM exp_runs e
    JOIN issues i ON i.id = e.issue_id AND i.tenant_id = p_tenant
    LEFT JOIN outside o USING (issue_id)
    LEFT JOIN ledger l USING (issue_id)
    ORDER BY e.issue_id
$$;
