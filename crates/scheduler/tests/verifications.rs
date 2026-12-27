#![forbid(unsafe_code)]
//! E8-S1 (ADR-0042): el veredicto de los verificadores se registra en `verifications` en la
//! misma transacción que la transición del issue; la tabla es append-only con guardas de las
//! dos caras (L-067). Todo como la aplicación salvo donde se prueba al dueño.

mod common;

use std::time::Duration;

use ak_domain::{CorrelationId, EventSource, IssueState, TenantId};
use ak_scheduler::{
    Clock, Heartbeat, JobOutcome, Lease, ManualClock, Scheduler, SchedulerError, WorkerId,
};
use ak_store::{PgPool, events, issues, policies, verifications};
use common::{app_pool, config, event, issue_from_event, start, tenant};
use serde_json::json;

fn scheduler(app: &PgPool) -> Scheduler {
    common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    )
}

/// Issue en `verifying` con su corrida terminada.
async fn verifying(s: &Scheduler, app: &PgPool, tenant: TenantId) -> Lease {
    verifying_in_repo(s, app, tenant, None).await
}

/// Issue en `verifying` con su corrida terminada y `workspace_repo` opcional fijado en la corrida.
async fn verifying_in_repo(
    s: &Scheduler,
    app: &PgPool,
    tenant: TenantId,
    repo: Option<&str>,
) -> Lease {
    issue_from_event(app, tenant).await;
    s.schedule_actionable().await.unwrap();
    let lease = s.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
    s.start_run(&lease).await.unwrap();
    if let Some(repo) = repo {
        let mut conn = app.acquire().await.unwrap();
        ak_store::runs::set_workspace_repo(&mut conn, lease.run_id, repo)
            .await
            .unwrap();
    }
    s.finish(&lease, JobOutcome::Completed).await.unwrap();
    lease
}

fn verdict(passed: bool) -> serde_json::Value {
    json!({ "passed": passed, "checks": [{
        "name": "ci", "kind": "github_checks", "passed": passed,
        "reason": if passed { None } else { Some("ci_failed") },
        "evidence": { "failed": ["test (failure)"] },
    }]})
}

fn sqlstate(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
        .unwrap_or_default()
}

async fn count_kind(app: &PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
        .bind(kind)
        .fetch_one(app)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn red_ci_requeues_and_green_closes_with_issue_done(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();

    let lease = verifying(&s, &app, t).await;
    let state = s
        .record_verification(lease.run_id, lease.issue_id, false, &verdict(false))
        .await
        .unwrap();
    assert_eq!(state, IssueState::Queued);
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, lease.issue_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(issue.attempts, 1);
    let last = verifications::last_for_issue(&mut conn, lease.issue_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!last.passed);
    assert_eq!(
        last.verdict["checks"][0]["evidence"]["failed"][0],
        "test (failure)"
    );
    drop(conn);
    assert_eq!(count_kind(&app, "issue.done").await, 0);

    // Wake siguiente: corre otra vez y ahora todo en verde.
    s.schedule_actionable().await.unwrap();
    let again = s.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
    s.start_run(&again).await.unwrap();
    s.finish(&again, JobOutcome::Completed).await.unwrap();
    let state = s
        .record_verification(again.run_id, again.issue_id, true, &verdict(true))
        .await
        .unwrap();
    assert_eq!(state, IssueState::Done);
    assert_eq!(count_kind(&app, "issue.done").await, 1);
    let payload: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'issue.done'")
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(payload["issue_id"], json!(again.issue_id));

    // Una sola fila por corrida y nunca para un issue fuera de `verifying`.
    let mut conn = app.acquire().await.unwrap();
    let err = verifications::insert(
        &mut conn,
        again.run_id,
        again.issue_id,
        true,
        &verdict(true),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("verifications"), "{err}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verifications_are_append_only_and_cannot_be_fabricated(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let a = verifying(&s, &app, t).await;

    let insert = |run: uuid::Uuid, issue: uuid::Uuid, passed: bool, v: serde_json::Value| {
        let app = app.clone();
        async move {
            sqlx::query(
                "INSERT INTO verifications (tenant_id, run_id, issue_id, passed, verdict, created_at)
                 VALUES ($1, $2, $3, $4, $5, '2000-01-01')",
            )
            .bind(uuid::Uuid::nil())
            .bind(run)
            .bind(issue)
            .bind(passed)
            .bind(v)
            .execute(&app)
            .await
        }
    };
    // `passed` que contradice el JSON, JSON sin checks, corrida inexistente: rechazados.
    let run = a.run_id.as_uuid();
    let issue = a.issue_id.as_uuid();
    for (passed, v) in [
        (true, verdict(false)),
        (true, json!({ "passed": true })),
        (true, json!({ "checks": [] })),
    ] {
        let err = insert(run, issue, passed, v).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{err}");
    }
    let err = insert(uuid::Uuid::nil(), issue, true, verdict(true))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // Corrida abierta (otro issue, todavía `leased`): rechazada.
    issue_from_event(&app, t).await;
    s.schedule_actionable().await.unwrap();
    let open = s.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
    s.start_run(&open).await.unwrap();
    let err = insert(
        open.run_id.as_uuid(),
        open.issue_id.as_uuid(),
        true,
        verdict(true),
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");
    // Corrida de un issue con otro issue: rechazada.
    let err = insert(run, open.issue_id.as_uuid(), true, verdict(true))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // La fila buena: tenant y fecha los pone la base.
    insert(run, issue, false, verdict(false)).await.unwrap();
    let (tenant_id, fresh): (uuid::Uuid, bool) = sqlx::query_as(
        "SELECT tenant_id, created_at > now() - interval '1 minute' FROM verifications",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(tenant_id, t.as_uuid());
    assert!(fresh);
    // Segunda fila de la misma corrida: UNIQUE (también con ON CONFLICT DO UPDATE).
    let err = insert(run, issue, false, verdict(false)).await.unwrap_err();
    assert_eq!(sqlstate(&err), "23505", "{err}");
    let err = sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict) VALUES ($1, $2, true, $3)
         ON CONFLICT (run_id) DO UPDATE SET passed = true, verdict = EXCLUDED.verdict",
    )
    .bind(run)
    .bind(issue)
    .bind(verdict(true))
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), "42501", "{err}");

    // La app no reescribe; el dueño tampoco (trigger).
    for statement in [
        "UPDATE verifications SET passed = true",
        "DELETE FROM verifications",
        "TRUNCATE verifications",
        "ALTER TABLE verifications DISABLE TRIGGER verifications_guard",
    ] {
        let err = sqlx::query(statement).execute(&app).await.unwrap_err();
        assert_eq!(sqlstate(&err), "42501", "{statement}: {err}");
    }
    for statement in [
        "UPDATE verifications SET passed = true, verdict = jsonb_set(verdict, '{passed}', 'true')",
        "DELETE FROM verifications",
        "TRUNCATE verifications",
    ] {
        let err = sqlx::query(statement).execute(&pool).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23001", "{statement}: {err}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn obligations_come_from_allow_decisions(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let mut conn = app.acquire().await.unwrap();
    let origin = event(t, "pr.opened");
    // Obligaciones: solo de decisiones `allow` de la correlación del issue.
    let decide = |decision: &str, verifiers: serde_json::Value| json!({ "decision": decision, "reason": "x", "verifiers": verifiers, "policies": [] });
    for (corr, payload) in [
        (origin.correlation_id, decide("allow", json!(["canary"]))),
        (
            origin.correlation_id,
            decide("allow", json!(["canary", "tests"])),
        ),
        (origin.correlation_id, decide("deny", json!(["nunca"]))),
        (origin.correlation_id, decide("allow", json!("no-es-lista"))),
        (
            CorrelationId::from_uuid(uuid::Uuid::new_v4()),
            decide("allow", json!(["ajena"])),
        ),
    ] {
        policies::record_decision(&mut conn, t, corr, payload)
            .await
            .unwrap();
    }
    assert_eq!(
        verifications::obligations(&mut conn, origin.correlation_id)
            .await
            .unwrap(),
        vec!["canary".to_owned(), "tests".to_owned()]
    );
}

// --- E8-S7 ---------------------------------------------------------------------------------

const REPO: &str = "acme/api";
const PUSH_GRACE: Duration = Duration::from_secs(300);

async fn push(app: &PgPool, t: TenantId, repo: &str, git_ref: &str, after: &str, own: bool) {
    let mut e = event(t, "push");
    e.subject.repo = Some(repo.into());
    e.subject.self_actor = own;
    e.payload = json!({ "ref": git_ref, "after": after, "deleted": false });
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &e).await.unwrap();
}

async fn pushes(app: &PgPool, lease: &Lease) -> Vec<(String, String)> {
    let mut conn = app.acquire().await.unwrap();
    verifications::agent_pushes(
        &mut conn,
        lease.run_id,
        EventSource::Github,
        REPO,
        PUSH_GRACE,
    )
    .await
    .unwrap()
    .into_iter()
    .map(|p| (p.git_ref, p.after))
    .collect()
}

/// El commit a verificar es el del push firmado de la identidad del agente durante la corrida,
/// no el último evento de GitHub que llegó (QA de E8-S1).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_ci_commit_is_the_agent_push_during_the_run(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    // Antes de la corrida: no cuenta.
    push(&app, t, REPO, "refs/heads/fix", &"1".repeat(40), true).await;
    let lease = verifying(&s, &app, t).await;
    assert!(pushes(&app, &lease).await.is_empty());

    push(&app, t, REPO, "refs/heads/fix", &"a".repeat(40), true).await;
    // Después, eventos que NO son el push del agente: no ganan aunque sean más nuevos.
    push(&app, t, REPO, "refs/heads/fix", &"b".repeat(40), false).await;
    push(
        &app,
        t,
        "acme/otro",
        "refs/heads/fix",
        &"c".repeat(40),
        true,
    )
    .await;
    push(&app, t, REPO, "refs/heads/fix", &"0".repeat(40), true).await;
    push(&app, t, REPO, "refs/heads/fix", "no-es-sha", true).await;
    push(
        &app,
        tenant(),
        REPO,
        "refs/heads/fix",
        &"d".repeat(40),
        true,
    )
    .await;
    let mut suite = event(t, "check_suite.completed");
    suite.subject.repo = Some(REPO.into());
    suite.subject.self_actor = true;
    suite.payload = json!({ "head_sha": "e".repeat(40), "after": "e".repeat(40) });
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &suite).await.unwrap();
    drop(conn);
    assert_eq!(
        pushes(&app, &lease).await,
        vec![("refs/heads/fix".to_owned(), "a".repeat(40))]
    );

    // Un push nuevo a la misma rama reemplaza al anterior; a otra rama, es ambiguo.
    push(&app, t, REPO, "refs/heads/fix", &"f".repeat(40), true).await;
    assert_eq!(
        pushes(&app, &lease).await,
        vec![("refs/heads/fix".to_owned(), "f".repeat(40))]
    );
    push(&app, t, REPO, "refs/heads/otra", &"9".repeat(40), true).await;
    assert_eq!(pushes(&app, &lease).await.len(), 2);
}

/// E12-S1 (ADR-0071): un push de GitLab cuenta para `gitlab_checks` de ese proyecto y nunca
/// para un `github_checks` del repo con el mismo nombre (ni al revés); el `diff` compara lo
/// publicado en las dos forjas.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_pushes_are_per_forge(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let lease = verifying(&s, &app, t).await;
    push(&app, t, REPO, "refs/heads/fix", &"a".repeat(40), true).await;
    let mut gitlab = event(t, "push");
    gitlab.source = EventSource::Gitlab;
    gitlab.subject.repo = Some(REPO.into());
    gitlab.subject.self_actor = true;
    gitlab.payload = json!({ "ref": "refs/heads/fix", "after": "b".repeat(40), "deleted": false });
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &gitlab).await.unwrap();
    // Un hook genérico con forma de push propio no cuenta para ninguna forja.
    let mut hook = gitlab.clone();
    hook.id = ak_domain::EventId::from_uuid(uuid::Uuid::new_v4());
    hook.dedupe_key = ak_domain::DedupeKey::new(uuid::Uuid::new_v4().to_string());
    hook.source = EventSource::Hook;
    hook.payload = json!({ "ref": "refs/heads/fix", "after": "c".repeat(40), "deleted": false });
    events::append(&mut conn, &hook).await.unwrap();
    let mut by_forge = Vec::new();
    for source in [EventSource::Github, EventSource::Gitlab] {
        let found = verifications::agent_pushes(&mut conn, lease.run_id, source, REPO, PUSH_GRACE)
            .await
            .unwrap();
        by_forge.push(found.into_iter().map(|p| p.after).collect::<Vec<_>>());
    }
    drop(conn);
    assert_eq!(by_forge, vec![vec!["a".repeat(40)], vec!["b".repeat(40)]]);
    assert_eq!(
        commits(&app, &lease, Some(REPO), PUSH_GRACE).await,
        vec!["a".repeat(40), "b".repeat(40)]
    );
}

async fn commits(app: &PgPool, lease: &Lease, repo: Option<&str>, grace: Duration) -> Vec<String> {
    let mut conn = app.acquire().await.unwrap();
    verifications::agent_push_commits(&mut conn, lease.run_id, repo, grace)
        .await
        .unwrap()
}

/// QA de E8-S7 (D3): la ventana de los pushes propios no tenía tope; un push de una corrida
/// posterior (otra rama, mismo tenant y repo) contaba para esta. Ahora es `[started_at,
/// ended_at + gracia]`: la gracia cubre el webhook tardío del push propio.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_pushes_end_with_the_run_plus_grace(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let lease = verifying(&s, &app, t).await;
    // Llega después de que terminó la corrida (la de otra corrida posterior, o el webhook
    // tardío de esta): sin gracia no cuenta; con gracia, sí.
    push(
        &app,
        t,
        REPO,
        "refs/heads/otra-corrida",
        &"a".repeat(40),
        true,
    )
    .await;
    let mut conn = app.acquire().await.unwrap();
    let none = verifications::agent_pushes(
        &mut conn,
        lease.run_id,
        EventSource::Github,
        REPO,
        Duration::ZERO,
    )
    .await
    .unwrap();
    drop(conn);
    assert!(none.is_empty(), "{none:?}");
    assert!(commits(&app, &lease, None, Duration::ZERO).await.is_empty());
    assert_eq!(pushes(&app, &lease).await.len(), 1);
    assert_eq!(
        commits(&app, &lease, None, PUSH_GRACE).await,
        vec!["a".repeat(40)]
    );
}

/// D1: para el diff cuentan TODOS los commits empujados por la corrida (también el que un
/// force-push reemplazó), por orden de llegada y sin repetir; el repo los acota.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn every_pushed_commit_of_the_run_is_listed(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let lease = verifying(&s, &app, t).await;
    push(&app, t, REPO, "refs/heads/fix", &"a".repeat(40), true).await;
    push(&app, t, REPO, "refs/heads/fix", &"b".repeat(40), true).await;
    push(&app, t, REPO, "refs/heads/fix", &"a".repeat(40), true).await;
    push(&app, t, REPO, "refs/heads/otra", &"c".repeat(40), true).await;
    push(&app, t, "acme/otro", "refs/heads/x", &"d".repeat(40), true).await;
    push(&app, t, REPO, "refs/heads/fix", &"e".repeat(40), false).await;
    push(
        &app,
        tenant(),
        REPO,
        "refs/heads/fix",
        &"f".repeat(40),
        true,
    )
    .await;
    assert_eq!(
        commits(&app, &lease, Some(REPO), PUSH_GRACE).await,
        vec!["a".repeat(40), "b".repeat(40), "c".repeat(40)]
    );
    assert_eq!(
        commits(&app, &lease, None, PUSH_GRACE).await,
        vec![
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(40),
            "d".repeat(40)
        ]
    );
    // El último por rama sigue siendo lo que verifica el CI.
    assert_eq!(
        pushes(&app, &lease).await,
        vec![
            ("refs/heads/fix".to_owned(), "a".repeat(40)),
            ("refs/heads/otra".to_owned(), "c".repeat(40)),
        ]
    );
}

/// T-18b (ADR-0074 §5.5): un `push` cuyo `after` es el `runs.published_commit` de alguna corrida
/// del mismo tenant en el mismo repo lo publicó la plataforma y no cuenta ni en `agent_pushes` ni
/// en `agent_push_commits`; uno publicado por otro tenant sí cuenta; un push propio cualquiera del
/// agente sigue apareciendo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_published_commit_is_excluded_from_agent_pushes_same_tenant(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t1 = tenant();
    let t2 = tenant();

    // Corrida bajo prueba en `t1`, otra corrida en `t1` que publicó `same_tenant_sha` en `REPO` y
    // una corrida en `t2` que publicó `other_tenant_sha` en `REPO`.
    let lease = verifying(&s, &app, t1).await;
    let peer_t1 = verifying_in_repo(&s, &app, t1, Some(REPO)).await;
    let peer_t2 = verifying_in_repo(&s, &app, t2, Some(REPO)).await;

    let same_tenant_sha = "1".repeat(40);
    let other_tenant_sha = "2".repeat(40);
    let own_agent_sha = "3".repeat(40);

    // Registramos `published_commit` en las corridas vecinas mediante la función SECURITY DEFINER
    // (`runs::record_published_commit` exige el lease de verificación vivo).
    {
        let mut conn = app.acquire().await.unwrap();
        assert!(
            ak_store::runs::record_published_commit(
                &mut conn,
                peer_t1.run_id,
                peer_t1.worker_id.as_str(),
                &same_tenant_sha,
            )
            .await
            .unwrap()
        );
        assert!(
            ak_store::runs::record_published_commit(
                &mut conn,
                peer_t2.run_id,
                peer_t2.worker_id.as_str(),
                &other_tenant_sha,
            )
            .await
            .unwrap()
        );
    }

    // Llegan tres webhooks de `push` con `self_actor = true` al tenant `t1` dentro de la ventana:
    // 1. El publicado por otra corrida del mismo tenant en el mismo repo → excluido.
    push(
        &app,
        t1,
        REPO,
        "refs/heads/ak/issue-otro",
        &same_tenant_sha,
        true,
    )
    .await;
    // 2. El mismo SHA que publicó una corrida de OTRO tenant → sigue contando para `t1`.
    push(
        &app,
        t1,
        REPO,
        "refs/heads/fix-otro-tenant",
        &other_tenant_sha,
        true,
    )
    .await;
    // 3. Un push propio del agente (no está en `published_commit`) → sigue contando.
    push(
        &app,
        t1,
        REPO,
        "refs/heads/fix-propio",
        &own_agent_sha,
        true,
    )
    .await;

    assert_eq!(
        pushes(&app, &lease).await,
        vec![
            (
                "refs/heads/fix-otro-tenant".to_owned(),
                other_tenant_sha.clone(),
            ),
            ("refs/heads/fix-propio".to_owned(), own_agent_sha.clone()),
        ]
    );
    assert_eq!(
        commits(&app, &lease, Some(REPO), PUSH_GRACE).await,
        vec![other_tenant_sha.clone(), own_agent_sha.clone()]
    );
    assert_eq!(
        commits(&app, &lease, None, PUSH_GRACE).await,
        vec![other_tenant_sha, own_agent_sha]
    );
}

/// T-18b H1: la exclusión de `OWN_PUSH` vale solo para el mismo repo (sin distinguir mayúsculas):
/// un commit publicado en `acme/otro` **sí** cuenta como push del agente si llega un webhook hacia
/// `acme/api`; en cambio un commit publicado en `acme/api` se excluye igual si el webhook llega
/// con otra capitalización (`Acme/Api`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_published_commit_exclusion_is_scoped_to_repo_and_case_insensitive(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();

    let lease = verifying(&s, &app, t).await;
    let peer_other_repo = verifying_in_repo(&s, &app, t, Some("acme/otro")).await;
    let peer_same_repo = verifying_in_repo(&s, &app, t, Some(REPO)).await;

    let other_repo_sha = "4".repeat(40);
    let same_repo_sha = "5".repeat(40);
    {
        let mut conn = app.acquire().await.unwrap();
        assert!(
            ak_store::runs::record_published_commit(
                &mut conn,
                peer_other_repo.run_id,
                peer_other_repo.worker_id.as_str(),
                &other_repo_sha,
            )
            .await
            .unwrap()
        );
        assert!(
            ak_store::runs::record_published_commit(
                &mut conn,
                peer_same_repo.run_id,
                peer_same_repo.worker_id.as_str(),
                &same_repo_sha,
            )
            .await
            .unwrap()
        );
    }

    // Webhook hacia `acme/api` con el SHA publicado en `acme/otro` → sí cuenta como push propio.
    push(
        &app,
        t,
        REPO,
        "refs/heads/desde-otro-repo",
        &other_repo_sha,
        true,
    )
    .await;
    // Webhook hacia `Acme/Api` (otra capitalización) con el SHA publicado en `acme/api` → excluido.
    push(
        &app,
        t,
        "Acme/Api",
        "refs/heads/ak/issue-mismo-repo",
        &same_repo_sha,
        true,
    )
    .await;

    assert_eq!(
        pushes(&app, &lease).await,
        vec![(
            "refs/heads/desde-otro-repo".to_owned(),
            other_repo_sha.clone()
        )]
    );
    assert_eq!(
        commits(&app, &lease, Some(REPO), PUSH_GRACE).await,
        vec![other_repo_sha.clone()]
    );
    assert_eq!(
        commits(&app, &lease, None, PUSH_GRACE).await,
        vec![other_repo_sha]
    );
}

/// T-18b H2: `agent_pushes` y `agent_push_commits` comparan el nombre del repo sin distinguir
/// mayúsculas en los dos lados.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_pushes_and_commits_match_repo_case_insensitively(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();

    let lease = verifying(&s, &app, t).await;
    let sha_mixed = "6".repeat(40);
    let sha_lower = "7".repeat(40);

    push(&app, t, "Acme/Api", "refs/heads/rama-a", &sha_mixed, true).await;
    push(&app, t, "acme/api", "refs/heads/rama-b", &sha_lower, true).await;

    let mut conn = app.acquire().await.unwrap();
    let from_upper = verifications::agent_pushes(
        &mut conn,
        lease.run_id,
        EventSource::Github,
        "ACME/API",
        PUSH_GRACE,
    )
    .await
    .unwrap();
    let pairs: Vec<(String, String)> = from_upper
        .into_iter()
        .map(|p| (p.git_ref, p.after))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("refs/heads/rama-a".to_owned(), sha_mixed.clone()),
            ("refs/heads/rama-b".to_owned(), sha_lower.clone()),
        ]
    );
    assert_eq!(
        commits(&app, &lease, Some("ACME/API"), PUSH_GRACE).await,
        vec![sha_mixed.clone(), sha_lower.clone()]
    );
    assert_eq!(
        commits(&app, &lease, Some("acme/api"), PUSH_GRACE).await,
        vec![sha_mixed, sha_lower]
    );
}

/// D4: la clase del cambio para la verificación incluye lo que la política permitió en la
/// correlación (solo decisiones `allow` con una clase válida).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_decided_risk_is_the_max_of_allowed_decisions(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let mut conn = app.acquire().await.unwrap();
    let corr = CorrelationId::from_uuid(uuid::Uuid::new_v4());
    assert_eq!(
        verifications::max_allowed_risk(&mut conn, corr)
            .await
            .unwrap(),
        None
    );
    for (decision, risk) in [
        ("allow", "R1"),
        ("deny", "R3"),
        ("allow", "R9"),
        ("allow", "R2"),
        ("approval_required", "R3"),
    ] {
        policies::record_decision(
            &mut conn,
            t,
            corr,
            json!({ "decision": decision, "risk": risk, "reason": "x", "policies": [] }),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        verifications::max_allowed_risk(&mut conn, corr)
            .await
            .unwrap()
            .as_deref(),
        Some("R2")
    );
}

const GRACE: Duration = Duration::from_secs(10);

fn manual(app: &PgPool) -> (Scheduler, ManualClock) {
    let clock = ManualClock::new(start());
    (
        scheduler(app).with_clock(Clock::Manual(clock.clone())),
        clock,
    )
}

async fn issue_state(app: &PgPool, lease: &Lease) -> (IssueState, i32) {
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, lease.issue_id)
        .await
        .unwrap()
        .unwrap();
    (issue.state, issue.attempts)
}

/// Un worker que muere verificando dejaba el issue en `verifying` para siempre. Ahora la
/// verificación tiene lease: el latido la sostiene y, vencida, el reaper la cierra con
/// `verification_lost` y el issue vuelve a la cola. El veredicto tardío se descarta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_verification_without_worker_is_reaped_and_requeued(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (s, clock) = manual(&app);
    let t = tenant();
    let lease = verifying(&s, &app, t).await;
    assert_eq!(issue_state(&app, &lease).await.0, IssueState::Verifying);

    // El latido sostiene la verificación más allá del TTL.
    clock.advance(Duration::from_secs(50));
    assert!(matches!(
        s.heartbeat_verification(&lease).await.unwrap(),
        Heartbeat::Extended { .. }
    ));
    clock.advance(Duration::from_secs(50));
    assert!(s.reap_stale_verifications().await.unwrap().is_empty());
    assert_eq!(issue_state(&app, &lease).await.0, IssueState::Verifying);

    // Sin latido: vencido el lease (t = 110) más la gracia, el reaper la cierra.
    clock.advance(Duration::from_secs(10));
    assert!(s.reap_stale_verifications().await.unwrap().is_empty());
    clock.advance(GRACE + Duration::from_secs(1));
    assert_eq!(
        s.reap_stale_verifications().await.unwrap(),
        vec![lease.issue_id]
    );
    assert_eq!(s.metrics().verifications_lost_total.get(), 1);
    assert_eq!(issue_state(&app, &lease).await, (IssueState::Queued, 1));
    let mut conn = app.acquire().await.unwrap();
    let last = verifications::last_for_issue(&mut conn, lease.issue_id)
        .await
        .unwrap()
        .unwrap();
    drop(conn);
    assert_eq!(last.run_id, lease.run_id);
    assert!(!last.passed);
    assert_eq!(last.verdict["checks"][0]["reason"], "verification_lost");
    assert_eq!(last.verdict["checks"][0]["evidence"]["worker_id"], "w");
    assert!(matches!(
        s.heartbeat_verification(&lease).await.unwrap(),
        Heartbeat::Lost
    ));

    // El issue vuelve a correr y queda otra vez en `verifying` con OTRA corrida: el veredicto
    // tardío del worker viejo no la decide.
    assert_eq!(s.schedule_actionable().await.unwrap().len(), 1);
    let second = s.checkout(&WorkerId::new("w2")).await.unwrap().unwrap();
    s.start_run(&second).await.unwrap();
    s.finish(&second, JobOutcome::Completed).await.unwrap();
    let err = s
        .record_verification(lease.run_id, lease.issue_id, true, &verdict(true))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SchedulerError::VerificationLost { run_id } if run_id == lease.run_id),
        "{err}"
    );
    assert_eq!(issue_state(&app, &second).await.0, IssueState::Verifying);
    assert_eq!(
        s.record_verification(second.run_id, second.issue_id, true, &verdict(true))
            .await
            .unwrap(),
        IssueState::Done
    );
}

/// Un issue que ya estaba en `verifying` sin lease (antes de la migración) también se recupera,
/// por la hora de fin de su corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_legacy_verifying_issue_without_lease_is_reaped(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (s, clock) = manual(&app);
    let lease = verifying(&s, &app, tenant()).await;
    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(lease.run_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    clock.advance(GRACE);
    assert!(s.reap_stale_verifications().await.unwrap().is_empty());
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        s.reap_stale_verifications().await.unwrap(),
        vec![lease.issue_id]
    );
    assert_eq!(issue_state(&app, &lease).await, (IssueState::Queued, 1));
}

/// La app no reescribe el lease (solo `lease_until`) ni lo crea para un issue fuera de
/// `verifying`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verification_leases_are_guarded(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let lease = verifying(&s, &app, tenant()).await;
    let err = sqlx::query("UPDATE verification_leases SET worker_id = 'otro' WHERE run_id = $1")
        .bind(lease.run_id.as_uuid())
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "42501", "{err}");
    let err = sqlx::query("UPDATE verification_leases SET worker_id = 'otro' WHERE run_id = $1")
        .bind(lease.run_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");
    s.record_verification(lease.run_id, lease.issue_id, true, &verdict(true))
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let err = verifications::insert_lease(&mut conn, lease.run_id, lease.issue_id, "w", start())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("verifying"), "{err}");
}

/// QA de E8-S7: el reaper de dos workers y el veredicto tardío del worker original compiten por
/// la misma verificación vencida. Exactamente uno la decide: una sola fila en `verifications`,
/// el perdedor recibe `VerificationLost` (o el reaper no la devuelve) y el estado del issue es
/// el del ganador.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reapers_and_a_late_verdict_decide_exactly_once(pool: PgPool) {
    let app = app_pool(&pool, 8).await;
    let (s, clock) = manual(&app);
    let other = scheduler(&app).with_clock(Clock::Manual(clock.clone()));
    let (mut by_verdict, mut by_reaper) = (0, 0);
    let green = verdict(true);
    for _ in 0..12 {
        let lease = verifying(&s, &app, tenant()).await;
        clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));
        let (recorded, reaped_a, reaped_b) = tokio::join!(
            s.record_verification(lease.run_id, lease.issue_id, true, &green),
            s.reap_stale_verifications(),
            other.reap_stale_verifications(),
        );
        let reaped = [reaped_a.unwrap(), reaped_b.unwrap()]
            .iter()
            .filter(|r| r.contains(&lease.issue_id))
            .count();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications WHERE run_id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
        assert_eq!(rows, 1);
        let state = issue_state(&app, &lease).await.0;
        match recorded {
            Ok(done) => {
                assert_eq!(
                    (done, state, reaped),
                    (IssueState::Done, IssueState::Done, 0)
                );
                by_verdict += 1;
            }
            Err(SchedulerError::VerificationLost { .. }) => {
                // `checkout` puede volver a tomar un issue reencolado en una vuelta anterior:
                // al agotar los intentos, el reaper lo deja en `failed`.
                let (attempts, max): (i32, i32) =
                    sqlx::query_as("SELECT attempts, max_attempts FROM issues WHERE id = $1")
                        .bind(lease.issue_id.as_uuid())
                        .fetch_one(&app)
                        .await
                        .unwrap();
                let expected = if attempts >= max {
                    IssueState::Failed
                } else {
                    IssueState::Queued
                };
                assert_eq!((state, reaped), (expected, 1));
                by_reaper += 1;
            }
            Err(err) => panic!("error inesperado: {err}"),
        }
        let leases: i64 = sqlx::query_scalar("SELECT count(*) FROM verification_leases")
            .fetch_one(&app)
            .await
            .unwrap();
        assert_eq!(leases, 0);
    }
    assert_eq!(by_verdict + by_reaper, 12);
}

// --- RH-26: candado por deployment y recuperación de canarios huérfanos -------------------------

fn canary_lock_params(
    run_id: ak_domain::RunId,
    namespace: &str,
    deployment: &str,
    pinned_revision: u64,
    pinned_hash: &str,
) -> ak_scheduler::deploys::CanaryLockParams {
    ak_scheduler::deploys::CanaryLockParams {
        run_id,
        verifier_name: "canary".to_owned(),
        platform: "kubernetes".to_owned(),
        server: "https://k8s.example.internal:6443".to_owned(),
        namespace: namespace.to_owned(),
        deployment: deployment.to_owned(),
        credential: "k8s-prod".to_owned(),
        ca_data: None,
        pinned_revision,
        pinned_hash: pinned_hash.to_owned(),
        rollout_timeout_secs: 60,
        timeout_secs: 30,
    }
}

/// RH-26 (2): el índice único parcial en Postgres impide dos canarios activos del mismo
/// deployment, permite dos deployments distintos en paralelo y libera al cerrar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn canary_lock_serializes_same_deployment_and_allows_different_in_parallel(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let s = scheduler(&app);
    let t = tenant();

    let run_a = verifying(&s, &app, t).await;
    let run_b = verifying(&s, &app, t).await;
    let run_c = verifying(&s, &app, t).await;

    let lock_a = canary_lock_params(run_a.run_id, "prod", "api", 3, "abc123456");
    let lock_b_same = canary_lock_params(run_b.run_id, "prod", "api", 3, "abc123456");
    let lock_c_diff = canary_lock_params(run_c.run_id, "prod", "billing", 1, "xyz987654");

    assert_eq!(
        s.acquire_canary_lock(&lock_a).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );
    // Mismo deployment: rechazado mientras `run_a` está activo.
    assert_eq!(
        s.acquire_canary_lock(&lock_b_same).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Busy
    );
    // Deployment distinto: entra en paralelo.
    assert_eq!(
        s.acquire_canary_lock(&lock_c_diff).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );

    // Al cerrar `run_a`, el candado se libera y `run_b` puede adquirirlo.
    assert!(
        s.release_canary_lock(
            run_a.run_id,
            "canary",
            ak_scheduler::deploys::CanaryLockOutcome::Healthy,
        )
        .await
        .unwrap()
    );
    assert_eq!(
        s.acquire_canary_lock(&lock_b_same).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );

    // Guardas L-067: no se puede borrar ni mutar columnas inmutables.
    let err = sqlx::query("DELETE FROM canary_deployments")
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "42501", "{err}");
    let err = sqlx::query("DELETE FROM canary_deployments")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23001", "{err}");
}

/// RH-26 (3): un canary cuyo worker muere (lease vencido) no es cerrado a ciegas por
/// `reap_stale_verifications`; otro worker lo reclama en `rollback_pending` manteniendo el candado
/// del deployment y solo lo libera al completar el rollback.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn stale_canary_is_claimed_for_rollback_before_releasing_lock(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let (s, clock) = manual(&app);
    let t = tenant();

    let dead = verifying(&s, &app, t).await;
    assert_eq!(
        s.acquire_canary_lock(&canary_lock_params(
            dead.run_id,
            "prod",
            "api",
            3,
            "rev3hash",
        ))
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );

    // Vence el lease del worker muerto + gracia.
    clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));
    // El reaper genérico NO cierra un canary abierto sin revertirlo primero.
    assert!(s.reap_stale_verifications().await.unwrap().is_empty());
    assert_eq!(issue_state(&app, &dead).await.0, IssueState::Verifying);

    // El worker recuperador reclama el canary.
    let recovery_worker = WorkerId::new("w-recover");
    let claimed = s
        .claim_stale_canary_rollback(&recovery_worker)
        .await
        .unwrap()
        .expect("canary huérfano reclamado");
    assert_eq!(claimed.run_id, dead.run_id);
    assert_eq!(claimed.pinned_revision, 3);
    assert_eq!(claimed.pinned_hash, "rev3hash");
    // Mientras está en `rollback_pending`, el candado sigue tomado para otro canary.
    let waiter = verifying(&s, &app, t).await;
    assert_eq!(
        s.acquire_canary_lock(&canary_lock_params(
            waiter.run_id,
            "prod",
            "api",
            4,
            "rev4hash",
        ))
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Busy
    );

    // Al completar el rollback de recuperación, se cierra la verificación, el issue vuelve a
    // `queued` y el candado se libera para `waiter`.
    let recovery_verdict = json!({
        "passed": false,
        "checks": [{
            "name": "canary",
            "kind": "canary",
            "passed": false,
            "reason": "verification_lost",
            "evidence": { "outcome": "rolled_back", "rolled_back": true },
        }]
    });
    let next = s
        .complete_canary_rollback(
            dead.run_id,
            dead.issue_id,
            "canary",
            &recovery_worker,
            true,
            &recovery_verdict,
        )
        .await
        .unwrap();
    assert_eq!(next, IssueState::Queued);
    assert_eq!(issue_state(&app, &dead).await, (IssueState::Queued, 1));
    assert_eq!(
        s.acquire_canary_lock(&canary_lock_params(
            waiter.run_id,
            "prod",
            "api",
            5,
            "rev3hash",
        ))
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );
}

/// RH-26 B2: (a) un worker zombi que despierta tarde tras `claim_stale_canary_rollback` no puede
/// robar el lease del recuperador ni grabar su veredicto; (b) `verifying -> queued` no puede
/// dejar un `canary_deployments` abierto y `active` prohíbe campos de recuperación.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn zombie_worker_cannot_steal_recovery_lease_or_leave_open_canary(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let (s, clock) = manual(&app);
    let t = tenant();

    let dead = verifying(&s, &app, t).await;
    assert_eq!(
        s.acquire_canary_lock(&canary_lock_params(
            dead.run_id,
            "prod",
            "api",
            3,
            "rev3hash",
        ))
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );

    // Guarda en `canary_deployments`: `active` no admite `recovery_worker_id`.
    let err =
        sqlx::query("UPDATE canary_deployments SET recovery_worker_id = 'w-bad' WHERE run_id = $1")
            .bind(dead.run_id.as_uuid())
            .execute(&pool)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // Guarda en `issues`: no se puede salir de `verifying -> queued` con un canary `active`.
    let err = sqlx::query("UPDATE issues SET state = 'queued' WHERE id = $1")
        .bind(dead.issue_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // Vence el lease y el recuperador reclama el canary.
    clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));
    let recovery_worker = WorkerId::new("w-recover");
    let claimed = s
        .claim_stale_canary_rollback(&recovery_worker)
        .await
        .unwrap()
        .expect("canary reclamado");
    assert_eq!(claimed.run_id, dead.run_id);

    // El worker zombi original (`dead.worker_id`) despierta tarde: ni `record_verification`,
    // ni `record_verification_for_worker`, ni `abort_verification_for_halt_for_worker` roban el
    // lease ni pisan el veredicto del recuperador.
    let err = s
        .record_verification(dead.run_id, dead.issue_id, true, &verdict(true))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SchedulerError::VerificationLost { .. }),
        "{err}"
    );

    let err = s
        .record_verification_for_worker(
            dead.run_id,
            dead.issue_id,
            &dead.worker_id,
            true,
            &verdict(true),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SchedulerError::VerificationLost { .. }),
        "{err}"
    );

    let err = s
        .abort_verification_for_halt_for_worker(dead.run_id, dead.issue_id, &dead.worker_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SchedulerError::VerificationLost { .. }),
        "{err}"
    );

    // El lease sigue perteneciendo a `w-recover` y el issue sigue en `verifying`.
    let lease_owner: String =
        sqlx::query_scalar("SELECT worker_id FROM verification_leases WHERE run_id = $1")
            .bind(dead.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(lease_owner, "w-recover");
    assert_eq!(issue_state(&app, &dead).await.0, IssueState::Verifying);

    // Tampoco se puede sacar el issue de `verifying` con `rollback_pending` abierto.
    let err = sqlx::query("UPDATE issues SET state = 'queued' WHERE id = $1")
        .bind(dead.issue_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // El recuperador completa sin interferencia.
    let next = s
        .complete_canary_rollback(
            dead.run_id,
            dead.issue_id,
            "canary",
            &recovery_worker,
            true,
            &verdict(false),
        )
        .await
        .unwrap();
    assert_eq!(next, IssueState::Queued);
}

/// RH-26 B3: `heartbeat_canary_recovery` renueva `recovery_lease_until` impidiendo robo en
/// paralelo, `defer_canary_recovery` aplica backoff y al agotar `MAX_CANARY_RECOVERY_ATTEMPTS`
/// se cierra en `rollback_failed` sin seguir reclamando.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn canary_recovery_heartbeat_backoff_and_retry_cap(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let (s, clock) = manual(&app);
    let t = tenant();

    let dead = verifying(&s, &app, t).await;
    assert_eq!(
        s.acquire_canary_lock(&canary_lock_params(
            dead.run_id,
            "prod",
            "api",
            3,
            "rev3hash",
        ))
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );
    clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));

    let w1 = WorkerId::new("w-rec-1");
    let w2 = WorkerId::new("w-rec-2");
    let claimed = s.claim_stale_canary_rollback(&w1).await.unwrap().unwrap();
    assert_eq!(claimed.recovery_attempts, 0);

    // Heartbeat de `w1` sostiene el lease más allá del TTL inicial: `w2` no puede robarlo.
    clock.advance(Duration::from_secs(50));
    assert!(matches!(
        s.heartbeat_canary_recovery(dead.run_id, "canary", &w1)
            .await
            .unwrap(),
        Heartbeat::Extended { .. }
    ));
    clock.advance(Duration::from_secs(40));
    assert!(s.claim_stale_canary_rollback(&w2).await.unwrap().is_none());

    // Backoff con `defer_canary_recovery`: aunque venza el lease, no se reclama antes del backoff.
    assert!(
        s.defer_canary_recovery(claimed.id, &w1, Duration::from_secs(120))
            .await
            .unwrap()
    );
    clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));
    assert!(s.claim_stale_canary_rollback(&w2).await.unwrap().is_none());

    // Al vencer el backoff, `w2` reclama (intento 2) y luego un tercer worker (intento 3).
    clock.advance(Duration::from_secs(60));
    let c2 = s.claim_stale_canary_rollback(&w2).await.unwrap().unwrap();
    assert_eq!(c2.recovery_attempts, 1);

    clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));
    let w3 = WorkerId::new("w-rec-3");
    let c3 = s.claim_stale_canary_rollback(&w3).await.unwrap().unwrap();
    assert_eq!(c3.recovery_attempts, 2);

    // Al vencer el 3.er intento (= `MAX_CANARY_RECOVERY_ATTEMPTS`), el siguiente reclamo cierra
    // fail-closed en `rollback_failed` sin emitir otro lease.
    clock.advance(Duration::from_secs(60) + GRACE + Duration::from_secs(1));
    assert!(s.claim_stale_canary_rollback(&w1).await.unwrap().is_none());
    let lock_state: String =
        sqlx::query_scalar("SELECT state FROM canary_deployments WHERE run_id = $1")
            .bind(dead.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(lock_state, "rollback_failed");
    assert_eq!(issue_state(&app, &dead).await, (IssueState::Queued, 1));
}

/// RH-26 B4 y B5: `server` canonizado comparte candado (`https://K8S.Example.COM:443/` vs
/// `https://k8s.example.com`) y tras `rollback_failed` se rechaza abrir un canary con otra base.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn canonical_server_shares_lock_and_rollback_failed_blocks_poisoned_pin(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let s = scheduler(&app);
    let t = tenant();

    let run_a = verifying(&s, &app, t).await;
    let run_b = verifying(&s, &app, t).await;

    let mut lock_a = canary_lock_params(run_a.run_id, "prod", "api", 3, "good3hash");
    lock_a.server = "https://K8S.Example.COM:443/".to_owned();
    let mut lock_b = canary_lock_params(run_b.run_id, "prod", "api", 3, "good3hash");
    lock_b.server = "https://k8s.example.com".to_owned();

    assert_eq!(
        s.acquire_canary_lock(&lock_a).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );
    // B5: URL equivalente canonizada comparte exactamente el mismo candado.
    assert_eq!(
        s.acquire_canary_lock(&lock_b).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Busy
    );

    // Cerramos `run_a` en `rollback_failed`.
    assert!(
        s.release_canary_lock(
            run_a.run_id,
            "canary",
            ak_scheduler::deploys::CanaryLockOutcome::RollbackFailed,
        )
        .await
        .unwrap()
    );

    // B4 (a): `run_b` empezó antes del cierre `rollback_failed`, así que es rechazada incluso con
    // su `BasePin` previo (`good3hash`) y también con el hash roto `bad4hash`.
    assert_eq!(
        s.check_canary_pin(
            run_b.run_id,
            "kubernetes",
            "https://k8s.example.com",
            "prod",
            "api",
            "bad4hash",
        )
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryPinCheck::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );
    let mut lock_b_broken = canary_lock_params(run_b.run_id, "prod", "api", 4, "bad4hash");
    lock_b_broken.server = "https://k8s.example.com".to_owned();
    assert_eq!(
        s.acquire_canary_lock(&lock_b_broken).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );
    assert_eq!(
        s.check_canary_pin(
            run_b.run_id,
            "kubernetes",
            "https://k8s.example.com",
            "prod",
            "api",
            "good3hash",
        )
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryPinCheck::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );
    assert_eq!(
        s.acquire_canary_lock(&lock_b).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );

    // B4 (c): una corrida nueva (`run_c`, iniciada después del cierre `rollback_failed`) sigue
    // rechazada con `bad4hash`, pero tras restaurar manualmente `good3hash` sí puede abrir canary.
    let run_c = verifying(&s, &app, t).await;
    assert_eq!(
        s.check_canary_pin(
            run_c.run_id,
            "kubernetes",
            "https://k8s.example.com",
            "prod",
            "api",
            "bad4hash",
        )
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryPinCheck::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );
    assert_eq!(
        s.check_canary_pin(
            run_c.run_id,
            "kubernetes",
            "https://k8s.example.com",
            "prod",
            "api",
            "good3hash",
        )
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryPinCheck::Allowed
    );
    let mut lock_c = canary_lock_params(run_c.run_id, "prod", "api", 3, "good3hash");
    lock_c.server = "https://k8s.example.com".to_owned();
    assert_eq!(
        s.acquire_canary_lock(&lock_c).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );

    // B4 (b): si `run_c` cierra en `released` (p. ej. fallo de credenciales o `not_deployed`),
    // esa fila NO borra el `rollback_failed` previo: una corrida posterior con `bad4hash` sigue
    // bloqueada, mientras que con `good3hash` sí puede abrir canary.
    assert!(
        s.release_canary_lock(
            run_c.run_id,
            "canary",
            ak_scheduler::deploys::CanaryLockOutcome::Released,
        )
        .await
        .unwrap()
    );
    let run_d = verifying(&s, &app, t).await;
    assert_eq!(
        s.check_canary_pin(
            run_d.run_id,
            "kubernetes",
            "https://k8s.example.com",
            "prod",
            "api",
            "bad4hash",
        )
        .await
        .unwrap(),
        ak_scheduler::deploys::CanaryPinCheck::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );
    let mut lock_d_broken = canary_lock_params(run_d.run_id, "prod", "api", 4, "bad4hash");
    lock_d_broken.server = "https://k8s.example.com".to_owned();
    assert_eq!(
        s.acquire_canary_lock(&lock_d_broken).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::RollbackFailed {
            pinned_hash: "good3hash".to_owned()
        }
    );
    let mut lock_d_good = canary_lock_params(run_d.run_id, "prod", "api", 3, "good3hash");
    lock_d_good.server = "https://k8s.example.com".to_owned();
    assert_eq!(
        s.acquire_canary_lock(&lock_d_good).await.unwrap(),
        ak_scheduler::deploys::CanaryLockAcquire::Acquired
    );
}
