//! Webhooks de GitHub → `CanonicalEvent` (E1-S2, Message Translator).
//!
//! La firma ya se verificó antes de llegar acá. Cada evento conocido se lee con un struct
//! propio (lo que falta es un 400); los desconocidos se guardan con un payload mínimo para que
//! el router decida (`rules.unmatched`). El payload normalizado nunca lleva logs ni textos
//! largos (L-062): solo ids, estados, URLs y textos recortados.

use ak_domain::{CanonicalEvent, DedupeKey, EventKind, EventSource, Subject};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::{Value, json};

use crate::config::SelfIdentity;
use crate::{EventContext, raw_ref, safe_token, truncate};

const MAX_BODY_CHARS: usize = 2000;
const MAX_DIFF_HUNK_CHARS: usize = 1000;
const MAX_TITLE_CHARS: usize = 300;
const MAX_PATH_CHARS: usize = 300;
const TRUSTED_ASSOCIATIONS: [&str; 3] = ["OWNER", "MEMBER", "COLLABORATOR"];

#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    #[error("X-GitHub-Event inválido: {0:?}")]
    InvalidEventName(String),
    #[error("X-GitHub-Delivery inválido")]
    InvalidDelivery,
    #[error("payload de {event} mal formado: {source}")]
    Malformed {
        event: String,
        source: serde_json::Error,
    },
}

pub(crate) enum GithubTarget {
    Ping,
    Event { repo: Option<String> },
}

fn validate_headers(event_name: &str, delivery: &str) -> Result<(), GithubError> {
    if !(1..=64).contains(&event_name.len())
        || !event_name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_')
    {
        return Err(GithubError::InvalidEventName(event_name.to_string()));
    }
    if !safe_token(delivery, 1, 128) {
        return Err(GithubError::InvalidDelivery);
    }
    Ok(())
}

/// Extrae el destino (`ping` o el nombre de repositorio) con un sobre mínimo antes de
/// normalizar el cuerpo completo.
pub(crate) fn inspect_target(
    event_name: &str,
    delivery: &str,
    body: &[u8],
) -> Result<GithubTarget, GithubError> {
    validate_headers(event_name, delivery)?;
    let parse = Parser { event_name, body };
    let envelope: TargetEnvelope = parse.json()?;
    if event_name == "ping" {
        return Ok(GithubTarget::Ping);
    }
    Ok(GithubTarget::Event {
        repo: envelope.repository.and_then(|r| r.full_name),
    })
}

/// Normaliza una entrega. `Ok(None)` para `ping`, que no es un evento del dominio.
pub fn normalize(
    event_name: &str,
    delivery: &str,
    body: &[u8],
    identity: &SelfIdentity,
    ctx: &EventContext,
) -> Result<Option<CanonicalEvent>, GithubError> {
    normalize_with_repo(event_name, delivery, body, identity, None, ctx)
}

pub(crate) fn normalize_with_repo(
    event_name: &str,
    delivery: &str,
    body: &[u8],
    identity: &SelfIdentity,
    canonical_repo: Option<&str>,
    ctx: &EventContext,
) -> Result<Option<CanonicalEvent>, GithubError> {
    validate_headers(event_name, delivery)?;
    let parse = Parser { event_name, body };
    let common: Common = parse.json()?;
    let repo = canonical_repo
        .map(str::to_owned)
        .or_else(|| common.repository.as_ref().map(|r| r.full_name.clone()));
    let sender = common.sender.as_ref().map(|s| s.login.clone());
    let sender_is_self = sender.as_deref().is_some_and(|s| identity.is_login(s));

    let n = match event_name {
        "ping" => return Ok(None),
        "pull_request" => pull_request(parse.json()?, sender_is_self),
        "pull_request_review" => pull_request_review(parse.json()?, sender_is_self),
        "pull_request_review_comment" => {
            pull_request_review_comment(parse.json()?, sender_is_self, identity)
        }
        "issue_comment" => issue_comment(parse.json()?, sender_is_self, identity),
        "issues" => issues(parse.json()?, sender_is_self, identity),
        "push" => push(parse.json()?, sender_is_self, identity),
        "check_suite" => check_suite(parse.json()?, &common, identity),
        "check_run" => check_run(parse.json()?, &common, identity),
        "workflow_run" => workflow_run(parse.json()?, &common),
        "deployment_status" => deployment_status(parse.json()?, sender_is_self),
        other => generic(other, &common, sender_is_self),
    };

    let mut payload = n.payload;
    if let (Value::Object(map), Some(sender)) = (&mut payload, sender) {
        map.insert("sender".into(), Value::String(sender));
    }
    Ok(Some(CanonicalEvent {
        id: ctx.id,
        tenant_id: ctx.tenant,
        source: EventSource::Github,
        kind: EventKind::new(n.kind),
        dedupe_key: DedupeKey::new(format!("github:delivery:{delivery}")),
        correlation_id: ctx.correlation_id,
        occurred_at: n.occurred_at.unwrap_or(ctx.received_at),
        subject: Subject {
            repo,
            pr: n.pr,
            issue: n.issue,
            env: n.env,
            // Sale de campos tipados (`sender`, `performed_via_github_app`, `app`) de un
            // cuerpo con firma ya verificada; nunca de un campo `actor` del payload.
            self_actor: n.is_self,
            ..Subject::default()
        },
        payload,
        raw_ref: raw_ref(body),
    }))
}

struct Parser<'a> {
    event_name: &'a str,
    body: &'a [u8],
}

impl Parser<'_> {
    fn json<T: DeserializeOwned>(&self) -> Result<T, GithubError> {
        serde_json::from_slice(self.body).map_err(|source| GithubError::Malformed {
            event: self.event_name.to_string(),
            source,
        })
    }
}

struct Normalized {
    kind: String,
    pr: Option<u64>,
    issue: Option<u64>,
    env: Option<String>,
    is_self: bool,
    occurred_at: Option<DateTime<Utc>>,
    payload: Value,
}

impl Normalized {
    fn new(kind: String, payload: Value) -> Self {
        Self {
            kind,
            pr: None,
            issue: None,
            env: None,
            is_self: false,
            occurred_at: None,
            payload,
        }
    }
}

#[derive(Deserialize)]
struct TargetEnvelope {
    repository: Option<TargetRepository>,
}

#[derive(Deserialize)]
struct TargetRepository {
    full_name: Option<String>,
}

#[derive(Deserialize)]
struct Common {
    action: Option<String>,
    repository: Option<Repository>,
    sender: Option<Account>,
}

#[derive(Deserialize)]
struct Repository {
    id: Option<u64>,
    full_name: String,
    html_url: Option<String>,
}

#[derive(Deserialize)]
struct Account {
    login: String,
    #[serde(rename = "type")]
    account_type: Option<String>,
}

/// Lista blanca: una cuenta es humana solo si `type` es exactamente `"User"` y su login
/// (en minúsculas ASCII) no termina en `[bot]`. Tipo ausente o desconocido falla cerrado.
fn is_human_account(account: &Account) -> bool {
    account.account_type.as_deref() == Some("User")
        && !account.login.to_ascii_lowercase().ends_with("[bot]")
}

/// Solo cuentas humanas con asociación de confianza del repositorio pueden despertar al agente
/// (ADR-0077 §4.3); nunca se copia un campo ya calculado del cuerpo del webhook.
fn is_author_trusted(account: &Account, author_association: Option<&str>) -> bool {
    is_human_account(account)
        && author_association.is_some_and(|a| TRUSTED_ASSOCIATIONS.contains(&a))
}

#[derive(Deserialize)]
struct AppRef {
    id: u64,
    slug: Option<String>,
}

#[derive(Deserialize)]
struct PrRef {
    number: u64,
    base: Option<PrBase>,
}

#[derive(Deserialize)]
struct PrBase {
    repo: Option<RepoId>,
}

#[derive(Deserialize)]
struct RepoId {
    id: Option<u64>,
}

#[derive(Deserialize)]
struct GitRef {
    #[serde(rename = "ref")]
    git_ref: String,
    sha: String,
}

fn kind(prefix: &str, action: &str) -> String {
    format!("{prefix}.{action}")
}

fn text(value: Option<&str>, max: usize) -> (Value, bool) {
    match value {
        None => (Value::Null, false),
        Some(v) => {
            let (cut, truncated) = truncate(v, max);
            (Value::String(cut), truncated)
        }
    }
}

fn first_line(message: &str) -> &str {
    message.lines().next().unwrap_or("")
}

/// Conserva solo los PR cuyo repo base coincide por id con el repo del webhook.
fn same_repo_pr_numbers(prs: &[PrRef], repo_id: Option<u64>) -> Vec<u64> {
    let Some(repo_id) = repo_id else {
        return Vec::new();
    };
    prs.iter()
        .filter(|p| {
            p.base
                .as_ref()
                .and_then(|b| b.repo.as_ref())
                .and_then(|r| r.id)
                == Some(repo_id)
        })
        .map(|p| p.number)
        .collect()
}

// --- pull_request ---------------------------------------------------------------------

#[derive(Deserialize)]
struct PullRequestEvent {
    action: String,
    pull_request: PullRequest,
}

#[derive(Deserialize)]
struct PullRequest {
    number: u64,
    title: String,
    state: String,
    html_url: String,
    draft: Option<bool>,
    merged: Option<bool>,
    user: Account,
    head: GitRef,
    base: GitRef,
    updated_at: Option<DateTime<Utc>>,
}

fn pull_request(e: PullRequestEvent, sender_is_self: bool) -> Normalized {
    let pr = e.pull_request;
    let (title, _) = text(Some(&pr.title), MAX_TITLE_CHARS);
    let mut n = Normalized::new(
        kind("pr", &e.action),
        json!({
            "action": e.action,
            "number": pr.number,
            "title": title,
            "state": pr.state,
            "draft": pr.draft,
            "merged": pr.merged,
            "html_url": pr.html_url,
            "author": pr.user.login,
            "head_ref": pr.head.git_ref,
            "head_sha": pr.head.sha,
            "base_ref": pr.base.git_ref,
        }),
    );
    n.pr = Some(pr.number);
    n.is_self = sender_is_self;
    n.occurred_at = pr.updated_at;
    n
}

// --- pull_request_review --------------------------------------------------------------

#[derive(Deserialize)]
struct PullRequestReviewEvent {
    action: String,
    review: Review,
    pull_request: PrLink,
}

#[derive(Deserialize)]
struct Review {
    id: u64,
    state: String,
    html_url: String,
    user: Account,
    body: Option<String>,
    author_association: Option<String>,
    submitted_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct PrLink {
    number: u64,
    html_url: String,
}

fn pull_request_review(e: PullRequestReviewEvent, sender_is_self: bool) -> Normalized {
    let body_empty = e.review.body.as_deref().is_none_or(|b| b.trim().is_empty());
    let author_trusted = is_author_trusted(&e.review.user, e.review.author_association.as_deref());
    let state = e.review.state.to_ascii_lowercase();
    let (body, body_truncated) = text(e.review.body.as_deref(), MAX_BODY_CHARS);
    let mut n = Normalized::new(
        kind("pr_review", &e.action),
        json!({
            "action": e.action,
            "review_id": e.review.id,
            "state": state,
            "html_url": e.review.html_url,
            "author": e.review.user.login,
            "author_association": e.review.author_association,
            "author_trusted": author_trusted,
            "body": body,
            "body_truncated": body_truncated,
            "body_empty": body_empty,
            "pr_url": e.pull_request.html_url,
        }),
    );
    n.pr = Some(e.pull_request.number);
    n.is_self = sender_is_self;
    n.occurred_at = e.review.submitted_at;
    n
}

// --- pull_request_review_comment ------------------------------------------------------

#[derive(Deserialize)]
struct PullRequestReviewCommentEvent {
    action: String,
    comment: ReviewComment,
    pull_request: PrLink,
}

#[derive(Deserialize)]
struct ReviewComment {
    id: u64,
    html_url: String,
    user: Account,
    body: String,
    path: String,
    line: Option<u64>,
    original_line: Option<u64>,
    diff_hunk: Option<String>,
    in_reply_to_id: Option<u64>,
    author_association: Option<String>,
    updated_at: Option<DateTime<Utc>>,
    created_at: Option<DateTime<Utc>>,
    performed_via_github_app: Option<AppRef>,
}

fn pull_request_review_comment(
    e: PullRequestReviewCommentEvent,
    sender_is_self: bool,
    identity: &SelfIdentity,
) -> Normalized {
    let author_trusted =
        is_author_trusted(&e.comment.user, e.comment.author_association.as_deref());
    let (path, _) = text(Some(&e.comment.path), MAX_PATH_CHARS);
    let (diff_hunk, diff_hunk_truncated) =
        text(e.comment.diff_hunk.as_deref(), MAX_DIFF_HUNK_CHARS);
    let (body, body_truncated) = text(Some(&e.comment.body), MAX_BODY_CHARS);
    let line = e.comment.line.or(e.comment.original_line);
    let mut n = Normalized::new(
        kind("pr_review_comment", &e.action),
        json!({
            "action": e.action,
            "comment_id": e.comment.id,
            "html_url": e.comment.html_url,
            "author": e.comment.user.login,
            "author_association": e.comment.author_association,
            "author_trusted": author_trusted,
            "path": path,
            "line": line,
            "diff_hunk": diff_hunk,
            "diff_hunk_truncated": diff_hunk_truncated,
            "body": body,
            "body_truncated": body_truncated,
            "in_reply_to_id": e.comment.in_reply_to_id,
            "pr_url": e.pull_request.html_url,
        }),
    );
    n.pr = Some(e.pull_request.number);
    n.is_self = sender_is_self
        || e.comment
            .performed_via_github_app
            .is_some_and(|app| identity.is_app(app.id));
    n.occurred_at = e.comment.updated_at.or(e.comment.created_at);
    n
}

// --- issue_comment --------------------------------------------------------------------

#[derive(Deserialize)]
struct IssueCommentEvent {
    action: String,
    issue: IssueRef,
    comment: Comment,
}

#[derive(Deserialize)]
struct IssueRef {
    number: u64,
    title: String,
    html_url: String,
    /// Presente (con URLs) si el issue es un PR.
    pull_request: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct Comment {
    id: u64,
    html_url: String,
    user: Account,
    body: String,
    author_association: Option<String>,
    updated_at: Option<DateTime<Utc>>,
    performed_via_github_app: Option<AppRef>,
}

fn issue_comment(
    e: IssueCommentEvent,
    sender_is_self: bool,
    identity: &SelfIdentity,
) -> Normalized {
    let on_pr = e.issue.pull_request.is_some();
    let (body, body_truncated) = text(Some(&e.comment.body), MAX_BODY_CHARS);
    let (title, _) = text(Some(&e.issue.title), MAX_TITLE_CHARS);
    let mut payload = json!({
        "action": e.action,
        "comment_id": e.comment.id,
        "html_url": e.comment.html_url,
        "author": e.comment.user.login,
        "body": body,
        "body_truncated": body_truncated,
        "title": title,
        "issue_url": e.issue.html_url,
    });
    if on_pr {
        let author_trusted =
            is_author_trusted(&e.comment.user, e.comment.author_association.as_deref());
        if let Value::Object(map) = &mut payload {
            map.insert(
                "author_association".into(),
                e.comment
                    .author_association
                    .map_or(Value::Null, Value::String),
            );
            map.insert("author_trusted".into(), Value::Bool(author_trusted));
        }
    }
    let mut n = Normalized::new(
        kind(
            if on_pr { "pr_comment" } else { "issue_comment" },
            &e.action,
        ),
        payload,
    );
    if on_pr {
        n.pr = Some(e.issue.number);
    } else {
        n.issue = Some(e.issue.number);
    }
    // Cuenta quién hizo la acción (`sender`), no el autor: un humano que edita un comentario
    // del agente es un evento externo.
    n.is_self = sender_is_self
        || e.comment
            .performed_via_github_app
            .is_some_and(|app| identity.is_app(app.id));
    n.occurred_at = e.comment.updated_at;
    n
}

// --- issues ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IssuesEvent {
    action: String,
    issue: Issue,
    label: Option<Label>,
}

#[derive(Deserialize)]
struct Issue {
    number: u64,
    title: String,
    state: String,
    html_url: String,
    body: Option<String>,
    #[serde(default)]
    labels: Vec<Label>,
    updated_at: Option<DateTime<Utc>>,
    performed_via_github_app: Option<AppRef>,
}

#[derive(Deserialize)]
struct Label {
    name: String,
}

fn issues(e: IssuesEvent, sender_is_self: bool, identity: &SelfIdentity) -> Normalized {
    let (title, _) = text(Some(&e.issue.title), MAX_TITLE_CHARS);
    let (body, body_truncated) = text(e.issue.body.as_deref(), MAX_BODY_CHARS);
    let labels: Vec<String> = e.issue.labels.into_iter().map(|l| l.name).collect();
    let mut n = Normalized::new(
        kind("issue", &e.action),
        json!({
            "action": e.action,
            "number": e.issue.number,
            "title": title,
            "state": e.issue.state,
            "html_url": e.issue.html_url,
            "body": body,
            "body_truncated": body_truncated,
            "labels": labels,
            "label": e.label.map(|l| l.name),
        }),
    );
    n.issue = Some(e.issue.number);
    n.is_self = sender_is_self
        || e.issue
            .performed_via_github_app
            .is_some_and(|app| identity.is_app(app.id));
    n.occurred_at = e.issue.updated_at;
    n
}

// --- push -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct PushEvent {
    #[serde(rename = "ref")]
    git_ref: String,
    before: String,
    after: String,
    #[serde(default)]
    created: bool,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    forced: bool,
    compare: Option<String>,
    pusher: Option<Pusher>,
    head_commit: Option<Commit>,
    #[serde(default)]
    commits: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Pusher {
    name: String,
}

#[derive(Deserialize)]
struct Commit {
    id: String,
    message: String,
    timestamp: Option<DateTime<Utc>>,
    url: Option<String>,
}

fn push(e: PushEvent, sender_is_self: bool, identity: &SelfIdentity) -> Normalized {
    let head_commit = e.head_commit.as_ref().map(|c| {
        let (message, _) = truncate(first_line(&c.message), MAX_TITLE_CHARS);
        json!({ "id": c.id, "message": message, "url": c.url })
    });
    let pusher = e.pusher.as_ref().map(|p| p.name.clone());
    let mut n = Normalized::new(
        "push".to_string(),
        json!({
            "ref": e.git_ref,
            "before": e.before,
            "after": e.after,
            "created": e.created,
            "deleted": e.deleted,
            "forced": e.forced,
            "compare": e.compare,
            "commit_count": e.commits.len(),
            "head_commit": head_commit,
            "pusher": pusher,
        }),
    );
    n.is_self = sender_is_self || pusher.as_deref().is_some_and(|p| identity.is_login(p));
    n.occurred_at = e.head_commit.and_then(|c| c.timestamp);
    n
}

// --- check_suite / check_run / workflow_run -------------------------------------------
//
// Los resultados de CI no son ecos aunque el push haya sido del agente: un CI rojo sobre su
// PR es justo lo que debe despertarlo (E2-S1). Son propios solo si los publica una app de la
// plataforma.

const FAILED_CONCLUSIONS: [&str; 4] =
    ["failure", "timed_out", "action_required", "startup_failure"];

fn is_failure(conclusion: Option<&str>) -> bool {
    conclusion.is_some_and(|c| FAILED_CONCLUSIONS.contains(&c))
}

#[derive(Deserialize)]
struct CheckSuiteEvent {
    action: String,
    check_suite: CheckSuite,
}

#[derive(Deserialize)]
struct CheckSuite {
    id: u64,
    status: Option<String>,
    conclusion: Option<String>,
    head_sha: String,
    head_branch: Option<String>,
    #[serde(default)]
    pull_requests: Vec<PrRef>,
    app: Option<AppRef>,
    updated_at: Option<DateTime<Utc>>,
}

fn check_suite(e: CheckSuiteEvent, common: &Common, identity: &SelfIdentity) -> Normalized {
    let suite = e.check_suite;
    let failed = is_failure(suite.conclusion.as_deref());
    let repo_id = common.repository.as_ref().and_then(|r| r.id);
    let prs = same_repo_pr_numbers(&suite.pull_requests, repo_id);
    // El webhook de check_suite no trae las corridas: la lista de checks fallidos llega en
    // los `check_run.completed` del mismo `check_suite_id`; acá va solo la URL de la vista.
    let checks_url = common
        .repository
        .as_ref()
        .and_then(|r| r.html_url.as_ref())
        .map(|url| format!("{url}/commit/{}/checks", suite.head_sha));
    let mut n = Normalized::new(
        kind("check_suite", &e.action),
        json!({
            "action": e.action,
            "check_suite_id": suite.id,
            "status": suite.status,
            "conclusion": suite.conclusion,
            "failed": failed,
            "head_sha": suite.head_sha,
            "head_branch": suite.head_branch,
            "pull_requests": prs,
            "app": suite.app.as_ref().and_then(|a| a.slug.clone()),
            "checks_url": checks_url,
        }),
    );
    n.pr = prs.first().copied();
    n.is_self = suite.app.is_some_and(|app| identity.is_app(app.id));
    n.occurred_at = suite.updated_at;
    n
}

#[derive(Deserialize)]
struct CheckRunEvent {
    action: String,
    check_run: CheckRun,
}

#[derive(Deserialize)]
struct CheckRun {
    id: u64,
    name: String,
    status: String,
    conclusion: Option<String>,
    html_url: Option<String>,
    details_url: Option<String>,
    head_sha: String,
    completed_at: Option<DateTime<Utc>>,
    started_at: Option<DateTime<Utc>>,
    output: Option<CheckOutput>,
    #[serde(default)]
    pull_requests: Vec<PrRef>,
    check_suite: Option<SuiteRef>,
    app: Option<AppRef>,
}

/// Solo el título: `summary` y `text` pueden traer el log entero.
#[derive(Deserialize)]
struct CheckOutput {
    title: Option<String>,
}

#[derive(Deserialize)]
struct SuiteRef {
    id: u64,
}

fn check_run(e: CheckRunEvent, common: &Common, identity: &SelfIdentity) -> Normalized {
    let run = e.check_run;
    let repo_id = common.repository.as_ref().and_then(|r| r.id);
    let prs = same_repo_pr_numbers(&run.pull_requests, repo_id);
    let (title, _) = text(
        run.output.as_ref().and_then(|o| o.title.as_deref()),
        MAX_TITLE_CHARS,
    );
    let mut n = Normalized::new(
        kind("check_run", &e.action),
        json!({
            "action": e.action,
            "check_run_id": run.id,
            "name": run.name,
            "status": run.status,
            "conclusion": run.conclusion,
            "failed": is_failure(run.conclusion.as_deref()),
            "html_url": run.html_url,
            "details_url": run.details_url,
            "head_sha": run.head_sha,
            "output_title": title,
            "check_suite_id": run.check_suite.map(|s| s.id),
            "pull_requests": prs,
        }),
    );
    n.pr = prs.first().copied();
    n.is_self = run.app.is_some_and(|app| identity.is_app(app.id));
    n.occurred_at = run.completed_at.or(run.started_at);
    n
}

#[derive(Deserialize)]
struct WorkflowRunEvent {
    action: String,
    workflow_run: WorkflowRun,
}

#[derive(Deserialize)]
struct WorkflowRun {
    id: u64,
    name: Option<String>,
    status: Option<String>,
    conclusion: Option<String>,
    html_url: String,
    head_sha: String,
    head_branch: Option<String>,
    run_attempt: Option<u64>,
    event: Option<String>,
    #[serde(default)]
    pull_requests: Vec<PrRef>,
    updated_at: Option<DateTime<Utc>>,
}

fn workflow_run(e: WorkflowRunEvent, common: &Common) -> Normalized {
    let run = e.workflow_run;
    let repo_id = common.repository.as_ref().and_then(|r| r.id);
    let prs = same_repo_pr_numbers(&run.pull_requests, repo_id);
    let mut n = Normalized::new(
        kind("workflow_run", &e.action),
        json!({
            "action": e.action,
            "workflow_run_id": run.id,
            "name": run.name,
            "status": run.status,
            "conclusion": run.conclusion,
            "failed": is_failure(run.conclusion.as_deref()),
            "html_url": run.html_url,
            "head_sha": run.head_sha,
            "head_branch": run.head_branch,
            "run_attempt": run.run_attempt,
            "trigger": run.event,
            "pull_requests": prs,
        }),
    );
    n.pr = prs.first().copied();
    n.occurred_at = run.updated_at;
    n
}

// --- deployment_status ----------------------------------------------------------------

#[derive(Deserialize)]
struct DeploymentStatusEvent {
    deployment_status: DeploymentStatus,
    deployment: Deployment,
}

#[derive(Deserialize)]
struct DeploymentStatus {
    state: String,
    environment: Option<String>,
    target_url: Option<String>,
    environment_url: Option<String>,
    description: Option<String>,
    created_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct Deployment {
    id: u64,
    sha: String,
    #[serde(rename = "ref")]
    git_ref: String,
    environment: String,
}

fn deployment_status(e: DeploymentStatusEvent, sender_is_self: bool) -> Normalized {
    let status = e.deployment_status;
    let env = status
        .environment
        .clone()
        .unwrap_or_else(|| e.deployment.environment.clone());
    let (description, _) = text(status.description.as_deref(), MAX_TITLE_CHARS);
    let mut n = Normalized::new(
        kind("deployment_status", &status.state),
        json!({
            "state": status.state,
            "deployment_id": e.deployment.id,
            "sha": e.deployment.sha,
            "ref": e.deployment.git_ref,
            "environment": env,
            "target_url": status.target_url,
            "environment_url": status.environment_url,
            "description": description,
        }),
    );
    n.env = Some(env);
    n.is_self = sender_is_self;
    n.occurred_at = status.created_at;
    n
}

// --- resto ----------------------------------------------------------------------------

fn generic(event_name: &str, common: &Common, sender_is_self: bool) -> Normalized {
    let kind = match &common.action {
        Some(action) => kind(event_name, action),
        None => event_name.to_string(),
    };
    let mut n = Normalized::new(kind, json!({ "action": common.action }));
    n.is_self = sender_is_self;
    n
}
