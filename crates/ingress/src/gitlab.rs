//! Webhooks de GitLab → `CanonicalEvent` (E12-S1, ADR-0071, Message Translator).
//!
//! El token (`X-Gitlab-Token`) ya se verificó antes de llegar acá. GitLab entra por el mismo
//! contrato que GitHub: los mismos `kind` y los mismos campos del payload que leen las reglas y
//! los consumidores (`failed`, `check_suite_id`, `head_sha`, `merged`, `after`, ...). Cada
//! equivalencia que no es literal está en ADR-0071. Se despacha por `object_kind` del cuerpo
//! (el header `X-Gitlab-Event` trae espacios y varía entre versiones). El payload normalizado
//! nunca lleva logs ni textos largos (L-062).

use ak_domain::{CanonicalEvent, DedupeKey, EventKind, EventSource, Subject};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::config::GitlabIdentity;
use crate::{EventContext, raw_ref, safe_token, truncate};

const MAX_BODY_CHARS: usize = 2000;
const MAX_TITLE_CHARS: usize = 300;
/// Jobs fallidos que se listan en un `check_suite.completed` (el resto se cuenta).
const MAX_FAILED_JOBS: usize = 20;

#[derive(Debug, thiserror::Error)]
pub enum GitlabError {
    #[error("X-Gitlab-Event inválido: {0:?}")]
    InvalidEventName(String),
    #[error("falta un id de entrega válido (Idempotency-Key o X-Gitlab-Event-UUID)")]
    InvalidDelivery,
    #[error("payload de {event} mal formado: {source}")]
    Malformed {
        event: String,
        source: serde_json::Error,
    },
    #[error("object_kind inválido: {0:?}")]
    InvalidObjectKind(String),
}

pub(crate) struct GitlabTarget {
    pub object_kind: String,
    pub repo: Option<String>,
}

fn validate_headers(event_header: &str, delivery: &str) -> Result<(), GitlabError> {
    if !(1..=64).contains(&event_header.len())
        || !event_header
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b' ')
    {
        return Err(GitlabError::InvalidEventName(event_header.to_string()));
    }
    if !safe_token(delivery, 1, 128) {
        return Err(GitlabError::InvalidDelivery);
    }
    Ok(())
}

fn validate_object_kind(object_kind: &str) -> Result<(), GitlabError> {
    if !(1..=64).contains(&object_kind.len())
        || !object_kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_')
    {
        return Err(GitlabError::InvalidObjectKind(object_kind.to_string()));
    }
    Ok(())
}

/// Extrae el tipo de evento (`object_kind` o `event_name`) y la ruta del proyecto con un sobre
/// mínimo antes de normalizar el cuerpo completo.
pub(crate) fn inspect_target(
    event_header: &str,
    delivery: &str,
    body: &[u8],
) -> Result<GitlabTarget, GitlabError> {
    validate_headers(event_header, delivery)?;
    let parse = Parser { event_header, body };
    let envelope: TargetEnvelope = parse.json()?;
    let object_kind = envelope
        .object_kind
        .or(envelope.event_name)
        .ok_or_else(|| GitlabError::InvalidObjectKind(String::new()))?;
    validate_object_kind(&object_kind)?;
    Ok(GitlabTarget {
        object_kind,
        repo: envelope.project.and_then(|p| p.path_with_namespace),
    })
}

/// Normaliza una entrega. `delivery` es el `Idempotency-Key` (constante entre reintentos) o, si
/// la versión de GitLab no lo manda, el `X-Gitlab-Event-UUID`.
pub fn normalize(
    event_header: &str,
    delivery: &str,
    body: &[u8],
    identity: &GitlabIdentity,
    ctx: &EventContext,
) -> Result<CanonicalEvent, GitlabError> {
    normalize_with_repo(event_header, delivery, body, identity, None, ctx)
}

pub(crate) fn normalize_with_repo(
    event_header: &str,
    delivery: &str,
    body: &[u8],
    identity: &GitlabIdentity,
    canonical_repo: Option<&str>,
    ctx: &EventContext,
) -> Result<CanonicalEvent, GitlabError> {
    validate_headers(event_header, delivery)?;
    let parse = Parser { event_header, body };
    let common: Common = parse.json()?;
    let object_kind = common
        .object_kind
        .clone()
        .or_else(|| common.event_name.clone())
        .ok_or_else(|| GitlabError::InvalidObjectKind(String::new()))?;
    validate_object_kind(&object_kind)?;
    let repo = canonical_repo.map(str::to_owned).or_else(|| {
        common
            .project
            .as_ref()
            .and_then(|p| p.path_with_namespace.clone())
    });
    let actor = common
        .user
        .as_ref()
        .and_then(|u| u.username.clone())
        .or_else(|| common.user_username.clone());
    let actor_is_self = common
        .user
        .as_ref()
        .is_some_and(|u| identity.is_user(u.id, u.username.as_deref()))
        || identity.is_user(common.user_id, common.user_username.as_deref());

    let n = match object_kind.as_str() {
        "merge_request" => merge_request(parse.json()?, actor_is_self),
        "note" => note(parse.json()?, actor_is_self),
        "issue" | "work_item" => issue(parse.json()?, actor_is_self),
        "push" | "tag_push" => push(parse.json()?, &common, identity),
        "pipeline" => pipeline(parse.json()?, &common),
        "build" => job(parse.json()?, &common),
        "deployment" => deployment(parse.json()?, actor_is_self),
        other => generic(other, &common, actor_is_self),
    };

    let mut payload = n.payload;
    if let Value::Object(map) = &mut payload {
        // Mismo campo que GitHub (`sender`): quién hizo la acción.
        let sender = n.sender.or(actor);
        if let Some(sender) = sender {
            // Las revisiones y los comentarios llevan `author` como en GitHub: quien actuó.
            let authored = ["pr_review.", "pr_comment.", "issue_comment."]
                .iter()
                .any(|p| n.kind.starts_with(p));
            if authored {
                map.insert("author".into(), Value::String(sender.clone()));
            }
            map.insert("sender".into(), Value::String(sender));
        }
        if let Some(project_id) = common
            .project
            .as_ref()
            .and_then(|p| p.id)
            .or(common.project_id)
        {
            map.insert("project_id".into(), json!(project_id));
        }
    }
    Ok(CanonicalEvent {
        id: ctx.id,
        tenant_id: ctx.tenant,
        source: EventSource::Gitlab,
        kind: EventKind::new(n.kind),
        dedupe_key: DedupeKey::new(format!("gitlab:delivery:{object_kind}:{delivery}")),
        correlation_id: ctx.correlation_id,
        occurred_at: n.occurred_at.unwrap_or(ctx.received_at),
        subject: Subject {
            repo,
            pr: n.pr,
            issue: n.issue,
            env: n.env,
            // Sale de campos tipados (`user`, `user_id`/`user_username`) de un cuerpo cuyo
            // token ya se verificó; nunca de un campo `actor` del payload.
            self_actor: n.is_self,
            ..Subject::default()
        },
        payload,
        raw_ref: raw_ref(body),
    })
}

struct Parser<'a> {
    event_header: &'a str,
    body: &'a [u8],
}

impl Parser<'_> {
    fn json<T: DeserializeOwned>(&self) -> Result<T, GitlabError> {
        serde_json::from_slice(self.body).map_err(|source| GitlabError::Malformed {
            event: self.event_header.to_string(),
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
    sender: Option<String>,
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
            sender: None,
            occurred_at: None,
            payload,
        }
    }
}

#[derive(Deserialize)]
struct TargetEnvelope {
    object_kind: Option<String>,
    event_name: Option<String>,
    project: Option<TargetProject>,
}

#[derive(Deserialize)]
struct TargetProject {
    path_with_namespace: Option<String>,
}

#[derive(Deserialize)]
struct Common {
    object_kind: Option<String>,
    event_name: Option<String>,
    project: Option<Project>,
    project_id: Option<u64>,
    user: Option<User>,
    user_id: Option<u64>,
    user_username: Option<String>,
    object_attributes: Option<ActionOnly>,
}

#[derive(Deserialize)]
struct ActionOnly {
    action: Option<String>,
}

#[derive(Deserialize)]
struct Project {
    id: Option<u64>,
    path_with_namespace: Option<String>,
    web_url: Option<String>,
}

#[derive(Deserialize)]
struct User {
    id: Option<u64>,
    username: Option<String>,
}

#[derive(Deserialize)]
struct Label {
    title: String,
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

/// GitLab mezcla formatos de fecha según el hook: RFC 3339 o `2016-08-12 15:23:28 UTC` /
/// `... +0200`. Una fecha que no se entiende no es un error: se usa la de recepción.
fn parse_time(value: Option<&str>) -> Option<DateTime<Utc>> {
    let value = value?.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(value) {
        return Some(t.with_timezone(&Utc));
    }
    if let Ok(t) = DateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S %z") {
        return Some(t.with_timezone(&Utc));
    }
    value
        .strip_suffix(" UTC")
        .and_then(|v| NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S").ok())
        .map(|t| t.and_utc())
}

fn is_zero_sha(sha: &str) -> bool {
    !sha.is_empty() && sha.bytes().all(|b| b == b'0')
}

fn is_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `refs/heads/x` como GitHub; GitLab manda la rama sin prefijo en pipelines y jobs.
fn branch(git_ref: &str) -> &str {
    git_ref.strip_prefix("refs/heads/").unwrap_or(git_ref)
}

// --- merge_request ------------------------------------------------------------------------

#[derive(Deserialize)]
struct MergeRequestEvent {
    object_attributes: MergeRequest,
}

#[derive(Deserialize)]
struct MergeRequest {
    iid: u64,
    title: String,
    /// `opened`, `closed`, `merged`, `locked`.
    state: String,
    url: String,
    #[serde(default)]
    draft: Option<bool>,
    #[serde(default)]
    work_in_progress: Option<bool>,
    source_branch: String,
    target_branch: String,
    last_commit: Option<LastCommit>,
    author_id: Option<u64>,
    action: Option<String>,
    /// Presente en `update` solo si llegaron commits nuevos (el `synchronize` de GitHub).
    oldrev: Option<String>,
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct LastCommit {
    id: String,
}

fn merge_request(e: MergeRequestEvent, actor_is_self: bool) -> Normalized {
    let mr = e.object_attributes;
    let action = mr.action.as_deref().unwrap_or("update");
    let (title, _) = text(Some(&mr.title), MAX_TITLE_CHARS);
    let head_sha = mr.last_commit.as_ref().map(|c| c.id.clone());
    let draft = mr.draft.or(mr.work_in_progress);
    let merged = mr.state == "merged";
    // Una aprobación individual es la revisión aprobada de GitHub; `approved`/`unapproved`
    // (todas las reglas cumplidas) no tiene equivalente y queda en `pr.*`.
    let (kind, review_state) = match action {
        "open" => ("pr.opened".to_string(), None),
        "close" => ("pr.closed".to_string(), None),
        "reopen" => ("pr.reopened".to_string(), None),
        "merge" => ("pr.closed".to_string(), None),
        "update" if mr.oldrev.is_some() => ("pr.synchronize".to_string(), None),
        "update" => ("pr.edited".to_string(), None),
        "approval" => ("pr_review.submitted".to_string(), Some("approved")),
        "unapproval" => ("pr_review.dismissed".to_string(), Some("dismissed")),
        other => (format!("pr.{other}"), None),
    };
    let payload = match review_state {
        Some(state) => json!({
            "action": action,
            "state": state,
            "html_url": mr.url,
            "pr_url": mr.url,
            "head_sha": head_sha,
            "body": Value::Null,
            "body_truncated": false,
        }),
        None => json!({
            "action": action,
            "number": mr.iid,
            "title": title,
            "state": if merged { "closed" } else { mr.state.as_str() },
            "gitlab_state": mr.state,
            "draft": draft,
            "merged": merged,
            "html_url": mr.url,
            "author_id": mr.author_id,
            "head_ref": mr.source_branch,
            "head_sha": head_sha,
            "base_ref": mr.target_branch,
        }),
    };
    let mut n = Normalized::new(kind, payload);
    n.pr = Some(mr.iid);
    n.is_self = actor_is_self;
    n.occurred_at = parse_time(mr.updated_at.as_deref());
    n
}

// --- note ---------------------------------------------------------------------------------

#[derive(Deserialize)]
struct NoteEvent {
    object_attributes: Note,
    merge_request: Option<NoteTarget>,
    issue: Option<NoteTarget>,
}

#[derive(Deserialize)]
struct Note {
    id: u64,
    note: String,
    noteable_type: String,
    url: Option<String>,
    action: Option<String>,
    #[serde(default)]
    system: bool,
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct NoteTarget {
    iid: u64,
    title: Option<String>,
    url: Option<String>,
}

fn note(e: NoteEvent, actor_is_self: bool) -> Normalized {
    let note = e.object_attributes;
    let action = match note.action.as_deref() {
        None | Some("create") => "created".to_string(),
        Some("update") => "edited".to_string(),
        Some(other) => other.to_string(),
    };
    // Las notas de sistema ("agregó 1 commit") las escribe GitLab, no una persona.
    let action = if note.system {
        "system".to_string()
    } else {
        action
    };
    let (prefix, target) = match note.noteable_type.as_str() {
        "MergeRequest" => ("pr_comment", e.merge_request.as_ref()),
        "Issue" => ("issue_comment", e.issue.as_ref()),
        "Commit" => ("commit_comment", None),
        _ => ("note", None),
    };
    let (body, body_truncated) = text(Some(&note.note), MAX_BODY_CHARS);
    let (title, _) = text(target.and_then(|t| t.title.as_deref()), MAX_TITLE_CHARS);
    let mut n = Normalized::new(
        format!("{prefix}.{action}"),
        json!({
            "action": action,
            "comment_id": note.id,
            "html_url": note.url,
            "body": body,
            "body_truncated": body_truncated,
            "title": title,
            "issue_url": target.and_then(|t| t.url.clone()),
            "noteable_type": note.noteable_type,
        }),
    );
    match prefix {
        "pr_comment" => n.pr = target.map(|t| t.iid),
        "issue_comment" => n.issue = target.map(|t| t.iid),
        _ => {}
    }
    n.is_self = actor_is_self;
    n.occurred_at = parse_time(note.updated_at.as_deref());
    n
}

// --- issue --------------------------------------------------------------------------------

#[derive(Deserialize)]
struct IssueEvent {
    object_attributes: Issue,
    #[serde(default)]
    labels: Vec<Label>,
}

#[derive(Deserialize)]
struct Issue {
    iid: u64,
    title: String,
    state: String,
    url: String,
    description: Option<String>,
    action: Option<String>,
    updated_at: Option<String>,
}

fn issue(e: IssueEvent, actor_is_self: bool) -> Normalized {
    let issue = e.object_attributes;
    let action = match issue.action.as_deref() {
        Some("open") => "opened".to_string(),
        Some("close") => "closed".to_string(),
        Some("reopen") => "reopened".to_string(),
        None | Some("update") => "edited".to_string(),
        Some(other) => other.to_string(),
    };
    let (title, _) = text(Some(&issue.title), MAX_TITLE_CHARS);
    let (body, body_truncated) = text(issue.description.as_deref(), MAX_BODY_CHARS);
    let labels: Vec<String> = e.labels.into_iter().map(|l| l.title).collect();
    let mut n = Normalized::new(
        format!("issue.{action}"),
        json!({
            "action": action,
            "number": issue.iid,
            "title": title,
            "state": issue.state,
            "html_url": issue.url,
            "body": body,
            "body_truncated": body_truncated,
            "labels": labels,
            "label": Value::Null,
        }),
    );
    n.issue = Some(issue.iid);
    n.is_self = actor_is_self;
    n.occurred_at = parse_time(issue.updated_at.as_deref());
    n
}

// --- push / tag_push ----------------------------------------------------------------------

#[derive(Deserialize)]
struct PushEvent {
    #[serde(rename = "ref")]
    git_ref: String,
    before: String,
    after: String,
    user_id: Option<u64>,
    user_username: Option<String>,
    total_commits_count: Option<u64>,
    #[serde(default)]
    commits: Vec<PushCommit>,
}

#[derive(Deserialize)]
struct PushCommit {
    id: String,
    message: String,
    timestamp: Option<String>,
    url: Option<String>,
}

fn push(e: PushEvent, common: &Common, identity: &GitlabIdentity) -> Normalized {
    // GitLab no trae `head_commit`: es el de `after` en la lista (si entró en las 20).
    let head = e.commits.iter().find(|c| c.id == e.after);
    let head_commit = head.map(|c| {
        let (message, _) = truncate(first_line(&c.message), MAX_TITLE_CHARS);
        json!({ "id": c.id, "message": message, "url": c.url })
    });
    let compare = common
        .project
        .as_ref()
        .and_then(|p| p.web_url.as_ref())
        .map(|url| format!("{url}/-/compare/{}...{}", e.before, e.after));
    let pusher = e.user_username.clone();
    let mut n = Normalized::new(
        "push".to_string(),
        json!({
            "ref": e.git_ref,
            "before": e.before,
            "after": e.after,
            "created": is_zero_sha(&e.before),
            "deleted": is_zero_sha(&e.after),
            // GitLab no informa si fue forzado.
            "forced": Value::Null,
            "compare": compare,
            "commit_count": e.total_commits_count.unwrap_or(e.commits.len() as u64),
            "head_commit": head_commit,
            "pusher": pusher,
        }),
    );
    n.is_self = identity.is_user(e.user_id, e.user_username.as_deref());
    n.sender = e.user_username;
    n.occurred_at = head.and_then(|c| parse_time(c.timestamp.as_deref()));
    n
}

// --- pipeline / build (CI) ----------------------------------------------------------------
//
// Igual que en GitHub, un resultado de CI nunca es un eco aunque el push haya sido del agente:
// un pipeline rojo sobre su MR es justo lo que debe despertarlo (ADR-0023).

/// Estados terminales de pipelines y jobs.
fn is_finished(status: &str) -> bool {
    matches!(status, "success" | "failed" | "canceled" | "skipped")
}

/// Conclusión con el vocabulario de GitHub (`failed` → `failure`, `canceled` → `cancelled`).
fn conclusion(status: &str) -> Option<&'static str> {
    match status {
        "success" => Some("success"),
        "failed" => Some("failure"),
        "canceled" => Some("cancelled"),
        "skipped" => Some("skipped"),
        _ => None,
    }
}

/// `status` de GitHub: `queued` antes de correr, `in_progress` corriendo, `completed` al final.
fn gh_status(status: &str) -> &'static str {
    match status {
        s if is_finished(s) => "completed",
        "running" => "in_progress",
        _ => "queued",
    }
}

#[derive(Deserialize)]
struct PipelineEvent {
    object_attributes: Pipeline,
    merge_request: Option<MrRef>,
    #[serde(default)]
    builds: Vec<PipelineBuild>,
}

#[derive(Deserialize)]
struct Pipeline {
    id: u64,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    sha: String,
    status: String,
    source: Option<String>,
    url: Option<String>,
    finished_at: Option<String>,
    created_at: Option<String>,
}

#[derive(Deserialize)]
struct MrRef {
    iid: u64,
    target_project_id: Option<u64>,
}

#[derive(Deserialize)]
struct PipelineBuild {
    id: u64,
    name: String,
    stage: Option<String>,
    status: String,
    #[serde(default)]
    allow_failure: bool,
    failure_reason: Option<String>,
}

fn job_url(common: &Common, id: u64) -> Option<String> {
    common
        .project
        .as_ref()
        .and_then(|p| p.web_url.as_ref())
        .map(|url| format!("{url}/-/jobs/{id}"))
}

fn pipeline(e: PipelineEvent, common: &Common) -> Normalized {
    let p = e.object_attributes;
    let finished = is_finished(&p.status);
    let failed = p.status == "failed";
    // A diferencia del webhook de check_suite, el de pipeline sí trae sus jobs: van los que
    // fallaron (sin `allow_failure`), con su URL y nunca el log.
    let failed_jobs: Vec<&PipelineBuild> = e
        .builds
        .iter()
        .filter(|b| b.status == "failed" && !b.allow_failure)
        .collect();
    let listed: Vec<Value> = failed_jobs
        .iter()
        .take(MAX_FAILED_JOBS)
        .map(|b| {
            let (name, _) = truncate(&b.name, MAX_TITLE_CHARS);
            json!({
                "id": b.id,
                "name": name,
                "stage": b.stage,
                "failure_reason": b.failure_reason,
                "html_url": job_url(common, b.id),
            })
        })
        .collect();
    let action = if finished { "completed" } else { "requested" };
    // Un pipeline de MR desde un fork corre en el proyecto origen pero trae el MR del destino:
    // solo se conserva si el proyecto destino coincide con el del webhook.
    let project_id = common.project.as_ref().and_then(|p| p.id);
    let pull_requests: Vec<u64> = e
        .merge_request
        .iter()
        .filter(|m| m.target_project_id.is_some() && m.target_project_id == project_id)
        .map(|m| m.iid)
        .collect();
    let mut n = Normalized::new(
        format!("check_suite.{action}"),
        json!({
            "action": action,
            "check_suite_id": p.id,
            "status": gh_status(&p.status),
            "conclusion": conclusion(&p.status),
            "gitlab_status": p.status,
            "failed": failed,
            "head_sha": p.sha,
            "head_branch": p.git_ref.as_deref().map(branch),
            "pull_requests": pull_requests,
            "app": "gitlab-ci",
            "trigger": p.source,
            "checks_url": p.url,
            "failed_jobs": listed,
            "failed_job_count": failed_jobs.len(),
        }),
    );
    n.pr = pull_requests.first().copied();
    n.occurred_at =
        parse_time(p.finished_at.as_deref()).or_else(|| parse_time(p.created_at.as_deref()));
    n
}

#[derive(Deserialize)]
struct JobEvent {
    build_id: u64,
    build_name: String,
    build_stage: Option<String>,
    build_status: String,
    #[serde(default)]
    build_allow_failure: bool,
    build_failure_reason: Option<String>,
    build_started_at: Option<String>,
    build_finished_at: Option<String>,
    pipeline_id: Option<u64>,
    sha: String,
}

fn job(e: JobEvent, common: &Common) -> Normalized {
    let finished = is_finished(&e.build_status);
    let action = if finished { "completed" } else { "created" };
    let (name, _) = truncate(&e.build_name, MAX_TITLE_CHARS);
    let html_url = job_url(common, e.build_id);
    let mut n = Normalized::new(
        format!("check_run.{action}"),
        json!({
            "action": action,
            "check_run_id": e.build_id,
            "name": name,
            "stage": e.build_stage,
            "status": gh_status(&e.build_status),
            "conclusion": conclusion(&e.build_status),
            "gitlab_status": e.build_status,
            "failed": e.build_status == "failed" && !e.build_allow_failure,
            "html_url": html_url,
            "details_url": html_url,
            "head_sha": e.sha,
            // Solo el motivo: el log se pide a la API si hace falta.
            "output_title": e.build_failure_reason,
            "check_suite_id": e.pipeline_id,
            // El webhook de jobs no trae el MR: el resumen va por el `check_suite.completed`.
            "pull_requests": Vec::<u64>::new(),
        }),
    );
    n.occurred_at = parse_time(e.build_finished_at.as_deref())
        .or_else(|| parse_time(e.build_started_at.as_deref()));
    n
}

// --- deployment ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DeploymentEvent {
    status: String,
    status_changed_at: Option<String>,
    deployment_id: u64,
    deployable_url: Option<String>,
    environment: String,
    environment_external_url: Option<String>,
    short_sha: Option<String>,
    commit_url: Option<String>,
    commit_title: Option<String>,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
}

/// Estado con el vocabulario de `deployment_status` de GitHub; `canceled` no tiene equivalente.
fn deployment_state(status: &str) -> String {
    match status {
        "created" => "pending",
        "running" => "in_progress",
        "success" => "success",
        "failed" => "failure",
        "canceled" => "cancelled",
        "blocked" => "waiting",
        other => other,
    }
    .to_string()
}

fn deployment(e: DeploymentEvent, actor_is_self: bool) -> Normalized {
    let state = deployment_state(&e.status);
    // El hook trae `short_sha`; el commit completo está al final de `commit_url`.
    let sha = e
        .commit_url
        .as_deref()
        .and_then(|u| u.rsplit('/').next())
        .filter(|s| is_sha(s))
        .map(str::to_owned)
        .or(e.short_sha);
    let (description, _) = text(e.commit_title.as_deref(), MAX_TITLE_CHARS);
    let mut n = Normalized::new(
        format!("deployment_status.{state}"),
        json!({
            "state": state,
            "gitlab_status": e.status,
            "deployment_id": e.deployment_id,
            "sha": sha,
            "ref": e.git_ref,
            "environment": e.environment,
            "target_url": e.deployable_url,
            "environment_url": e.environment_external_url,
            "description": description,
        }),
    );
    n.env = Some(e.environment);
    n.is_self = actor_is_self;
    n.occurred_at = parse_time(e.status_changed_at.as_deref());
    n
}

// --- resto --------------------------------------------------------------------------------

fn generic(object_kind: &str, common: &Common, actor_is_self: bool) -> Normalized {
    let action = common
        .object_attributes
        .as_ref()
        .and_then(|a| a.action.clone())
        .filter(|a| (1..=32).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_lowercase()));
    let kind = match &action {
        Some(action) => format!("{object_kind}.{action}"),
        None => object_kind.to_string(),
    };
    let mut n = Normalized::new(kind, json!({ "action": action }));
    n.is_self = actor_is_self;
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitlab_time_formats() {
        let want = DateTime::parse_from_rfc3339("2016-08-12T15:23:28Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(parse_time(Some("2016-08-12 15:23:28 UTC")), Some(want));
        assert_eq!(parse_time(Some("2016-08-12T15:23:28Z")), Some(want));
        assert_eq!(parse_time(Some("2016-08-12 17:23:28 +0200")), Some(want));
        assert_eq!(parse_time(Some("ayer")), None);
        assert_eq!(parse_time(None), None);
    }

    #[test]
    fn states_use_github_vocabulary() {
        assert_eq!(conclusion("failed"), Some("failure"));
        assert_eq!(conclusion("running"), None);
        assert_eq!(gh_status("pending"), "queued");
        assert_eq!(gh_status("running"), "in_progress");
        assert_eq!(gh_status("canceled"), "completed");
        assert_eq!(deployment_state("failed"), "failure");
        assert_eq!(deployment_state("running"), "in_progress");
        assert_eq!(branch("refs/heads/main"), "main");
    }
}
