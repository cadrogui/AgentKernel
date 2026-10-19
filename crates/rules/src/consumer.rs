//! El router como consumidor del bus (E1-S5): aplica la decisión de [`Router::route`] en la
//! misma transacción en la que reclama el evento, así que cada evento se enruta una sola vez.

use std::future::Future;
use std::sync::Arc;

use ak_domain::{
    CanonicalEvent, DedupeKey, EventId, EventKind, EventSource, IssueId, RawRef, Subject,
};
use ak_store::bus::Consumer;
use ak_store::events::StoredEvent;
use ak_store::issue_events::{self, Action, Attach, Attached, Severity};
use ak_store::issues::{self, IssueRecord, NewIssue};
use ak_store::{PgConnection, StoreError, events};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::router::{Decision, IssueDraft, Router, UpdateTarget};
use crate::template::source_name;

/// Nombre del consumidor en `event_consumptions`.
pub const ROUTER_CONSUMER: &str = "router";
/// Tope de reentradas por eventos pendientes de los issues que crea el router (ADR-0003).
pub const DEFAULT_MAX_PENDING_REENTRIES: u32 = 3;
/// Prefijo de los eventos que emite el propio router: nunca generan otro `rules.unmatched`.
const OWN_KIND_PREFIX: &str = "rules.";

#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
}

#[derive(Clone)]
pub struct RouterConsumer {
    router: Arc<Router>,
}

impl RouterConsumer {
    pub fn new(router: Arc<Router>) -> Self {
        Self { router }
    }

    pub fn router(&self) -> &Router {
        &self.router
    }
}

impl Consumer for RouterConsumer {
    type Error = RulesError;

    fn name(&self) -> &str {
        ROUTER_CONSUMER
    }

    fn handle<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        event: &'a StoredEvent,
    ) -> impl Future<Output = Result<Value, RulesError>> + Send + 'a {
        apply(conn, &self.router, event)
    }
}

/// Enruta el evento y aplica la decisión en la transacción de quien llama. Devuelve qué hizo
/// (queda en `event_consumptions.outcome`).
pub async fn apply(
    conn: &mut PgConnection,
    router: &Router,
    stored: &StoredEvent,
) -> Result<Value, RulesError> {
    let event = &stored.event;
    let decision = router.route(event, stored.seq);
    let name = decision.name();
    let mut outcome = match decision {
        Decision::CreateIssue {
            rule,
            draft,
            coalesce_key,
            summary,
        } => {
            // `akctl` y la API crean el issue junto con su `issue.requested`
            // (`issues::request`): el router no lo duplica ni le agrega trabajo.
            if let Some(issue) = issues::find_by_origin_event(conn, event.id).await? {
                return Ok(json!({"decision": name, "rule": rule, "issue_id": issue.id,
                    "already_created": true, "table": router.table_hash()}));
            }
            let mut existing = match &draft.fingerprint {
                Some(fp) => issues::find_active_by_fingerprint(conn, event.tenant_id, fp).await?,
                None => None,
            };
            let mut created = None;
            if existing.is_none() {
                // El índice `issues_one_active_per_fingerprint` es la barrera: si otra
                // transacción creó el issue de esta huella en paralelo, el insert espera, no crea
                // nada y el evento se suma al que ganó.
                match create_issue(conn, event, &draft).await? {
                    Some(issue) => created = Some(issue),
                    None => {
                        let fp = draft.fingerprint.as_deref().unwrap_or_default();
                        existing =
                            issues::find_active_by_fingerprint(conn, event.tenant_id, fp).await?;
                        if existing.is_none() {
                            return Err(StoreError::Invalid(
                                "huella activa en conflicto y sin issue visible",
                            )
                            .into());
                        }
                    }
                }
            }
            match existing {
                Some(issue) => {
                    let attached = attach(
                        conn,
                        router,
                        &issue,
                        event.id,
                        Action::Update,
                        &rule,
                        &draft.class,
                        draft.fingerprint.as_deref(),
                        coalesce_key.as_deref(),
                        summary,
                        (draft.severity, draft.human_mention),
                    )
                    .await?;
                    json!({"decision": name, "rule": rule, "issue_id": issue.id,
                        "merged": true, "attached": attached_name(attached)})
                }
                None => {
                    let issue = created.expect("sin issue existente, se creó uno");
                    let attached = attach(
                        conn,
                        router,
                        &issue,
                        event.id,
                        Action::Create,
                        &rule,
                        &draft.class,
                        draft.fingerprint.as_deref(),
                        coalesce_key.as_deref(),
                        summary,
                        (draft.severity, draft.human_mention),
                    )
                    .await?;
                    json!({"decision": name, "rule": rule, "issue_id": issue.id,
                        "merged": false, "attached": attached_name(attached)})
                }
            }
        }
        Decision::UpdateIssue {
            rule,
            target,
            role,
            class,
            coalesce_key,
            summary,
            severity,
            human_mention,
        } => {
            let issue = match &target {
                UpdateTarget::Fingerprint(fp) => {
                    issues::find_active_by_fingerprint(conn, event.tenant_id, fp).await?
                }
                UpdateTarget::Issue(id) => {
                    issues::find_active_by_id(conn, event.tenant_id, IssueId::from_uuid(*id))
                        .await?
                }
            };
            match issue {
                Some(issue) => {
                    let attached = attach(
                        conn,
                        router,
                        &issue,
                        event.id,
                        Action::Update,
                        &rule,
                        &class,
                        target.fingerprint(),
                        coalesce_key.as_deref(),
                        summary,
                        (severity, human_mention),
                    )
                    .await?;
                    json!({"decision": name, "rule": rule, "issue_id": issue.id, "role": role,
                        "attached": attached_name(attached)})
                }
                None => {
                    emit_unmatched(conn, stored, "no_target_issue", Some(&rule)).await?;
                    let (fingerprint, target_issue) = match &target {
                        UpdateTarget::Fingerprint(fp) => (Some(fp.as_str()), None),
                        UpdateTarget::Issue(id) => (None, Some(*id)),
                    };
                    json!({"decision": name, "rule": rule, "issue_id": null, "role": role,
                        "fingerprint": fingerprint, "target_issue": target_issue,
                        "reason": "no_target_issue"})
                }
            }
        }
        Decision::Annotate {
            rule,
            fingerprint,
            summary,
            own_actor,
        } => {
            let target = match &fingerprint {
                Some(fp) => issues::find_active_by_fingerprint(conn, event.tenant_id, fp).await?,
                None => None,
            };
            let rule_name = rule.clone().unwrap_or_else(|| "own_actor".to_owned());
            let issue_id = match &target {
                Some(issue) => {
                    attach(
                        conn,
                        router,
                        issue,
                        event.id,
                        Action::Annotate,
                        &rule_name,
                        "annotation",
                        fingerprint.as_deref(),
                        None,
                        summary,
                        (Severity::Normal, false),
                    )
                    .await?;
                    Some(issue.id)
                }
                None => None,
            };
            json!({"decision": name, "rule": rule, "issue_id": issue_id,
                "own_actor": own_actor})
        }
        Decision::Ignore { rule, reason } => {
            json!({"decision": name, "rule": rule, "reason": reason})
        }
        Decision::DirectAction {
            rule,
            procedure,
            role,
            risk,
        } => {
            tracing::info!(
                event_id = %event.id,
                %rule,
                %procedure,
                "acción directa decidida; el ejecutor de procedimientos llega en la fase 3"
            );
            json!({"decision": name, "rule": rule, "procedure": procedure, "role": role,
                "risk": risk, "executed": false})
        }
        Decision::Unmatched => {
            emit_unmatched(conn, stored, "no_rule", None).await?;
            json!({"decision": name})
        }
    };
    if let Some(fields) = outcome.as_object_mut() {
        fields.insert("table".into(), json!(router.table_hash()));
    }
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
async fn attach(
    conn: &mut PgConnection,
    router: &Router,
    issue: &IssueRecord,
    event_id: EventId,
    action: Action,
    rule: &str,
    class: &str,
    fingerprint: Option<&str>,
    coalesce_key: Option<&str>,
    summary: Value,
    (severity, human_mention): (Severity, bool),
) -> Result<Attached, RulesError> {
    let key = match (coalesce_key, fingerprint) {
        (Some(key), _) => key.to_owned(),
        (None, Some(fp)) => format!("{class}:{fp}"),
        (None, None) => format!("{class}:{}", issue.id),
    };
    let window_secs = match action {
        Action::Annotate => 0,
        Action::Create | Action::Update => router.window_secs(&issue.role, class),
    };
    Ok(issue_events::attach(
        conn,
        &Attach {
            issue_id: issue.id,
            event_id,
            action,
            rule: rule.to_owned(),
            coalesce_key: Some(key),
            window_secs,
            summary,
            severity,
            human_mention,
        },
    )
    .await?)
}

const fn attached_name(attached: Attached) -> &'static str {
    match attached {
        Attached::Pending => "pending",
        Attached::Coalesced { .. } => "coalesced",
        Attached::Annotated => "annotated",
        Attached::Duplicate => "duplicate",
    }
}

async fn create_issue(
    conn: &mut PgConnection,
    event: &CanonicalEvent,
    draft: &IssueDraft,
) -> Result<Option<IssueRecord>, RulesError> {
    Ok(issues::create_unless_fingerprint_active(
        conn,
        &NewIssue {
            tenant_id: event.tenant_id,
            objective_id: None,
            title: draft.title.clone(),
            body: draft.body.clone(),
            priority: draft.priority,
            risk_class: draft.risk,
            fingerprint: draft.fingerprint.clone(),
            role: draft.role.clone(),
            correlation_id: event.correlation_id,
            created_from_event: Some(event.id),
            max_attempts: draft.max_attempts,
            max_pending_reentries: DEFAULT_MAX_PENDING_REENTRIES,
        },
    )
    .await?)
}

/// `rules.unmatched`: el evento no creó trabajo (sin regla, o sin issue destino). Nunca para
/// un evento del propio router (sería un bucle).
async fn emit_unmatched(
    conn: &mut PgConnection,
    stored: &StoredEvent,
    reason: &str,
    rule: Option<&str>,
) -> Result<(), RulesError> {
    let event = &stored.event;
    if event.kind.as_str().starts_with(OWN_KIND_PREFIX) {
        return Ok(());
    }
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let unmatched = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: event.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new("rules.unmatched"),
        dedupe_key: DedupeKey::new(format!("rules.unmatched:{}", event.id)),
        correlation_id: event.correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload: json!({
            "event_id": event.id,
            "seq": stored.seq,
            "kind": event.kind.as_str(),
            "source": source_name(event.source),
            "reason": reason,
            "rule": rule,
        }),
        raw_ref: RawRef::new(format!("internal:rules/{}", event.id)),
    };
    events::append(conn, &unmatched).await?;
    Ok(())
}

/// Issue creado (o al que se sumó) un evento, según lo que registró el router.
pub fn issue_from_outcome(outcome: &Value) -> Option<IssueId> {
    outcome
        .get("issue_id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Uuid>().ok())
        .map(IssueId::from_uuid)
}
