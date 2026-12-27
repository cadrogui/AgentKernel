//! Planificación por objetivo (E8-S4, ADR-0054). Plano de control: sin LLM.
//!
//! - [`PlannerConsumer`] (consumidor `planner` del bus) decide en código cuándo planificar:
//!   `objective.created` (una vez), `objective.stalled`, `key_result.added`, un
//!   `key_result.changed` que pasa de cumplido a no cumplido y `objective.exhausted` (lo emite
//!   el `ObjectiveTracker` cuando se cerraron todos los issues sin cumplir los KR). Aplica los
//!   topes de ADR-0034 §7 ([`ak_domain::decide_planning`]) y crea el issue de planificación
//!   (rol planner, vinculado al objetivo) con el evento disparador como origen. También libera
//!   los issues planificados cuyas dependencias quedaron `done`.
//! - [`Scheduler::record_planning`] aplica el veredicto de una corrida del planner: si el plan
//!   es válido, crea los issues en la misma transacción en la que la planificación pasa a
//!   `done`; si no, cuenta un intento y, al agotarse, la planificación queda `failed` con
//!   `planning.failed`.

use std::future::Future;

use ak_domain::{
    Comparator, CorrelationId, EventId, EventSource, IssueEvent, IssueId, IssueState,
    ObjectiveStatus, PlanTrigger, PlanningDecision, PlanningLimits, RiskClass, RunId, SkipReason,
    ValidPlan, decide_planning, key_result_regressed,
};
use ak_store::bus::Consumer;
use ak_store::events::StoredEvent;
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgConnection, StoreError, jobs, objectives, planning, verifications};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Clock, Scheduler, SchedulerError};

/// Nombre del consumidor en `event_consumptions`.
pub const PLANNER_CONSUMER: &str = "planner";
/// Intentos de una planificación: la corrida y un reintento con el error en L2.
pub const PLANNING_MAX_ATTEMPTS: u32 = 2;
/// Issues del objetivo que entran en el estado compacto del planner.
pub const BRIEF_ISSUES: i64 = 30;
/// Caracteres de la descripción del objetivo en el estado compacto.
pub const BRIEF_DESCRIPTION_CHARS: usize = 4000;

/// Planificación activada (`AK_PLANNING_ROLE`): rol del planner y topes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanningConfig {
    pub role: String,
    pub limits: PlanningLimits,
}

impl PlanningConfig {
    /// Lee y valida `AK_PLANNING_MAX_ISSUES` (`1..=25`, default 10) independientemente de
    /// `AK_PLANNING_ROLE` (RH-22). Error: `("AK_PLANNING_MAX_ISSUES", valor)`.
    pub fn max_issues_from_lookup(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<u32, (&'static str, String)> {
        let Some(raw) = get("AK_PLANNING_MAX_ISSUES")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        else {
            return Ok(PlanningLimits::default().max_issues);
        };
        let parsed = raw
            .parse::<u32>()
            .map_err(|_| ("AK_PLANNING_MAX_ISSUES", raw.clone()))?;
        if !(1..=ak_domain::MAX_ISSUES_CEILING).contains(&parsed) {
            return Err(("AK_PLANNING_MAX_ISSUES", raw));
        }
        Ok(parsed)
    }

    /// `AK_PLANNING_ROLE` (sin ella, la planificación está apagada), `AK_PLANNING_MIN_INTERVAL_SECS`
    /// (3600, 60..=604800), `AK_PLANNING_MAX_PLANS` (5, 1..=20) y `AK_PLANNING_MAX_ISSUES`
    /// (10, 1..=25). Error: `(variable, valor)`.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, (&'static str, String)> {
        let get = |name: &str| {
            get(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let Some(role) = get("AK_PLANNING_ROLE") else {
            return Ok(None);
        };
        let number = |name: &'static str, default: i64| -> Result<i64, (&'static str, String)> {
            match get(name) {
                None => Ok(default),
                Some(v) => v.parse().map_err(|_| (name, v)),
            }
        };
        let interval = number("AK_PLANNING_MIN_INTERVAL_SECS", 3600)?;
        let plans = number("AK_PLANNING_MAX_PLANS", 5)?;
        let issues = Self::max_issues_from_lookup(get)?;
        let as_u32 =
            |name: &'static str, n: i64| u32::try_from(n).map_err(|_| (name, n.to_string()));
        let limits = PlanningLimits::new(interval, as_u32("AK_PLANNING_MAX_PLANS", plans)?, issues)
            .map_err(|msg| ("AK_PLANNING_*", msg))?;
        Ok(Some(Self { role, limits }))
    }
}

#[derive(Debug, Clone)]
pub struct PlannerConsumer {
    config: PlanningConfig,
    clock: Clock,
}

impl PlannerConsumer {
    pub fn new(config: PlanningConfig) -> Self {
        Self {
            config,
            clock: Clock::Database,
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    async fn now(&self, conn: &mut PgConnection) -> Result<DateTime<Utc>, SchedulerError> {
        match &self.clock {
            Clock::Database => Ok(sqlx::query_scalar("SELECT now()").fetch_one(conn).await?),
            Clock::Manual(clock) => Ok(clock.now()),
        }
    }
}

impl Consumer for PlannerConsumer {
    type Error = SchedulerError;

    fn name(&self) -> &str {
        PLANNER_CONSUMER
    }

    fn handle<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        event: &'a StoredEvent,
    ) -> impl Future<Output = Result<Value, SchedulerError>> + Send + 'a {
        self.apply(conn, event)
    }
}

/// Disparador de un evento, si lo es. Solo eventos internos: la correlación es el objetivo.
fn trigger_of(stored: &StoredEvent) -> Option<PlanTrigger> {
    let event = &stored.event;
    if event.source != EventSource::Internal {
        return None;
    }
    match event.kind.as_str() {
        "objective.created" => Some(PlanTrigger::ObjectiveCreated),
        "objective.stalled" => Some(PlanTrigger::ObjectiveStalled),
        "key_result.added" => Some(PlanTrigger::KeyResultAdded),
        "objective.exhausted" => Some(PlanTrigger::IssuesExhausted),
        "key_result.changed" => {
            let p = &event.payload;
            let comparator = p["comparator"].as_str().and_then(Comparator::parse)?;
            let target = p["target"].as_f64()?;
            let current = p["current"].as_f64()?;
            key_result_regressed(comparator, target, p["previous"].as_f64(), current)
                .then_some(PlanTrigger::KeyResultRegressed)
        }
        _ => None,
    }
}

impl PlannerConsumer {
    async fn apply(
        &self,
        conn: &mut PgConnection,
        stored: &StoredEvent,
    ) -> Result<Value, SchedulerError> {
        let event = &stored.event;
        if event.source == EventSource::Internal && event.kind.as_str() == "issue.done" {
            return self.release(conn, stored).await;
        }
        let Some(trigger) = trigger_of(stored) else {
            return Ok(json!({"decision": "ignore"}));
        };
        let objective_id = event.correlation_id.as_uuid();
        let Some(objective) = objectives::get(conn, event.tenant_id, objective_id).await? else {
            return Ok(json!({"decision": "ignore", "reason": "no_objective"}));
        };
        // Objetivo → issue → contador del log (ADR-0026): serializa las decisiones del objetivo.
        let objective = objectives::get_for_update(conn, objective.id).await?;
        let history = planning::history(conn, objective.id).await?;
        let now = self.now(conn).await?;
        let decision = decide_planning(
            trigger,
            objective.status == ObjectiveStatus::Active,
            history,
            self.config.limits,
            now,
        );
        let skip = |reason: &str| {
            tracing::info!(objective_id = %objective.id, trigger = trigger.as_str(), reason, "planificación descartada");
            json!({"decision": "skip", "reason": reason, "trigger": trigger.as_str(),
                "objective_id": objective.id})
        };
        if let PlanningDecision::Skip(reason) = decision {
            return Ok(skip(reason.as_str()));
        }
        // Sin cupo, todo plan es inválido (pide al menos un issue): serían dos corridas
        // perdidas y un `planning.failed`. Pasa, p. ej., con el cupo lleno de issues `blocked`.
        let active = planning::active_linked_issues(conn, objective.id).await?;
        if active >= i64::from(self.config.limits.max_issues) {
            return Ok(skip(SkipReason::NoSlots.as_str()));
        }
        let title: String = format!("Planificar el objetivo «{}»", objective.title)
            .chars()
            .take(300)
            .collect();
        let issue = issues::create_unless_fingerprint_active(
            conn,
            &NewIssue {
                tenant_id: objective.tenant_id,
                objective_id: Some(objective.id),
                title,
                body: String::new(),
                priority: 50,
                risk_class: RiskClass::R1,
                fingerprint: Some(format!("plan:{}", objective.id)),
                role: self.config.role.clone(),
                correlation_id: CorrelationId::from_uuid(objective.id),
                // El evento disparador es el trabajo pendiente del issue (ADR-0003).
                created_from_event: Some(event.id),
                max_attempts: PLANNING_MAX_ATTEMPTS,
                max_pending_reentries: 1,
            },
        )
        .await?;
        let Some(issue) = issue else {
            return Ok(skip("planning_active"));
        };
        let plan = planning::insert_plan(
            conn,
            objective.tenant_id,
            objective.id,
            issue.id,
            trigger,
            event.id,
        )
        .await?;
        let limits = self.config.limits;
        planning::append_event(
            conn,
            objective.tenant_id,
            objective.id,
            "planning.scheduled",
            &plan.id.to_string(),
            json!({
                "objective_id": objective.id,
                "plan_id": plan.id,
                "issue_id": issue.id,
                "seq": plan.seq,
                "trigger": trigger.as_str(),
                "trigger_event_id": event.id,
                "trigger_kind": event.kind.as_str(),
                "depth": 0,
                "limits": {
                    "min_interval_secs": limits.min_interval.num_seconds(),
                    "max_plans": limits.max_plans,
                    "max_issues": limits.max_issues,
                },
            }),
        )
        .await?;
        tracing::info!(objective_id = %objective.id, issue_id = %issue.id, trigger = trigger.as_str(), seq = plan.seq, "planificación programada");
        Ok(
            json!({"decision": "plan", "trigger": trigger.as_str(), "objective_id": objective.id,
            "plan_id": plan.id, "issue_id": issue.id}),
        )
    }

    /// `issue.done` de un issue planificado: libera a los que dependían de él y ya tienen
    /// todas sus dependencias en `done` (un evento `planning.issue_ready` pendiente para cada uno).
    async fn release(
        &self,
        conn: &mut PgConnection,
        stored: &StoredEvent,
    ) -> Result<Value, SchedulerError> {
        let Some(done) = stored.event.payload["issue_id"]
            .as_str()
            .and_then(|s| s.parse::<Uuid>().ok())
            .map(IssueId::from_uuid)
        else {
            return Ok(json!({"decision": "ignore"}));
        };
        let released = planning::release_dependents(conn, done).await?;
        let mut ids = Vec::with_capacity(released.len());
        for (issue_id, plan_id) in released {
            let issue = issues::get_for_update(conn, issue_id).await?;
            let Some(objective_id) = issue.objective_id else {
                continue;
            };
            let appended = planning::append_event(
                conn,
                issue.tenant_id,
                objective_id,
                "planning.issue_ready",
                &issue_id.to_string(),
                json!({"objective_id": objective_id, "plan_id": plan_id, "issue_id": issue_id,
                    "after": done}),
            )
            .await?;
            attach_pending(conn, issue_id, appended.id(), plan_id).await?;
            ids.push(issue_id);
        }
        if ids.is_empty() {
            return Ok(json!({"decision": "ignore"}));
        }
        Ok(json!({"decision": "release", "issue_ids": ids}))
    }
}

/// Asocia el evento del issue planificado como trabajo pendiente (el scheduler crea su job).
async fn attach_pending(
    conn: &mut PgConnection,
    issue_id: IssueId,
    event_id: EventId,
    plan_id: Uuid,
) -> Result<(), StoreError> {
    issue_events::attach(
        conn,
        &Attach {
            issue_id,
            event_id,
            action: Action::Create,
            rule: PLANNER_CONSUMER.to_owned(),
            coalesce_key: Some(format!("planning:{issue_id}")),
            window_secs: 0,
            summary: json!({"plan_id": plan_id}),
            severity: Severity::Normal,
            human_mention: false,
        },
    )
    .await?;
    Ok(())
}

/// Veredicto de una corrida del planner, armado por el worker: la suite de verificadores más
/// el check `plan` (schema y topes estáticos). `plan` es `Some` solo si el veredicto pasó.
#[derive(Debug, Clone)]
pub struct PlanVerdict<'a> {
    pub passed: bool,
    pub verdict: Value,
    pub plan: Option<&'a ValidPlan>,
    /// Roles destino permitidos para el planner (`[planning].target_roles`, RH-22).
    /// Vacío o un rol fuera de la lista falla cerrado también en `apply_plan`.
    pub allowed_roles: &'a [String],
    /// Tope de issues activos del objetivo (`AK_PLANNING_MAX_ISSUES`).
    pub max_issues: u32,
}

/// Qué quedó de una planificación verificada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanningRecorded {
    pub state: IssueState,
    pub created: Vec<IssueId>,
    pub reused: Vec<IssueId>,
}

/// Agrega al veredicto un check `plan` fallido con estos errores (el cupo se comprueba recién
/// dentro de la transacción).
fn fail_verdict(mut verdict: Value, errors: &[String]) -> Value {
    let check = json!({"name": "plan", "kind": "plan", "passed": false,
        "reason": "invalid_plan", "evidence": {"errors": errors}});
    match verdict.get_mut("checks").and_then(Value::as_array_mut) {
        Some(checks) => {
            checks.retain(|c| c["name"] != "plan");
            checks.push(check);
        }
        None => verdict = json!({"checks": [check]}),
    }
    verdict["passed"] = json!(false);
    verdict
}

impl Scheduler {
    /// Como [`Scheduler::record_verification`] para una corrida del planner (E8-S4). Si el plan
    /// pasa y entra en el cupo del objetivo, en la misma transacción: crea los issues (los que
    /// repiten un issue activo del objetivo se reutilizan), registra sus dependencias, emite
    /// `issue.planned` y `planning.completed`, y la planificación pasa a `done`. Si no, cuenta
    /// un intento (el error va a L2 del reintento) y, agotados, `planning.failed`.
    pub async fn record_planning(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        verdict: PlanVerdict<'_>,
    ) -> Result<PlanningRecorded, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let planning_issue = issues::get_for_update(&mut tx, issue_id).await?;
        if !verifications::take_lease(&mut tx, run_id).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        let Some(plan) = planning::plan_of_issue(&mut tx, issue_id).await? else {
            tx.rollback().await?;
            return Err(StoreError::NotFound {
                entity: "objective_plan",
                id: issue_id.as_uuid(),
            }
            .into());
        };
        let mut passed = verdict.passed;
        let mut verdict_json = verdict.verdict;
        let mut created = Vec::new();
        let mut reused = Vec::new();
        if let (true, Some(valid)) = (passed, verdict.plan) {
            let objective = objectives::get_for_update(&mut tx, plan.objective_id).await?;
            if objective.status == ObjectiveStatus::Active {
                match self
                    .apply_plan(
                        &mut tx,
                        &plan,
                        &planning_issue.role,
                        valid,
                        verdict.allowed_roles,
                        verdict.max_issues,
                    )
                    .await?
                {
                    Ok(applied) => (created, reused) = applied,
                    Err(errors) => {
                        passed = false;
                        verdict_json = fail_verdict(verdict_json, &errors);
                    }
                }
            }
            if passed {
                planning::finish_plan(&mut tx, plan.id, Some(len_i32(created.len()))).await?;
                planning::append_event(
                    &mut tx,
                    plan.tenant_id,
                    plan.objective_id,
                    "planning.completed",
                    &plan.id.to_string(),
                    json!({
                        "objective_id": plan.objective_id,
                        "plan_id": plan.id,
                        "issue_id": issue_id,
                        "trigger": plan.trigger.as_str(),
                        "created": created,
                        "reused": reused,
                        "objective_active": objective.status == ObjectiveStatus::Active,
                    }),
                )
                .await?;
            }
        } else if passed {
            // Un veredicto aprobado sin plan es un error del llamador: no se da por bueno.
            passed = false;
            verdict_json = fail_verdict(verdict_json, &["sin plan validado".to_owned()]);
        }
        verifications::insert(&mut tx, run_id, issue_id, passed, &verdict_json).await?;
        let state = if passed {
            self.passed_in(tx, issue_id).await?
        } else {
            let state = issues::apply(&mut tx, issue_id, IssueEvent::RecoverableFailure).await?;
            if state == IssueState::Failed {
                jobs::supersede_queued(&mut tx, issue_id, None).await?;
                planning::finish_plan(&mut tx, plan.id, None).await?;
                let reasons: Vec<Value> = verdict_json["checks"]
                    .as_array()
                    .map(|checks| {
                        checks
                            .iter()
                            .filter(|c| c["passed"] == false)
                            .map(|c| c["reason"].clone())
                            .collect()
                    })
                    .unwrap_or_default();
                planning::append_event(
                    &mut tx,
                    plan.tenant_id,
                    plan.objective_id,
                    "planning.failed",
                    &plan.id.to_string(),
                    json!({
                        "objective_id": plan.objective_id,
                        "plan_id": plan.id,
                        "issue_id": issue_id,
                        "trigger": plan.trigger.as_str(),
                        "attempts": PLANNING_MAX_ATTEMPTS,
                        "reasons": reasons,
                        "notification": {
                            "kind": "planning_failed",
                            "text": format!(
                                "La planificación {} del objetivo {} falló {} veces seguidas: \
                                 la salida del planner no cumple el schema o los topes.",
                                plan.seq, plan.objective_id, PLANNING_MAX_ATTEMPTS
                            ),
                        },
                    }),
                )
                .await?;
                tracing::warn!(objective_id = %plan.objective_id, %issue_id, "planificación fallida");
            }
            self.after_verification(tx, issue_id, state).await?
        };
        Ok(PlanningRecorded {
            state,
            created,
            reused,
        })
    }

    /// Crea los issues del plan. `Err` con los errores si algún rol no está en `allowed_roles`
    /// o coincide con el rol planner, si algún issue reutilizado no coincide en rol/objetivo, si
    /// alguna dependencia tiene índice inválido (`dep >= position`) o apunta a un issue reutilizado
    /// que no está `done` (RH-22), o si no entra en el cupo del objetivo (nada se escribe: quien
    /// llama descarta la aplicación al fallar el veredicto).
    #[allow(clippy::type_complexity)]
    async fn apply_plan(
        &self,
        tx: &mut PgConnection,
        plan: &planning::PlanRecord,
        planner_role: &str,
        valid: &ValidPlan,
        allowed_roles: &[String],
        max_issues: u32,
    ) -> Result<Result<(Vec<IssueId>, Vec<IssueId>), Vec<String>>, SchedulerError> {
        let mut errors = Vec::new();
        if allowed_roles.is_empty() {
            errors.push(
                "roles: el rol planner no tiene roles destino configurados (`target_roles` vacío)"
                    .to_owned(),
            );
        }
        for (position, issue) in valid.issues.iter().enumerate() {
            if issue.role == planner_role {
                errors.push(format!(
                    "issues[{position}].role: un issue planificado no puede ser del rol planner {planner_role:?}"
                ));
            } else if !allowed_roles.is_empty() && !allowed_roles.contains(&issue.role) {
                errors.push(format!(
                    "issues[{position}].role: {:?} no está en target_roles ({})",
                    issue.role,
                    allowed_roles.join(", ")
                ));
            }
        }
        let fingerprint = |slug: &str| format!("plan:{}:{slug}", plan.objective_id);
        // Posición → issue existente reutilizado (con su estado real).
        let mut existing: Vec<Option<issues::IssueRecord>> = Vec::with_capacity(valid.issues.len());
        for issue in &valid.issues {
            let found =
                issues::find_active_by_fingerprint(tx, plan.tenant_id, &fingerprint(&issue.slug()))
                    .await?;
            existing.push(found);
        }
        for (position, (issue, found)) in valid.issues.iter().zip(&existing).enumerate() {
            if let Some(record) = found {
                if record.role != issue.role {
                    errors.push(format!(
                        "issues[{position}]: el issue reutilizado ({:?}) tiene rol {:?} y el plan pide {:?}",
                        record.title, record.role, issue.role
                    ));
                } else if record.role == planner_role || !allowed_roles.contains(&record.role) {
                    errors.push(format!(
                        "issues[{position}]: el rol {:?} del issue reutilizado ({:?}) no está permitido",
                        record.role, record.title
                    ));
                }
                if record.objective_id != Some(plan.objective_id) {
                    errors.push(format!(
                        "issues[{position}]: el issue reutilizado ({:?}) pertenece a otro objetivo ({:?}, esperado {:?})",
                        record.title, record.objective_id, plan.objective_id
                    ));
                }
            }
        }
        // RH-22: valida índices de dependencia (`dep < position`) y rechaza dependencias sobre
        // issues reutilizados que no estén `done` (falla cerrado, sin panic ni hijos parciales).
        for (position, issue) in valid.issues.iter().enumerate() {
            for &dep in &issue.depends_on {
                if dep >= position {
                    errors.push(format!(
                        "issues[{position}].depends_on: dependencia inválida {dep} (debe ser < {position})"
                    ));
                    continue;
                }
                if let Some(reused_dep) = existing.get(dep).and_then(Option::as_ref)
                    && reused_dep.state != IssueState::Done
                {
                    errors.push(format!(
                        "issues[{position}].depends_on: depende del issue reutilizado \
                         issues[{dep}] ({:?}), que está en estado {:?} y no en done",
                        reused_dep.title, reused_dep.state
                    ));
                }
            }
        }
        // Un huérfano que se reutiliza vuelve a ocupar cupo: cuenta como nuevo.
        let mut new_count = existing.iter().filter(|e| e.is_none()).count();
        for record in existing.iter().flatten() {
            if planning::is_orphan(tx, record.id).await? {
                new_count += 1;
            }
        }
        let active = planning::active_linked_issues(tx, plan.objective_id).await?;
        let total = i64::try_from(new_count).unwrap_or(i64::MAX) + active;
        if total > i64::from(max_issues) {
            errors.push(format!(
                "issues: el objetivo ya tiene {active} issues activos; con {new_count} nuevos \
                 suma {total} y el tope es {max_issues}"
            ));
        }
        if !errors.is_empty() {
            return Ok(Err(errors));
        }
        let mut ids: Vec<IssueId> = Vec::with_capacity(valid.issues.len());
        let mut created = Vec::new();
        let mut reused = Vec::new();
        let mut orphans = Vec::new();
        for (position, issue) in valid.issues.iter().enumerate() {
            if let Some(record) = &existing[position] {
                let id = record.id;
                ids.push(id);
                reused.push(id);
                // Un huérfano (dependencia `failed`) que el plan vuelve a pedir despierta ahora.
                if planning::release_orphan(tx, id).await?.is_some() {
                    orphans.push(id);
                }
                continue;
            }
            let correlation: Uuid = sqlx::query_scalar("SELECT gen_random_uuid()")
                .fetch_one(&mut *tx)
                .await?;
            let record = issues::create(
                tx,
                &NewIssue {
                    tenant_id: plan.tenant_id,
                    objective_id: Some(plan.objective_id),
                    title: issue.title.clone(),
                    body: issue.issue_body(),
                    priority: 0,
                    risk_class: issue.risk,
                    fingerprint: Some(fingerprint(&issue.slug())),
                    role: issue.role.clone(),
                    correlation_id: CorrelationId::from_uuid(correlation),
                    // Sin evento de origen: despierta por `issue.planned` (o por
                    // `planning.issue_ready` cuando terminan sus dependencias).
                    created_from_event: None,
                    max_attempts: self.config.max_attempts(&issue.role),
                    max_pending_reentries: 3,
                },
            )
            .await?;
            // Todas las dependencias sobre issues reutilizados no-`done` ya fueron rechazadas
            // arriba; las dependencias restantes corresponden a issues nuevos de este plan.
            let depends_on: Vec<Uuid> = issue
                .depends_on
                .iter()
                .filter(|&&dep| existing[dep].is_none())
                .map(|&dep| ids[dep].as_uuid())
                .collect();
            planning::insert_planned(tx, record.id, plan.id, len_i32(position), &depends_on)
                .await?;
            ids.push(record.id);
            created.push((record.id, position, depends_on));
        }
        // Eventos al final: el contador del log es el último lock (ADR-0014).
        for (issue_id, position, depends_on) in &created {
            let issue = &valid.issues[*position];
            let appended = planning::append_event(
                tx,
                plan.tenant_id,
                plan.objective_id,
                "issue.planned",
                &issue_id.to_string(),
                json!({
                    "objective_id": plan.objective_id,
                    "plan_id": plan.id,
                    "planning_issue_id": plan.issue_id,
                    "issue_id": issue_id,
                    "position": position,
                    "role": issue.role,
                    "risk": format!("{:?}", issue.risk),
                    "depends_on": depends_on,
                    "trigger": plan.trigger.as_str(),
                    "depth": 1,
                }),
            )
            .await?;
            if depends_on.is_empty() {
                attach_pending(tx, *issue_id, appended.id(), plan.id).await?;
            }
        }
        for issue_id in orphans {
            let appended = planning::append_event(
                tx,
                plan.tenant_id,
                plan.objective_id,
                "planning.issue_ready",
                &format!("{issue_id}:{}", plan.id),
                json!({"objective_id": plan.objective_id, "plan_id": plan.id,
                    "issue_id": issue_id, "after": null, "reason": "replanned"}),
            )
            .await?;
            attach_pending(tx, issue_id, appended.id(), plan.id).await?;
        }
        Ok(Ok((
            created.into_iter().map(|(id, _, _)| id).collect(),
            reused,
        )))
    }
}

fn len_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Estado compacto del objetivo para el planner (va a L2 como dato cercado): objetivo, KR con
/// su valor, issues vinculados y cupo. Lo arma código, no el modelo.
pub async fn brief(
    conn: &mut PgConnection,
    issue: IssueId,
    config: &PlanningConfig,
    roles: &[String],
) -> Result<Option<String>, SchedulerError> {
    let Some(plan) = planning::plan_of_issue(conn, issue).await? else {
        return Ok(None);
    };
    let Some(objective) = objectives::get(conn, plan.tenant_id, plan.objective_id).await? else {
        return Ok(None);
    };
    let krs = objectives::key_results(conn, objective.id).await?;
    let linked = planning::linked_issues(conn, objective.id, BRIEF_ISSUES).await?;
    let active = planning::active_linked_issues(conn, objective.id).await?;
    let slots = i64::from(config.limits.max_issues)
        .saturating_sub(active)
        .max(0);
    let mut out = String::new();
    out.push_str(&format!(
        "Planificación {} del objetivo (disparador: {}).\n\n",
        plan.seq,
        plan.trigger.as_str()
    ));
    out.push_str(&format!("Objetivo: {}\n", objective.title));
    // Topes del estado compacto: el planner no relee el objetivo entero en cada wake.
    let clip = |text: &str, max: usize| -> String { text.trim().chars().take(max).collect() };
    if !objective.description.trim().is_empty() {
        out.push_str(&format!(
            "Descripción: {}\n",
            clip(&objective.description, BRIEF_DESCRIPTION_CHARS)
        ));
    }
    out.push_str("\nKey results:\n");
    if krs.is_empty() {
        out.push_str("- (sin KR todavía)\n");
    }
    for kr in &krs {
        let current = kr
            .current
            .map_or_else(|| "sin medir".to_owned(), |v| v.to_string());
        out.push_str(&format!(
            "- {} {} {} · actual: {current} · {}\n",
            kr.metric,
            kr.comparator.as_str(),
            kr.target,
            if kr.met { "cumplido" } else { "no cumplido" }
        ));
    }
    out.push_str(&format!(
        "\nIssues del objetivo ({active} activos, se muestran hasta {BRIEF_ISSUES}):\n"
    ));
    if linked.is_empty() {
        out.push_str("- (ninguno)\n");
    }
    for issue in &linked {
        out.push_str(&format!(
            "- [{}] {} (rol {})\n",
            issue.state,
            clip(&issue.title, 200),
            issue.role
        ));
    }
    // Solo datos: el schema y las instrucciones viven en el charter del rol (L0, invariante 1).
    out.push_str(&format!(
        "\nCupo: como máximo {slots} issues nuevos. Roles válidos: {}.\n",
        roles.join(", ")
    ));
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn max_issues_from_lookup_validates_independently_of_planning_role() {
        // Sin variables: default (10).
        assert_eq!(PlanningConfig::max_issues_from_lookup(lookup(&[])), Ok(10));
        assert_eq!(
            PlanningConfig::max_issues_from_lookup(lookup(&[("AK_PLANNING_MAX_ISSUES", "   ")])),
            Ok(10)
        );
        // Valores válidos en rango 1..=25 sin AK_PLANNING_ROLE.
        for (raw, expected) in [("1", 1), (" 4 ", 4), ("25", 25)] {
            assert_eq!(
                PlanningConfig::max_issues_from_lookup(lookup(&[("AK_PLANNING_MAX_ISSUES", raw)])),
                Ok(expected),
                "debió aceptar {raw:?}"
            );
        }
        // Valores inválidos fallan cerrado.
        for bad in ["0", "-1", "abc", "26", "99999999999999999999"] {
            let err =
                PlanningConfig::max_issues_from_lookup(lookup(&[("AK_PLANNING_MAX_ISSUES", bad)]))
                    .unwrap_err();
            assert_eq!(err.0, "AK_PLANNING_MAX_ISSUES", "para {bad:?}");
        }
    }
}
