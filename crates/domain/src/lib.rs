#![forbid(unsafe_code)]
//! Tipos del dominio y máquinas de estado (E0-S3, `docs/ARCHITECTURE.md §6`, ADR-0014).
//!
//! Crate puro del plano de control: sin IO, sin reloj, sin generación de ids y sin LLM.

mod agent_state;
mod approval;
mod event;
pub mod experiment;
mod ids;
mod issue;
mod job;
mod machine;
pub mod memory;
pub mod model_routing;
mod objective;
mod planning;
pub mod pr_watch;
mod prefix;
mod procedure;
mod quota;
mod risk;
mod run;
mod session;
mod usage;
pub mod world;

pub use agent_state::{AgentState, PauseCause, RoleHold, WaitReason};
pub use approval::{Approval, ApprovalError, ApprovalEvent, ApprovalState, ArtifactHash, HumanId};
pub use event::{
    CanonicalEvent, DedupeKey, EventKind, EventSource, PROJECT_FIELD_MAX_LEN, RawRef, Subject,
    is_safe_project_field,
};
pub use ids::{
    ApprovalId, CorrelationId, EventId, IssueId, JobId, ProcedureId, RunId, TenantId, ToolJobId,
};
pub use issue::{Issue, IssueEvent, IssueState};
pub use job::{Job, JobEvent, JobState};
pub use machine::{InvalidTransition, StateMachine};
pub use objective::{
    Comparator, KeyResultAssessment, MetricSource, ObjectiveDecision, ObjectiveEvent,
    ObjectiveProgress, ObjectiveStatus, RecomputeTrigger, StallCause, StallPolicy, VerifierMetric,
    assess_key_result, decide as decide_objective,
};
pub use planning::{
    MAX_DEPTH as MAX_PLANNING_DEPTH, MAX_ISSUES_CEILING, MAX_PLANS_CEILING, PlanRules, PlanTrigger,
    PlannedIssue, PlanningDecision, PlanningHistory, PlanningLimits, SkipReason, ValidPlan,
    decide_planning, key_result_regressed, parse_plan,
};
pub use pr_watch::{
    PrClosureObservation, PrWatchDecision, PrWatchState, PrWatchStepInputs, decide_pr_watch_step,
};
pub use prefix::{PrefixDivergence, PrefixLayer, PrefixSpan, first_divergence};
pub use procedure::{Procedure, ProcedureEvent, ProcedureState};
pub use quota::{
    CostEstimates, DEFAULT_FAILOVER_RUNS_PER_HOLD, FailoverDenial, FailoverPolicy, GateDecision,
    HOLD_NOTHING_PASSES, HoldSpec, MAX_FAILOVER_RUNS_PER_HOLD, QuotaGate, QuotaObservation,
    QuotaSample, QuotaState, QuotaStatus, QuotaWindow, RESUME_JITTER_MAX_SECS, RESUME_MARGIN,
    Utilization, WindowThresholds, WorkPriority, backoff_minutes, ewma, run_deltas,
    usage_limit_until,
};
pub use risk::RiskClass;
pub use run::{Run, RunEvent, RunState};
pub use session::{
    PreviousOutcome, PreviousRun, SessionDecision, SessionInputs, SessionPlan, SessionReason,
    WakeCause, decide as decide_session, valid_session_ref,
};
pub use usage::{CacheTtl, Usage};
