//! Política resume vs handoff (E4-S4, ADR-0051, `docs/ARCHITECTURE.md §9.2`).
//!
//! Pura: recibe la corrida anterior del issue, el instante, el perfil y el L0 de esta corrida, el
//! TTL del rol y el motivo del wake, y decide si se reanuda la sesión (`--resume`) o se
//! empieza una nueva con el handoff en L2. Sin reloj, sin IO y sin LLM (invariante 1).

use chrono::{DateTime, Utc};

use crate::usage::CacheTtl;

/// Por qué se despierta el issue (el `requeue_reason` del job, o un evento nuevo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeCause {
    /// Primer job del issue o evento nuevo asociado.
    Event,
    ApprovalGranted,
    RecoverableFailure,
    /// Reset humano del breaker: se empieza de cero.
    Reset,
    Reopen,
    /// La verificación anterior se cortó por parada de emergencia (ADR-0075 §5).
    PlatformHalted,
}

impl WakeCause {
    /// Si una sesión nueva recibe en L2 el handoff de la corrida anterior. Un reset humano del
    /// breaker empieza de cero: el handoff es el de la corrida en bucle que lo disparó (H20).
    /// Se decide por la causa, no por `SessionReason`: con la reanudación apagada el motivo es
    /// `disabled` aunque el wake sea un reset.
    pub const fn carries_handoff(self) -> bool {
        match self {
            Self::Reset => false,
            Self::Event
            | Self::ApprovalGranted
            | Self::RecoverableFailure
            | Self::Reopen
            | Self::PlatformHalted => true,
        }
    }
}

/// Cómo terminó la corrida anterior (`runs.driver_outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousOutcome {
    Completed,
    MaxTurns,
    /// Terminó bien pidiendo criterio humano (ADR-0034 §4).
    NeedsHuman,
    /// Cualquier otra: falla, corte por presupuesto, timeout... La sesión puede haber quedado
    /// a mitad de un turno.
    Other,
}

impl PreviousOutcome {
    pub fn parse(driver_outcome: Option<&str>) -> Self {
        match driver_outcome {
            Some("completed") => Self::Completed,
            Some("max_turns") => Self::MaxTurns,
            Some("needs_human") => Self::NeedsHuman,
            _ => Self::Other,
        }
    }

    const fn clean(self) -> bool {
        match self {
            Self::Completed | Self::MaxTurns | Self::NeedsHuman => true,
            Self::Other => false,
        }
    }
}

/// La corrida anterior del mismo issue, tal como quedó registrada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousRun {
    pub session: Option<String>,
    pub outcome: PreviousOutcome,
    pub profile: Option<String>,
    pub l0_hash: Option<String>,
    pub ended_at: DateTime<Utc>,
    /// Tokens de contexto del último turno del loop principal (entrada + cache leído y escrito +
    /// salida, que pasa a ser contexto del turno siguiente).
    pub context_tokens: Option<u64>,
    /// La sesión escribió cache con TTL de 1 h (si no, su cache vive 5 min).
    pub wrote_1h_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInputs<'a> {
    pub now: DateTime<Utc>,
    pub cause: WakeCause,
    /// Perfil y L0 de esta corrida.
    pub profile: &'a str,
    pub l0_hash: &'a str,
    /// TTL del cache del rol (`role_cache_ttl_secs`, ADR-0041).
    pub role_ttl: CacheTtl,
    /// Tope de contexto acumulado para reanudar; 0 apaga la reanudación.
    pub max_context_tokens: u64,
    /// El sandbox conserva la sesión de la CLI entre corridas (hoy solo en modo host).
    pub session_store: bool,
    /// El directorio de trabajo de la sesión sigue en el host.
    pub workspace_available: bool,
    pub previous: Option<PreviousRun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionDecision {
    Resume { session: String },
    Fresh,
}

impl SessionDecision {
    pub const fn mode(&self) -> &'static str {
        match self {
            Self::Resume { .. } => "resume",
            Self::Fresh => "fresh",
        }
    }
}

/// Motivo de la decisión. Lo guarda `runs.wake_reason` (CHECK con la misma lista).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionReason {
    /// Misma tarea, cache caliente, contexto acotado: se reanuda.
    WarmSameTask,
    Disabled,
    NoSessionStore,
    FirstRun,
    Reset,
    PreviousFailed,
    NoSession,
    ProfileChanged,
    L0Changed,
    WorkspaceMissing,
    CacheCold,
    ContextTooLarge,
}

impl SessionReason {
    pub const ALL: [Self; 12] = [
        Self::WarmSameTask,
        Self::Disabled,
        Self::NoSessionStore,
        Self::FirstRun,
        Self::Reset,
        Self::PreviousFailed,
        Self::NoSession,
        Self::ProfileChanged,
        Self::L0Changed,
        Self::WorkspaceMissing,
        Self::CacheCold,
        Self::ContextTooLarge,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarmSameTask => "warm_same_task",
            Self::Disabled => "disabled",
            Self::NoSessionStore => "no_session_store",
            Self::FirstRun => "first_run",
            Self::Reset => "reset",
            Self::PreviousFailed => "previous_failed",
            Self::NoSession => "no_session",
            Self::ProfileChanged => "profile_changed",
            Self::L0Changed => "l0_changed",
            Self::WorkspaceMissing => "workspace_missing",
            Self::CacheCold => "cache_cold",
            Self::ContextTooLarge => "context_too_large",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPlan {
    pub decision: SessionDecision,
    pub reason: SessionReason,
    /// TTL efectivo y segundos desde el último turno (si hubo corrida anterior).
    pub ttl_secs: u64,
    pub elapsed_secs: Option<u64>,
}

const fn ttl_secs(ttl: CacheTtl) -> u64 {
    match ttl {
        CacheTtl::FiveMinutes => 300,
        CacheTtl::OneHour => 3600,
        CacheTtl::None => 0,
    }
}

/// Id de sesión que se acepta para `--resume` (y para `runs.session_ref`): lo escribe el stream
/// de la CLI, que en modo host un proceso del agente podría forjar (L-174). Nunca empieza con
/// `-`, así no puede pasar por una opción.
pub fn valid_session_ref(session: &str) -> bool {
    let mut bytes = session.bytes();
    session.len() <= 128
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Decide resume o fresh. Resume solo si se cumple todo; si no, el primer motivo en el orden
/// de abajo.
pub fn decide(inputs: &SessionInputs<'_>) -> SessionPlan {
    let role_ttl = ttl_secs(inputs.role_ttl);
    let fresh = |reason, ttl_secs, elapsed_secs| SessionPlan {
        decision: SessionDecision::Fresh,
        reason,
        ttl_secs,
        elapsed_secs,
    };
    if inputs.max_context_tokens == 0 {
        return fresh(SessionReason::Disabled, role_ttl, None);
    }
    if !inputs.session_store {
        return fresh(SessionReason::NoSessionStore, role_ttl, None);
    }
    let Some(prev) = &inputs.previous else {
        return fresh(SessionReason::FirstRun, role_ttl, None);
    };
    // El cache de la conversación vive lo que se escribió: 5 min salvo que la sesión haya
    // escrito con 1 h; el del rol puede ser más corto.
    let session_ttl = if prev.wrote_1h_cache { 3600 } else { 300 };
    let ttl = role_ttl.min(session_ttl);
    let elapsed = u64::try_from((inputs.now - prev.ended_at).num_seconds()).unwrap_or(0);
    let fresh = |reason| fresh(reason, ttl, Some(elapsed));
    let reset = match inputs.cause {
        WakeCause::Reset => true,
        WakeCause::Event
        | WakeCause::ApprovalGranted
        | WakeCause::RecoverableFailure
        | WakeCause::Reopen
        | WakeCause::PlatformHalted => false,
    };
    if reset {
        return fresh(SessionReason::Reset);
    }
    if !prev.outcome.clean() {
        return fresh(SessionReason::PreviousFailed);
    }
    let Some(session) = prev.session.as_deref().filter(|s| valid_session_ref(s)) else {
        return fresh(SessionReason::NoSession);
    };
    if prev.profile.as_deref() != Some(inputs.profile) {
        return fresh(SessionReason::ProfileChanged);
    }
    if prev.l0_hash.as_deref() != Some(inputs.l0_hash) {
        return fresh(SessionReason::L0Changed);
    }
    if !inputs.workspace_available {
        return fresh(SessionReason::WorkspaceMissing);
    }
    if elapsed >= ttl {
        return fresh(SessionReason::CacheCold);
    }
    match prev.context_tokens {
        Some(tokens) if tokens <= inputs.max_context_tokens => SessionPlan {
            decision: SessionDecision::Resume {
                session: session.to_owned(),
            },
            reason: SessionReason::WarmSameTask,
            ttl_secs: ttl,
            elapsed_secs: Some(elapsed),
        },
        Some(_) | None => fresh(SessionReason::ContextTooLarge),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    fn t0() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).expect("fecha fija")
    }

    fn prev() -> PreviousRun {
        PreviousRun {
            session: Some("s-1".into()),
            outcome: PreviousOutcome::MaxTurns,
            profile: Some("p".into()),
            l0_hash: Some("h".into()),
            ended_at: t0(),
            context_tokens: Some(20_000),
            wrote_1h_cache: false,
        }
    }

    fn inputs(after: TimeDelta, previous: Option<PreviousRun>) -> SessionInputs<'static> {
        SessionInputs {
            now: t0() + after,
            cause: WakeCause::Event,
            profile: "p",
            l0_hash: "h",
            role_ttl: CacheTtl::FiveMinutes,
            max_context_tokens: 60_000,
            session_store: true,
            workspace_available: true,
            previous,
        }
    }

    fn reason(i: &SessionInputs<'_>) -> SessionReason {
        decide(i).reason
    }

    #[test]
    fn same_task_three_minutes_later_with_5m_ttl_resumes() {
        let plan = decide(&inputs(TimeDelta::minutes(3), Some(prev())));
        assert_eq!(
            plan.decision,
            SessionDecision::Resume {
                session: "s-1".into()
            }
        );
        assert_eq!(plan.reason, SessionReason::WarmSameTask);
        assert_eq!((plan.ttl_secs, plan.elapsed_secs), (300, Some(180)));
    }

    #[test]
    fn two_hours_later_is_fresh_even_with_1h_ttl() {
        let mut p = prev();
        p.wrote_1h_cache = true;
        let mut i = inputs(TimeDelta::hours(2), Some(p));
        i.role_ttl = CacheTtl::OneHour;
        let plan = decide(&i);
        assert_eq!(plan.decision, SessionDecision::Fresh);
        assert_eq!(plan.reason, SessionReason::CacheCold);
        assert_eq!(plan.ttl_secs, 3600);
    }

    #[test]
    fn the_ttl_is_the_shortest_of_role_and_session() {
        // Rol con 1 h pero la sesión escribió con 5 min: a los 10 minutos ya está fría.
        let mut i = inputs(TimeDelta::minutes(10), Some(prev()));
        i.role_ttl = CacheTtl::OneHour;
        assert_eq!(reason(&i), SessionReason::CacheCold);
        let mut p = prev();
        p.wrote_1h_cache = true;
        i.previous = Some(p);
        assert_eq!(reason(&i), SessionReason::WarmSameTask);
        // Exactamente en el TTL ya no es caliente.
        assert_eq!(
            reason(&inputs(TimeDelta::seconds(300), Some(prev()))),
            SessionReason::CacheCold
        );
    }

    #[test]
    fn every_fresh_reason_in_priority_order() {
        let warm = TimeDelta::minutes(1);
        let mut i = inputs(warm, Some(prev()));
        i.max_context_tokens = 0;
        assert_eq!(reason(&i), SessionReason::Disabled);

        let mut i = inputs(warm, Some(prev()));
        i.session_store = false;
        assert_eq!(reason(&i), SessionReason::NoSessionStore);

        assert_eq!(reason(&inputs(warm, None)), SessionReason::FirstRun);

        let mut i = inputs(warm, Some(prev()));
        i.cause = WakeCause::Reset;
        assert_eq!(reason(&i), SessionReason::Reset);

        let mut p = prev();
        p.outcome = PreviousOutcome::Other;
        assert_eq!(
            reason(&inputs(warm, Some(p))),
            SessionReason::PreviousFailed
        );

        let mut p = prev();
        p.session = None;
        assert_eq!(reason(&inputs(warm, Some(p))), SessionReason::NoSession);
        let mut p = prev();
        p.session = Some(String::new());
        assert_eq!(reason(&inputs(warm, Some(p))), SessionReason::NoSession);
        let mut p = prev();
        p.session = Some("--dangerously-skip-permissions".into());
        assert_eq!(reason(&inputs(warm, Some(p))), SessionReason::NoSession);

        let mut p = prev();
        p.profile = Some("otro".into());
        assert_eq!(
            reason(&inputs(warm, Some(p))),
            SessionReason::ProfileChanged
        );

        let mut p = prev();
        p.l0_hash = None;
        assert_eq!(reason(&inputs(warm, Some(p))), SessionReason::L0Changed);

        let mut i = inputs(warm, Some(prev()));
        i.workspace_available = false;
        assert_eq!(reason(&i), SessionReason::WorkspaceMissing);

        let mut p = prev();
        p.context_tokens = Some(60_001);
        assert_eq!(
            reason(&inputs(warm, Some(p))),
            SessionReason::ContextTooLarge
        );
        let mut p = prev();
        p.context_tokens = None;
        assert_eq!(
            reason(&inputs(warm, Some(p))),
            SessionReason::ContextTooLarge
        );
    }

    #[test]
    fn every_wake_cause_and_previous_outcome() {
        // Tabla escrita a mano: solo un reset o una corrida anterior sucia impiden reanudar.
        let table = [
            (WakeCause::Event, PreviousOutcome::Completed, true),
            (WakeCause::Event, PreviousOutcome::MaxTurns, true),
            (WakeCause::Event, PreviousOutcome::NeedsHuman, true),
            (WakeCause::Event, PreviousOutcome::Other, false),
            (WakeCause::ApprovalGranted, PreviousOutcome::Completed, true),
            (WakeCause::ApprovalGranted, PreviousOutcome::Other, false),
            (
                WakeCause::RecoverableFailure,
                PreviousOutcome::MaxTurns,
                true,
            ),
            (WakeCause::RecoverableFailure, PreviousOutcome::Other, false),
            (WakeCause::Reopen, PreviousOutcome::NeedsHuman, true),
            (WakeCause::Reopen, PreviousOutcome::Other, false),
            (WakeCause::PlatformHalted, PreviousOutcome::Completed, true),
            (WakeCause::PlatformHalted, PreviousOutcome::Other, false),
            (WakeCause::Reset, PreviousOutcome::Completed, false),
            (WakeCause::Reset, PreviousOutcome::NeedsHuman, false),
            (WakeCause::Reset, PreviousOutcome::Other, false),
        ];
        for (cause, outcome, resumes) in table {
            let mut p = prev();
            p.outcome = outcome;
            let mut i = inputs(TimeDelta::minutes(1), Some(p));
            i.cause = cause;
            let plan = decide(&i);
            assert_eq!(
                matches!(plan.decision, SessionDecision::Resume { .. }),
                resumes,
                "{cause:?} × {outcome:?}"
            );
        }
    }

    #[test]
    fn clock_skew_does_not_underflow() {
        let plan = decide(&inputs(TimeDelta::minutes(-5), Some(prev())));
        assert_eq!(plan.elapsed_secs, Some(0));
        assert_eq!(plan.reason, SessionReason::WarmSameTask);
    }

    #[test]
    fn session_ref_format() {
        assert!(valid_session_ref("3f2b6c1e-8a4d-4b7e-9c21-5d0e7a9f1b42"));
        assert!(valid_session_ref("s_1"));
        for bad in ["", "-x", "_x", "a b", "a/b", "a\nb", &"a".repeat(129)] {
            assert!(!valid_session_ref(bad), "{bad:?}");
        }
    }

    #[test]
    fn previous_outcome_parse() {
        assert_eq!(
            PreviousOutcome::parse(Some("completed")),
            PreviousOutcome::Completed
        );
        assert_eq!(
            PreviousOutcome::parse(Some("max_turns")),
            PreviousOutcome::MaxTurns
        );
        assert_eq!(
            PreviousOutcome::parse(Some("needs_human")),
            PreviousOutcome::NeedsHuman
        );
        assert_eq!(
            PreviousOutcome::parse(Some("timeout")),
            PreviousOutcome::Other
        );
        assert_eq!(
            PreviousOutcome::parse(Some("platform_halted")),
            PreviousOutcome::Other
        );
        assert_eq!(PreviousOutcome::parse(None), PreviousOutcome::Other);
    }

    #[test]
    fn platform_halted_carries_handoff_and_resumes_after_verifying_halt() {
        assert!(WakeCause::PlatformHalted.carries_handoff());
        // Tras una verificación cortada, la corrida terminó `completed` y el directorio sigue
        // intacto: en modo host el wake siguiente puede reanudar con `--resume`.
        let mut i = inputs(TimeDelta::minutes(1), Some(prev()));
        i.cause = WakeCause::PlatformHalted;
        let plan = decide(&i);
        assert_eq!(
            plan.decision,
            SessionDecision::Resume {
                session: "s-1".into(),
            }
        );
        assert_eq!(plan.reason, SessionReason::WarmSameTask);

        // Tras una corrida cortada en vivo (`driver_outcome = "platform_halted"`), siempre
        // arranca Fresh llevando el handoff en L2.
        let mut live_cut = prev();
        live_cut.outcome = PreviousOutcome::parse(Some("platform_halted"));
        let mut i2 = inputs(TimeDelta::minutes(1), Some(live_cut));
        i2.cause = WakeCause::PlatformHalted;
        let plan2 = decide(&i2);
        assert_eq!(plan2.decision, SessionDecision::Fresh);
        assert_eq!(plan2.reason, SessionReason::PreviousFailed);
    }

    #[test]
    fn reason_strings_are_unique_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for r in SessionReason::ALL {
            let s = r.as_str();
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
            );
            assert!(seen.insert(s), "{s} repetido");
        }
    }
}
