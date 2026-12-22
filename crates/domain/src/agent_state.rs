//! Estado visible del agente (E7-S5, ADR-0033 §2). Se deriva de las máquinas de issue, job y
//! run: los hooks de la CLI son señal de vida, nunca autoridad. La función SQL
//! `agent_visible_state` es su espejo para el trigger que emite `agent.state_changed`; un test
//! de `ak-store` compara las dos en todas las combinaciones.

use serde::{Deserialize, Serialize};

use crate::issue::IssueState;

/// Por qué espera un agente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    Approval,
    Quota,
    Budget,
    Breaker,
    Human,
    NoWorker,
    /// Verificado; espera el merge en la forja (revisión humana de rutas marcadas o la
    /// confirmación del merge, E8-S5).
    Merge,
    /// Verificado con PR abierto en un rol sin `[merge]`; espera revisión o cierre del PR
    /// (T-18c, ADR-0077).
    Review,
}

impl WaitReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Quota => "quota",
            Self::Budget => "budget",
            Self::Breaker => "breaker",
            Self::Human => "human",
            Self::NoWorker => "no_worker",
            Self::Merge => "merge",
            Self::Review => "review",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "reason")]
pub enum AgentState {
    Queued,
    Working,
    Waiting(WaitReason),
    Done,
    Failed,
}

/// Motivo de la pausa de un issue `paused`, reducido a lo que se muestra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PauseCause {
    Budget,
    Breaker,
    /// Pausa manual de un humano (E7-S4): espera a que la reanude un humano.
    Manual,
}

/// Pausa vigente del rol entero (ADR-0022, cuota de ADR-0033).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoleHold {
    Quota,
    Breaker,
    /// Pausa manual del rol (E7-S4).
    Manual,
}

impl AgentState {
    /// Estado visible de un issue. `None` para `open`: todavía no hay trabajo para un agente.
    /// Un `paused` sin motivo (no debería existir: CHECK) se muestra como breaker.
    pub const fn derive(issue: IssueState, pause: Option<PauseCause>) -> Option<Self> {
        Some(match issue {
            IssueState::Open => return None,
            IssueState::Queued => Self::Queued,
            // Herramienta larga en curso (E3-S4): trabaja el sandbox, no el modelo (ADR-0033).
            IssueState::Leased | IssueState::Verifying | IssueState::AwaitingTool => Self::Working,
            IssueState::WaitingApproval => Self::Waiting(WaitReason::Approval),
            IssueState::Blocked => Self::Waiting(WaitReason::Human),
            IssueState::Merging => Self::Waiting(WaitReason::Merge),
            IssueState::AwaitingPr => Self::Waiting(WaitReason::Review),
            IssueState::Paused => match pause {
                Some(PauseCause::Budget) => Self::Waiting(WaitReason::Budget),
                Some(PauseCause::Manual) => Self::Waiting(WaitReason::Human),
                Some(PauseCause::Breaker) | None => Self::Waiting(WaitReason::Breaker),
            },
            IssueState::Done => Self::Done,
            IssueState::Failed => Self::Failed,
        })
    }

    /// Lo encolado se ve en espera si su rol está en pausa o si no hay ningún worker vivo
    /// (ADR-0034 §2). La pausa del rol manda: explica por qué no corre aunque vuelva un worker.
    pub const fn with_environment(self, hold: Option<RoleHold>, worker_missing: bool) -> Self {
        match (self, hold, worker_missing) {
            (Self::Queued, Some(RoleHold::Quota), _) => Self::Waiting(WaitReason::Quota),
            (Self::Queued, Some(RoleHold::Breaker), _) => Self::Waiting(WaitReason::Breaker),
            (Self::Queued, Some(RoleHold::Manual), _) => Self::Waiting(WaitReason::Human),
            (Self::Queued, None, true) => Self::Waiting(WaitReason::NoWorker),
            (state, _, _) => state,
        }
    }

    pub const fn state_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Working => "working",
            Self::Waiting(_) => "waiting",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }

    pub const fn reason(self) -> Option<WaitReason> {
        match self {
            Self::Waiting(reason) => Some(reason),
            Self::Queued | Self::Working | Self::Done | Self::Failed => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_states_map_to_the_visible_states_of_adr_0033() {
        use IssueState::*;
        let table = [
            (Open, None, None),
            (Queued, None, Some(AgentState::Queued)),
            (Leased, None, Some(AgentState::Working)),
            (Verifying, None, Some(AgentState::Working)),
            (
                WaitingApproval,
                None,
                Some(AgentState::Waiting(WaitReason::Approval)),
            ),
            (Blocked, None, Some(AgentState::Waiting(WaitReason::Human))),
            (Merging, None, Some(AgentState::Waiting(WaitReason::Merge))),
            (
                AwaitingPr,
                None,
                Some(AgentState::Waiting(WaitReason::Review)),
            ),
            (AwaitingTool, None, Some(AgentState::Working)),
            (
                Paused,
                Some(PauseCause::Budget),
                Some(AgentState::Waiting(WaitReason::Budget)),
            ),
            (
                Paused,
                Some(PauseCause::Breaker),
                Some(AgentState::Waiting(WaitReason::Breaker)),
            ),
            (
                Paused,
                Some(PauseCause::Manual),
                Some(AgentState::Waiting(WaitReason::Human)),
            ),
            (Done, None, Some(AgentState::Done)),
            (Failed, None, Some(AgentState::Failed)),
        ];
        for (issue, pause, expected) in table {
            assert_eq!(AgentState::derive(issue, pause), expected, "{issue:?}");
        }
    }

    #[test]
    fn only_queued_work_is_overlaid_by_holds_and_missing_workers() {
        let queued = AgentState::Queued;
        assert_eq!(
            queued.with_environment(None, true),
            AgentState::Waiting(WaitReason::NoWorker)
        );
        assert_eq!(
            queued.with_environment(Some(RoleHold::Quota), true),
            AgentState::Waiting(WaitReason::Quota)
        );
        assert_eq!(
            queued.with_environment(Some(RoleHold::Breaker), false),
            AgentState::Waiting(WaitReason::Breaker)
        );
        assert_eq!(
            queued.with_environment(Some(RoleHold::Manual), true),
            AgentState::Waiting(WaitReason::Human)
        );
        assert_eq!(queued.with_environment(None, false), queued);
        assert_eq!(
            AgentState::Working.with_environment(Some(RoleHold::Quota), true),
            AgentState::Working
        );
    }

    #[test]
    fn serializes_as_state_and_reason() {
        let json = serde_json::to_value(AgentState::Waiting(WaitReason::NoWorker)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"state": "waiting", "reason": "no_worker"})
        );
        assert_eq!(
            serde_json::to_value(AgentState::Done).unwrap(),
            serde_json::json!({"state": "done"})
        );
    }
}
