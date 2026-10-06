use serde::{Deserialize, Serialize};

use crate::ids::{IssueId, JobId, RunId};
use crate::machine::{InvalidTransition, StateMachine, step};

/// Estado de una corrida (`docs/ARCHITECTURE.md §6`).
/// Terminales: `finished`, `failed`, `aborted_budget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Starting,
    Running,
    AwaitingTool,
    Finished,
    Failed,
    AbortedBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunEvent {
    /// starting → running.
    Start,
    /// running → awaiting_tool: herramienta larga en background.
    AwaitTool,
    /// awaiting_tool → running.
    ToolReturned,
    /// running → finished. Desde `awaiting_tool` hay que volver antes a `running`.
    Finish,
    /// starting | running | awaiting_tool → failed.
    Fail,
    /// starting | running | awaiting_tool → aborted_budget. Desde `starting` cubre el chequeo
    /// de presupuesto previo al arranque.
    AbortBudget,
}

impl StateMachine for RunState {
    type Event = RunEvent;

    const INITIAL: Self = Self::Starting;

    fn apply(self, event: RunEvent) -> Result<Self, InvalidTransition<Self, RunEvent>> {
        use RunState::{AbortedBudget, AwaitingTool, Failed, Finished, Running, Starting};
        let next = match event {
            RunEvent::Start => match self {
                Starting => Some(Running),
                Running | AwaitingTool | Finished | Failed | AbortedBudget => None,
            },
            RunEvent::AwaitTool => match self {
                Running => Some(AwaitingTool),
                Starting | AwaitingTool | Finished | Failed | AbortedBudget => None,
            },
            RunEvent::ToolReturned => match self {
                AwaitingTool => Some(Running),
                Starting | Running | Finished | Failed | AbortedBudget => None,
            },
            RunEvent::Finish => match self {
                Running => Some(Finished),
                Starting | AwaitingTool | Finished | Failed | AbortedBudget => None,
            },
            RunEvent::Fail => match self {
                Starting | Running | AwaitingTool => Some(Failed),
                Finished | Failed | AbortedBudget => None,
            },
            RunEvent::AbortBudget => match self {
                Starting | Running | AwaitingTool => Some(AbortedBudget),
                Finished | Failed | AbortedBudget => None,
            },
        };
        step(self, event, next)
    }

    fn is_terminal(self) -> bool {
        match self {
            Self::Finished | Self::Failed | Self::AbortedBudget => true,
            Self::Starting | Self::Running | Self::AwaitingTool => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    id: RunId,
    job_id: JobId,
    issue_id: IssueId,
    state: RunState,
}

impl Run {
    pub const fn new(id: RunId, job_id: JobId, issue_id: IssueId) -> Self {
        Self {
            id,
            job_id,
            issue_id,
            state: RunState::INITIAL,
        }
    }

    pub const fn id(&self) -> RunId {
        self.id
    }

    pub const fn job_id(&self) -> JobId {
        self.job_id
    }

    pub const fn issue_id(&self) -> IssueId {
        self.issue_id
    }

    pub const fn state(&self) -> RunState {
        self.state
    }

    pub fn apply(
        &mut self,
        event: RunEvent,
    ) -> Result<RunState, InvalidTransition<RunState, RunEvent>> {
        self.state = self.state.apply(event)?;
        Ok(self.state)
    }
}
