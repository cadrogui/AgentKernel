//! Traducción entre los enums del dominio y los enums de Postgres. Exhaustiva en ambos
//! sentidos: un valor desconocido en la base es `StoreError::Corrupt`, nunca un default.

use ak_domain::{EventSource, IssueState, JobState, PrWatchState, RiskClass, RunState};

use crate::StoreError;

fn corrupt(column: &'static str, value: &str) -> StoreError {
    StoreError::Corrupt {
        column,
        value: value.to_string(),
    }
}

pub(crate) const fn issue_state(state: IssueState) -> &'static str {
    match state {
        IssueState::Open => "open",
        IssueState::Queued => "queued",
        IssueState::Leased => "leased",
        IssueState::Verifying => "verifying",
        IssueState::WaitingApproval => "waiting_approval",
        IssueState::Blocked => "blocked",
        IssueState::Paused => "paused",
        IssueState::Merging => "merging",
        IssueState::AwaitingTool => "awaiting_tool",
        IssueState::AwaitingPr => "awaiting_pr",
        IssueState::Done => "done",
        IssueState::Failed => "failed",
    }
}

pub(crate) fn parse_issue_state(value: &str) -> Result<IssueState, StoreError> {
    Ok(match value {
        "open" => IssueState::Open,
        "queued" => IssueState::Queued,
        "leased" => IssueState::Leased,
        "verifying" => IssueState::Verifying,
        "waiting_approval" => IssueState::WaitingApproval,
        "blocked" => IssueState::Blocked,
        "paused" => IssueState::Paused,
        "merging" => IssueState::Merging,
        "awaiting_tool" => IssueState::AwaitingTool,
        "awaiting_pr" => IssueState::AwaitingPr,
        "done" => IssueState::Done,
        "failed" => IssueState::Failed,
        _ => return Err(corrupt("issue_state", value)),
    })
}

pub(crate) const fn job_state(state: JobState) -> &'static str {
    match state {
        JobState::Queued => "queued",
        JobState::Leased => "leased",
        JobState::Completed => "completed",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
    }
}

pub(crate) fn parse_job_state(value: &str) -> Result<JobState, StoreError> {
    Ok(match value {
        "queued" => JobState::Queued,
        "leased" => JobState::Leased,
        "completed" => JobState::Completed,
        "failed" => JobState::Failed,
        "cancelled" => JobState::Cancelled,
        _ => return Err(corrupt("job_state", value)),
    })
}

pub(crate) const fn run_state(state: RunState) -> &'static str {
    match state {
        RunState::Starting => "starting",
        RunState::Running => "running",
        RunState::AwaitingTool => "awaiting_tool",
        RunState::Finished => "finished",
        RunState::Failed => "failed",
        RunState::AbortedBudget => "aborted_budget",
    }
}

pub(crate) fn parse_run_state(value: &str) -> Result<RunState, StoreError> {
    Ok(match value {
        "starting" => RunState::Starting,
        "running" => RunState::Running,
        "awaiting_tool" => RunState::AwaitingTool,
        "finished" => RunState::Finished,
        "failed" => RunState::Failed,
        "aborted_budget" => RunState::AbortedBudget,
        _ => return Err(corrupt("run_state", value)),
    })
}

pub(crate) const fn risk_class(class: RiskClass) -> &'static str {
    match class {
        RiskClass::R0 => "R0",
        RiskClass::R1 => "R1",
        RiskClass::R2 => "R2",
        RiskClass::R3 => "R3",
    }
}

pub(crate) fn parse_risk_class(value: &str) -> Result<RiskClass, StoreError> {
    Ok(match value {
        "R0" => RiskClass::R0,
        "R1" => RiskClass::R1,
        "R2" => RiskClass::R2,
        "R3" => RiskClass::R3,
        _ => return Err(corrupt("risk_class", value)),
    })
}

pub(crate) const fn event_source(source: EventSource) -> &'static str {
    match source {
        EventSource::Github => "github",
        EventSource::Gitlab => "gitlab",
        EventSource::Alertmanager => "alertmanager",
        EventSource::Grafana => "grafana",
        EventSource::Hook => "hook",
        EventSource::Slack => "slack",
        EventSource::Teams => "teams",
        EventSource::Internal => "internal",
    }
}

pub(crate) fn parse_event_source(value: &str) -> Result<EventSource, StoreError> {
    Ok(match value {
        "github" => EventSource::Github,
        "gitlab" => EventSource::Gitlab,
        "alertmanager" => EventSource::Alertmanager,
        "grafana" => EventSource::Grafana,
        "hook" => EventSource::Hook,
        "slack" => EventSource::Slack,
        "teams" => EventSource::Teams,
        "internal" => EventSource::Internal,
        _ => return Err(corrupt("event_source", value)),
    })
}

#[allow(dead_code)]
pub(crate) const fn pr_watch_state(state: PrWatchState) -> &'static str {
    match state {
        PrWatchState::Waiting => "waiting",
        PrWatchState::Merged => "merged",
        PrWatchState::Closed => "closed",
        PrWatchState::Superseded => "superseded",
        PrWatchState::Blocked => "blocked",
    }
}

pub(crate) fn parse_pr_watch_state(value: &str) -> Result<PrWatchState, StoreError> {
    Ok(match value {
        "waiting" => PrWatchState::Waiting,
        "merged" => PrWatchState::Merged,
        "closed" => PrWatchState::Closed,
        "superseded" => PrWatchState::Superseded,
        "blocked" => PrWatchState::Blocked,
        _ => return Err(corrupt("pr_watches.state", value)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_states_roundtrip() {
        for state in [
            IssueState::Open,
            IssueState::Queued,
            IssueState::Leased,
            IssueState::Verifying,
            IssueState::WaitingApproval,
            IssueState::Blocked,
            IssueState::Paused,
            IssueState::Merging,
            IssueState::AwaitingTool,
            IssueState::AwaitingPr,
            IssueState::Done,
            IssueState::Failed,
        ] {
            assert_eq!(parse_issue_state(issue_state(state)).unwrap(), state);
        }
        assert!(parse_issue_state("closed").is_err());
    }

    #[test]
    fn job_and_run_states_roundtrip() {
        for state in [
            JobState::Queued,
            JobState::Leased,
            JobState::Completed,
            JobState::Failed,
            JobState::Cancelled,
        ] {
            assert_eq!(parse_job_state(job_state(state)).unwrap(), state);
        }
        for state in [
            RunState::Starting,
            RunState::Running,
            RunState::AwaitingTool,
            RunState::Finished,
            RunState::Failed,
            RunState::AbortedBudget,
        ] {
            assert_eq!(parse_run_state(run_state(state)).unwrap(), state);
        }
    }

    #[test]
    fn sources_and_risk_roundtrip() {
        for source in [
            EventSource::Github,
            EventSource::Gitlab,
            EventSource::Alertmanager,
            EventSource::Grafana,
            EventSource::Hook,
            EventSource::Slack,
            EventSource::Teams,
            EventSource::Internal,
        ] {
            assert_eq!(parse_event_source(event_source(source)).unwrap(), source);
        }
        for class in [RiskClass::R0, RiskClass::R1, RiskClass::R2, RiskClass::R3] {
            assert_eq!(parse_risk_class(risk_class(class)).unwrap(), class);
        }
        for state in [
            PrWatchState::Waiting,
            PrWatchState::Merged,
            PrWatchState::Closed,
            PrWatchState::Superseded,
            PrWatchState::Blocked,
        ] {
            assert_eq!(parse_pr_watch_state(pr_watch_state(state)).unwrap(), state);
        }
        assert!(parse_pr_watch_state("pending").is_err());
    }
}
