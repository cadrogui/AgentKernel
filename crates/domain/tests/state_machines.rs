//! Transiciones válidas e inválidas de todas las máquinas de estado, contra tablas transcritas
//! a mano de `docs/ARCHITECTURE.md §6` y ADR-0014 (no derivadas de `apply`).

use std::collections::VecDeque;
use std::fmt::Debug;

use ak_domain::{
    ApprovalEvent as AE, ApprovalState as A, InvalidTransition, IssueEvent as IE, IssueState as I,
    JobEvent as JE, JobState as J, ObjectiveEvent as OE, ObjectiveStatus as O,
    ProcedureEvent as PE, ProcedureState as P, RunEvent as RE, RunState as R, StateMachine,
};
use proptest::prelude::*;
use proptest::sample::select;

const ISSUE_STATES: [I; 12] = [
    I::Open,
    I::Queued,
    I::Leased,
    I::Verifying,
    I::WaitingApproval,
    I::Blocked,
    I::Paused,
    I::Merging,
    I::AwaitingTool,
    I::AwaitingPr,
    I::Done,
    I::Failed,
];
const ISSUE_EVENTS: [IE; 26] = [
    IE::MarkActionable,
    IE::Lease,
    IE::RunFinished,
    IE::ReleaseLease,
    IE::RequestApproval,
    IE::ApprovalGranted,
    IE::ApprovalDenied,
    IE::VerificationPassed,
    IE::RecoverableFailure,
    IE::AttemptsExhausted,
    IE::PendingEvents,
    IE::PendingEventsExhausted,
    IE::Pause,
    IE::Reset,
    IE::Reopen,
    IE::Block,
    IE::MergeRequested,
    IE::MergeConfirmed,
    IE::MergeBlocked,
    IE::RequestTool,
    IE::ToolReturned,
    IE::PrPublished,
    IE::PrMerged,
    IE::PrClosed,
    IE::PrReviewRequested,
    IE::PrReviewLimitExhausted,
];
const ISSUE_EDGES: &[(I, IE, I)] = &[
    (I::Open, IE::MarkActionable, I::Queued),
    (I::Queued, IE::Lease, I::Leased),
    (I::Leased, IE::RunFinished, I::Verifying),
    (I::Leased, IE::ReleaseLease, I::Queued),
    (I::Verifying, IE::ReleaseLease, I::Queued),
    (I::Leased, IE::RequestApproval, I::WaitingApproval),
    (I::WaitingApproval, IE::ApprovalGranted, I::Queued),
    (I::WaitingApproval, IE::ApprovalDenied, I::Blocked),
    (I::Verifying, IE::VerificationPassed, I::Done),
    (I::Verifying, IE::RecoverableFailure, I::Queued),
    (I::Verifying, IE::AttemptsExhausted, I::Failed),
    (I::Verifying, IE::PendingEvents, I::Queued),
    (I::Verifying, IE::PendingEventsExhausted, I::Blocked),
    (I::Verifying, IE::Block, I::Blocked),
    (I::Queued, IE::Pause, I::Paused),
    (I::Leased, IE::Pause, I::Paused),
    (I::AwaitingTool, IE::Pause, I::Paused),
    (I::Leased, IE::Block, I::Blocked),
    (I::Paused, IE::Reset, I::Queued),
    (I::Blocked, IE::Reopen, I::Queued),
    (I::Verifying, IE::MergeRequested, I::Merging),
    (I::Merging, IE::MergeConfirmed, I::Done),
    (I::Merging, IE::MergeBlocked, I::Blocked),
    (I::Merging, IE::PendingEvents, I::Queued),
    (I::Merging, IE::PendingEventsExhausted, I::Blocked),
    (I::Leased, IE::RequestTool, I::AwaitingTool),
    (I::AwaitingTool, IE::ToolReturned, I::Queued),
    (I::AwaitingTool, IE::Block, I::Blocked),
    (I::Verifying, IE::PrPublished, I::AwaitingPr),
    (I::AwaitingPr, IE::PrMerged, I::Done),
    (I::Leased, IE::PrMerged, I::Done),
    (I::Verifying, IE::PrMerged, I::Done),
    (I::Blocked, IE::PrMerged, I::Done),
    (I::AwaitingPr, IE::PrClosed, I::Blocked),
    (I::Leased, IE::PrClosed, I::Blocked),
    (I::Verifying, IE::PrClosed, I::Blocked),
    (I::AwaitingPr, IE::PrReviewRequested, I::Queued),
    (I::AwaitingPr, IE::PrReviewLimitExhausted, I::Blocked),
];
const ISSUE_TERMINALS: &[I] = &[I::Done, I::Failed];

const JOB_STATES: [J; 5] = [J::Queued, J::Leased, J::Completed, J::Failed, J::Cancelled];
const JOB_EVENTS: [JE; 11] = [
    JE::Lease,
    JE::Complete,
    JE::CompleteAwaitingApproval,
    JE::CompleteAwaitingTool,
    JE::Fail,
    JE::Cancel,
    JE::ExpireLease,
    JE::Defer,
    JE::ExhaustLease,
    JE::AbortBudget,
    JE::Supersede,
];
const JOB_EDGES: &[(J, JE, J)] = &[
    (J::Queued, JE::Lease, J::Leased),
    (J::Leased, JE::Complete, J::Completed),
    (J::Leased, JE::CompleteAwaitingApproval, J::Completed),
    (J::Leased, JE::CompleteAwaitingTool, J::Completed),
    (J::Leased, JE::Fail, J::Failed),
    (J::Leased, JE::Cancel, J::Cancelled),
    (J::Leased, JE::ExpireLease, J::Queued),
    (J::Leased, JE::Defer, J::Queued),
    (J::Leased, JE::ExhaustLease, J::Failed),
    (J::Leased, JE::AbortBudget, J::Cancelled),
    (J::Queued, JE::Supersede, J::Cancelled),
];
const JOB_TERMINALS: &[J] = &[J::Completed, J::Failed, J::Cancelled];

const RUN_STATES: [R; 6] = [
    R::Starting,
    R::Running,
    R::AwaitingTool,
    R::Finished,
    R::Failed,
    R::AbortedBudget,
];
const RUN_EVENTS: [RE; 6] = [
    RE::Start,
    RE::AwaitTool,
    RE::ToolReturned,
    RE::Finish,
    RE::Fail,
    RE::AbortBudget,
];
const RUN_EDGES: &[(R, RE, R)] = &[
    (R::Starting, RE::Start, R::Running),
    (R::Running, RE::AwaitTool, R::AwaitingTool),
    (R::AwaitingTool, RE::ToolReturned, R::Running),
    (R::Running, RE::Finish, R::Finished),
    (R::Starting, RE::Fail, R::Failed),
    (R::Running, RE::Fail, R::Failed),
    (R::AwaitingTool, RE::Fail, R::Failed),
    (R::Starting, RE::AbortBudget, R::AbortedBudget),
    (R::Running, RE::AbortBudget, R::AbortedBudget),
    (R::AwaitingTool, RE::AbortBudget, R::AbortedBudget),
];
const RUN_TERMINALS: &[R] = &[R::Finished, R::Failed, R::AbortedBudget];

const APPROVAL_STATES: [A; 6] = [
    A::Requested,
    A::Approved,
    A::Rejected,
    A::Expired,
    A::Superseded,
    A::Consumed,
];
const APPROVAL_EVENTS: [AE; 5] = [
    AE::Approve,
    AE::Reject,
    AE::Expire,
    AE::Supersede,
    AE::Consume,
];
const APPROVAL_EDGES: &[(A, AE, A)] = &[
    (A::Requested, AE::Approve, A::Approved),
    (A::Requested, AE::Reject, A::Rejected),
    (A::Requested, AE::Expire, A::Expired),
    (A::Requested, AE::Supersede, A::Superseded),
    (A::Approved, AE::Supersede, A::Superseded),
    (A::Approved, AE::Consume, A::Consumed),
];
const APPROVAL_TERMINALS: &[A] = &[A::Rejected, A::Expired, A::Superseded, A::Consumed];

const PROCEDURE_STATES: [P; 5] = [P::Candidate, P::Shadow, P::Canary, P::Promoted, P::Retired];
const PROCEDURE_EVENTS: [PE; 6] = [
    PE::AuditPassed,
    PE::ParityReached,
    PE::ParityInsufficient,
    PE::VerifiersPassed,
    PE::Deopt,
    PE::Replaced,
];
const PROCEDURE_EDGES: &[(P, PE, P)] = &[
    (P::Candidate, PE::AuditPassed, P::Shadow),
    (P::Shadow, PE::ParityReached, P::Canary),
    (P::Canary, PE::VerifiersPassed, P::Promoted),
    (P::Shadow, PE::ParityInsufficient, P::Retired),
    (P::Canary, PE::Deopt, P::Candidate),
    (P::Promoted, PE::Deopt, P::Candidate),
    (P::Promoted, PE::Replaced, P::Retired),
];
const PROCEDURE_TERMINALS: &[P] = &[P::Retired];

const OBJECTIVE_STATES: [O; 3] = [O::Active, O::Done, O::Closed];
const OBJECTIVE_EVENTS: [OE; 2] = [OE::AllKeyResultsMet, OE::Close];
const OBJECTIVE_EDGES: &[(O, OE, O)] = &[
    (O::Active, OE::AllKeyResultsMet, O::Done),
    (O::Active, OE::Close, O::Closed),
];
const OBJECTIVE_TERMINALS: &[O] = &[O::Done, O::Closed];

fn expected<S: StateMachine>(edges: &[(S, S::Event, S)], from: S, event: S::Event) -> Option<S>
where
    S::Event: PartialEq,
{
    edges
        .iter()
        .find(|(f, e, _)| *f == from && *e == event)
        .map(|(_, _, to)| *to)
}

fn reachable<S: StateMachine>(edges: &[(S, S::Event, S)]) -> Vec<S> {
    let mut seen = vec![S::INITIAL];
    let mut queue = VecDeque::from([S::INITIAL]);
    while let Some(state) = queue.pop_front() {
        for (from, _, to) in edges {
            if *from == state && !seen.contains(to) {
                seen.push(*to);
                queue.push_back(*to);
            }
        }
    }
    seen
}

/// Recorre estado × evento completo: cada transición coincide con la tabla, toda transición
/// inválida devuelve `InvalidTransition` con el estado de origen, y los terminales declarados
/// son exactamente los estados sin aristas salientes (R8).
fn check_exhaustive<S: StateMachine>(
    states: &[S],
    events: &[S::Event],
    edges: &[(S, S::Event, S)],
    terminals: &[S],
) where
    S::Event: PartialEq,
    InvalidTransition<S, S::Event>: PartialEq + Debug,
{
    for &state in states {
        for &event in events {
            let got = state.apply(event);
            match expected(edges, state, event) {
                Some(to) => assert_eq!(got, Ok(to), "{state:?} --{event:?}-->"),
                None => assert_eq!(
                    got,
                    Err(InvalidTransition { from: state, event }),
                    "{state:?} --{event:?}--> debería ser inválida"
                ),
            }
        }
        let has_outgoing = edges.iter().any(|(from, _, _)| *from == state);
        assert_eq!(state.is_terminal(), terminals.contains(&state), "{state:?}");
        assert_eq!(state.is_terminal(), !has_outgoing, "{state:?}");
    }
    for &state in states {
        assert!(
            reachable(edges).contains(&state),
            "{state:?} no es alcanzable desde {:?}",
            S::INITIAL
        );
    }
}

/// Propiedad de E0-S3 reescrita según R8: sobre una secuencia aleatoria de eventos (válidos o no),
/// cada paso aceptado es una arista del diagrama, cada paso rechazado deja el estado igual, el
/// estado final es alcanzable y, una vez en un terminal, ninguna transición sale de él.
fn check_sequence<S: StateMachine>(edges: &[(S, S::Event, S)], events: &[S::Event])
where
    S::Event: PartialEq,
{
    let reachable = reachable(edges);
    let mut state = S::INITIAL;
    for &event in events {
        let before = state;
        match state.apply(event) {
            Ok(next) => {
                assert!(
                    !before.is_terminal(),
                    "salió del terminal {before:?} con {event:?}"
                );
                assert_eq!(expected(edges, before, event), Some(next));
                state = next;
            }
            Err(err) => {
                assert_eq!(expected(edges, before, event), None);
                assert_eq!(err.from, before);
            }
        }
        assert!(reachable.contains(&state));
    }
}

#[test]
fn issue_transitions_match_diagram() {
    check_exhaustive(&ISSUE_STATES, &ISSUE_EVENTS, ISSUE_EDGES, ISSUE_TERMINALS);
}

#[test]
fn job_transitions_match_adr_0014() {
    check_exhaustive(&JOB_STATES, &JOB_EVENTS, JOB_EDGES, JOB_TERMINALS);
}

#[test]
fn run_transitions_match_contract() {
    check_exhaustive(&RUN_STATES, &RUN_EVENTS, RUN_EDGES, RUN_TERMINALS);
}

#[test]
fn approval_transitions_match_contract() {
    check_exhaustive(
        &APPROVAL_STATES,
        &APPROVAL_EVENTS,
        APPROVAL_EDGES,
        APPROVAL_TERMINALS,
    );
}

#[test]
fn procedure_transitions_match_diagram() {
    check_exhaustive(
        &PROCEDURE_STATES,
        &PROCEDURE_EVENTS,
        PROCEDURE_EDGES,
        PROCEDURE_TERMINALS,
    );
}

#[test]
fn objective_transitions_match_contract() {
    check_exhaustive(
        &OBJECTIVE_STATES,
        &OBJECTIVE_EVENTS,
        OBJECTIVE_EDGES,
        OBJECTIVE_TERMINALS,
    );
}

proptest! {
    #[test]
    fn issue_random_sequences(events in prop::collection::vec(select(ISSUE_EVENTS.to_vec()), 0..64)) {
        check_sequence(ISSUE_EDGES, &events);
    }

    #[test]
    fn job_random_sequences(events in prop::collection::vec(select(JOB_EVENTS.to_vec()), 0..64)) {
        check_sequence(JOB_EDGES, &events);
    }

    #[test]
    fn run_random_sequences(events in prop::collection::vec(select(RUN_EVENTS.to_vec()), 0..64)) {
        check_sequence(RUN_EDGES, &events);
    }

    #[test]
    fn approval_random_sequences(events in prop::collection::vec(select(APPROVAL_EVENTS.to_vec()), 0..64)) {
        check_sequence(APPROVAL_EDGES, &events);
    }

    #[test]
    fn procedure_random_sequences(events in prop::collection::vec(select(PROCEDURE_EVENTS.to_vec()), 0..64)) {
        check_sequence(PROCEDURE_EDGES, &events);
    }

    /// ADR-0014: todo evento aceptado por el job produce una transición válida del issue
    /// que lo contiene, sin estado compartido entre ambos.
    #[test]
    fn job_events_drive_issue_consistently(events in prop::collection::vec(select(JOB_EVENTS.to_vec()), 0..64)) {
        let mut job = J::INITIAL;
        let mut last = None;
        let mut issue = I::INITIAL.apply(IE::MarkActionable).unwrap();
        for event in events {
            if let Ok(next_job) = job.apply(event) {
                job = next_job;
                last = Some(event);
                if let Some(issue_event) = event.issue_event() {
                    let next_issue = issue.apply(issue_event);
                    prop_assert!(next_issue.is_ok(), "{issue:?} rechazó {event:?}");
                    issue = next_issue.unwrap();
                }
            }
        }
        let expected_issue = match job {
            J::Queued => I::Queued,
            J::Leased => I::Leased,
            J::Completed => issue_after_completed_job(issue),
            J::Failed => match last {
                Some(JE::ExhaustLease) => I::Blocked,
                _ => I::Verifying,
            },
            J::Cancelled => match last {
                Some(JE::AbortBudget) => I::Paused,
                Some(JE::Supersede) => I::Queued,
                _ => I::Blocked,
            },
        };
        prop_assert_eq!(issue, expected_issue);
    }
}

fn issue_after_completed_job(issue: I) -> I {
    match issue {
        I::Verifying | I::WaitingApproval | I::AwaitingTool => issue,
        I::Open
        | I::Queued
        | I::Leased
        | I::Blocked
        | I::Paused
        | I::Merging
        | I::AwaitingPr
        | I::Done
        | I::Failed => {
            panic!("job completado con issue en {issue:?}")
        }
    }
}
