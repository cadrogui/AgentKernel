//! Decoradores del puerto de ejecución (E4-S3, ADR-0030), con el `claude` FALSO. Ningún test
//! llama a un modelo.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{
    BudgetGate, BudgetScope, Capabilities, ExecutionPort, ExecutionStack, FailureKind, Handoff,
    LedgerSink, LedgerStatus, RunOutcome, RunRequest, RunResult, RunUsage, StackDeps, Unlimited,
};
use ak_ledger::{EntryDraft, PriceTable, PriceVersion};
use common::{SECRET, dev_profile, fixtures, internal_tenant, scenario};

/// Sumidero en memoria: guarda lo que recibió.
#[derive(Default)]
struct MemorySink(Mutex<Vec<(RunId, Vec<EntryDraft>)>>);

impl LedgerSink for MemorySink {
    fn record(&self, run_id: RunId, drafts: &[EntryDraft]) -> LedgerStatus {
        self.0.lock().unwrap().push((run_id, drafts.to_vec()));
        LedgerStatus::Recorded {
            entries: drafts.len(),
        }
    }
}

/// Presupuesto duro fijo con un consumo previo (lo que E5-S2 calcula desde `budgets`).
struct FixedBudget {
    limit: u64,
    used: u64,
}

impl BudgetGate for FixedBudget {
    fn remaining(&self, _: &BudgetScope) -> Option<u64> {
        Some(self.limit.saturating_sub(self.used))
    }
}

fn prices() -> Arc<PriceTable> {
    let src = std::fs::read_to_string(fixtures().join("prices.toml")).unwrap();
    Arc::new(PriceTable::parse(&src, PriceVersion::new("fixture-sha").unwrap()).unwrap())
}

fn deps(sink: &Arc<MemorySink>, budget: Arc<dyn BudgetGate>) -> StackDeps {
    StackDeps {
        ledger: Arc::clone(sink) as Arc<dyn LedgerSink>,
        budget,
        prices: prices(),
        cache_hit_ratio: None,
        launcher: Arc::new(ak_drivers::HostLauncher),
    }
}

/// Puerto de prueba: cuenta las llamadas y devuelve siempre lo mismo.
struct Fixed {
    calls: AtomicUsize,
    result: RunResult,
}

impl ExecutionPort for Fixed {
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }

    fn run(&self, _: &RunRequest) -> RunResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

fn result_with(outcome: RunOutcome) -> RunResult {
    RunResult {
        outcome,
        session_id: None,
        num_turns: None,
        usage: RunUsage::default(),
        directive: None,
        handoff: None,
        retry: None,
        needs_human: None,
        final_text: None,
        declared: ak_drivers::Declared::default(),
    }
}

#[test]
fn role_at_99_percent_aborts_when_the_current_turn_crosses_and_starts_no_other() {
    let s = scenario("budget_turns");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    // 99 % del presupuesto duro usado: quedan 10.000 tokens ponderados y el primer turno del
    // fixture pesa ~11.000.
    let budget = Arc::new(FixedBudget {
        limit: 1_000_000,
        used: 990_000,
    });
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&profile, ctx, None, &deps(&sink, budget));

    let started = Instant::now();
    let metered = stack.run(&s.request);

    let result = metered.result();
    assert_eq!(result.outcome, RunOutcome::AbortedBudget);
    assert_eq!(result.terminal_state().1, "aborted_budget");
    // Cortó en la pausa del falso: el segundo turno nunca empezó.
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!s.record.path().join("second_turn").exists());
    assert_eq!(result.usage.turns.len(), 1);
    let handoff = result.handoff.as_ref().expect("handoff escrito");
    assert_eq!(handoff.run_id, s.request.run_id);
    assert!(handoff.budget_used > 10_000, "{handoff:?}");
    assert_eq!(handoff.blockers.len(), 1, "{handoff:?}");
    assert!(handoff.blockers[0].contains("presupuesto"), "{handoff:?}");
    // El turno facturado se asienta completo.
    let recorded = sink.0.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].1[0].usage.cache_write_tokens, 9_000);
    assert_eq!(recorded[0].1[0].usage.output_tokens, 85);
}

#[test]
fn without_budget_the_same_run_completes() {
    let s = scenario("budget_turns");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let request = s.request.clone();
    let stack = ExecutionStack::new(&profile, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.run(&request);

    assert_eq!(metered.result().outcome, RunOutcome::Completed);
    assert!(s.record.path().join("second_turn").exists());
    assert!(matches!(
        metered.ledger(),
        LedgerStatus::Recorded { entries } if entries == metered.drafts().len()
    ));
}

#[test]
fn exhausted_budget_never_launches_the_run_but_still_records() {
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let budget = Arc::new(FixedBudget {
        limit: 100,
        used: 100,
    });
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&profile, ctx, None, &deps(&sink, budget));

    let metered = stack.run(&s.request);

    assert_eq!(metered.result().outcome, RunOutcome::AbortedBudget);
    assert!(metered.result().handoff.is_some());
    assert!(!s.record.path().join("argv").exists(), "no debía lanzarse");
    let recorded = sink.0.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].1[0].usage.input_tokens, 0);
}

#[test]
fn overloaded_mid_run_ends_with_handoff_and_a_retry_plan_for_a_new_wake() {
    let s = scenario("api_529");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(
        &profile,
        ctx,
        Some("dev-api".into()),
        &deps(&sink, Arc::new(Unlimited)),
    );

    let metered = stack.run(&s.request);

    let result = metered.result();
    assert!(
        matches!(&result.outcome, RunOutcome::Failed(FailureKind::Api { code, .. }) if code == "overloaded"),
        "{:?}",
        result.outcome
    );
    let plan = result.retry.as_ref().expect("reintento en un wake nuevo");
    assert_eq!(plan.reason, "overloaded");
    assert_eq!(plan.profile, "dev-api");
    let handoff = result.handoff.as_ref().unwrap();
    assert_eq!(handoff.retry.as_ref(), Some(plan));
    assert!(handoff.budget_used > 0);
    // El uso del turno anterior a la 529 se asienta.
    let recorded = sink.0.lock().unwrap();
    assert_eq!(recorded[0].1[0].usage.cache_write_tokens, 8_700);
}

#[test]
fn retry_never_calls_the_profile_again_within_the_run() {
    let inner = Fixed {
        calls: AtomicUsize::new(0),
        result: result_with(RunOutcome::Failed(FailureKind::Api {
            code: "server_error".into(),
            message: "500".into(),
        })),
    };
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&inner, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.run(&s.request);

    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    // Sin fallback declarado, el wake siguiente usa el mismo perfil.
    assert_eq!(
        metered.result().retry.as_ref().unwrap().profile,
        "dev-subscription"
    );
}

#[test]
fn non_transient_api_errors_are_not_retried() {
    let inner = Fixed {
        calls: AtomicUsize::new(0),
        result: result_with(RunOutcome::Failed(FailureKind::Api {
            code: "invalid_request".into(),
            message: "400".into(),
        })),
    };
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&inner, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.run(&s.request);

    assert!(metered.result().retry.is_none());
    // Sin reintento, pero con el handoff que toda corrida deja (E4-S4): el motivo de la falla.
    let handoff = metered.result().handoff.as_ref().expect("handoff");
    assert!(handoff.retry.is_none());
    assert_eq!(handoff.blockers, ["la corrida terminó con api_error"]);
    assert_eq!(handoff.next_step, "retomar la tarea desde lo pendiente");
}

/// E4-S4: el reintento le suma su corte al handoff del transcript, no lo reemplaza.
#[test]
fn a_retry_keeps_the_transcript_handoff() {
    let mut extracted = Handoff::empty(RunId::from_uuid(uuid::Uuid::nil()));
    extracted.files_touched.push("/work/a.rs".into());
    extracted.done.push("resumen del agente: a medias".into());
    let mut result = result_with(RunOutcome::Failed(FailureKind::Api {
        code: "overloaded".into(),
        message: "529".into(),
    }));
    result.handoff = Some(extracted);
    let inner = Fixed {
        calls: AtomicUsize::new(0),
        result,
    };
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&inner, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.run(&s.request);

    let handoff = metered.result().handoff.as_ref().expect("handoff");
    assert_eq!(handoff.files_touched, ["/work/a.rs"]);
    assert_eq!(handoff.done, ["resumen del agente: a medias"]);
    assert_eq!(handoff.blockers.len(), 2, "{handoff:?}");
    assert!(handoff.blockers[1].contains("overloaded"));
    assert!(handoff.retry.is_some());
}

struct Panics;

impl ExecutionPort for Panics {
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }

    fn run(&self, _: &RunRequest) -> RunResult {
        panic!("roto con {SECRET}");
    }
}

#[test]
fn metering_records_even_if_the_driver_panics() {
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(Panics, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.run(&s.request);

    let RunOutcome::Failed(FailureKind::DriverPanic { message }) = &metered.result().outcome else {
        panic!("{:?}", metered.result().outcome);
    };
    assert!(!message.contains(SECRET), "{message}");
    assert_eq!(sink.0.lock().unwrap().len(), 1);
    assert_eq!(metered.result().terminal_state().1, "driver_panic");
}

#[test]
fn redaction_layer_cleans_text_coming_from_below() {
    let inner = Fixed {
        calls: AtomicUsize::new(0),
        result: RunResult {
            session_id: Some(format!("s-{SECRET}")),
            ..result_with(RunOutcome::Failed(FailureKind::Execution {
                subtype: "error_during_execution".into(),
                errors: vec![format!("token {SECRET}")],
            }))
        },
    };
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&inner, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.run(&s.request);

    let shown = format!("{:?}", metered.result());
    assert!(!shown.contains(SECRET), "{shown}");
}

#[test]
fn record_unlaunched_leaves_a_zero_entry() {
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let stack = ExecutionStack::new(&profile, ctx, None, &deps(&sink, Arc::new(Unlimited)));

    let metered = stack.record_unlaunched("sin directorio".into());

    assert_eq!(metered.result().terminal_state().1, "spawn_failed");
    assert_eq!(metered.drafts().len(), 1);
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}

/// Lanza un grupo de procesos, avisa qué matar y entra en pánico con el proceso vivo.
struct PanicsWithLiveSandbox {
    child: Mutex<Option<std::process::Child>>,
}

impl ExecutionPort for PanicsWithLiveSandbox {
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(child.id()).unwrap();
        *self.child.lock().unwrap() = Some(child);
        if let Some(tx) = &request.on_spawn {
            tx.send(ak_drivers::SandboxHandle::ProcessGroup(pgid))
                .unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
        panic!("pánico con el sandbox vivo");
    }
}

#[test]
fn a_driver_panic_kills_the_sandbox_before_metering() {
    let s = scenario("success");
    let profile = dev_profile();
    let sink = Arc::new(MemorySink::default());
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let inner = PanicsWithLiveSandbox {
        child: Mutex::new(None),
    };
    let stack = ExecutionStack::new(&inner, ctx, None, &deps(&sink, Arc::new(Unlimited)));
    let (tx, rx) = std::sync::mpsc::channel();
    let mut request = s.request.clone();
    request.on_spawn = Some(tx);

    let metered = stack.run(&request);

    assert_eq!(metered.result().terminal_state().1, "driver_panic");
    // El worker recibió igual el aviso de qué matar.
    assert!(matches!(
        rx.try_recv(),
        Ok(ak_drivers::SandboxHandle::ProcessGroup(_))
    ));
    let mut child = inner.child.lock().unwrap().take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.is_some(),
        "el sandbox seguía vivo después del pánico"
    );
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}
