use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::RunId;
use ak_ledger::EntryDraft;

use crate::capabilities::Capabilities;
use crate::claude_cli::usage_from_stream;
use crate::launcher::{Launcher, SandboxHandle};
use crate::port::{ExecutionPort, FailureKind, RunOutcome, RunRequest, RunResult};
use crate::usage::{LedgerContext, RunUsage, ledger_drafts};

/// Destino de los asientos (invariante 3). Lo implementa el worker: copia durable en el spool
/// y después el ledger con reintentos. Nunca debe entrar en pánico por un error de escritura.
pub trait LedgerSink: Send + Sync {
    fn record(&self, run_id: RunId, drafts: &[EntryDraft]) -> LedgerStatus;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerStatus {
    Recorded {
        entries: usize,
    },
    /// El ledger no lo aceptó. `spooled`: quedó la copia en el spool y lo asienta la
    /// recuperación de una vuelta siguiente.
    Pending {
        spooled: bool,
    },
}

/// Resultado de una corrida medida: solo lo construye [`MeteringDecorator`], y es lo único
/// que acepta el worker. Así, una corrida sin medición no compila (E4-S3).
///
/// El `RunResult` de un perfil sin decorar no sirve donde se pide un `MeteredRun`:
///
/// ```compile_fail,E0308
/// fn worker_accepts(_: ak_drivers::MeteredRun) {}
/// fn unmetered(profile: &ak_drivers::Profile, request: &ak_drivers::RunRequest) {
///     use ak_drivers::ExecutionPort;
///     worker_accepts(profile.run(request));
/// }
/// ```
///
/// Y fuera de `ak-drivers` no se puede fabricar uno a mano:
///
/// ```compile_fail,E0451
/// fn forge(result: ak_drivers::RunResult) -> ak_drivers::MeteredRun {
///     ak_drivers::MeteredRun {
///         result,
///         drafts: Vec::new(),
///         ledger: ak_drivers::LedgerStatus::Recorded { entries: 0 },
///     }
/// }
/// ```
#[derive(Debug)]
pub struct MeteredRun {
    result: RunResult,
    drafts: Vec<EntryDraft>,
    ledger: LedgerStatus,
}

impl MeteredRun {
    pub fn result(&self) -> &RunResult {
        &self.result
    }

    pub fn into_result(self) -> RunResult {
        self.result
    }

    pub fn drafts(&self) -> &[EntryDraft] {
        &self.drafts
    }

    pub fn ledger(&self) -> LedgerStatus {
        self.ledger
    }
}

/// Capa exterior de la pila: el asiento va siempre, termine como termine la corrida.
pub struct MeteringDecorator<P> {
    inner: P,
    ctx: LedgerContext,
    sink: Arc<dyn LedgerSink>,
    launcher: Arc<dyn Launcher>,
    #[cfg(feature = "mutation-testing")]
    unmetered: bool,
}

const SPAWN_POLL: Duration = Duration::from_millis(20);

impl<P: ExecutionPort> MeteringDecorator<P> {
    pub fn new(
        inner: P,
        ctx: LedgerContext,
        sink: Arc<dyn LedgerSink>,
        launcher: Arc<dyn Launcher>,
    ) -> Self {
        Self {
            inner,
            ctx,
            sink,
            launcher,
            #[cfg(feature = "mutation-testing")]
            unmetered: false,
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    /// Un pánico de las capas de abajo no se lleva el asiento: la corrida termina
    /// `Failed(DriverPanic)` con el uso que dejó el arnés en `stream.jsonl`, o en cero. Antes
    /// de leerlo se mata el sandbox, para que nada siga escribiendo (ni gastando) después.
    pub fn run(&self, request: &RunRequest) -> MeteredRun {
        // Se interpone en el aviso de lanzamiento para saber qué matar si hay pánico; el
        // worker lo sigue recibiendo igual.
        let (tx, rx) = mpsc::channel::<SandboxHandle>();
        let mut watched = request.clone();
        watched.on_spawn = Some(tx);
        let downstream = request.on_spawn.clone();
        let spawned: Mutex<Option<SandboxHandle>> = Mutex::new(None);
        let done = AtomicBool::new(false);
        let outcome = std::thread::scope(|s| {
            let (spawned, done) = (&spawned, &done);
            s.spawn(move || {
                loop {
                    match rx.recv_timeout(SPAWN_POLL) {
                        Ok(handle) => {
                            if let Some(tx) = &downstream {
                                let _ = tx.send(handle.clone());
                            }
                            *spawned.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                        }
                        Err(RecvTimeoutError::Timeout) if done.load(Ordering::SeqCst) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            });
            let outcome = catch_unwind(AssertUnwindSafe(|| self.inner.run(&watched)));
            drop(watched);
            done.store(true, Ordering::SeqCst);
            outcome
        });
        let result = match outcome {
            Ok(result) => result,
            Err(payload) => {
                let redactor = request.redactor();
                let message = redactor.redact(&panic_message(payload.as_ref()));
                tracing::error!(run_id = %request.run_id, error = %message, "el driver entró en pánico");
                let handle = spawned.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(handle) = handle {
                    self.launcher.kill(&handle);
                    let _ = self.launcher.finish(&handle);
                }
                let usage = request
                    .spool_dir
                    .as_ref()
                    .and_then(|dir| std::fs::read_to_string(dir.join("stream.jsonl")).ok())
                    .map(|text| usage_from_stream(&text, &redactor).redacted(&redactor))
                    .unwrap_or_default();
                failed(FailureKind::DriverPanic { message }, usage)
            }
        };
        self.meter(result)
    }

    pub fn record_unlaunched(&self, message: String) -> MeteredRun {
        self.meter(failed(FailureKind::Spawn { message }, RunUsage::default()))
    }

    fn meter(&self, result: RunResult) -> MeteredRun {
        let drafts = ledger_drafts(&self.ctx, &result.usage);
        #[cfg(feature = "mutation-testing")]
        if self.unmetered {
            // Como si la capa no estuviera: nada llega al ledger ni al spool.
            let entries = drafts.len();
            return MeteredRun {
                result,
                drafts,
                ledger: LedgerStatus::Recorded { entries },
            };
        }
        let ledger = self.sink.record(self.ctx.run_id, &drafts);
        MeteredRun {
            result,
            drafts,
            ledger,
        }
    }

    #[cfg(feature = "mutation-testing")]
    pub(crate) fn without_ledger_for_mutation_test(mut self) -> Self {
        self.unmetered = true;
        self
    }
}

fn failed(kind: FailureKind, usage: RunUsage) -> RunResult {
    RunResult {
        outcome: RunOutcome::Failed(kind),
        session_id: None,
        num_turns: None,
        usage,
        directive: None,
        handoff: None,
        retry: None,
        needs_human: None,
        final_text: None,
        declared: crate::declared::Declared::default(),
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    let text = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "sin mensaje".to_owned());
    format!("pánico del driver: {text}")
}
