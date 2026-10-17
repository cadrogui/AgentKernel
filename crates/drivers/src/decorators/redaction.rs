use crate::capabilities::Capabilities;
use crate::port::{ExecutionPort, RunRequest, RunResult};

/// Última red de la invariante 5: todo texto del resultado sale redactado con el entorno del
/// pedido, aunque el arnés ya haya redactado en origen (stderr, spool, extractos).
pub struct RedactionDecorator<P> {
    inner: P,
}

impl<P> RedactionDecorator<P> {
    pub fn new(inner: P) -> Self {
        Self { inner }
    }
}

impl<P: ExecutionPort> ExecutionPort for RedactionDecorator<P> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        let result = self.inner.run(request);
        let env = &request.redactor();
        RunResult {
            outcome: result.outcome.redacted(env),
            session_id: result.session_id.map(|s| env.redact(&s)),
            num_turns: result.num_turns,
            usage: result.usage.redacted(env),
            directive: result.directive,
            handoff: result.handoff.map(|h| h.redacted(env)),
            retry: result.retry.map(|p| p.redacted(env)),
            needs_human: result.needs_human.map(|q| env.redact(&q)),
            final_text: result.final_text.map(|t| env.redact(&t)),
            declared: result.declared.redacted(env),
        }
    }
}
