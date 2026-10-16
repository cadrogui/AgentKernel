//! `ak-host-guard` (H0): hook `PreToolUse` de Bash para los agentes que programan en el host.
//! Lo llama `.claude/hooks/host-guard.sh`; decide con `ak_policy::host_guard`.
//!
//! Lee el evento de stdin con tope de tamaño y de tiempo. Sale con 0 si el comando puede correr
//! y con 2 (bloquea, motivo por stderr) en cualquier otro caso: comando peligroso, evento
//! ilegible, pánico o plazo vencido.

use std::io::Read;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::Duration;

const MAX_EVENT_BYTES: u64 = 1 << 20;
const STDIN_TIMEOUT: Duration = Duration::from_secs(2);
const DEADLINE: Duration = Duration::from_secs(5);
const EXIT_BLOCK: u8 = 2;

fn block(message: &str) -> ExitCode {
    eprintln!(
        "AgentKernel host-guard: {message}. Bloqueado en el host (L-078); si es necesario, \
         córrelo en un contenedor desechable sin red ni montar ~."
    );
    ExitCode::from(EXIT_BLOCK)
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("AgentKernel host-guard: error interno ({info}); el comando no se ejecuta.");
        std::process::exit(i32::from(EXIT_BLOCK));
    }));
    std::thread::spawn(|| {
        std::thread::sleep(DEADLINE);
        eprintln!("AgentKernel host-guard: plazo vencido; el comando no se ejecuta.");
        std::process::exit(i32::from(EXIT_BLOCK));
    });
    if std::env::args().nth(1).as_deref() == Some("version") {
        println!("ak-host-guard {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let read = std::io::stdin()
            .take(MAX_EVENT_BYTES + 1)
            .read_to_end(&mut buf);
        let _ = tx.send(read.map(|_| buf));
    });
    let event = match rx.recv_timeout(STDIN_TIMEOUT) {
        Ok(Ok(buf)) if buf.len() as u64 <= MAX_EVENT_BYTES => buf,
        Ok(Ok(_)) => return block("evento demasiado grande"),
        Ok(Err(e)) => return block(&format!("no se pudo leer el evento ({e})")),
        Err(_) => return block("el evento no llegó a tiempo"),
    };
    match ak_policy::host_guard::decide_event(&event) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => block(&reason),
    }
}
