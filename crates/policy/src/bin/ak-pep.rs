//! `ak-pep hook --config <pep.json>` (E6-S5, ADR-0045): el hook `PreToolUse` del sandbox.
//! `ak-pep version`: la sonda con la que el worker comprueba que la imagen lo trae.
//!
//! Lee el evento de stdin con tope de tamaño y de tiempo, decide con `ak_policy::pep`, deja la
//! decisión en el log JSONL y responde a la CLI. No depende de `PATH` ni de `HOME`. Todo lo que
//! no sea una decisión explícita termina con el código 2 (bloquea): un pánico, el plazo vencido,
//! un stdin que no se cierra o un log que no se puede escribir.

use std::io::{Read, Write};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::Duration;

use ak_policy::pep::{DEADLINE, EXIT_BLOCK, PepConfig, decide_and_record};

const MAX_EVENT_BYTES: u64 = 1 << 20;
const STDIN_TIMEOUT: Duration = Duration::from_secs(2);

fn block(message: &str) -> ExitCode {
    eprintln!("AgentKernel PEP: {message}; por seguridad la herramienta no se ejecuta.");
    ExitCode::from(EXIT_BLOCK as u8)
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|info| {
        eprintln!(
            "AgentKernel PEP: error interno ({info}); por seguridad la herramienta no se ejecuta."
        );
        std::process::exit(EXIT_BLOCK);
    }));
    std::thread::spawn(|| {
        std::thread::sleep(DEADLINE);
        eprintln!("AgentKernel PEP: plazo vencido; por seguridad la herramienta no se ejecuta.");
        std::process::exit(EXIT_BLOCK);
    });
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = match args.as_slice() {
        [cmd, flag, path] if cmd == "hook" && flag == "--config" => path.clone(),
        // Sonda del worker al arrancar (`DockerLauncher::check_hook`, L-330).
        [cmd] if cmd == "version" => {
            println!("ak-pep {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => return block("uso: ak-pep hook --config <pep.json> | ak-pep version"),
    };
    let config: PepConfig = match std::fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(c) => c,
        Err(e) => return block(&format!("configuración ilegible ({path}: {e})")),
    };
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
    let response = decide_and_record(&config, &event);
    print!("{}", response.stdout);
    eprint!("{}", response.stderr);
    if std::io::stdout().flush().is_err() {
        return ExitCode::from(EXIT_BLOCK as u8);
    }
    ExitCode::from(response.exit_code as u8)
}
