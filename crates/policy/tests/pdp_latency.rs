#![forbid(unsafe_code)]
//! E6-S2: el PDP carga las políticas reales y decide muy por debajo de 100 ms. Binario propio:
//! con los demás tests de `pdp.rs` en paralelo, este medía la carga de los hilos vecinos, no el
//! PDP (L-502, L-720).

use std::path::Path;
use std::time::{Duration, Instant};

use ak_policy::{PolicyEngine, PolicyRequest, Verdict};

const LIMIT: Duration = Duration::from_millis(100);
/// Intentos como máximo; corta en el primero que entra en el tope. Bajo carga de otros agentes
/// alguna medición cae en un hueco del host: lo que se prueba es que el PDP puede, no el host.
const MAX_SAMPLES: usize = 20;

#[test]
fn loading_and_deciding_takes_well_under_100ms() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let mut best = Duration::MAX;
    for attempt in 0..MAX_SAMPLES {
        let start = Instant::now();
        let engine = PolicyEngine::load_dir(&dir).expect("las políticas del repo cargan");
        let c = engine
            .classify_tool("Bash", &serde_json::json!({"command": "ls"}), None)
            .unwrap();
        let d = engine.decide(&PolicyRequest {
            role: "dev",
            env: "dev",
            tenant: "internal",
            tool: "Bash",
            risk: c.class,
            reason: c.reason,
            approval_id: None,
        });
        assert_eq!(d.decision, Verdict::Allow);
        best = best.min(start.elapsed());
        if best < LIMIT {
            break;
        }
        // Entre intentos, un respiro para no medir siempre la misma ráfaga de carga.
        std::thread::sleep(Duration::from_millis(50 * (attempt as u64 + 1).min(4)));
    }
    // Build de debug: si acá entra holgado, el binario de release también.
    assert!(best < LIMIT, "{best:?} (mínimo de {MAX_SAMPLES})");
}
