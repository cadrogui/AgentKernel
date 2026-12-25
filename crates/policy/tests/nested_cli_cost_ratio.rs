#![forbid(unsafe_code)]
//! T-22c-2b-2b ronda 5 (C4): comparaciones de razón de tiempos (`<= 2x`) movidas desde
//! `nested_cli_cost.rs` a su propio binario para correr sin otros tests pesados en paralelo
//! (convención de tests de tiempo de `CLAUDE.md`). Las entradas se construyen en memoria y
//! solo se clasifican como texto (L-078).

use std::fmt::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use ak_policy::PolicyEngine;

const SAMPLES: usize = 10;

fn policies() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

/// Calienta una vez y devuelve el mínimo de `SAMPLES` mediciones.
fn min_of_ten(mut f: impl FnMut()) -> Duration {
    f();
    let mut best = Duration::MAX;
    for _ in 0..SAMPLES {
        let t = Instant::now();
        f();
        let dt = t.elapsed();
        if dt < best {
            best = dt;
        }
    }
    best
}

#[test]
fn t22c2b1_r7_synthetic_overflow_cost_ratio() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    let mut g1000_prod = String::from("{ ");
    let mut g1000_base = String::from("{ ");
    for i in 0..1_000 {
        let _ = write!(g1000_prod, "echo e{i}; ");
        let _ = write!(g1000_base, "true e{i}; ");
    }
    g1000_prod.push('}');
    g1000_base.push('}');
    for _ in 0..10_000 {
        g1000_prod.push_str(" | x");
        g1000_base.push_str(" | x");
    }
    let prod_inp = serde_json::json!({ "command": g1000_prod });
    let base_inp = serde_json::json!({ "command": g1000_base });

    let t_cls_base = min_of_ten(|| {
        let _ = engine
            .classify_tool("Bash", &base_inp, Some("/workspace"))
            .unwrap();
    });
    let t_cls_prod = min_of_ten(|| {
        let _ = engine
            .classify_tool("Bash", &prod_inp, Some("/workspace"))
            .unwrap();
    });
    let ratio_cls = t_cls_prod.as_secs_f64() / t_cls_base.as_secs_f64();
    eprintln!("ratio classify: prod={t_cls_prod:?} base={t_cls_base:?} ratio={ratio_cls:.3}x");
    assert!(
        t_cls_prod <= t_cls_base.saturating_mul(2),
        "grupo 1000 echo | 10k x classify ({t_cls_prod:?}) > 2x base ({t_cls_base:?})"
    );

    let t_hg_base = min_of_ten(|| {
        let _ = ak_policy::host_guard::check_command(&g1000_base);
    });
    let t_hg_prod = min_of_ten(|| {
        let _ = ak_policy::host_guard::check_command(&g1000_prod);
    });
    let ratio_hg = t_hg_prod.as_secs_f64() / t_hg_base.as_secs_f64();
    eprintln!("ratio host_guard: prod={t_hg_prod:?} base={t_hg_base:?} ratio={ratio_hg:.3}x");
    assert!(
        t_hg_prod <= t_hg_base.saturating_mul(2),
        "grupo 1000 echo | 10k x host_guard ({t_hg_prod:?}) > 2x base ({t_hg_base:?})"
    );
}
