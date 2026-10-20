//! Harness de evals de punta a punta (E13-S1): el set real de `evals/issues/`, el perfil
//! `fake-host` y el worker real sobre Postgres, siempre con el `claude` FALSO.

use std::path::{Path, PathBuf};

use ak_domain::TenantId;
use ak_evals::runner::FROZEN_PRICES;
use ak_evals::{CaseSet, FrozenPrices, HarnessEnv, LoadedBaseline, Profile, report};
use ak_store::PgPool;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 5).await.unwrap()
}

fn harness_env(scratch: &Path) -> HarnessEnv {
    HarnessEnv {
        repo_root: repo_root(),
        scratch: scratch.to_path_buf(),
        agent_path: std::env::var("PATH").unwrap_or_default(),
        // Aunque el proceso tuviera una CLI real, el perfil falso no la usa.
        real_claude_bin: Some(PathBuf::from("/nonexistent/claude")),
        allow_real_model: false,
        sandbox_test_image: None,
        real_agent_env: Vec::new(),
    }
}

/// Ejecución en sandbox: cada corrida y su verificador en un contenedor de la imagen de TEST
/// (`just test-sandbox` la construye y exporta `AK_SANDBOX_TEST_IMAGE`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y la imagen de test (just test-sandbox)"]
async fn the_fake_docker_profile_runs_every_case_in_a_container(pool: PgPool) {
    let root = repo_root();
    let profile = Profile::load(&root, "fake-docker").unwrap();
    let set = CaseSet::load(&root.join("evals/issues")).unwrap();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut env = harness_env(scratch.path());
    env.sandbox_test_image = Some(
        std::env::var("AK_SANDBOX_TEST_IMAGE").expect("AK_SANDBOX_TEST_IMAGE (just test-sandbox)"),
    );
    let app = app_pool(&pool).await;
    let execution = ak_evals::execute(&app, &profile, &set, &env, &prices)
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let in_docker: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runs WHERE sandbox_container LIKE 'ak-run-%'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    drop(conn);
    let total: u32 = execution.cases.iter().map(|c| c.runs).sum();
    assert_eq!(u32::try_from(in_docker).unwrap(), total);
    for c in &execution.cases {
        assert!(!c.timed_out, "{c:?}");
        assert_eq!(c.delivered, c.case_id != "version-semver", "{c:?}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_fake_profile_is_reproducible_and_compared_with_the_baseline(pool: PgPool) {
    let root = repo_root();
    let profile = Profile::load(&root, "fake-host").unwrap();
    assert_eq!(
        profile.repeat, 2,
        "el criterio de reproducibilidad necesita dos repeticiones"
    );
    let set = CaseSet::load(&root.join("evals/issues")).unwrap();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let app = app_pool(&pool).await;

    let execution = ak_evals::execute(&app, &profile, &set, &harness_env(scratch.path()), &prices)
        .await
        .unwrap();

    assert_eq!(execution.cases.len(), set.cases.len() * 2);
    for c in &execution.cases {
        assert!(!c.timed_out, "{c:?}");
        // Cada asiento quedó con la tabla congelada (y el reporte la usa igual).
        assert_eq!(c.price_versions, vec![prices.version.clone()], "{c:?}");
        assert_eq!(c.unpriced_entries, 0);
        assert!(c.tokens.weighted > 0, "{c:?}");
        if c.case_id == "version-semver" {
            // El falso se equivoca a propósito: el verificador lo rechaza en los dos intentos.
            assert!(!c.delivered, "{c:?}");
            assert_eq!(c.runs, 2, "{c:?}");
            assert_ne!(c.state, "done");
        } else {
            assert!(c.delivered, "{c:?}");
            assert_eq!(c.state, "done");
            assert_eq!(c.runs, 1, "{c:?}");
        }
    }

    // Sin baseline (E0-S5 no existe): el reporte lo dice y no inventa diferencias.
    let missing = LoadedBaseline::load(&scratch.path().join("no-existe.toml")).unwrap();
    let now = chrono::Utc::now();
    let bare = report::build(&profile, &set, &prices, &missing, &execution, &root, now);
    let dev = &bare.roles[0];
    assert_eq!(bare.roles.len(), 1);
    assert_eq!(dev.role, "dev");
    let n = set.cases.len() as u64;
    assert_eq!(dev.cases, 2 * n);
    assert_eq!(dev.delivered, 2 * (n - 1));
    assert_eq!(dev.wakes_idle, 0, "invariante 2");
    assert!(!bare.baseline.found);
    assert_eq!(dev.delta_weighted_per_delivered_pct, None);
    assert!(report::markdown(&bare).contains("sin baseline"));

    // Criterio 1: mismo perfil y misma semilla → tokens con diferencia < 10% (0 con el falso).
    assert_eq!(dev.weighted_by_repetition.len(), 2);
    assert_eq!(dev.weighted_by_repetition[0], dev.weighted_by_repetition[1]);
    assert_eq!(bare.reproducibility.ok, Some(true));
    assert_eq!(bare.reproducibility.max_spread_pct, Some(0.0));

    // El total recalculado con la tabla congelada coincide con lo que dice el ledger (el worker
    // corrió con la misma tabla).
    let mut conn = app.acquire().await.unwrap();
    let ledger = ak_store::reports::role_efficiency(
        &mut conn,
        TenantId::INTERNAL,
        None,
        now + chrono::Duration::minutes(1),
    )
    .await
    .unwrap();
    drop(conn);
    assert_eq!(ledger.len(), 1);
    assert_eq!(
        u64::try_from(ledger[0].weighted_tokens).unwrap(),
        dev.tokens.weighted
    );
    // Por issue entregado = total del rol (también lo gastado en el que falló) / entregados.
    let per_delivered = dev.tokens.weighted / dev.delivered;
    assert_eq!(dev.weighted_per_delivered, Some(per_delivered));

    // Criterio 2: con baseline, la diferencia porcentual por rol.
    let base_dir = tempfile::tempdir().unwrap();
    let base_path = base_dir.path().join("baseline.toml");
    std::fs::write(
        &base_path,
        format!(
            "source = \"docs/evals/baseline.md\"\nmeasured = \"fixture\"\n\
             set_sha256 = \"{}\"\nprices_sha256 = \"{}\"\n\
             [roles.dev]\nweighted_per_delivered = {}\nsuccess_rate = 0.5\n",
            set.sha256,
            prices.sha256,
            per_delivered * 2
        ),
    )
    .unwrap();
    let loaded = LoadedBaseline::load(&base_path).unwrap();
    let compared = report::build(&profile, &set, &prices, &loaded, &execution, &root, now);
    let dev = &compared.roles[0];
    assert!(compared.baseline.found);
    assert!(
        compared.baseline.warnings.is_empty(),
        "{:?}",
        compared.baseline.warnings
    );
    let delta = dev.delta_weighted_per_delivered_pct.unwrap();
    assert!((delta - -50.0).abs() < 0.01, "{delta}");
    let success = dev.success_rate;
    let pts = dev.delta_success_rate_pts.unwrap();
    assert!((pts - (success - 0.5) * 100.0).abs() < 1e-9);
    let md = report::markdown(&compared);
    assert!(md.contains("-50.0%"), "{md}");
    assert!(md.contains(&format!("{pts:+.1} pts")), "{md}");

    // El JSON es estable para E13-S2 y el gate: vuelve a leerse igual.
    let json = serde_json::to_string(&compared).unwrap();
    let back: ak_evals::Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back.roles[0].delivered, compared.roles[0].delivered);

    // Otro set u otra tabla: la comparación se marca como dudosa.
    std::fs::write(
        &base_path,
        "source = \"docs/evals/baseline.md\"\nset_sha256 = \"otro\"\nprices_sha256 = \"otra\"\n\
         [roles.sre]\nweighted_per_delivered = 10\nsuccess_rate = 1.0\n",
    )
    .unwrap();
    let other = LoadedBaseline::load(&base_path).unwrap();
    let warned = report::build(&profile, &set, &prices, &other, &execution, &root, now);
    assert_eq!(
        warned.baseline.warnings.len(),
        3,
        "{:?}",
        warned.baseline.warnings
    );
    assert_eq!(warned.roles[0].delta_weighted_per_delivered_pct, None);
}
