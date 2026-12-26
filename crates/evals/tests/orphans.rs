//! Tests de limpieza de bases `ak_evals_*` huérfanas (T-27, RH-14).
//!
//! Usa un prefijo único por ejecución inyectado en `sweep_orphans` para no tocar jamás ninguna
//! base `ak_evals_*` real en el servidor Postgres compartido, y limpia todas sus propias bases
//! al terminar (incluso si falla un assert).

#![forbid(unsafe_code)]

use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ak_evals::orphans::{
    self, DbOwnerTag, OWNER_TAG_VERSION, OrphanMode, OrphanOutcome, create_eval_database,
    current_host, drop_eval_database, is_valid_eval_db_name, sweep_orphans,
};
use ak_store::PgPool;
use sqlx::{Connection, PgConnection};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_tag() -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    format!("t27o{n}_{:x}", nanos & 0xffff)
}

async fn db_exists(conn: &mut PgConnection, name: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname = $1)",
    )
    .bind(name)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Genera un PID que ya terminó de verdad (proceso hijo corto que salió y fue esperado).
fn spawn_dead_pid() -> u32 {
    let mut child = Command::new("true").spawn().expect("ejecutar true");
    let pid = child.id();
    let status = child.wait().expect("esperar true");
    assert!(status.success());
    pid
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn orphan_sweep_respects_owner_host_keep_format_and_dry_run(pool: PgPool) {
    let mut admin = PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();

    let tag_id = unique_tag();
    let prefix = format!("ak_evals_{tag_id}");
    let stamp = "20261225183000";
    let host = current_host();
    let self_tag = DbOwnerTag::for_current_process(false).unwrap();
    let dead_pid = spawn_dead_pid();

    // (a1) Dueño muerto (pid inexistente).
    let db_dead = format!("{prefix}a_{stamp}_{dead_pid}");
    // (a2) Dueño muerto por reutilización de pid (pid vivo de este proceso pero otro lstart).
    let db_reused = format!("{prefix}r_{stamp}_{}", self_tag.pid);
    // (b) Dueño vivo (este proceso).
    let db_alive = format!("{prefix}b_{stamp}_{}", self_tag.pid);
    // (c) Sin marca (como las creadas por versiones anteriores).
    let db_untagged = format!("{prefix}c_{stamp}_{dead_pid}");
    // (d) Marca de otro host (aunque el pid esté muerto acá).
    let db_other_host = format!("{prefix}d_{stamp}_{dead_pid}");
    // (e) Conservada con --keep-db (aunque el pid esté muerto).
    let db_kept = format!("{prefix}e_{stamp}_{dead_pid}");
    // (f) Nombre parecido dentro del mismo prefijo pero que NO cumple el formato exacto.
    let db_bad_format = format!("{prefix}f_sin_fecha");
    // (h) Dueño muerto según el tag, pero con una conexión activa abierta (C4: sin WITH (FORCE)
    // Postgres rechaza el DROP y el barrido no destruye una base en uso).
    let db_busy = format!("{prefix}h_{stamp}_{dead_pid}");

    let all_created = vec![
        db_dead.clone(),
        db_reused.clone(),
        db_alive.clone(),
        db_untagged.clone(),
        db_other_host.clone(),
        db_kept.clone(),
        db_bad_format.clone(),
        db_busy.clone(),
    ];

    // Creamos y probamos todas las bases en una tarea aparte para garantizar la limpieza aunque
    // algún assert entre en pánico.
    let admin_opts = pool.connect_options().clone();
    let cleanup_list = all_created.clone();
    let test_task = tokio::spawn(async move {
        let mut admin = PgConnection::connect_with(&admin_opts).await.unwrap();
        create_eval_database(
            &mut admin,
            &db_dead,
            &DbOwnerTag {
                ak_evals: OWNER_TAG_VERSION,
                host: host.clone(),
                pid: dead_pid,
                process_started_at: "Fri Dec 25 18:00:00 2026".into(),
                keep: false,
            },
        )
        .await
        .unwrap();

        create_eval_database(
            &mut admin,
            &db_reused,
            &DbOwnerTag {
                ak_evals: OWNER_TAG_VERSION,
                host: host.clone(),
                pid: self_tag.pid,
                process_started_at: "Mon Jan  1 00:00:00 2001".into(),
                keep: false,
            },
        )
        .await
        .unwrap();

        create_eval_database(&mut admin, &db_alive, &self_tag)
            .await
            .unwrap();

        // (c) Sin marca: CREATE DATABASE directo (nombre ya validado).
        assert!(is_valid_eval_db_name(&db_untagged));
        sqlx::query(&format!("CREATE DATABASE \"{db_untagged}\""))
            .execute(&mut admin)
            .await
            .unwrap();

        create_eval_database(
            &mut admin,
            &db_other_host,
            &DbOwnerTag {
                ak_evals: OWNER_TAG_VERSION,
                host: format!("{host}-otro-host"),
                pid: dead_pid,
                process_started_at: "Fri Dec 25 18:00:00 2026".into(),
                keep: false,
            },
        )
        .await
        .unwrap();

        create_eval_database(
            &mut admin,
            &db_kept,
            &DbOwnerTag {
                ak_evals: OWNER_TAG_VERSION,
                host: host.clone(),
                pid: dead_pid,
                process_started_at: "Fri Dec 25 18:00:00 2026".into(),
                keep: true,
            },
        )
        .await
        .unwrap();

        // (f) Nombre fuera de formato: el helper oficial lo rechaza; la creamos a mano en el test.
        assert!(!is_valid_eval_db_name(&db_bad_format));
        assert!(
            create_eval_database(&mut admin, &db_bad_format, &self_tag)
                .await
                .is_err()
        );
        assert!(drop_eval_database(&mut admin, "ak_evals").await.is_err());
        assert!(
            drop_eval_database(&mut admin, "ak_evals_x; drop")
                .await
                .is_err()
        );
        sqlx::query(&format!("CREATE DATABASE \"{db_bad_format}\""))
            .execute(&mut admin)
            .await
            .unwrap();

        create_eval_database(
            &mut admin,
            &db_busy,
            &DbOwnerTag {
                ak_evals: OWNER_TAG_VERSION,
                host: host.clone(),
                pid: dead_pid,
                process_started_at: "Fri Dec 25 18:00:00 2026".into(),
                keep: false,
            },
        )
        .await
        .unwrap();
        let busy_conn = PgConnection::connect_with(&(*admin_opts).clone().database(&db_busy))
            .await
            .unwrap();

        // (g) `dry-run` no borra nada y anuncia exactamente las dos huérfanas.
        let dry = sweep_orphans(&mut admin, OrphanMode::DryRun, &host, Some(&prefix))
            .await
            .unwrap();
        let outcome_of = |report: &orphans::OrphanReport, name: &str| {
            report
                .entries
                .iter()
                .find(|e| e.database == name)
                .map(|e| e.outcome.clone())
        };
        assert_eq!(
            outcome_of(&dry, &db_dead),
            Some(OrphanOutcome::WouldDrop { pid: dead_pid })
        );
        assert_eq!(
            outcome_of(&dry, &db_reused),
            Some(OrphanOutcome::WouldDrop { pid: self_tag.pid })
        );
        assert_eq!(
            outcome_of(&dry, &db_alive),
            Some(OrphanOutcome::SkippedAlive { pid: self_tag.pid })
        );
        assert_eq!(
            outcome_of(&dry, &db_untagged),
            Some(OrphanOutcome::SkippedUntagged)
        );
        assert_eq!(
            outcome_of(&dry, &db_other_host),
            Some(OrphanOutcome::SkippedOtherHost {
                host: format!("{host}-otro-host")
            })
        );
        assert_eq!(outcome_of(&dry, &db_kept), Some(OrphanOutcome::SkippedKept));
        assert_eq!(outcome_of(&dry, &db_bad_format), None);
        for name in &all_created {
            assert!(
                db_exists(&mut admin, name).await,
                "dry-run no debe borrar {name}"
            );
        }

        // `clean` borra solo (a1) y (a2); conserva (b), (c), (d), (e) y (f).
        let clean = sweep_orphans(&mut admin, OrphanMode::Clean, &host, Some(&prefix))
            .await
            .unwrap();
        assert_eq!(
            outcome_of(&clean, &db_dead),
            Some(OrphanOutcome::Dropped { pid: dead_pid })
        );
        assert_eq!(
            outcome_of(&clean, &db_reused),
            Some(OrphanOutcome::Dropped { pid: self_tag.pid })
        );
        assert_eq!(
            outcome_of(&clean, &db_alive),
            Some(OrphanOutcome::SkippedAlive { pid: self_tag.pid })
        );
        assert_eq!(
            outcome_of(&clean, &db_untagged),
            Some(OrphanOutcome::SkippedUntagged)
        );
        assert_eq!(
            outcome_of(&clean, &db_other_host),
            Some(OrphanOutcome::SkippedOtherHost {
                host: format!("{host}-otro-host")
            })
        );
        assert_eq!(
            outcome_of(&clean, &db_kept),
            Some(OrphanOutcome::SkippedKept)
        );
        assert_eq!(outcome_of(&clean, &db_bad_format), None);

        assert!(
            !db_exists(&mut admin, &db_dead).await,
            "debió borrar dueño muerto"
        );
        assert!(
            !db_exists(&mut admin, &db_reused).await,
            "debió borrar pid reutilizado"
        );
        assert!(
            db_exists(&mut admin, &db_alive).await,
            "no debió tocar dueño vivo"
        );
        assert!(
            db_exists(&mut admin, &db_untagged).await,
            "no debió tocar sin marca"
        );
        assert!(
            db_exists(&mut admin, &db_other_host).await,
            "no debió tocar otro host"
        );
        assert!(
            db_exists(&mut admin, &db_kept).await,
            "no debió tocar --keep-db"
        );
        assert!(
            db_exists(&mut admin, &db_bad_format).await,
            "no debió tocar formato inválido"
        );
        assert!(matches!(
            outcome_of(&clean, &db_busy),
            Some(OrphanOutcome::DropFailed { pid, .. }) if pid == dead_pid
        ));
        assert!(
            db_exists(&mut admin, &db_busy).await,
            "sweep_orphans no debe usar WITH (FORCE) ni destruir una base con conexiones activas (C4)"
        );
        busy_conn.close().await.unwrap();
        admin.close().await.unwrap();
    })
    .await;

    // Limpieza incondicional de todas las bases creadas por este test.
    for name in &cleanup_list {
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"))
            .execute(&mut admin)
            .await;
    }
    let _ = admin.close().await;

    test_task.unwrap();
}
