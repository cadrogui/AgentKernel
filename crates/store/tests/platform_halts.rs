#![forbid(unsafe_code)]
//! T-11 (ADR-0075 §3 y §8): parada de emergencia en Postgres (`platform_halts`), frontera de
//! `agentkernel_operator`, verificación de API key en tiempo constante, idempotencia,
//! concurrencia y `verify_app_privileges`.

use ak_domain::{HumanId, TenantId};
use ak_store::api_keys::{self, NewApiKey};
use ak_store::platform_halts::{self, PlatformHaltAction};
use ak_store::{PgPool, StoreError};
use serde_json::json;
use uuid::Uuid;

fn sqlstate(err: &StoreError) -> Option<String> {
    match err {
        StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

fn db_sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

async fn app_pool(owner: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

async fn admin_pool(owner: &PgPool, max: u32) -> PgPool {
    let options = ak_store::admin_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

async fn create_key(
    admin: &PgPool,
    tenant_id: TenantId,
    prefix: &str,
    secret: &str,
    owner: &str,
    scopes: &[&str],
) -> Uuid {
    let secret_sha256: String =
        sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
            .bind(secret)
            .fetch_one(admin)
            .await
            .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &NewApiKey {
            tenant_id,
            prefix: prefix.to_owned(),
            secret_sha256,
            owner: owner.to_owned(),
            label: format!("test-{prefix}"),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        },
    )
    .await
    .unwrap()
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<(String, serde_json::Value)> {
    sqlx::query_as("SELECT dedupe_key, payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_cannot_write_platform_halts_or_call_halt_functions_and_table_is_immutable(
    pool: PgPool,
) {
    let app = app_pool(&pool, 2).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let via = json!({});

    // La aplicación puede consultar el estado.
    let mut app_conn = app.acquire().await.unwrap();
    assert!(
        !platform_halts::is_halted(&mut app_conn, tenant)
            .await
            .unwrap()
    );
    assert!(
        platform_halts::latest(&mut app_conn, tenant)
            .await
            .unwrap()
            .is_none()
    );

    // La aplicación recibe 42501 al escribir en `platform_halts`.
    let insert_err = sqlx::query(
        "INSERT INTO platform_halts (tenant_id, action, reason, human)
         VALUES ($1, 'halt', 'x', 'bot')",
    )
    .bind(tenant.as_uuid())
    .execute(&mut *app_conn)
    .await
    .unwrap_err();
    assert_eq!(
        db_sqlstate(&insert_err).as_deref(),
        Some("42501"),
        "{insert_err}"
    );

    // La aplicación recibe 42501 al invocar cualquiera de las cuatro funciones.
    for err in [
        platform_halts::halt(&mut app_conn, tenant, &HumanId::new("bot"), "motivo", &via)
            .await
            .unwrap_err(),
        platform_halts::resume(&mut app_conn, tenant, &HumanId::new("bot"), None, &via)
            .await
            .unwrap_err(),
        platform_halts::halt_with_key(&mut app_conn, "prefijo000000001", "sec", "motivo", &via)
            .await
            .unwrap_err(),
        platform_halts::resume_with_key(&mut app_conn, "prefijo000000001", "sec", None, &via)
            .await
            .unwrap_err(),
    ] {
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    }

    // El dueño (en los tests hace de operador) crea una fila; ni la app ni el dueño pueden
    // mutarla o borrarla.
    let mut op = pool.acquire().await.unwrap();
    let outcome = platform_halts::halt(&mut op, tenant, &HumanId::new("ana"), "emergencia", &via)
        .await
        .unwrap();
    assert!(outcome.changed);

    for stmt in [
        "UPDATE platform_halts SET reason = 'editado'",
        "DELETE FROM platform_halts",
    ] {
        let app_err = sqlx::query(stmt).execute(&mut *app_conn).await.unwrap_err();
        assert_eq!(
            db_sqlstate(&app_err).as_deref(),
            Some("42501"),
            "{stmt}: {app_err}"
        );
        let owner_err = sqlx::query(stmt).execute(&mut *op).await.unwrap_err();
        assert_eq!(
            db_sqlstate(&owner_err).as_deref(),
            Some("42501"),
            "{stmt}: {owner_err}"
        );
    }

    assert!(
        platform_halts::is_halted(&mut app_conn, tenant)
            .await
            .unwrap()
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn halt_and_resume_with_key_enforce_auth_validation_idempotence_and_events(pool: PgPool) {
    let admin = admin_pool(&pool, 2).await;
    let app = app_pool(&pool, 2).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());

    let op_prefix = "a1b2c3d4e5f60001";
    let op_secret = "secreto-operador-valido-123456";
    let op_key_id = create_key(&admin, tenant, op_prefix, op_secret, "ana", &["operate"]).await;

    let read_prefix = "a1b2c3d4e5f60002";
    let read_secret = "secreto-lectura-123456";
    create_key(
        &admin,
        tenant,
        read_prefix,
        read_secret,
        "lector",
        &["read"],
    )
    .await;

    let rev_prefix = "a1b2c3d4e5f60003";
    let rev_secret = "secreto-revocado-123456";
    create_key(&admin, tenant, rev_prefix, rev_secret, "ex", &["operate"]).await;
    {
        let mut a = admin.acquire().await.unwrap();
        assert!(api_keys::revoke(&mut a, rev_prefix, "ana").await.unwrap());
    }

    let mut op = pool.acquire().await.unwrap();
    let empty_via = json!({});
    let direct_via = json!({"channel": "direct_db"});

    // Key inexistente, secreto incorrecto, revocada o sin scope `operate` → 42501.
    for (prefix, secret) in [
        ("deadbeef00000099", "cualquiera"),
        (op_prefix, "secreto-equivocado"),
        (rev_prefix, rev_secret),
        (read_prefix, read_secret),
    ] {
        let h_err = platform_halts::halt_with_key(&mut op, prefix, secret, "motivo", &empty_via)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&h_err).as_deref(),
            Some("42501"),
            "{prefix}: {h_err}"
        );
        let r_err = platform_halts::resume_with_key(&mut op, prefix, secret, None, &empty_via)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&r_err).as_deref(),
            Some("42501"),
            "{prefix}: {r_err}"
        );
    }

    // Validación de `reason` (vacío, solo espacios o > 500 chars) y de `via`.
    let too_long = "x".repeat(501);
    for bad_reason in ["", "   ", too_long.as_str()] {
        let err =
            platform_halts::halt_with_key(&mut op, op_prefix, op_secret, bad_reason, &empty_via)
                .await
                .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("22023"), "{err}");
    }
    let bad_via_err =
        platform_halts::halt_with_key(&mut op, op_prefix, op_secret, "ok", &json!(["no-objeto"]))
            .await
            .unwrap_err();
    assert_eq!(
        sqlstate(&bad_via_err).as_deref(),
        Some("22023"),
        "{bad_via_err}"
    );

    // Reanudar cuando nunca hubo parada es idempotente y devuelve campos nulos sin insertar ni emitir.
    let noop_resume =
        platform_halts::resume_with_key(&mut op, op_prefix, op_secret, None, &empty_via)
            .await
            .unwrap();
    assert!(!noop_resume.changed);
    assert_eq!(noop_resume.halt_id, None);
    assert_eq!(noop_resume.seq, None);
    assert_eq!(noop_resume.resumed_at, None);
    assert!(events_of(&pool, "platform.resumed").await.is_empty());

    // Parada inicial con `via = {}`.
    let halted =
        platform_halts::halt_with_key(&mut op, op_prefix, op_secret, "bucle de gasto", &empty_via)
            .await
            .unwrap();
    assert!(halted.changed);

    // Repetición idempotente: sin fila ni evento duplicados.
    let repeated_halt =
        platform_halts::halt_with_key(&mut op, op_prefix, op_secret, "otro motivo", &direct_via)
            .await
            .unwrap();
    assert!(!repeated_halt.changed);
    assert_eq!(repeated_halt.halt_id, halted.halt_id);
    assert_eq!(repeated_halt.seq, halted.seq);
    assert_eq!(repeated_halt.halted_at, halted.halted_at);

    let halted_events = events_of(&pool, "platform.halted").await;
    assert_eq!(halted_events.len(), 1);
    assert_eq!(
        halted_events[0].0,
        format!("platform.halted:{}", halted.halt_id)
    );
    assert_eq!(halted_events[0].1["halt_id"], halted.halt_id.to_string());
    assert_eq!(halted_events[0].1["seq"], halted.seq);
    assert_eq!(halted_events[0].1["human"], "ana");
    assert_eq!(halted_events[0].1["key_id"], op_key_id.to_string());
    assert_eq!(halted_events[0].1["key_prefix"], op_prefix);
    assert_eq!(halted_events[0].1["reason"], "bucle de gasto");
    assert_eq!(halted_events[0].1["via"], empty_via);
    assert_eq!(halted_events[0].1["notify"], "realtime");

    let mut app_conn = app.acquire().await.unwrap();
    let latest = platform_halts::latest(&mut app_conn, tenant)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.action, PlatformHaltAction::Halt);
    assert_eq!(latest.key_id, Some(op_key_id));
    assert_eq!(latest.key_prefix.as_deref(), Some(op_prefix));
    assert_eq!(latest.reason.as_deref(), Some("bucle de gasto"));

    // `reason` inválido al reanudar también falla.
    let bad_resume_reason =
        platform_halts::resume_with_key(&mut op, op_prefix, op_secret, Some("   "), &empty_via)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&bad_resume_reason).as_deref(), Some("22023"));

    // Reanudar con `via = {"channel": "direct_db"}`.
    let resumed = platform_halts::resume_with_key(
        &mut op,
        op_prefix,
        op_secret,
        Some("incidente mitigado"),
        &direct_via,
    )
    .await
    .unwrap();
    assert!(resumed.changed);
    assert!(resumed.halt_id.is_some());
    assert!(resumed.seq.unwrap() > halted.seq);

    // Repetición idempotente de reanudar.
    let repeated_resume =
        platform_halts::resume_with_key(&mut op, op_prefix, op_secret, None, &empty_via)
            .await
            .unwrap();
    assert!(!repeated_resume.changed);
    assert_eq!(repeated_resume.halt_id, resumed.halt_id);
    assert_eq!(repeated_resume.seq, resumed.seq);
    assert_eq!(repeated_resume.resumed_at, resumed.resumed_at);

    let resumed_events = events_of(&pool, "platform.resumed").await;
    assert_eq!(resumed_events.len(), 1);
    assert_eq!(
        resumed_events[0].0,
        format!("platform.resumed:{}", resumed.halt_id.unwrap())
    );
    assert_eq!(resumed_events[0].1["human"], "ana");
    assert_eq!(resumed_events[0].1["key_id"], op_key_id.to_string());
    assert_eq!(resumed_events[0].1["key_prefix"], op_prefix);
    assert_eq!(resumed_events[0].1["reason"], "incidente mitigado");
    assert_eq!(resumed_events[0].1["via"], direct_via);
    assert_eq!(resumed_events[0].1["notify"], "realtime");

    // Camino directo (sin key): deja `key_id` y `key_prefix` en `NULL`.
    let direct = platform_halts::halt(
        &mut op,
        tenant,
        &HumanId::new("mikel"),
        "respaldo",
        &direct_via,
    )
    .await
    .unwrap();
    assert!(direct.changed);
    let latest = platform_halts::latest(&mut app_conn, tenant)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.key_id, None);
    assert_eq!(latest.key_prefix, None);
    assert_eq!(latest.via, direct_via);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_halt_and_resume_never_leave_two_consecutive_halts(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let mut handles = Vec::new();
    for i in 0..16_usize {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            let mut conn = pool.acquire().await.unwrap();
            let human = HumanId::new(format!("op-{i}"));
            let via = json!({});
            if i % 2 == 0 {
                let _ = platform_halts::halt(&mut conn, tenant, &human, "concurrencia", &via)
                    .await
                    .unwrap();
            } else {
                let _ = platform_halts::resume(&mut conn, tenant, &human, None, &via)
                    .await
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM platform_halts WHERE tenant_id = $1 ORDER BY seq ASC",
    )
    .bind(tenant.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!actions.is_empty());
    assert_eq!(actions[0], "halt");
    for pair in actions.windows(2) {
        assert_ne!(
            pair[0], pair[1],
            "el advisory lock debe impedir dos acciones iguales seguidas: {actions:?}"
        );
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verify_app_privileges_rejects_member_of_agentkernel_operator(pool: PgPool) {
    let role = format!("ak_test_op_{}", Uuid::new_v4().simple());
    let password = "ak_test_op_password_123";
    let db = pool.connect_options().get_database().unwrap().to_owned();

    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{password}' \
         NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS \
         IN ROLE agentkernel_operator"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!("GRANT CONNECT ON DATABASE \"{db}\" TO {role}"))
        .execute(&pool)
        .await
        .unwrap();

    let op_options = pool
        .connect_options()
        .as_ref()
        .clone()
        .username(&role)
        .password(password);
    let op_pool = ak_store::connect_with(op_options, 1).await;
    let check_result = match op_pool {
        Ok(p) => {
            let res = ak_store::verify_app_privileges(&p).await;
            p.close().await;
            res
        }
        Err(e) => Err(e),
    };

    // Limpieza garantizada antes de afirmar el resultado.
    let _ = sqlx::query(&format!("REVOKE CONNECT ON DATABASE \"{db}\" FROM {role}"))
        .execute(&pool)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
        .execute(&pool)
        .await;

    let err = check_result.unwrap_err();
    assert!(
        matches!(err, StoreError::OperatorAppUser(ref u) if u == &role),
        "{err}"
    );
    assert!(!err.to_string().contains(password), "{err}");
}
