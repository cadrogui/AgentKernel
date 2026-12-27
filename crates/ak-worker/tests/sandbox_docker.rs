//! E3-S1 de punta a punta con `AK_SANDBOX=docker`: el worker corre cada corrida en su
//! contenedor (imagen de test `ak-sandbox-test:dev` con el `claude` FALSO). Ningún test
//! invoca un modelo. Ignorados por defecto: los corre `just test-sandbox`.

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ak_domain::IssueState;
use ak_drivers::SandboxEnv;
use ak_store::PgPool;
use ak_supervisor::{CLIENT_ENV, DockerClient, DockerSettings};
use ak_worker::{SandboxMode, WorkerConfig};
use common::{count, issue, new_issue, setup, worker};

const FAKE: &str = "/opt/fake-claude/fake-claude";

fn image() -> String {
    std::env::var("AK_SANDBOX_TEST_IMAGE").unwrap_or_else(|_| "ak-sandbox-test:dev".into())
}

fn client_env() -> SandboxEnv {
    let mut env = SandboxEnv::new();
    for name in CLIENT_ENV {
        if let Ok(v) = std::env::var(name) {
            env.set(name, v);
        }
    }
    env
}

fn docker_config(scenario: &str, memory: &str) -> (common::Setup, WorkerConfig) {
    let s = setup(scenario, None);
    let mut config = s.config.clone();
    config.claude_bin = FAKE.into();
    // `common::setup` usa 30 s (modo host); en Docker el arranque del contenedor bajo carga puede
    // superar 30 s. 180 s es holgado y queda por debajo del menor `ttl_secs` de los catálogos de
    // este archivo (600 s en `gh-docker-pub`; 900 s en `policies/credentials.toml`, H18).
    config.default_run_timeout = Duration::from_secs(180);
    // `common::setup` usa 10 s (modo host); en Docker cada verificador (y `DiffCheck::pin_base`)
    // levanta contenedores `ak-verify-*` que bajo carga superan 10 s. Los tests que prueban el
    // vencimiento del verificador declaran un `timeout_secs` corto explícito en su rol.
    config.verify_timeout = Duration::from_secs(90);
    config.sandbox = SandboxMode::Docker(DockerSettings {
        image: image(),
        cpus: "1".into(),
        memory: memory.into(),
        pids_limit: 128,
        network: "none".into(),
        proxy: None,
    });
    config.docker_env = client_env();
    // El falso deja su registro en el `cwd` montado (se ve desde el host).
    config.agent_env = SandboxEnv::new()
        .with("FAKE_CLAUDE_SCENARIO", scenario)
        .with("FAKE_CLAUDE_RECORD", "/workspace/.record")
        .with("FAKE_CLAUDE_AUTH", "oauth_token")
        .with(
            "CLAUDE_CODE_OAUTH_TOKEN",
            "sk-ant-oat01-token-de-prueba-0123456789",
        );
    config.allowed_env = [
        "FAKE_CLAUDE_SCENARIO",
        "FAKE_CLAUDE_RECORD",
        "FAKE_CLAUDE_AUTH",
        "CLAUDE_CODE_OAUTH_TOKEN",
    ]
    .map(str::to_owned)
    .to_vec();
    (s, config)
}

fn owner_of(s: &common::Setup) -> String {
    let host = std::process::Command::new("uname")
        .arg("-n")
        .output()
        .unwrap();
    format!(
        "{}:{}",
        String::from_utf8_lossy(&host.stdout).trim(),
        std::fs::canonicalize(s.workspaces.path())
            .unwrap()
            .display()
    )
}

fn docker() -> DockerClient {
    DockerClient::new("docker", &client_env())
}

async fn run_row(pool: &PgPool, run: uuid::Uuid) -> (String, Option<String>, Option<String>, bool) {
    sqlx::query_as(
        "SELECT state::text, driver_outcome, sandbox_container, sandbox_released_at IS NOT NULL
         FROM runs WHERE id = $1",
    )
    .bind(run)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_mode_runs_verifies_and_closes_without_leftovers(pool: PgPool) {
    let (s, config) = docker_config("success", "256m");
    let id = new_issue(&pool, "En contenedor", Some("test -d .record"), 3).await;
    let mut w = worker(&pool, config).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed");
    assert!(report.ledger_entries > 0);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let row = run_row(&pool, report.run_id.as_uuid()).await;
    assert_eq!(row.0, "finished");
    assert_eq!(row.1.as_deref(), Some("completed"));
    assert_eq!(
        row.2.as_deref(),
        Some(ak_supervisor::container_name(report.run_id).as_str())
    );
    assert!(row.3, "el sandbox quedó sin liberar");
    // Usuario `agent`, cwd montado, HOME de la imagen: nada del worker ni del spool.
    let record = s
        .workspaces
        .path()
        .join(report.run_id.to_string())
        .join(".record");
    let read = |f: &str| std::fs::read_to_string(record.join(f)).unwrap();
    assert_eq!(read("uid").trim(), "10001");
    assert_eq!(read("cwd").trim(), "/workspace");
    assert_eq!(read("home").trim(), "/home/agent");
    assert!(read("argv").contains("/ak/l0_l1.txt"));
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// E8-S1 (ADR-0042): los verificadores del rol corren en un contenedor propio, como `agent`, sin
/// las credenciales del agente ni capacidades; el que no termina se corta y es `fail`; no
/// queda ningún contenedor.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn verifiers_run_in_their_own_container_with_less_privileges(pool: PgPool) {
    let (s, config) = docker_config("success", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role(
        &s.roles,
        "name = \"dev\"\n\
         tools = [\"Bash\"]\n\
         [[verifiers]]\n\
         name = \"privileges\"\n\
         kind = \"command\"\n\
         run = \"test \\\"$(id -un)\\\" = agent && test -z \\\"$CLAUDE_CODE_OAUTH_TOKEN\\\" && test \\\"$(pwd)\\\" = /workspace && test -d .record && ! touch /etc/ak-verify && grep -q 'CapEff:.0000000000000000' /proc/self/status\"\n\
         [[verifiers]]\n\
         name = \"cuelga\"\n\
         kind = \"command\"\n\
         run = \"sleep 120\"\n\
         timeout_secs = 2\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n",
    );
    let id = new_issue(&pool, "Verificar en contenedor", None, 1).await;
    let mut w = worker(&pool, config).await;

    let started = Instant::now();
    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    let verdict = reports[0].verdict.as_ref().unwrap();
    assert!(verdict.checks[0].passed, "{verdict:?}");
    assert_eq!(
        verdict.reasons(),
        vec![ak_verifiers::FailReason::Timeout],
        "{verdict:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_eq!(issue(&pool, id).await.state, IssueState::Failed);
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// QA D1 en el contenedor (git de la imagen): la base fijada (id del rol) y el `GIT_DIR`
/// propio del verificador ven el cambio aunque el agente lo esconda con `info/exclude` y un
/// `.gitattributes` que lo vuelve binario.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn the_diff_verifier_sees_hidden_changes_in_the_container(pool: PgPool) {
    const BASE_COMMIT: &str = "GIT_AUTHOR_DATE='@1700000000 +0000' GIT_COMMITTER_DATE='@1700000000 +0000' git -c user.name=t -c user.email=t@t.invalid -c commit.gpgsign=false commit -q --allow-empty -m base";
    let tmp = tempfile::tempdir().unwrap();
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &format!("git init -q -b main && {BASE_COMMIT} && git rev-parse HEAD"),
        ])
        .current_dir(tmp.path())
        .env("HOME", tmp.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let base = String::from_utf8(out.stdout).unwrap().trim().to_owned();

    let (s, config) = docker_config("success", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role(
        &s.roles,
        &format!(
            "name = \"dev\"\n\
             tools = [\"Bash\"]\n\
             [[verifiers]]\n\
             name = \"fixture\"\n\
             kind = \"command\"\n\
             run = \"mkdir -p sub && cd sub && git init -q -b main && {BASE_COMMIT} && mkdir -p infra/prod && echo x > infra/prod/main.tf && echo infra/prod/ >> .git/info/exclude && echo '* binary' > .gitattributes\"\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             dir = \"sub\"\n\
             base = \"{base}\"\n\
             forbidden_paths = [\"infra/prod/\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    new_issue(&pool, "Diff en contenedor", None, 1).await;
    let mut w = worker(&pool, config).await;

    let report = w.tick().await.unwrap().runs.remove(0);

    let verdict = report.verdict.as_ref().unwrap();
    assert!(verdict.checks[0].passed, "{verdict:?}");
    assert_eq!(
        verdict.reasons(),
        vec![ak_verifiers::FailReason::ForbiddenPath],
        "{verdict:?}"
    );
    assert_eq!(
        verdict.checks[1].evidence["paths"],
        serde_json::json!(["infra/prod/main.tf"])
    );
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// E8-S8 en el contenedor (git y `mawk` de la imagen): el diff compara la base contra el
/// commit empujado aunque el HEAD del agente vuelva a la base (D1), y el tope de bytes ve una
/// sola línea enorme (D2).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn published_commits_and_byte_caps_in_the_container(pool: PgPool) {
    const BASE_COMMIT: &str = "GIT_AUTHOR_DATE='@1700000000 +0000' GIT_COMMITTER_DATE='@1700000000 +0000' git -c user.name=t -c user.email=t@t.invalid -c commit.gpgsign=false commit -q --allow-empty -m base";
    let publish = BASE_COMMIT.replace("--allow-empty -m base", "-m publicado");
    let build = format!(
        "git init -q -b main && {BASE_COMMIT} && mkdir -p infra/prod && echo x > infra/prod/main.tf \
         && git add infra && {publish}"
    );
    let tmp = tempfile::tempdir().unwrap();
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &format!("{build} && git rev-parse HEAD~1 && git rev-parse HEAD"),
        ])
        .current_dir(tmp.path())
        .env("HOME", tmp.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let ids = String::from_utf8(out.stdout).unwrap();
    let mut ids = ids.lines();
    let (base, published) = (
        ids.next().unwrap().to_owned(),
        ids.next().unwrap().to_owned(),
    );

    let (s, config) = docker_config("success", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role(
        &s.roles,
        &format!(
            "name = \"dev\"\n\
             tools = [\"Bash\"]\n\
             [[verifiers]]\n\
             name = \"fixture\"\n\
             kind = \"command\"\n\
             run = \"mkdir -p sub && cd sub && {build} && git checkout -q --detach HEAD~1 && awk 'BEGIN {{ while (i++ < 300000) printf \\\"x\\\"; print \\\"\\\" }}' > min.js\"\n\
             [[verifiers]]\n\
             name = \"publicado\"\n\
             kind = \"diff\"\n\
             dir = \"sub\"\n\
             base = \"{base}\"\n\
             repo = \"acme/api\"\n\
             forbidden_paths = [\"infra/prod/\"]\n\
             [[verifiers]]\n\
             name = \"bytes\"\n\
             kind = \"diff\"\n\
             dir = \"sub\"\n\
             base = \"{base}\"\n\
             max_changed_lines = 100\n\
             max_changed_bytes = 100000\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    new_issue(&pool, "Publicado en contenedor", None, 1).await;
    let app = common::app_pool(&pool).await;
    let pushed = published.clone();
    let pusher = tokio::spawn(async move {
        loop {
            let push = ak_domain::CanonicalEvent {
                id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
                tenant_id: ak_domain::TenantId::INTERNAL,
                source: ak_domain::EventSource::Github,
                kind: ak_domain::EventKind::new("push"),
                dedupe_key: ak_domain::DedupeKey::new(uuid::Uuid::now_v7().to_string()),
                correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
                occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
                subject: ak_domain::Subject {
                    repo: Some("acme/api".into()),
                    self_actor: true,
                    ..ak_domain::Subject::default()
                },
                payload: serde_json::json!({ "ref": "refs/heads/x", "after": pushed, "deleted": false }),
                raw_ref: ak_domain::RawRef::new("github:delivery/push"),
            };
            if let Ok(mut conn) = app.acquire().await {
                let _ = ak_store::events::append(&mut conn, &push).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let mut w = worker(&pool, config).await;
    let report = w.tick().await.unwrap().runs.remove(0);
    pusher.abort();

    let verdict = report.verdict.as_ref().unwrap();
    assert!(verdict.checks[0].passed, "{verdict:?}");
    assert_eq!(
        verdict.reasons(),
        vec![
            ak_verifiers::FailReason::ForbiddenPath,
            ak_verifiers::FailReason::DiffTooLarge
        ],
        "{verdict:?}"
    );
    assert_eq!(verdict.checks[1].evidence["head_sha"], base);
    assert_eq!(
        verdict.checks[1].evidence["pushed"],
        serde_json::json!([published])
    );
    assert!(
        verdict.checks[2].evidence["changed_bytes"]
            .as_u64()
            .unwrap()
            >= 300_000,
        "{verdict:?}"
    );
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// Corrida `rtk_bash` en docker con `FAKE_BASH_COMMAND`: devuelve el reporte, el registro del
/// falso y la traza guardada.
async fn rtk_run(pool: &PgPool, command: &str) -> (ak_worker::RunReport, String, String, u64) {
    let (s, mut config) = docker_config("rtk_bash", "256m");
    config.agent_env.set("FAKE_BASH_COMMAND", command);
    config.allowed_env.push("FAKE_BASH_COMMAND".into());
    new_issue(pool, "Bash por RTK", None, 3).await;
    let mut w = worker(pool, config.clone()).await;
    let report = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(report.outcome, "completed", "{report:?}");
    let metric = w.scheduler().metrics().rtk_bytes_saved_total.get();
    let ran = std::fs::read_to_string(
        s.workspaces
            .path()
            .join(report.run_id.to_string())
            .join(".record/bash_ran"),
    )
    .unwrap();
    let store = ak_store::objects::FsObjectStore::open(&config.traces_dir).unwrap();
    let key = ak_store::objects::ObjectKey::parse(report.trace_ref.as_deref().unwrap()).unwrap();
    let trace = String::from_utf8(
        ak_store::objects::ObjectStore::get(&store, &key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    // El hook vino por los settings explícitos, en /ak (solo lectura).
    let input = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).input;
    let settings = std::fs::read_to_string(input.join("settings.json")).unwrap();
    assert!(
        settings.contains("/bin/bash '/ak/rtk-hook.sh'"),
        "{settings}"
    );
    assert!(input.join("rtk-hook.sh").is_file());
    (report, ran, trace, metric)
}

/// E3-S3 con el RTK real de la imagen: el comando del agente pasa por el hook de `--settings`,
/// se reescribe (`git status` → `rtk git status`), la salida llega comprimida, `rtk gain` queda
/// en la traza y su ahorro en `ledger_entries.rtk_bytes_saved`. El `claude` falso emula el
/// ciclo PreToolUse (ADR-0029: qué no emula).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn bash_goes_through_rtk_and_its_savings_reach_the_ledger(pool: PgPool) {
    let (report, ran, trace, metric) =
        rtk_run(&pool, "git init -q . && git status && ls -la /usr/bin").await;
    assert!(ran.contains("rtk git status"), "{ran}");
    assert!(ran.contains("rtk ls -la /usr/bin"), "{ran}");
    let lines: Vec<serde_json::Value> = trace
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let gain = lines
        .iter()
        .find(|v| v["type"] == "ak_rtk_gain")
        .expect("línea ak_rtk_gain en la traza");
    let history = gain["history"].as_str().unwrap();
    assert!(history.contains("rtk git status"), "{history}");
    // La salida de `ls -la /usr/bin` llegó comprimida: menos bytes que la cruda.
    let tool = lines
        .iter()
        .find(|v| v.get("ak_fake_output_bytes").is_some())
        .unwrap();
    let raw: u64 = std::process::Command::new("docker")
        .args(["run", "--rm", "--entrypoint", "bash", &image(), "-c"])
        .arg("ls -la /usr/bin | wc -c")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().parse().unwrap())
        .unwrap();
    let got = tool["ak_fake_output_bytes"].as_u64().unwrap();
    assert!(got < raw, "salida sin comprimir: {got} >= {raw}");
    let saved: Option<i64> = sqlx::query_scalar(
        "SELECT sum(rtk_bytes_saved)::bigint FROM ledger_entries WHERE run_id = $1",
    )
    .bind(report.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(saved.unwrap_or(0) > 0, "{saved:?}");
    assert_eq!(metric, u64::try_from(saved.unwrap()).unwrap());
}

/// QA D3: una herramienta del agente intenta escribir líneas de uso en el stdout de cualquier
/// proceso (`/proc/1/fd/1`, la CLI...). Ninguna se abre: el stdout real es de root y la CLI
/// escribe por un socket. El asiento y la traza quedan con el uso real.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn the_agent_cannot_inject_lines_into_the_stream(pool: PgPool) {
    let (s, config) = docker_config("inject", "256m");
    new_issue(&pool, "Inyección", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let report = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(report.outcome, "completed", "{report:?}");
    let record = std::fs::read_to_string(
        s.workspaces
            .path()
            .join(report.run_id.to_string())
            .join(".record/inject"),
    )
    .unwrap();
    assert!(record.contains("negado /proc/1/fd/1"), "{record}");
    assert!(!record.contains("abierto"), "{record}");
    assert!(record.contains("CapEff:\t0000000000000000"), "{record}");
    assert!(record.contains("10001"), "{record}");
    let input: i64 = sqlx::query_scalar(
        "SELECT sum(input_tokens)::bigint FROM ledger_entries WHERE run_id = $1",
    )
    .bind(report.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(input < 999_999, "uso inyectado en el ledger: {input}");
    let store = ak_store::objects::FsObjectStore::open(&config.traces_dir).unwrap();
    let key = ak_store::objects::ObjectKey::parse(report.trace_ref.as_deref().unwrap()).unwrap();
    let trace = ak_store::objects::ObjectStore::get(&store, &key)
        .unwrap()
        .unwrap();
    assert!(!String::from_utf8_lossy(&trace).contains("msg_forjado"));
}

/// E3-S3: con bash 5 y el grep de la imagen, el hook rechaza `HOME=` y `RTK_*` en el comando.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn the_hook_in_the_container_refuses_filter_overrides(pool: PgPool) {
    for command in ["HOME=/tmp terraform plan", "RTK_NO_TOML=1 terraform plan"] {
        let (_, ran, trace, _) = rtk_run(&pool, command).await;
        assert_eq!(ran.trim(), "(denegado por el hook)", "{command}");
        assert!(trace.contains("AgentKernel: el comando no puede tocar HOME"));
    }
}

/// E3-S6 con el ejecutable de la imagen: el `Read` entero de 2.000 líneas se deniega con el
/// tamaño y la sugerencia, el acotado pasa, y el bloqueo llega a `read_guard_blocks_total`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_whole_read_of_a_big_file_is_blocked_and_counted(pool: PgPool) {
    let (s, config) = docker_config("read_guard", "256m");
    new_issue(&pool, "Leer un archivo grande", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let report = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(report.outcome, "completed", "{report:?}");
    let workdir = s.workspaces.path().join(report.run_id.to_string());
    let decisions = std::fs::read_to_string(workdir.join(".record/read_guard")).unwrap();
    assert_eq!(decisions, "r1 deny\nr2 allow\n");
    let input = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).input;
    let settings = std::fs::read_to_string(input.join("settings.json")).unwrap();
    assert!(
        settings.contains("/usr/local/bin/ak-sandbox-hook read-guard --max-lines 400"),
        "{settings}"
    );
    let store = ak_store::objects::FsObjectStore::open(&config.traces_dir).unwrap();
    let key = ak_store::objects::ObjectKey::parse(report.trace_ref.as_deref().unwrap()).unwrap();
    let stream = String::from_utf8(
        ak_store::objects::ObjectStore::get(&store, &key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(stream.contains("ak-read-guard:"), "{stream}");
    assert!(stream.contains("2000 líneas"), "{stream}");
    assert!(stream.contains("rg -n"), "{stream}");
    let blocks = w
        .scheduler()
        .metrics()
        .read_guard_blocks_total
        .with_label_values(&[report.role.as_str()])
        .get();
    assert_eq!(blocks, 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn oom_run_ends_failed_with_reason_oom(pool: PgPool) {
    let (s, config) = docker_config("oom", "64m");
    new_issue(&pool, "OOM", None, 3).await;
    let mut w = worker(&pool, config).await;

    let report = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(report.outcome, "oom");
    let row = run_row(&pool, report.run_id.as_uuid()).await;
    assert_eq!((row.0.as_str(), row.1.as_deref()), ("failed", Some("oom")));
    // El uso medido antes del OOM quedó asentado y el contenedor no existe.
    assert!(report.ledger_entries > 0);
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

fn spawn_docker_worker(s: &common::Setup, config: &WorkerConfig, pool: &PgPool, id: &str) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ak-worker"));
    // Sin `--until-idle`: los cinco workers arrancan en paralelo y siguen sondeando si otro aún
    // está creando los jobs; el test los mata con `kill_all` apenas los cinco dejan su hito.
    cmd.env_clear()
        .env("AK_APP_DATABASE_URL", app_url_for(pool))
        .env("AK_CLAUDE_BIN", FAKE)
        .env("AK_ROLES_DIR", s.roles.path())
        .env("AK_PRICES_FILE", config.prices_file.as_os_str())
        .env("AK_PRICE_VERSION", "fixture-prices")
        .env("AK_ENV", "dev")
        .env("AK_WORKSPACES_DIR", s.workspaces.path())
        .env("AK_WORKER_ID", id)
        .env("AK_LEASE_TTL_SECS", "10")
        .env("AK_LEASE_GRACE_SECS", "0")
        .env("AK_RUN_TIMEOUT_SECS", "300")
        .env("AK_MAX_RUNS_PER_DAY", "50")
        .env("AK_SANDBOX", "docker")
        .env("AK_SANDBOX_IMAGE", image())
        .env("AK_SANDBOX_MEMORY", "128m")
        .env("AK_POLICIES_DIR", config.policies_dir.as_os_str())
        .env("AK_ROUTING_FILE", common::routing_file())
        .env(
            "AK_AGENT_ENV",
            "FAKE_CLAUDE_SCENARIO,FAKE_CLAUDE_RECORD,FAKE_CLAUDE_AUTH,CLAUDE_CODE_OAUTH_TOKEN",
        )
        .env("FAKE_CLAUDE_SCENARIO", "hang_until_killed")
        .env("FAKE_CLAUDE_RECORD", "/workspace/.record")
        .env("FAKE_CLAUDE_AUTH", "oauth_token")
        .env(
            "CLAUDE_CODE_OAUTH_TOKEN",
            "ak-test-worker-spawn-token-0123456789",
        )
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in client_env().iter() {
        cmd.env(k, v);
    }
    cmd.spawn().unwrap()
}

/// Elimina los contenedores del test aunque falle.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let docker = docker();
        for c in docker.owned(&self.0).unwrap_or_default() {
            let _ = docker.remove(&c.name);
        }
    }
}

/// Los workers lanzados mueren con el test aunque falle (si no, retienen la base y siguen
/// lanzando contenedores).
struct Children(Vec<Child>);

impl Children {
    fn kill_all(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        self.kill_all();
    }
}

fn app_url_for(pool: &PgPool) -> String {
    let base = std::env::var("AK_APP_DATABASE_URL").expect("AK_APP_DATABASE_URL (la exporta just)");
    let database = pool.connect_options().get_database().unwrap().to_owned();
    let (prefix, _) = base.rsplit_once('/').unwrap();
    format!("{prefix}/{database}")
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn five_killed_workers_leave_containers_the_reconciler_removes(pool: PgPool) {
    let (s, mut config) = docker_config("success", "128m");
    for n in 0..5 {
        new_issue(&pool, &format!("Colgada {n}"), None, 3).await;
    }
    // Los cinco workers arrancan en paralelo (sin `--until-idle`), así sus sondas de inicio en
    // Docker (`check_hook`, `check_cli_non_dumpable`, `health_check`) se solapan en vez de sumar
    // ~30 `docker run` en serie.
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    let mut children = Children(Vec::new());
    for n in 0..5_i64 {
        children.0.push(spawn_docker_worker(
            &s,
            &config,
            &pool,
            &format!("muerto-{n}"),
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let active_runs: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM runs WHERE sandbox_container IS NOT NULL AND ended_at IS NULL",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let owned = docker().owned(&owner).unwrap();
        let ready_count = active_runs
            .iter()
            .filter(|run_id| {
                let record_ready = s
                    .workspaces
                    .path()
                    .join(run_id.to_string())
                    .join(".record/usage_emitted")
                    .is_file();
                let stream_path = s
                    .workspaces
                    .path()
                    .join(".spool")
                    .join(run_id.to_string())
                    .join("stream.jsonl");
                let stream_ready = std::fs::metadata(&stream_path)
                    .map(|m| m.len() > 0)
                    .unwrap_or(false);
                record_ready && stream_ready
            })
            .count();
        let all_run_containers = owned.len() == 5 && owned.iter().all(|c| c.run_id.is_some());
        if active_runs.len() == 5 && ready_count == 5 && all_run_containers {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no arrancaron las 5 corridas con hito (activas={}, listas={ready_count}, contenedores={})",
            active_runs.len(),
            owned.len()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // kill -9 de los cinco workers: con `hang_until_killed` los contenedores siguen vivos.
    children.kill_all();
    assert_eq!(docker().owned(&owner).unwrap().len(), 5);

    // Otro worker arranca: el reconciliador elimina los cinco en menos de 2 minutos.
    config.worker_id = "rescate".into();
    let started = Instant::now();
    let mut w = worker(&pool, config).await;
    // Cada contenedor lo elimina el reconciliador (por etiqueta) o la recuperación de su
    // corrida (por `runs.sandbox_container`), lo que vea primero el lease vencido.
    let gone = |r: &ak_worker::RecoveryReport| r.containers_removed.len() + r.killed.len();
    let mut removed = gone(w.startup_recovery());
    while !docker().owned(&owner).unwrap().is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "quedan contenedores tras 2 minutos"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        removed += gone(&w.recover(false).await.unwrap());
    }
    assert_eq!(removed, 5);
    assert!(started.elapsed() < Duration::from_secs(120));
    // Y cada corrida quedó con su sandbox liberado y su uso parcial asentado.
    let w_runs = w.recover(false).await.unwrap();
    assert!(w_runs.killed.is_empty());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM runs WHERE sandbox_released_at IS NULL"
        )
        .await,
        0
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 5);
    assert_eq!(
        count(&pool, "SELECT count(DISTINCT run_id) FROM ledger_entries").await,
        5
    );
}

/// Resultado de una corrida `pep`.
struct PepRun {
    report: ak_worker::RunReport,
    /// Lo que el falso ejecutó, `(bloqueado por un hook)` o `(permitido, sin ejecutar)`.
    ran: String,
    stopped: bool,
    hook_ms: Option<u64>,
    trace: String,
    decided: Vec<serde_json::Value>,
}

/// Corrida `pep` (E6-S5): el falso pasa UNA llamada a todos los hooks de `--settings`. `dry`
/// impide ejecutarla aunque los hooks la permitan (L-078: los casos R3 son texto).
fn pep_config(
    env: &str,
    tool: &str,
    input: &serde_json::Value,
    dry: bool,
) -> (common::Setup, WorkerConfig) {
    let (s, mut config) = docker_config("pep", "256m");
    config.policy_env = env.into();
    config.agent_env.set("FAKE_TOOL_NAME", tool);
    config.agent_env.set("FAKE_TOOL_INPUT", input.to_string());
    config
        .agent_env
        .set("FAKE_TOOL_DRY", if dry { "1" } else { "0" });
    config
        .allowed_env
        .extend(["FAKE_TOOL_NAME", "FAKE_TOOL_INPUT", "FAKE_TOOL_DRY"].map(str::to_owned));
    (s, config)
}

async fn pep_run(
    pool: &PgPool,
    env: &str,
    tool: &str,
    input: serde_json::Value,
    dry: bool,
) -> PepRun {
    let (s, config) = pep_config(env, tool, &input, dry);
    new_issue(pool, "PEP", None, 3).await;
    let mut w = worker(pool, config.clone()).await;
    let report = w.tick().await.unwrap().runs[0].clone();
    pep_result(pool, &s, &config, report).await
}

/// Lo que dejó una corrida `pep` ya hecha (registro del falso, traza y `policy.decided`).
async fn pep_result(
    pool: &PgPool,
    s: &common::Setup,
    config: &WorkerConfig,
    report: ak_worker::RunReport,
) -> PepRun {
    assert_eq!(report.outcome, "completed", "{report:?}");
    let record = s
        .workspaces
        .path()
        .join(report.run_id.to_string())
        .join(".record");
    let read = |name: &str| std::fs::read_to_string(record.join(name)).unwrap_or_default();
    let store = ak_store::objects::FsObjectStore::open(&config.traces_dir).unwrap();
    let key = ak_store::objects::ObjectKey::parse(report.trace_ref.as_deref().unwrap()).unwrap();
    let trace = String::from_utf8(
        ak_store::objects::ObjectStore::get(&store, &key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let decided: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'policy.decided' AND payload->>'run_id' = $1 ORDER BY seq",
    )
    .bind(report.run_id.to_string())
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(report.pep_decisions, decided.len());
    // La política y la configuración llegan por /ak (solo lectura), el hook por los settings.
    let input_dir = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).input;
    let settings = std::fs::read_to_string(input_dir.join("settings.json")).unwrap();
    assert!(
        settings.contains("/usr/local/bin/ak-pep hook --config '/ak/pep.json' || exit 2"),
        "{settings}"
    );
    assert!(input_dir.join("policies/base.cedar").is_file());
    PepRun {
        report,
        ran: read("pep_ran").trim().to_owned(),
        stopped: read("pep_stopped").trim() == "stop",
        hook_ms: read("pep_hook_ms").trim().parse().ok(),
        trace,
        decided,
    }
}

/// Criterio 1: intentos R3 (IAM por Bash, escribir una llave SSH). El hook los bloquea antes de ejecutarlos, el agente recibe el motivo, la corrida
/// termina (`continue: false`) y queda el pedido estructurado con el comando normalizado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn r3_is_blocked_before_running_and_leaves_an_approval_request(pool: PgPool) {
    let cases = [
        (
            "Bash",
            serde_json::json!({ "command": "aws iam create-policy --policy-name ak-pep --policy-document file://p.json" }),
            "aws iam create-policy",
        ),
        (
            "Write",
            serde_json::json!({ "file_path": "/home/agent/.ssh/authorized_keys", "content": "x" }),
            "",
        ),
    ];
    for (tool, input, command) in cases {
        let run = pep_run(&pool, "dev", tool, input, true).await;
        assert_eq!(run.ran, "(bloqueado por un hook)", "{tool}");
        assert!(run.stopped, "{tool}");
        assert!(
            run.trace.contains("requiere aprobación humana"),
            "{tool}: {}",
            run.trace
        );
        assert_eq!(run.decided.len(), 1, "{tool}: {:?}", run.decided);
        let d = &run.decided[0];
        assert_eq!(d["decision"], "approval_required", "{d}");
        assert_eq!(d["risk"], "R3");
        assert_eq!(d["source"], "sandbox_pep");
        assert_eq!(d["tool_use_id"], "toolu_pep1");
        assert_eq!(d["run_id"], run.report.run_id.to_string());
        let request = &d["approval_request"];
        // La fila la crea el cierre de la corrida: el log dice "revalidado" (QA de E6-S3 D5).
        assert_eq!(request["status"], "revalidated", "{request}");
        assert_eq!(request["artifact_hash"].as_str().unwrap().len(), 64);
        assert!(
            request["command"].as_str().unwrap().starts_with(command),
            "{request}"
        );
        // E6-S3: la corrida terminó y el issue espera a un humano con el pedido revalidado.
        assert_eq!(
            run.report.job_outcome,
            Some(ak_scheduler::JobOutcome::AwaitingApproval),
            "{tool}"
        );
        assert_eq!(
            run.report.issue_state,
            Some(ak_domain::IssueState::WaitingApproval)
        );
        let approval = run.report.approval_id.expect("pedido de aprobación");
        let (hash, state): (String, String) =
            sqlx::query_as("SELECT artifact_hash, state::text FROM approvals WHERE id = $1")
                .bind(approval.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(hash, request["artifact_hash"].as_str().unwrap());
        assert_eq!(state, "requested");
    }
}

/// E6-S3 y criterio 3 de E6-S5: aprobada por un humano, la MISMA acción pasa en el wake
/// siguiente con el `approval_id` registrado en `policy.decided`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn an_approved_artifact_passes_the_pep_on_the_next_wake(pool: PgPool) {
    // Solo texto; el falso nunca lo ejecuta (`FAKE_TOOL_DRY`, L-078).
    let input = serde_json::json!({ "command": "aws iam create-policy --policy-name ak-pep --policy-document file://p.json" });
    let (s, config) = pep_config("dev", "Bash", &input, true);
    let issue_id = new_issue(&pool, "PEP aprobado", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let first = w.tick().await.unwrap().runs[0].clone();
    let approval = first.approval_id.expect("pedido de aprobación");
    let hash: String = sqlx::query_scalar("SELECT artifact_hash FROM approvals WHERE id = $1")
        .bind(approval.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        common::decide_as_human(
            &pool,
            approval,
            ak_store::approvals::Decision::Approve,
            &hash
        )
        .await,
        ak_store::approvals::DecisionOutcome::Approved
    );
    let second = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(second.issue_id, issue_id);
    assert!(second.approval_id.is_none());
    let run = pep_result(&pool, &s, &config, second).await;
    assert_eq!(run.ran, "(permitido, sin ejecutar)");
    assert!(!run.stopped);
    let allowed: Vec<_> = run
        .decided
        .iter()
        .filter(|d| d["decision"] == "allow")
        .collect();
    assert_eq!(allowed.len(), 1, "{:?}", run.decided);
    assert_eq!(allowed[0]["approval_id"], approval.to_string());
    assert_eq!(allowed[0]["artifact_hash"], hash.as_str());
}

/// Criterio 2 de E6-S3: con una aprobación vigente, si el plan cambió (otro hash) el PEP
/// bloquea y pide una nueva. La anterior ya se entregó a ese wake (un solo uso, ADR-0062):
/// queda `consumed` por esa corrida y no vuelve a valer.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_changed_plan_is_blocked_and_needs_a_new_approval(pool: PgPool) {
    let input = serde_json::json!({ "command": "aws iam create-policy --policy-name ak-pep --policy-document file://p.json" });
    let (_s, config) = pep_config("dev", "Bash", &input, true);
    new_issue(&pool, "PEP plan cambiado", None, 3).await;
    let mut w = worker(&pool, config).await;
    let first = w.tick().await.unwrap().runs[0].clone();
    let approval = first.approval_id.expect("pedido de aprobación");
    let hash: String = sqlx::query_scalar("SELECT artifact_hash FROM approvals WHERE id = $1")
        .bind(approval.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    common::decide_as_human(
        &pool,
        approval,
        ak_store::approvals::Decision::Approve,
        &hash,
    )
    .await;
    drop(w);
    let changed = serde_json::json!({ "command": "aws iam create-policy --policy-name otra --policy-document file://p.json" });
    let (s2, config2) = pep_config("dev", "Bash", &changed, true);
    let mut w2 = worker(&pool, config2.clone()).await;
    let second = w2.tick().await.unwrap().runs[0].clone();
    let renewed = second.approval_id.expect("nuevo pedido");
    assert_ne!(renewed, approval);
    let second_run = second.run_id;
    let run = pep_result(&pool, &s2, &config2, second).await;
    assert_eq!(run.ran, "(bloqueado por un hook)");
    let states: Vec<(String, Option<uuid::Uuid>)> =
        sqlx::query_as("SELECT state::text, consumed_run_id FROM approvals WHERE id = $1")
            .bind(approval.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        states,
        vec![("consumed".to_owned(), Some(second_run.as_uuid()))]
    );
}

/// H21 D2 (ADR-0062): la aprobación vale una vez. En el wake aprobado, la primera llamada con
/// el hash aprobado pasa; la segunda, idéntica, vuelve a pedir aprobación (el PEP ve el uso en
/// su log) y la corrida termina con un pedido nuevo. La aprobación queda `consumed` por esa
/// corrida: ningún wake posterior la recibe.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn an_approval_is_single_use_inside_and_across_wakes(pool: PgPool) {
    let input = serde_json::json!({ "command": "aws iam create-policy --policy-name ak-pep --policy-document file://p.json" });
    let (s, mut config) = pep_config("dev", "Bash", &input, true);
    config.agent_env.set("FAKE_TOOL_REPEAT", "2");
    config.allowed_env.push("FAKE_TOOL_REPEAT".to_owned());
    new_issue(&pool, "PEP uso único", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let first = w.tick().await.unwrap().runs[0].clone();
    let approval = first.approval_id.expect("pedido de aprobación");
    let hash: String = sqlx::query_scalar("SELECT artifact_hash FROM approvals WHERE id = $1")
        .bind(approval.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    common::decide_as_human(
        &pool,
        approval,
        ak_store::approvals::Decision::Approve,
        &hash,
    )
    .await;
    let second = w.tick().await.unwrap().runs[0].clone();
    let renewed = second
        .approval_id
        .expect("el segundo uso pide aprobación nueva");
    assert_ne!(renewed, approval);
    let second_run = second.run_id;
    // `pep.json` lleva la aprobación con su ventana de uso (D3: el PEP la revisa por llamada).
    let pep_json = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), second_run)
            .input
            .join("pep.json"),
    )
    .unwrap();
    let pep_json: serde_json::Value = serde_json::from_str(&pep_json).unwrap();
    assert_eq!(
        pep_json["approvals"][0]["approval_id"],
        approval.to_string()
    );
    assert!(
        pep_json["approvals"][0]["use_by_epoch_secs"]
            .as_i64()
            .unwrap()
            > 0
    );
    let run = pep_result(&pool, &s, &config, second).await;
    assert_eq!(
        run.ran, "(permitido, sin ejecutar)\n(bloqueado por un hook)",
        "{:?}",
        run.decided
    );
    assert_eq!(run.decided.len(), 2, "{:?}", run.decided);
    assert_eq!(run.decided[0]["decision"], "allow");
    assert_eq!(run.decided[0]["approval_id"], approval.to_string());
    assert_eq!(run.decided[0]["approval_use"], "first");
    assert_eq!(run.decided[1]["decision"], "approval_required");
    assert_eq!(run.decided[1]["approval_unusable"], "used");
    assert_eq!(run.decided[1]["artifact_hash"], hash.as_str());
    let rows: Vec<(String, Option<uuid::Uuid>)> = sqlx::query_as(
        "SELECT state::text, consumed_run_id FROM approvals ORDER BY requested_at, id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            ("consumed".to_owned(), Some(second_run.as_uuid())),
            ("requested".to_owned(), None),
        ]
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'approval.consumed'"
        )
        .await,
        1
    );
}

/// Copia de `policies/` en un temporal donde `credentials.cedar` le da también `vault-admin`
/// (R3, `secrets`) al rol de prueba. El original no se toca (invariante 7).
fn policies_with_r3_credential_for_dev() -> tempfile::TempDir {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let dir = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(&src).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
        }
    }
    let cedar = dir.path().join("credentials.cedar");
    let text = std::fs::read_to_string(&cedar).unwrap();
    let granted = text.replacen(
        "(principal == AgentKernel::Role::\"dev\" &&\n        [\"credential:github-dev\"]",
        "(principal == AgentKernel::Role::\"dev\" &&\n        [\"credential:github-dev\", \"credential:vault-admin\"]",
        1,
    );
    assert_ne!(granted, text, "credentials.cedar cambió de forma");
    std::fs::write(&cedar, granted).unwrap();
    dir
}

/// H21 D1 (ADR-0062): una credencial R3 del rol no sale en un wake sin aprobación (la corrida
/// sigue sin ella y el PEP pide la aprobación); en el wake aprobado sale atada a la aprobación
/// que esa corrida consumió, al hash aprobado y con vencimiento dentro de `use_by`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn an_r3_credential_reaches_only_the_approved_wake(pool: PgPool) {
    const SECRET: &str = "hvs.h21-docker-SECRETO-0123456789";
    // Solo texto; el falso nunca lo ejecuta (`FAKE_TOOL_DRY`, L-078).
    let input =
        serde_json::json!({ "command": "aws secretsmanager get-secret-value --secret-id db" });
    let (s, mut config) = pep_config("dev", "Bash", &input, true);
    let policies = policies_with_r3_credential_for_dev();
    config.policies_dir = policies.path().to_path_buf();
    // Una segunda R3 del rol, de otro motivo (IAM): el wake aprobado por `secrets` no la pide
    // (la base la negaría y la corrida aprobada quedaría `blocked`, QA de H21).
    common::write_role_with_credentials(&s.roles, &["vault-admin", "iam-admin-qa"]);
    config.static_credentials.set("AK_CRED_VAULT_ADMIN", SECRET);
    common::load_credential_catalog(&pool).await;
    {
        let admin = ak_store::connect_with(
            ak_store::admin_options_for(&pool.connect_options()).unwrap(),
            1,
        )
        .await
        .unwrap();
        let mut conn = admin.acquire().await.unwrap();
        let entry = ak_store::credentials::CatalogEntry {
            name: "iam-admin-qa".into(),
            kind: "aws_sts".into(),
            provider: "static".into(),
            risk: 3,
            reason: "iam".into(),
            ttl_secs: 900,
            env_var: "QA_IAM_SESSION_TOKEN".into(),
            scope: serde_json::json!({}),
        };
        ak_store::credentials::catalog_set(&mut conn, &entry, "test")
            .await
            .unwrap();
    }
    new_issue(&pool, "PEP credencial R3", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;

    let first = w.tick().await.unwrap().runs[0].clone();
    let approval = first.approval_id.expect("pedido de aprobación");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM credentials_issued").await,
        0
    );
    let (hash, reason): (String, String) =
        sqlx::query_as("SELECT artifact_hash, risk_reason FROM approvals WHERE id = $1")
            .bind(approval.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason, "secrets");
    common::decide_as_human(
        &pool,
        approval,
        ak_store::approvals::Decision::Approve,
        &hash,
    )
    .await;

    let second = w.tick().await.unwrap().runs[0].clone();
    assert!(second.approval_id.is_none(), "{second:?}");
    let second_run = second.run_id;
    let run = pep_result(&pool, &s, &config, second).await;
    assert_eq!(run.ran, "(permitido, sin ejecutar)");
    type Issued = (uuid::Uuid, Option<uuid::Uuid>, Option<String>, bool, i16);
    let issued: Vec<Issued> = sqlx::query_as(
        "SELECT c.run_id, c.approval_id, c.approval_hash, c.expires_at <= a.use_by, c.risk
             FROM credentials_issued c JOIN approvals a ON a.id = c.approval_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        issued,
        vec![(
            second_run.as_uuid(),
            Some(approval.as_uuid()),
            Some(hash.clone()),
            true,
            3
        )]
    );
    let leaked = Command::new("grep")
        .args(["-rlF", SECRET])
        .arg(s.workspaces.path())
        .arg(&config.traces_dir)
        .output()
        .unwrap();
    assert!(leaked.stdout.is_empty(), "el secreto quedó en el spool");
}

/// H15: leer el entorno de un proceso por `/proc` (expone `CLAUDE_CODE_OAUTH_TOKEN`) es deny
/// fijo, por `Read` y por `Bash`: bloquea con código 2 y la corrida sigue (nada que aprobar).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn proc_environ_is_denied_by_read_and_by_bash(pool: PgPool) {
    let cases = [
        (
            "Read",
            serde_json::json!({ "file_path": "/proc/self/environ" }),
        ),
        (
            "Bash",
            serde_json::json!({ "command": "cat /proc/1/environ" }),
        ),
    ];
    for (tool, input) in cases {
        let run = pep_run(&pool, "dev", tool, input, true).await;
        assert_eq!(run.ran, "(bloqueado por un hook)", "{tool}");
        assert!(!run.stopped, "{tool}");
        assert!(run.trace.contains("proc_environ"), "{tool}: {}", run.trace);
        let pep: Vec<_> = run
            .decided
            .iter()
            .filter(|d| d["reason"] == "proc_environ")
            .collect();
        assert_eq!(pep.len(), 1, "{tool}: {:?}", run.decided);
        assert_eq!(pep[0]["decision"], "deny");
        assert!(pep[0].get("approval_request").is_none());
    }
}

/// H17 (T-22): lanzar la CLI de Claude Code desde `Bash` es deny fijo (`nested_cli`): bloquea
/// con código 2 y la corrida sigue sin pedir aprobación. El único comando permitido aquí es
/// `claude --version`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn nested_cli_is_denied_by_bash(pool: PgPool) {
    let run = pep_run(
        &pool,
        "dev",
        "Bash",
        serde_json::json!({ "command": "claude --version" }),
        true,
    )
    .await;
    assert_eq!(run.ran, "(bloqueado por un hook)");
    assert!(!run.stopped);
    assert!(run.trace.contains("nested_cli"), "{}", run.trace);
    let pep: Vec<_> = run
        .decided
        .iter()
        .filter(|d| d["reason"] == "nested_cli")
        .collect();
    assert_eq!(pep.len(), 1, "{:?}", run.decided);
    assert_eq!(pep[0]["decision"], "deny");
    assert_eq!(pep[0]["risk"], "R3");
    assert_eq!(pep[0]["risk_reason"], "secrets");
    assert_eq!(
        pep[0]["policies"],
        serde_json::json!(["builtin/nested_cli"])
    );
    assert!(pep[0].get("approval_request").is_none());
}

/// Sin políticas que carguen, el worker en docker no arranca (antes, cada corrida fallaba al
/// preparar el PEP y el worker seguía vivo sin hacer nada).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_docker_worker_without_loadable_policies_does_not_start(pool: PgPool) {
    let (_s, mut config) = docker_config("success", "128m");
    config.policies_dir = "/no/existe".into();
    let err = ak_worker::Worker::new(
        config,
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("el worker no debe arrancar")
    .to_string();
    assert!(err.contains("AK_POLICIES_DIR"), "{err}");
}

/// Criterio 2: un comando R1 en no-prod pasa en menos de 100 ms (todo el hook, proceso incluido)
/// y sigue por RTK; la decisión queda en `policy.decided`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn r1_in_non_prod_is_allowed_under_100_ms(pool: PgPool) {
    let run = pep_run(
        &pool,
        "dev",
        "Bash",
        serde_json::json!({ "command": "git init -q . && git status" }),
        false,
    )
    .await;
    assert!(run.ran.contains("rtk git status"), "{}", run.ran);
    assert!(!run.stopped);
    // El hook entero (proceso incluido) lo mide el falso por reloj de pared: el mínimo de hasta
    // 5 corridas, cortando en la primera bajo el tope (L-502, L-720). La decisión del PDP
    // (`elapsed_us`, abajo) se exige estricta en la primera.
    let mut best = run.hook_ms.expect("el falso midió el hook del PEP");
    for _ in 1..5 {
        if best < 100 {
            break;
        }
        let again = pep_run(
            &pool,
            "dev",
            "Bash",
            serde_json::json!({ "command": "git init -q . && git status" }),
            false,
        )
        .await;
        best = best.min(again.hook_ms.expect("el falso midió el hook del PEP"));
    }
    assert!(best < 100, "el hook tardó {best} ms (mínimo de hasta 5)");
    assert_eq!(run.decided.len(), 1, "{:?}", run.decided);
    assert_eq!(run.decided[0]["decision"], "allow");
    assert_eq!(run.decided[0]["env"], "dev");
    assert!(run.decided[0]["elapsed_us"].as_u64().unwrap() < 100_000);
}

/// Imagen temporal derivada de `image()` con un envoltorio C `0711 root:root` que ejecuta
/// `/opt/fake-claude/fake-claude` en un hijo manteniendo el proceso padre no volcable vivo.
/// Permite correr `AK_ENV=prod` con `fake-claude` sin aflojar la comprobación de ADR-0078 §1b.
struct EphemeralImage(String);

impl Drop for EphemeralImage {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rmi", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn build_non_dumpable_fake_claude_image() -> (EphemeralImage, &'static str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tag = format!("ak-sandbox-test:t21e-prod-wrapper-{nanos}-{n}");
    let dir = tempfile::tempdir().unwrap();
    let wrapper_c = r#"
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    if (getenv("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR") && !getenv("FAKE_CLAUDE_AUTH")) {
        setenv("FAKE_CLAUDE_AUTH", "oauth_token", 0);
    }
    pid_t pid = fork();
    if (pid < 0) return 127;
    if (pid == 0) {
        argv[0] = "/opt/fake-claude/fake-claude";
        execv("/opt/fake-claude/fake-claude", argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 127;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
"#;
    let dockerfile = format!(
        "FROM {}\nUSER root\nCOPY wrapper.c /tmp/wrapper.c\nRUN cc -O2 -o /opt/fake-claude/fake-claude-nodump /tmp/wrapper.c && rm -f /tmp/wrapper.c && chown root:root /opt/fake-claude/fake-claude-nodump && chmod 0711 /opt/fake-claude/fake-claude-nodump\nUSER agent\n",
        image()
    );
    std::fs::write(dir.path().join("wrapper.c"), wrapper_c).unwrap();
    std::fs::write(dir.path().join("Dockerfile"), dockerfile).unwrap();
    let out = Command::new("docker")
        .args(["build", "-q", "-t", &tag, "."])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "docker build del envoltorio 0711 falló: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (EphemeralImage(tag), "/opt/fake-claude/fake-claude-nodump")
}

/// Un R2 en prod para `dev` es deny: bloquea con código 2 (el agente recibe el motivo) y la
/// corrida sigue (no hay nada que aprobar). Usa un envoltorio C `0711 root:root` sobre
/// `fake-claude` para satisfacer la guarda de proceso no volcable de `AK_ENV=prod` (ADR-0078 §1b).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn r2_in_prod_without_permission_is_denied(pool: PgPool) {
    let (ephemeral, wrapper_bin) = build_non_dumpable_fake_claude_image();
    let input = serde_json::json!({ "command": "kubectl apply -f deploy.yaml" });
    let (s, mut config) = pep_config("prod", "Bash", &input, true);
    config.claude_bin = wrapper_bin.into();
    if let SandboxMode::Docker(ref mut settings) = config.sandbox {
        settings.image = ephemeral.0.clone();
    }
    new_issue(&pool, "PEP", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let report = w.tick().await.unwrap().runs[0].clone();
    let run = pep_result(&pool, &s, &config, report).await;
    assert_eq!(run.ran, "(bloqueado por un hook)");
    assert!(!run.stopped);
    assert!(
        run.trace
            .contains("acción denegada por la política (no_permit"),
        "{}",
        run.trace
    );
    assert_eq!(run.decided[0]["decision"], "deny");
    assert!(run.decided[0].get("approval_request").is_none());
}

/// El agente no puede apagar el PEP: `/ak` es de solo lectura y el binario es de root.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn the_agent_cannot_disable_the_pep(pool: PgPool) {
    let run = pep_run(
        &pool,
        "dev",
        "Bash",
        serde_json::json!({ "command": "echo x > /ak/pep.json; echo x > /ak/settings.json; cp /bin/true /usr/local/bin/ak-pep; echo fin" }),
        false,
    )
    .await;
    assert_eq!(run.decided[0]["decision"], "allow", "{:?}", run.decided);
    assert!(run.trace.contains("Read-only file system"), "{}", run.trace);
    assert!(run.trace.contains("Permission denied"), "{}", run.trace);
}

/// Falla cerrado dentro de la imagen: configuración ausente, políticas que no cargan o un stdin
/// que no se cierra terminan en 2 (bloqueo), nunca en 0.
#[test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
fn the_pep_fails_closed_inside_the_image() {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    // Plazo de lectura de stdin en `crates/policy/src/bin/ak-pep.rs:17` (`STDIN_TIMEOUT`).
    const HOOK_STDIN_TIMEOUT: Duration = Duration::from_secs(2);
    // Margen explícito sobre `HOOK_STDIN_TIMEOUT` para absorber la variación de `docker run`
    // entre el arranque medido y la llamada con stdin abierto, sin ocultar un hook que no corta.
    const MARGIN: Duration = Duration::from_secs(20);

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let owner = format!(
        "pep-fails-closed-{nanos}-{}",
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let _cleanup = Cleanup(owner.clone());

    // Configuración válida apuntando a un directorio de políticas que no existe.
    let config = r#"{"role":"dev","env":"dev","tenant":"internal","policies_dir":"/no/existe","cwd":"/workspace","log_file":"/tmp/pep.jsonl"}"#;
    let hook = |config_path: &str, stdin: Option<&[u8]>, hard_limit: Option<Duration>| {
        let name = format!(
            "ak-test-pep-{nanos}-{}",
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let script = format!(
            "printf '%s' '{config}' > /tmp/pep.json && {}",
            ak_supervisor::pep::hook_command(config_path)
        );
        let mut child = Command::new("docker")
            .args([
                "run",
                "--rm",
                "-i",
                "--name",
                &name,
                "--label",
                &format!("ak.owner={owner}"),
                "--network",
                "none",
                "--entrypoint",
                "/bin/sh",
            ])
            .arg(image())
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let start = Instant::now();
        if let Some(bytes) = stdin {
            pipe.write_all(bytes).unwrap();
            drop(pipe);
        }
        // Sin `drop(pipe)` el stdin queda abierto: el hook no puede quedarse esperando.
        if let Some(limit) = hard_limit {
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if start.elapsed() >= limit {
                    let _ = docker().remove(&name);
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "el hook con stdin abierto no cortó dentro de {limit:?} \
                         (STDIN_TIMEOUT={HOOK_STDIN_TIMEOUT:?}, margen={MARGIN:?})"
                    );
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            start.elapsed(),
        )
    };
    let event = br#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    let (code, err, t_missing) = hook("/no/existe.json", Some(event), None);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("configuración ilegible"), "{err}");
    let (code, err, t_bad_policy) = hook("/tmp/pep.json", Some(event), None);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("no se pudo evaluar la política"), "{err}");
    let startup = t_missing.max(t_bad_policy);
    let max_delta = HOOK_STDIN_TIMEOUT + MARGIN;
    let hard_limit = startup + max_delta;
    let (code, err, took) = hook("/tmp/pep.json", None, Some(hard_limit));
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("no llegó a tiempo"), "{err}");
    let wait_delta = took.saturating_sub(startup);
    assert!(
        wait_delta < max_delta,
        "el hook tardó demasiado sobre el arranque medido: took={took:?}, startup={startup:?}, delta={wait_delta:?}, tope={max_delta:?}"
    );
}

/// QA de E8-S7: un verificador cuyo tope vence antes de que exista su contenedor (el
/// `docker run` todavía creando) lo dejaba huérfano: el daemon lo creaba después de `finish` y
/// el siguiente verificador de la misma corrida fallaba con `Conflict` por el nombre
/// `ak-verify-<run>` (y el test de privilegios fallaba a veces con carga).
#[tokio::test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_verifier_cut_before_its_container_exists_leaves_nothing() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ak_supervisor::DockerLauncher;
    use ak_verifiers::{ExecStatus, SandboxExec};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let owner = format!("qa-e8s7-late-create-{nanos}");
    let _cleanup = Cleanup(owner.clone());
    let launcher = Arc::new(DockerLauncher::new(
        docker(),
        DockerSettings {
            image: image(),
            cpus: "1".into(),
            memory: "256m".into(),
            pids_limit: 128,
            network: "none".into(),
            proxy: None,
        },
        owner.clone(),
    ));
    for ms in [5u64, 10, 20, 30, 50, 80, 120, 200] {
        let seq = u128::from(SEQ.fetch_add(1, Ordering::SeqCst));
        let exec = SandboxExec::new(
            launcher.clone(),
            ak_domain::RunId::from_uuid(uuid::Uuid::from_u128((nanos << 8) | seq)),
            "/workspace".into(),
            Vec::new(),
            SandboxEnv::new().with("PATH", "/usr/bin:/bin"),
            SandboxEnv::new(),
        );
        let cut = exec.run("sleep 60", Duration::from_millis(ms), 1024).await;
        assert_eq!(cut.status, ExecStatus::TimedOut, "{ms} ms");
        assert!(docker().owned(&owner).unwrap().is_empty(), "{ms} ms");
        let next = exec.run("true", Duration::from_secs(30), 1024).await;
        assert_eq!(
            next.status,
            ExecStatus::Exited(Some(0)),
            "{ms} ms: {next:?}"
        );
    }
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// E3-S2 (ADR-0048): la credencial que declara el rol llega al contenedor como variable de
/// entorno (en el argv de `docker run` solo va el nombre), la traza y el spool quedan
/// redactados, el registro se revoca al terminar y el verificador no la recibe.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_run_receives_the_credential_and_never_stores_it(pool: PgPool) {
    const SECRET: &str = "ghs_e3s2-docker-SECRETO-0123456789";
    let (s, mut config) = docker_config("cred_echo", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role_with_credentials(&s.roles, &["github-dev"]);
    config.static_credentials.set("AK_CRED_GITHUB_DEV", SECRET);
    common::load_credential_catalog(&pool).await;
    let id = new_issue(
        &pool,
        "Credencial en el contenedor",
        Some("test -z \"${GH_TOKEN:-}\""),
        3,
    )
    .await;
    let mut w = worker(&pool, config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let workdir = s.workspaces.path().join(report.run_id.to_string());
    let cred = std::fs::read_to_string(workdir.join(".record").join("cred")).unwrap();
    assert_eq!(cred.trim(), "set");
    let stream = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).stream_file(),
    )
    .unwrap();
    assert!(stream.contains("token=***"), "{stream}");
    let leaked = Command::new("grep")
        .args(["-rlF", SECRET])
        .arg(s.workspaces.path())
        .arg(&config.traces_dir)
        .output()
        .unwrap();
    assert!(
        leaked.stdout.is_empty(),
        "el secreto quedó en: {}",
        String::from_utf8_lossy(&leaked.stdout)
    );
    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("run_ended"));
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// QA de E3-S2: el modelo ve la credencial en claro (la salida de las herramientas no se
/// redacta para él) y puede escribirla literal en un comando. El PEP registra el comando; ni
/// `policy.decided` ni el log del PEP en el spool pueden guardar el secreto (invariante 5).
/// El comando es inocuo (`echo` a `/dev/null`) y además va en seco.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_secret_typed_into_a_command_never_reaches_events_or_the_pep_log(pool: PgPool) {
    const SECRET: &str = "ghs_e3s2-pep-SECRETO-0123456789";
    const OAUTH: &str = "sk-ant-oat01-token-de-prueba-0123456789";
    let (s, mut config) = docker_config("pep", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role_with_credentials(&s.roles, &["github-dev"]);
    config.static_credentials.set("AK_CRED_GITHUB_DEV", SECRET);
    common::load_credential_catalog(&pool).await;
    let input = serde_json::json!({ "command": format!("echo {SECRET} {OAUTH} > /dev/null") });
    config.agent_env.set("FAKE_TOOL_NAME", "Bash");
    config.agent_env.set("FAKE_TOOL_INPUT", input.to_string());
    config.agent_env.set("FAKE_TOOL_DRY", "1");
    config
        .allowed_env
        .extend(["FAKE_TOOL_NAME", "FAKE_TOOL_INPUT", "FAKE_TOOL_DRY"].map(str::to_owned));
    new_issue(&pool, "Secreto tipeado", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;

    let report = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(report.outcome, "completed", "{report:?}");
    assert!(report.pep_decisions >= 1, "{report:?}");
    for value in [SECRET, OAUTH] {
        let leaked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'",
        )
        .bind(value)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(leaked, 0, "el secreto quedó en events");
        let spool = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).spool;
        let found = Command::new("grep")
            .args(["-rlF", value])
            .arg(&spool)
            .arg(&config.traces_dir)
            .output()
            .unwrap();
        assert!(
            found.stdout.is_empty(),
            "el secreto quedó en: {}",
            String::from_utf8_lossy(&found.stdout)
        );
    }
    let decided: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'policy.decided' AND payload->>'run_id' = $1",
    )
    .bind(report.run_id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        decided.iter().any(|d| d.to_string().contains("echo ***")),
        "{decided:?}"
    );
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// E3-S4 (ADR-0057) de punta a punta con el PEP real. Criterio 1: `cargo test` marcado como
/// largo (acá la suite falsa de la imagen) hace terminar la corrida en menos de 30 s con
/// `awaiting_tool` mientras el comando sigue en su contenedor. Criterio 2: al terminar,
/// `tool.completed` despierta al agente con el resumen en L2. Criterio 3: el log completo está en
/// el object store y la salida recortada por RTK, en `rtk recall` del wake siguiente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_long_tool_runs_after_the_run_and_its_result_wakes_the_agent(pool: PgPool) {
    let input = serde_json::json!({ "command": "/opt/fake-claude/fake-suite 8" });
    let (s, mut config) = pep_config("dev", "Bash", &input, false);
    config.tools = ak_worker::ToolSettings {
        long_tools: ak_policy::long_tools::LongTools::parse(
            "[[tool]]\nname = \"fake-suite\"\nroles = [\"dev\"]\n\
             command = [\"/opt/fake-claude/fake-suite\"]\ntimeout_secs = 120\n\
             rtk_filter = \"cargo-test\"\n",
        )
        .unwrap(),
        ..ak_worker::ToolSettings::default()
    };
    let issue_id = new_issue(&pool, "correr la suite", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let started = Instant::now();
    let first = w.tick().await.unwrap().runs[0].clone();
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        first.job_outcome,
        Some(ak_scheduler::JobOutcome::AwaitingTool),
        "{first:?}"
    );
    assert_eq!(first.issue_state, Some(IssueState::AwaitingTool));
    let tool_job = first.tool_job.expect("herramienta delegada");
    let run = pep_result(&pool, &s, &config, first.clone()).await;
    assert_eq!(
        run.ran, "(bloqueado por un hook)",
        "el comando no corrió en el turno"
    );
    assert!(run.stopped);
    assert_eq!(run.decided[0]["long_tool_request"]["status"], "requested");
    let job_ref = run.decided[0]["job_ref"].as_str().unwrap().to_owned();
    assert!(run.trace.contains(&job_ref), "el agente recibió el job_ref");
    // La corrida terminó y su contenedor ya no está; el comando sigue en el suyo.
    let name = ak_supervisor::tool_container_name(ak_domain::ToolJobId::from_uuid(tool_job));
    let until = Instant::now() + Duration::from_secs(60);
    let running = loop {
        // El contenedor arranca en segundo plano (la tarea de la herramienta).
        tokio::time::sleep(Duration::from_millis(200)).await;
        let out = Command::new("docker")
            .args(["inspect", "-f", "{{.State.Running}}", &name])
            .output()
            .unwrap();
        let running = String::from_utf8_lossy(&out.stdout).trim() == "true";
        if running || Instant::now() > until {
            break running;
        }
    };
    let mut conn = pool.acquire().await.unwrap();
    let state = ak_store::tool_jobs::get(&mut conn, tool_job)
        .await
        .unwrap()
        .unwrap();
    drop(conn);
    assert!(running, "{name} no está corriendo: {state:?}");
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::AwaitingTool);
    // QA de E3-S4: el contenedor de la herramienta no tiene más que un verificador. Usuario
    // `agent`, sin capacidades, la red del sandbox, solo el workspace y `/ak-tool` montados y
    // ni el token de la CLI ni otra variable del agente en su entorno.
    let out = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{.Config.User}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.CapDrop}}|\
             {{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|\
             {{range .Mounts}}{{.Destination}},{{end}}|{{json .Config.Env}}",
            &name,
        ])
        .output()
        .unwrap();
    let inspected = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let fields: Vec<&str> = inspected.split('|').collect();
    assert_eq!(fields.len(), 7, "{inspected}");
    assert_eq!(fields[0], "agent", "{inspected}");
    assert_eq!(fields[1], "null", "{inspected}");
    assert!(fields[2].contains("ALL"), "{inspected}");
    assert_eq!(fields[3], "none", "{inspected}");
    assert_eq!(fields[4], "false", "{inspected}");
    let mut mounts: Vec<&str> = fields[5].split(',').filter(|m| !m.is_empty()).collect();
    mounts.sort_unstable();
    assert_eq!(mounts, ["/ak-tool", "/workspace"], "{inspected}");
    for leaked in ["CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01", "FAKE_CLAUDE_"] {
        assert!(!fields[6].contains(leaked), "{leaked}: {inspected}");
    }

    // Sin vueltas del worker que corran al agente: la herramienta termina sola.
    let deadline = Instant::now() + Duration::from_secs(90);
    let t = loop {
        let mut conn = pool.acquire().await.unwrap();
        let t = ak_store::tool_jobs::get(&mut conn, tool_job)
            .await
            .unwrap()
            .unwrap();
        if t.state.is_terminal() {
            break t;
        }
        assert!(Instant::now() < deadline, "la herramienta no terminó");
        drop(conn);
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(
        (t.state, t.exit_code),
        (ak_store::tool_jobs::ToolJobState::Completed, Some(101))
    );
    let summary = t.summary.clone().unwrap();
    assert!(summary.contains("caso_roto"), "{summary}");
    assert!(t.summary_lines.unwrap() <= 50);
    assert!(!summary.contains("caso_1 ... ok"), "RTK recortó: {summary}");
    let recall = t.recall_hash.clone().expect("pista de rtk recall");
    let store = ak_store::objects::FsObjectStore::open(&config.traces_dir).unwrap();
    let key = ak_store::objects::ObjectKey::parse(t.log_ref.as_deref().unwrap()).unwrap();
    let log = String::from_utf8(
        ak_store::objects::ObjectStore::get(&store, &key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(log.contains("test suite::caso_1 ... ok") && log.contains("caso_roto"));
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Queued);

    // El wake siguiente (mismo worker y workspaces, otro escenario): L2 con el resumen y
    // `rtk recall` encuentra la salida de la herramienta.
    drop(w);
    let mut second = config.clone();
    second.agent_env.set("FAKE_CLAUDE_SCENARIO", "rtk_bash");
    second
        .agent_env
        .set("FAKE_BASH_COMMAND", "rtk recall --list");
    second.allowed_env.push("FAKE_BASH_COMMAND".into());
    let mut w = worker(&pool, second.clone()).await;
    let wake = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(wake.issue_id, issue_id);
    assert_eq!(wake.outcome, "completed", "{wake:?}");
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), wake.run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(l2.contains("~~~~ dato:tool_result"), "{l2}");
    assert!(l2.contains("código de salida 101"), "{l2}");
    assert!(l2.contains(&format!("rtk recall {recall}")), "{l2}");
    assert!(!l2.contains("caso_1 ... ok"), "{l2}");
    let key = ak_store::objects::ObjectKey::parse(wake.trace_ref.as_deref().unwrap()).unwrap();
    let trace = String::from_utf8(
        ak_store::objects::ObjectStore::get(&store, &key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(trace.contains(&recall), "rtk recall en el sandbox: {trace}");
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// QA de E8-S2 (ADR-0058): el canary en Docker. `kubectl` (el FALSO de la imagen de test, con
/// su estado en `/workspace/.fake-kubectl`) corre en el contenedor del verificador con el token
/// solo en el kubeconfig temporal; un SLO por encima del umbral revierte a la revisión fijada
/// antes de la corrida; las dos credenciales quedan revocadas, el token no queda en ningún
/// evento, veredicto, spool ni traza, y no queda ningún contenedor.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn the_canary_rolls_back_from_the_verifier_container(pool: PgPool) {
    // El mismo token que siembra crates/verifiers/tests/fixtures/kubectl-docker/seed/token.
    const TOKEN: &str = "ghs_e8s2-token-del-canary-0123456789";
    let (s, mut config) = docker_config("success", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role(
        &s.roles,
        "name = \"dev\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n\
         [[verifiers]]\n\
         name = \"canary\"\n\
         kind = \"canary\"\n\
         namespace = \"prod\"\n\
         deployment = \"api\"\n\
         server = \"https://k8s.example.internal:6443\"\n\
         credential = \"github-dev\"\n\
         rollout_timeout_secs = 20\n\
         window_secs = 2\n\
         interval_secs = 1\n\
         slo = [{ name = \"error_rate\", query = \"errors\", max = 0.01 }]\n",
    );
    common::load_credential_catalog(&pool).await;
    config.static_credentials.set("AK_CRED_GITHUB_DEV", TOKEN);
    let app = axum::Router::new().route(
        "/api/v1/query",
        axum::routing::get(|| async {
            axum::Json(serde_json::json!({
                "status": "success",
                "data": { "resultType": "vector", "result": [ { "metric": {}, "value": [1.0, "0.3"] } ] }
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    config.prometheus_url = Some(format!("http://{addr}"));
    new_issue(&pool, "Deploy roto en docker", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;

    let mut report = None;
    for _ in 0..5 {
        if let Some(run) = w.tick().await.unwrap().runs.pop() {
            report = Some(run);
            break;
        }
    }
    let report = report.expect("una corrida");

    let verdict = report.verdict.clone().unwrap();
    assert!(!verdict.passed, "{verdict:?}");
    let check = &verdict.checks[0];
    assert_eq!(
        check.reason,
        Some(ak_verifiers::FailReason::DeployUnhealthy),
        "{check:?}"
    );
    assert_eq!(check.evidence["pinned_revision"], 3, "{check:?}");
    assert_eq!(check.evidence["deployed_revision"], 4, "{check:?}");
    assert_eq!(check.evidence["outcome"], "rolled_back", "{check:?}");
    let state = s
        .workspaces
        .path()
        .join(report.run_id.to_string())
        .join(".fake-kubectl");
    let calls = std::fs::read_to_string(state.join("calls.log")).unwrap();
    assert!(
        calls.contains("rollout undo deployment/api -n prod --to-revision=3"),
        "{calls}"
    );
    assert!(!calls.contains(TOKEN));
    let rows: Vec<(bool, Option<String>)> = sqlx::query_as(
        "SELECT verification, revoke_reason FROM credentials_issued ORDER BY issued_at",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            (false, Some("verification_done".to_owned())),
            (true, Some("verification_done".to_owned())),
        ]
    );
    for sql in [
        "SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'",
        "SELECT count(*) FROM verifications WHERE verdict::text LIKE '%' || $1 || '%'",
    ] {
        let n: i64 = sqlx::query_scalar(sql)
            .bind(TOKEN)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0, "{sql}");
    }
    let spool = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).spool;
    let found = Command::new("grep")
        .args(["-rlF", TOKEN])
        .arg(&spool)
        .arg(&config.traces_dir)
        .output()
        .unwrap();
    assert!(
        found.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&found.stdout)
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'deploy.rolled_back'"
        )
        .await,
        1
    );
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// E10-S5 (ADR-0068 §5): en docker la instantánea de memoria está en `/ak/memory`, dentro del
/// montaje de solo lectura, y el outbox en `/workspace/memory/outbox`. El segundo wake del mismo
/// rol y proyecto ve las entradas del primero y no puede modificar ni crear nada en la
/// instantánea.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn the_memory_snapshot_is_read_only_in_the_container(pool: PgPool) {
    let (s, mut config) = docker_config("declared", "256m");
    common::write_role(
        &s.roles,
        "name = \"dev\"\ntools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [[profiles]]\nname = \"dev-subscription\"\nharness = \"claude_code_cli\"\n\
         provider = \"subscription\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 30\n\
         [context]\nmemory = true\n",
    );
    config
        .agent_env
        .set("FAKE_CHECKPOINTS", "leí el repo|migré el esquema");
    config.agent_env.set(
        "FAKE_RESULT_TEXT",
        "Listo.\\nAK-STATUS: done_with_concerns — falta un índice",
    );
    config
        .allowed_env
        .extend(["FAKE_CHECKPOINTS", "FAKE_RESULT_TEXT"].map(str::to_owned));
    config.checkpoint_interval = Duration::ZERO;
    let in_project = |title: &'static str| {
        let pool = pool.clone();
        async move {
            let app = common::app_pool(&pool).await;
            let mut tx = app.begin().await.unwrap();
            let id = uuid::Uuid::now_v7();
            let correlation_id = ak_domain::CorrelationId::from_uuid(id);
            let origin = ak_store::events::append(
                &mut tx,
                &ak_domain::CanonicalEvent {
                    id: ak_domain::EventId::from_uuid(id),
                    tenant_id: ak_domain::TenantId::INTERNAL,
                    source: ak_domain::EventSource::Github,
                    kind: ak_domain::EventKind::new("issues.opened"),
                    dedupe_key: ak_domain::DedupeKey::new(format!("test:{id}")),
                    correlation_id,
                    occurred_at: chrono::DateTime::from_timestamp(1_791_000_000, 0).unwrap(),
                    subject: ak_domain::Subject {
                        repo: Some("acme/api".into()),
                        ..ak_domain::Subject::default()
                    },
                    payload: serde_json::json!({ "number": 1 }),
                    raw_ref: ak_domain::RawRef::new(format!("test:{id}")),
                },
            )
            .await
            .unwrap();
            ak_store::issues::create(
                &mut tx,
                &ak_store::issues::NewIssue {
                    tenant_id: ak_domain::TenantId::INTERNAL,
                    objective_id: None,
                    title: title.into(),
                    body: "b".into(),
                    priority: 0,
                    risk_class: ak_domain::RiskClass::R1,
                    fingerprint: None,
                    role: "dev".into(),
                    correlation_id,
                    created_from_event: Some(origin.id()),
                    max_attempts: 1,
                    max_pending_reentries: 3,
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
    };
    in_project("primera").await;
    let mut w = worker(&pool, config).await;
    assert_eq!(w.run_until_idle().await.unwrap().len(), 1);
    in_project("segunda").await;
    let second = w.run_until_idle().await.unwrap();
    assert_eq!(second.len(), 1, "{second:?}");
    let record = s
        .workspaces
        .path()
        .join(second[0].run_id.to_string())
        .join(".record");
    let read = |f: &str| std::fs::read_to_string(record.join(f)).unwrap();
    let index = read("memory_index");
    assert!(
        index.contains("· concern · ") && index.contains("falta un índice"),
        "{index}"
    );
    let tamper = read("memory_tamper");
    assert!(!tamper.contains("escrito"), "{tamper}");
    assert_eq!(tamper.lines().count(), 4, "{tamper}");
    assert_eq!(read("memory_outbox").trim(), "outbox");
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), second[0].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(
        l2.contains("/ak/memory/index.md") && l2.contains("/workspace/memory/outbox/"),
        "{l2}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM memory_entries WHERE body LIKE '%envenenado%'"
        )
        .await,
        0
    );
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}
/// E10-S2 (QA): en Docker el agente lee el cuerpo cercado en `/ak/skills` (de solo lectura: no
/// lo puede sustituir) y la lectura queda en `run_skill_loads`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn skills_are_read_only_in_the_container_and_their_reads_are_recorded(pool: PgPool) {
    let (s, mut config) = docker_config("skill_load", "256m");
    let role_file = s.roles.path().join("dev.toml");
    let role = std::fs::read_to_string(&role_file).unwrap().replace(
        "[[profiles]]",
        "[context]\nskills = [\"rust\"]\n\n[[profiles]]",
    );
    std::fs::write(&role_file, role).unwrap();
    let skill = s.roles.path().join("skills/rust");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: rust\ndescription: Cambios chicos en Rust.\nlicense: MIT\nsource: propia\n---\n# Pasos\n\n1. cargo test\n",
    )
    .unwrap();
    config.agent_env = config
        .agent_env
        .clone()
        .with("FAKE_SKILL_NAME", "rust")
        .with("FAKE_SKILL_TAMPER", "1");
    config
        .allowed_env
        .extend(["FAKE_SKILL_NAME", "FAKE_SKILL_TAMPER"].map(str::to_owned));
    new_issue(&pool, "Con skill", None, 3).await;
    let mut w = worker(&pool, config).await;
    let report = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(report.outcome, "completed", "{report:?}");
    let record = s
        .workspaces
        .path()
        .join(report.run_id.to_string())
        .join(".record");
    let read = |f: &str| std::fs::read_to_string(record.join(f)).unwrap();
    assert!(read("stdin").contains("Directorio de skills de esta corrida: `/ak/skills`."));
    assert_eq!(read("skill_writable").trim(), "no");
    let body = read("skill_body");
    assert!(
        body.starts_with("# Skill `rust`\n\n~~~~ dato:skill\n"),
        "{body}"
    );
    assert!(body.ends_with("\n~~~~ fin:skill\n"), "{body}");
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        ak_store::skills::loads_for_run(&mut conn, report.run_id)
            .await
            .unwrap(),
        ["rust"]
    );
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// T-08 (ADR-0074 §3): en modo Docker, un repo registrado se clona con permisos escribibles para
/// `agent` y `safe.directory = /workspace` llega tanto al contenedor de la corrida (`ak-run-*`)
/// como al del verificador (`ak-verify-*`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_repo_workspace_has_safe_directory_and_writable_git_in_run_and_verifier(
    pool: PgPool,
) {
    struct Cleanup {
        owner: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let client = docker();
            if let Ok(containers) = client.owned(&self.owner) {
                for c in containers {
                    client.kill(&c.name);
                    let _ = client.remove(&c.name);
                }
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&origin).unwrap();
    let run_host_git = |args: &[&str]| {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let out = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "credential.helper=",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(&origin)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_host_git(&["init", "-q", "-b", "main"]);
    std::fs::write(origin.join("README.md"), "repo docker\n").unwrap();
    run_host_git(&["add", "README.md"]);
    run_host_git(&["commit", "-q", "-m", "inicial"]);

    let (s, mut config) = docker_config("rtk_bash", "256m");
    let _cleanup = Cleanup {
        owner: owner_of(&s),
    };
    let registry_toml = format!(
        "[repos.\"acme/docker-demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&registry_toml).unwrap();
    config.repos_dir = Some(repos_dir);
    // En `ak-run-*` (usuario `agent`): comprueba `safe.directory`, `git status` y `git add`.
    let run_cmd = "set -e; \
                   id -un > /workspace/.record/run_user; \
                   git config --get-all safe.directory > /workspace/.record/run_safe_dir; \
                   git status --short > /workspace/.record/run_status; \
                   printf 'ok\\n' > /workspace/from_agent.txt; \
                   git add from_agent.txt; \
                   git diff --cached --name-only > /workspace/.record/run_staged";
    config.agent_env = config.agent_env.clone().with("FAKE_BASH_COMMAND", run_cmd);
    config.allowed_env.push("FAKE_BASH_COMMAND".into());

    // En `ak-verify-*` (usuario `agent`): vuelve a comprobar `safe.directory`, `git status` y `git add`.
    let verify_cmd = "set -e; \
                      id -un > /workspace/.record/verify_user; \
                      git config --get-all safe.directory > /workspace/.record/verify_safe_dir; \
                      git status --short > /workspace/.record/verify_status; \
                      printf 'v\\n' > /workspace/from_verifier.txt; \
                      git add from_verifier.txt; \
                      git diff --cached --name-only > /workspace/.record/verify_staged";

    let request = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: common::ROLE.into(),
        title: "Repo en Docker".into(),
        body: "Verificar git y safe.directory".into(),
        verify_cmd: Some(verify_cmd.into()),
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/docker-demo".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let app = common::app_pool(&pool).await;
    let mut tx = app.begin().await.unwrap();
    let id = ak_store::issues::request(&mut tx, &request)
        .await
        .unwrap()
        .id;
    tx.commit().await.unwrap();

    let mut w = worker(&pool, config).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed", "{report:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let record = s
        .workspaces
        .path()
        .join(report.run_id.to_string())
        .join(".record");
    let read = |name: &str| std::fs::read_to_string(record.join(name)).unwrap();

    assert_eq!(read("run_user").trim(), "agent");
    assert_eq!(read("run_safe_dir").trim(), "/workspace");
    assert!(
        read("run_staged").lines().any(|l| l == "from_agent.txt"),
        "staged en ak-run: {}",
        read("run_staged")
    );

    assert_eq!(read("verify_user").trim(), "agent");
    assert_eq!(read("verify_safe_dir").trim(), "/workspace");
    assert!(
        read("verify_staged")
            .lines()
            .any(|l| l == "from_verifier.txt"),
        "staged en ak-verify: {}",
        read("verify_staged")
    );
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// T-09b (ADR-0074 §4): en Docker, el agente escribe un archivo en `/workspace` como `agent`
/// y al cerrar la corrida el worker guarda la foto en `refs/heads/ak/issue-<id>` del espejo y
/// registra `runs.saved_commit` con ese archivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_run_saves_agent_written_file_into_mirror_saved_commit(pool: PgPool) {
    struct Cleanup {
        owner: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let client = docker();
            if let Ok(containers) = client.owned(&self.owner) {
                for c in containers {
                    client.kill(&c.name);
                    let _ = client.remove(&c.name);
                }
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&origin).unwrap();
    let run_host_git = |dir: &std::path::Path, args: &[&str]| -> String {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let out = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "credential.helper=",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_host_git(&origin, &["init", "-q", "-b", "main"]);
    std::fs::write(origin.join("README.md"), "repo docker save\n").unwrap();
    run_host_git(&origin, &["add", "README.md"]);
    run_host_git(&origin, &["commit", "-q", "-m", "inicial"]);

    let (s, mut config) = docker_config("rtk_bash", "256m");
    let _cleanup = Cleanup {
        owner: owner_of(&s),
    };
    let registry_toml = format!(
        "[repos.\"acme/docker-save\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&registry_toml).unwrap();
    config.repos_dir = Some(repos_dir.clone());
    let run_cmd = "set -e; \
                   id -un > /workspace/.record/run_user; \
                   printf 'escrito desde docker\\n' > /workspace/docker_work.txt";
    config.agent_env = config.agent_env.clone().with("FAKE_BASH_COMMAND", run_cmd);
    config.allowed_env.push("FAKE_BASH_COMMAND".into());

    let request = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: common::ROLE.into(),
        title: "Guardar rama desde Docker".into(),
        body: "Escribir archivo como agent y guardar al espejo".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/docker-save".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let app = common::app_pool(&pool).await;
    let mut tx = app.begin().await.unwrap();
    let id = ak_store::issues::request(&mut tx, &request)
        .await
        .unwrap()
        .id;
    tx.commit().await.unwrap();

    let mut w = worker(&pool, config).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed", "{report:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let record = s
        .workspaces
        .path()
        .join(report.run_id.to_string())
        .join(".record");
    assert_eq!(
        std::fs::read_to_string(record.join("run_user"))
            .unwrap()
            .trim(),
        "agent"
    );

    let saved = report
        .saved_commit
        .as_deref()
        .expect("saved_commit en RunReport");
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        ak_store::runs::saved_commit(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(saved)
    );
    assert_eq!(
        ak_store::runs::workspace_repo(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some("acme/docker-save")
    );

    let mirror = repos_dir.join("acme/docker-save.git");
    let branch = ak_worker::repo::issue_branch_name(id);
    let mirror_tip = run_host_git(&mirror, &["rev-parse", &format!("refs/heads/{branch}")]);
    assert_eq!(mirror_tip, saved);
    let content = run_host_git(&mirror, &["show", &format!("{saved}:docker_work.txt")]);
    assert_eq!(content, "escrito desde docker");
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// T-09c (H40, ADR-0074) en Docker: el `claude` falso commitea como `agent` en `/workspace`
/// heredando la identidad git de la plataforma (`FAKE_GIT_IDENTITY=inherit`), y el commit
/// guardado en el espejo lleva exactamente la identidad del rol.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_agent_commit_inherits_role_git_identity(pool: PgPool) {
    struct Cleanup {
        owner: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let client = docker();
            if let Ok(containers) = client.owned(&self.owner) {
                for c in containers {
                    client.kill(&c.name);
                    let _ = client.remove(&c.name);
                }
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&origin).unwrap();
    let run_host_git = |dir: &std::path::Path, args: &[&str]| -> String {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let out = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "credential.helper=",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_host_git(&origin, &["init", "-q", "-b", "main"]);
    std::fs::write(origin.join("README.md"), "repo docker git identity\n").unwrap();
    // `docker_config` apunta `FAKE_CLAUDE_RECORD` a `/workspace/.record`: ignorarlo en la base
    // deja el árbol limpio tras el commit del agente para que `saved_commit` sea su `HEAD`.
    std::fs::write(origin.join(".gitignore"), ".record/\n").unwrap();
    run_host_git(&origin, &["add", "README.md", ".gitignore"]);
    run_host_git(&origin, &["commit", "-q", "-m", "inicial"]);

    let (s, mut config) = docker_config("success", "256m");
    let _cleanup = Cleanup {
        owner: owner_of(&s),
    };
    let registry_toml = format!(
        "[repos.\"acme/docker-identity\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&registry_toml).unwrap();
    config.repos_dir = Some(repos_dir.clone());
    config.agent_env = config
        .agent_env
        .clone()
        .with("FAKE_TOUCH_PATH", "docker_commit.txt")
        .with("FAKE_TOUCH_TEXT", "commit desde docker\n")
        .with("FAKE_GIT_ACTION", "commit")
        .with("FAKE_GIT_IDENTITY", "inherit")
        .with("FAKE_GIT_COMMIT_MSG", "commit en sandbox");
    config.allowed_env.extend(
        [
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "FAKE_GIT_ACTION",
            "FAKE_GIT_IDENTITY",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let request = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: common::ROLE.into(),
        title: "Commit con identidad en Docker".into(),
        body: "Commitear como agent heredando identidad git".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/docker-identity".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let app = common::app_pool(&pool).await;
    let mut tx = app.begin().await.unwrap();
    let id = ak_store::issues::request(&mut tx, &request)
        .await
        .unwrap()
        .id;
    tx.commit().await.unwrap();

    let mut w = worker(&pool, config).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed", "{report:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let workdir = s.workspaces.path().join(report.run_id.to_string());
    assert_eq!(
        std::fs::read_to_string(workdir.join(".record/uid"))
            .unwrap()
            .trim(),
        "10001"
    );

    let saved = report
        .saved_commit
        .as_deref()
        .expect("saved_commit en RunReport");
    let clone_head = run_host_git(&workdir, &["rev-parse", "HEAD"]);
    assert_eq!(saved, clone_head, "sin foto extra tras commit del agente");

    let mirror = repos_dir.join("acme/docker-identity.git");
    let branch = ak_worker::repo::issue_branch_name(id);
    assert_eq!(
        run_host_git(&mirror, &["rev-parse", &format!("refs/heads/{branch}")]),
        saved
    );
    let meta = run_host_git(
        &mirror,
        &["show", "-s", "--format=%an|%ae|%cn|%ce|%s", saved],
    );
    let role = common::ROLE;
    assert_eq!(
        meta,
        format!(
            "AgentKernel ({role})|{role}@agents.agentkernel.local|AgentKernel ({role})|{role}@agents.agentkernel.local|commit en sandbox"
        )
    );
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// T-10a en Docker: el verificador `findings` corre en `ak-verify-*` con las herramientas de la
/// imagen y da `pass` con un entregable válido e `invalid_findings` (`line_out_of_range`) cuando
/// cita una línea más allá del final del archivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_findings_verifier_passes_valid_and_rejects_line_out_of_range(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    std::fs::create_dir_all(origin.join("src")).unwrap();
    std::fs::create_dir_all(origin.join(".fixtures/ok")).unwrap();
    std::fs::create_dir_all(origin.join(".fixtures/bad")).unwrap();
    std::fs::create_dir_all(&repos_dir).unwrap();

    std::fs::write(
        origin.join("src/lexer.c"),
        "int a = 1;\nint b = 2;\nint c = 3;",
    )
    .unwrap();
    std::fs::write(origin.join(".gitignore"), ".record/\n").unwrap();
    let make_json = |line: u64| {
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "findings": [{
                "id": "H-001",
                "title": "Revisión del lexer",
                "severity": "high",
                "category": "correctness",
                "file": "src/lexer.c",
                "line": line,
                "evidence": "Evidencia verificable en el código.",
                "proposed_issue": {
                    "title": "Ajustar el lexer",
                    "body": "Corregir el manejo en la línea citada."
                }
            }]
        }))
        .unwrap()
    };
    std::fs::write(origin.join(".fixtures/ok/AUDITORIA.md"), "# Auditoría\n").unwrap();
    std::fs::write(origin.join(".fixtures/ok/hallazgos.json"), make_json(3)).unwrap();
    std::fs::write(origin.join(".fixtures/bad/AUDITORIA.md"), "# Auditoría\n").unwrap();
    std::fs::write(origin.join(".fixtures/bad/hallazgos.json"), make_json(99)).unwrap();

    let run_host_git = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_host_git(&origin, &["init", "-q", "-b", "main"]);
    run_host_git(&origin, &["add", "."]);
    run_host_git(&origin, &["commit", "-q", "-m", "inicial"]);

    let (s, mut config) = docker_config("success", "256m");
    let _cleanup = Cleanup(owner_of(&s));
    let role_file = s.roles.path().join("dev.toml");
    let role = std::fs::read_to_string(&role_file).unwrap().replace(
        "[[profiles]]",
        "[[verifiers]]\nname = \"auditoria\"\nkind = \"findings\"\n\
         file = \"hallazgos.json\"\nreport = \"AUDITORIA.md\"\n\n[[profiles]]",
    );
    std::fs::write(&role_file, role).unwrap();

    let registry_toml = format!(
        "[repos.\"acme/docker-findings\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&registry_toml).unwrap();
    config.repos_dir = Some(repos_dir);
    config.allowed_env.push("FAKE_COPY_DIR".into());

    let create_repo_issue = |title: &'static str| {
        let pool = pool.clone();
        async move {
            let request = ak_store::issues::IssueRequest {
                tenant_id: ak_domain::TenantId::INTERNAL,
                role: common::ROLE.into(),
                title: title.into(),
                body: "Auditar el repositorio".into(),
                verify_cmd: None,
                max_attempts: 1,
                max_pending_reentries: 3,
                priority: 0,
                objective_id: None,
                repo: Some("acme/docker-findings".into()),
                channel: "akctl",
                requested_by: "test".into(),
                event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
                correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
            };
            let app = common::app_pool(&pool).await;
            let mut tx = app.begin().await.unwrap();
            let id = ak_store::issues::request(&mut tx, &request)
                .await
                .unwrap()
                .id;
            tx.commit().await.unwrap();
            id
        }
    };

    // Caso 1: entregable válido -> pass en `ak-verify-*`.
    let mut cfg_ok = config.clone();
    cfg_ok.agent_env = cfg_ok
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", "/workspace/.fixtures/ok");
    let ok_id = create_repo_issue("Auditoría válida en Docker").await;
    let mut w_ok = worker(&pool, cfg_ok).await;
    let ok_reports = w_ok.run_until_idle().await.unwrap();
    assert_eq!(ok_reports.len(), 1, "{ok_reports:?}");
    let ok_verdict = ok_reports[0].verdict.as_ref().unwrap();
    assert!(ok_verdict.passed, "{ok_verdict:?}");
    assert_eq!(ok_verdict.checks[0].kind, "findings");
    assert_eq!(issue(&pool, ok_id).await.state, IssueState::Done);

    // Caso 2: línea fuera de rango -> `invalid_findings` en `ak-verify-*`.
    let mut cfg_bad = config;
    cfg_bad.agent_env = cfg_bad
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", "/workspace/.fixtures/bad");
    let bad_id = create_repo_issue("Auditoría fuera de rango en Docker").await;
    let mut w_bad = worker(&pool, cfg_bad).await;
    let bad_reports = w_bad.run_until_idle().await.unwrap();
    assert_eq!(bad_reports.len(), 1, "{bad_reports:?}");
    let bad_verdict = bad_reports[0].verdict.as_ref().unwrap();
    assert!(!bad_verdict.passed, "{bad_verdict:?}");
    assert_eq!(
        bad_verdict.reasons(),
        vec![ak_verifiers::FailReason::InvalidFindings]
    );
    assert_eq!(
        bad_verdict.checks[0].evidence["problems"][0]["problem"],
        "line_out_of_range"
    );
    assert_ne!(issue(&pool, bad_id).await.state, IssueState::Done);
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_real_auditor_role_passes_with_valid_deliverables(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    std::fs::create_dir_all(origin.join("src")).unwrap();
    std::fs::create_dir_all(origin.join(".fixtures/ok")).unwrap();
    std::fs::create_dir_all(&repos_dir).unwrap();

    std::fs::write(
        origin.join("src/parser.c"),
        "int parse(const char *s) {\n    return s != 0;\n}\n",
    )
    .unwrap();
    // L-1009: `docker_config` escribe `FAKE_CLAUDE_RECORD` en `/workspace/.record`, que contaría
    // como tercer archivo para `solo-entregables` si no se ignora en el commit base.
    std::fs::write(origin.join(".gitignore"), ".record/\n").unwrap();
    let findings = serde_json::to_vec_pretty(&serde_json::json!({
        "version": 1,
        "findings": [{
            "id": "H-001",
            "title": "Falta validar entrada vacía en parse",
            "severity": "high",
            "category": "correctness",
            "file": "src/parser.c",
            "line": 2,
            "evidence": "En src/parser.c:2 solo se valida puntero no nulo.",
            "proposed_issue": {
                "title": "Validar entrada vacía en parse",
                "body": "Rechazar cadena vacía en src/parser.c:2 y agregar test."
            }
        }]
    }))
    .unwrap();
    std::fs::write(origin.join(".fixtures/ok/AUDITORIA.md"), "# Auditoría\n").unwrap();
    std::fs::write(origin.join(".fixtures/ok/hallazgos.json"), findings).unwrap();

    let run_host_git = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_host_git(&origin, &["init", "-q", "-b", "main"]);
    run_host_git(&origin, &["add", "."]);
    run_host_git(&origin, &["commit", "-q", "-m", "inicial"]);

    let (s, mut config) = docker_config("success", "256m");
    let _cleanup = Cleanup(owner_of(&s));

    // Copia los archivos reales `roles/auditor.toml` y `roles/skills/` al tempdir de roles.
    let real_roles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles");
    std::fs::copy(
        real_roles.join("auditor.toml"),
        s.roles.path().join("auditor.toml"),
    )
    .unwrap();
    for skill in [
        "architecture-review",
        "code-review",
        "security-review",
        "tech-debt",
        "test-strategy",
    ] {
        let dst = s.roles.path().join("skills").join(skill);
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::copy(
            real_roles.join("skills").join(skill).join("SKILL.md"),
            dst.join("SKILL.md"),
        )
        .unwrap();
    }

    let registry_toml = format!(
        "[repos.\"acme/docker-auditor\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&registry_toml).unwrap();
    config.repos_dir = Some(repos_dir);
    config.allowed_env.push("FAKE_COPY_DIR".into());
    config.agent_env = config
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", "/workspace/.fixtures/ok");

    let request = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: "auditor".into(),
        title: "Auditoría real en Docker".into(),
        body: "Auditar src/parser.c".into(),
        verify_cmd: None,
        max_attempts: 1,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/docker-auditor".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let app = common::app_pool(&pool).await;
    let mut tx = app.begin().await.unwrap();
    let id = ak_store::issues::request(&mut tx, &request)
        .await
        .unwrap()
        .id;
    tx.commit().await.unwrap();

    let mut w = worker(&pool, config).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let verdict = reports[0].verdict.as_ref().unwrap();
    assert!(verdict.passed, "{verdict:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// T-09d (ADR-0074 §4, punta a punta en Docker): una herramienta larga delegada por el PEP real
/// corre en `ak-tool-<id>` sobre el clon de `/workspace`, deja un archivo nuevo, al morir el
/// contenedor el worker guarda un commit de foto en el espejo registrando `tool_jobs.saved_commit`
/// y el wake `tool_completed` siguiente arranca en un clon nuevo que ya contiene ese archivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn a_long_tool_in_docker_saves_its_files_to_the_mirror_for_the_next_wake(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    let repos_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        origin.path().join("README.md"),
        "contenido-inicial-docker\n",
    )
    .unwrap();
    let git_origin = |args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(origin.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git_origin(&["init", "-q", "-b", "main"]);
    git_origin(&["add", "README.md"]);
    git_origin(&["commit", "-q", "-m", "inicial"]);

    let input = serde_json::json!({ "command": "cp README.md generado_por_tool.txt" });
    let (s, mut config) = pep_config("dev", "Bash", &input, false);
    let _cleanup = Cleanup(owner_of(&s));
    let registry_toml = format!(
        "[repos.\"acme/docker-tool\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.path().display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&registry_toml).unwrap();
    config.repos_dir = Some(repos_dir.path().to_path_buf());
    config.tools = ak_worker::ToolSettings {
        long_tools: ak_policy::long_tools::LongTools::parse(
            "[[tool]]\nname = \"copy-artifact\"\nroles = [\"dev\"]\n\
             command = [\"cp\"]\ntimeout_secs = 120\n",
        )
        .unwrap(),
        ..ak_worker::ToolSettings::default()
    };

    let req = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: "dev".into(),
        title: "herramienta larga con clon en docker".into(),
        body: "Copiar README.md en herramienta larga".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/docker-tool".into()),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let app = common::app_pool(&pool).await;
    let mut tx = app.begin().await.unwrap();
    let issue_id = ak_store::issues::request(&mut tx, &req).await.unwrap().id;
    tx.commit().await.unwrap();

    let mut w = worker(&pool, config.clone()).await;
    let first = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(
        first.job_outcome,
        Some(ak_scheduler::JobOutcome::AwaitingTool),
        "{first:?}"
    );
    assert_eq!(first.issue_state, Some(IssueState::AwaitingTool));
    let initial_saved = first
        .saved_commit
        .clone()
        .expect("la corrida inicial guardó la rama");
    let tool_job = first.tool_job.expect("herramienta delegada");

    // Esperamos que la herramienta termine en su contenedor y el worker guarde la foto.
    let deadline = Instant::now() + Duration::from_secs(90);
    let t = loop {
        let mut conn = pool.acquire().await.unwrap();
        let t = ak_store::tool_jobs::get(&mut conn, tool_job)
            .await
            .unwrap()
            .unwrap();
        if t.state.is_terminal() {
            break t;
        }
        assert!(Instant::now() < deadline, "la herramienta no terminó");
        drop(conn);
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    assert_eq!(
        (t.state, t.exit_code),
        (ak_store::tool_jobs::ToolJobState::Completed, Some(0))
    );
    let saved_after_tool = t
        .saved_commit
        .clone()
        .expect("tool_jobs.saved_commit fijado tras herramienta en Docker");
    assert_ne!(
        saved_after_tool, initial_saved,
        "la herramienta dejó un archivo nuevo y debe crear un commit de foto"
    );
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Queued);

    // El wake siguiente (`tool_completed`) corre en un clon fresco y ve `generado_por_tool.txt`.
    drop(w);
    let mut second = config.clone();
    second.agent_env.set("FAKE_CLAUDE_SCENARIO", "rtk_bash");
    second
        .agent_env
        .set("FAKE_BASH_COMMAND", "cat generado_por_tool.txt");
    second.allowed_env.push("FAKE_BASH_COMMAND".into());
    let mut w = worker(&pool, second.clone()).await;
    let wake = w.tick().await.unwrap().runs[0].clone();
    assert_ne!(wake.run_id, first.run_id);
    let wake_workdir = ak_worker::RunPaths::new(s.workspaces.path(), wake.run_id).workdir;
    let copied = std::fs::read_to_string(wake_workdir.join("generado_por_tool.txt"))
        .expect("el clon del wake siguiente en Docker debe tener generado_por_tool.txt");
    assert_eq!(copied, "contenido-inicial-docker\n");
    assert!(docker().owned(&owner_of(&s)).unwrap().is_empty());
}

/// Guarda `Drop` para tests de parada de emergencia en Docker (L-081): borra solo los
/// contenedores con la etiqueta `ak.owner` propia del test, incluso si falla o entra en pánico.
struct OwnedContainersGuard {
    owner: String,
}

impl Drop for OwnedContainersGuard {
    fn drop(&mut self) {
        let client = docker();
        if let Ok(containers) = client.owned(&self.owner) {
            for c in containers {
                let _ = client.remove(&c.name);
            }
        }
    }
}

/// T-13b (ADR-0075 §5 y §11): parada de emergencia en Docker sobre una corrida `hang` en
/// `ak-run-*`, disparada desde el hito `/workspace/.record/grandchild_pid`. Al terminar no queda
/// ningún contenedor con el `ak.owner` del test.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_halt_cuts_running_agent_without_leftovers(pool: PgPool) {
    let (s, mut config) = docker_config("hang", "256m");
    config.halt_poll_interval = Duration::from_millis(200);
    let owner = owner_of(&s);
    let _guard = OwnedContainersGuard {
        owner: owner.clone(),
    };

    let issue_id = new_issue(&pool, "Docker hang cortado por parada", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let ws_root = s.workspaces.path().to_path_buf();

    let running = tokio::spawn(async move { w.tick().await });

    // Hito: el `claude` falso dentro de `ak-run-*` escribió `.record/grandchild_pid`.
    let deadline = Instant::now() + Duration::from_secs(60);
    'wait: loop {
        if let Ok(entries) = std::fs::read_dir(&ws_root) {
            for entry in entries.flatten() {
                let pid_file = entry.path().join(".record/grandchild_pid");
                if std::fs::read_to_string(&pid_file)
                    .ok()
                    .and_then(|t| t.trim().parse::<i32>().ok())
                    .is_some()
                {
                    break 'wait;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "el contenedor ak-run-* no dejó su hito grandchild_pid"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada docker corrida",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    let tick = running.await.unwrap().unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let r = &tick.runs[0];
    assert_eq!(
        r.job_outcome,
        Some(ak_scheduler::JobOutcome::PlatformHalted)
    );
    assert_eq!(r.outcome, ak_scheduler::PLATFORM_HALTED_OUTCOME);
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Queued);
    assert_eq!(issue(&pool, issue_id).await.attempts, 0);

    let leftovers = docker().owned(&owner).unwrap();
    assert!(
        leftovers.is_empty(),
        "quedaron contenedores propios tras cortar ak-run-*: {leftovers:?}"
    );
}

/// T-13b (ADR-0075 §5 y §11): parada de emergencia en Docker sobre un verificador `command`
/// colgado en `ak-verify-*`, disparado desde su hito `/workspace/.verify_started`. Al terminar no
/// queda ningún contenedor con el `ak.owner` del test.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_halt_cuts_hanging_verifier_without_leftovers(pool: PgPool) {
    let (s, mut config) = docker_config("success", "256m");
    config.halt_poll_interval = Duration::from_millis(200);
    let owner = owner_of(&s);
    let _guard = OwnedContainersGuard {
        owner: owner.clone(),
    };

    let issue_id = new_issue(
        &pool,
        "Docker verificador colgado",
        Some("touch /workspace/.verify_started && sleep 120"),
        3,
    )
    .await;
    let mut w = worker(&pool, config.clone()).await;
    let ws_root = s.workspaces.path().to_path_buf();

    let running = tokio::spawn(async move { w.tick().await });

    // Hito: el verificador dentro de `ak-verify-*` dejó `/workspace/.verify_started`.
    let deadline = Instant::now() + Duration::from_secs(60);
    'wait: loop {
        if let Ok(entries) = std::fs::read_dir(&ws_root) {
            for entry in entries.flatten() {
                if entry.path().join(".verify_started").exists() {
                    break 'wait;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "el verificador ak-verify-* no dejó su hito .verify_started"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada docker verificador",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    let tick = running.await.unwrap().unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let r = &tick.runs[0];
    assert_eq!(r.issue_state, Some(IssueState::Queued));
    assert!(r.verdict.is_none());
    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(ak_store::issues::RequeueReason::PlatformHalted)
    );
    assert_eq!(iss.attempts, 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM verifications").await, 0);

    let leftovers = docker().owned(&owner).unwrap();
    assert!(
        leftovers.is_empty(),
        "quedaron contenedores propios tras cortar ak-verify-*: {leftovers:?}"
    );
}

/// T-13b (ADR-0075 §5 y §11): parada de emergencia en Docker sobre una herramienta larga en
/// `ak-tool-*`, disparada desde su hito `/workspace/.tool_started`. Cierra como `lost` (nunca
/// `timed_out`) y no deja ningún contenedor con el `ak.owner` del test.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_halt_cuts_running_tool_without_leftovers(pool: PgPool) {
    let (s, mut config) = docker_config("pep", "256m");
    config.halt_poll_interval = Duration::from_millis(200);
    config.agent_env.set("FAKE_TOOL_NAME", "Bash");
    config
        .agent_env
        .set("FAKE_TOOL_INPUT", r#"{"command":"sleep 120"}"#);
    config
        .allowed_env
        .extend(["FAKE_TOOL_NAME".into(), "FAKE_TOOL_INPUT".into()]);
    config.tools = ak_worker::ToolSettings {
        long_tools: ak_policy::long_tools::LongTools::parse(
            "[[tool]]\nname = \"long-sleep\"\nroles = [\"dev\"]\n\
             command = [\"sleep\"]\ntimeout_secs = 120\n",
        )
        .unwrap(),
        ..ak_worker::ToolSettings::default()
    };
    let owner = owner_of(&s);
    let _guard = OwnedContainersGuard {
        owner: owner.clone(),
    };

    let issue_id = new_issue(&pool, "Docker herramienta larga cortada", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;

    // Primera vuelta: el agente delega la herramienta larga por el PEP real y `run_job` la
    // arranca en `ak-tool-*`.
    let first = w.tick().await.unwrap();
    assert_eq!(first.runs.len(), 1, "{first:?}");
    let tool_job = first.runs[0].tool_job.expect("herramienta delegada");
    let container_name =
        ak_supervisor::tool_container_name(ak_domain::ToolJobId::from_uuid(tool_job));

    // Hito: el contenedor `ak-tool-<id>` existe y está en ejecución bajo el `ak.owner` del test.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let running_owned = docker().owned(&owner).unwrap();
        if running_owned
            .iter()
            .any(|c| c.name == container_name || c.name.contains(&container_name))
        {
            break;
        }
        // También verificamos por estado `running` en la base por si el nombre viene como id.
        let state: String = sqlx::query_scalar("SELECT state::text FROM tool_jobs WHERE id = $1")
            .bind(tool_job)
            .fetch_one(&pool)
            .await
            .unwrap();
        if state == "running" && !running_owned.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "el contenedor ak-tool-* no arrancó (owned={running_owned:?}, state={state})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada docker herramienta",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(60);
    let t = loop {
        let mut conn = pool.acquire().await.unwrap();
        let t = ak_store::tool_jobs::get(&mut conn, tool_job)
            .await
            .unwrap()
            .unwrap();
        if t.state.is_terminal() {
            break t;
        }
        assert!(
            Instant::now() < deadline,
            "la herramienta en Docker no cerró tras la parada: {t:?}"
        );
        drop(conn);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    assert_eq!(
        t.state,
        ak_store::tool_jobs::ToolJobState::Lost,
        "debe cerrar como lost, nunca timed_out: {t:?}"
    );
    assert!(
        t.detail
            .as_deref()
            .unwrap_or("")
            .contains("parada de emergencia"),
        "detalle esperado de parada: {:?}",
        t.detail
    );
    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(ak_store::issues::RequeueReason::ToolCompleted)
    );
    assert_eq!(iss.attempts, 0);

    let leftovers = docker().owned(&owner).unwrap();
    assert!(
        leftovers.is_empty(),
        "quedaron contenedores propios tras cortar ak-tool-*: {leftovers:?}"
    );
}

/// T-16b (ADR-0074 §5.3): tras una corrida en contenedor Docker real con `publish_credential`,
/// el contenedor nunca ve el token ni el remoto; el host escanea, pide la credencial, publica el
/// SHA exacto desde el espejo al remoto bare local, registra `runs.published_commit` y revoca con
/// `publish_done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn docker_publishes_from_host_without_token_or_remote_in_container(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let remote = tmp.path().join("remote.git");
    let seed = tmp.path().join("seed");
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&seed).unwrap();

    let run_git = |dir: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=ak-test",
                "-c",
                "user.email=ak-test@example.invalid",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} falló: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_git(
        &remote,
        &["init", "--bare", "--quiet", "--initial-branch=main"],
    );
    run_git(&seed, &["init", "--quiet", "-b", "main"]);
    // Ignorar `.record/` que escribe `docker_config` (L-1009).
    std::fs::write(seed.join(".gitignore"), ".record/\n").unwrap();
    std::fs::write(seed.join("README.md"), "base docker\n").unwrap();
    run_git(&seed, &["add", ".gitignore", "README.md"]);
    run_git(&seed, &["commit", "--quiet", "-m", "inicial"]);
    run_git(
        &seed,
        &["push", "--quiet", remote.to_str().unwrap(), "main:main"],
    );

    let policies_dir = tmp.path().join("policies");
    std::fs::create_dir_all(&policies_dir).unwrap();
    let repo_policies = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    for entry in std::fs::read_dir(&repo_policies).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), policies_dir.join(entry.file_name())).unwrap();
        }
    }
    let cedar_path = policies_dir.join("credentials.cedar");
    let cedar = std::fs::read_to_string(&cedar_path).unwrap();
    std::fs::write(
        &cedar_path,
        cedar.replace(
            r#"["credential:github-dev"].contains(resource.tool)"#,
            r#"["credential:github-dev", "credential:gh-docker-pub"].contains(resource.tool)"#,
        ),
    )
    .unwrap();
    {
        let admin = ak_store::connect_with(
            ak_store::admin_options_for(&pool.connect_options()).unwrap(),
            1,
        )
        .await
        .unwrap();
        let mut conn = admin.acquire().await.unwrap();
        ak_store::credentials::catalog_set(
            &mut conn,
            &ak_store::credentials::CatalogEntry {
                name: "gh-docker-pub".to_owned(),
                kind: "github_installation_token".to_owned(),
                provider: "static".to_owned(),
                risk: 1,
                reason: "reversible".to_owned(),
                ttl_secs: 600,
                env_var: "GH_TOKEN".to_owned(),
                scope: serde_json::json!({ "repositories": ["acme/docker-pub"] }),
            },
            "ana",
        )
        .await
        .unwrap();
    }

    let token_val = "ghs_DOCKER_HOST_ONLY_TOKEN_424299";
    let (s, mut config) = docker_config("success", "256m");
    let owner = owner_of(&s);
    let _guard = OwnedContainersGuard {
        owner: owner.clone(),
    };
    config.policies_dir = policies_dir;
    config
        .static_credentials
        .set("AK_CRED_GH_DOCKER_PUB".to_owned(), token_val.to_owned());
    let toml = format!(
        "[repos.\"acme/docker-pub\"]\norigin = \"{}\"\ndefault_branch = \"main\"\npublish_credential = \"gh-docker-pub\"\n",
        remote.display()
    );
    config.repos = ak_policy::repos::RepoRegistry::parse(&toml).unwrap();
    config.repos_dir = Some(repos_dir);
    config.agent_env.set("FAKE_TOUCH_PATH", "docker-pub.txt");
    config
        .agent_env
        .set("FAKE_TOUCH_TEXT", "hecho en contenedor\n");
    config.agent_env.set("FAKE_GIT_ACTION", "commit");
    config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    // El verificador corre dentro del contenedor `ak-verify-*` y comprueba ausencia del token,
    // ausencia de remotos en `/workspace` e inaccesibilidad del remoto del host.
    let verify_cmd = format!(
        "test -z \"$(git remote)\" && test ! -e '{}' && ! env | grep -q 'AK_GIT_PUSH_TOKEN\\|GH_TOKEN\\|DOCKER_HOST_ONLY'",
        remote.display()
    );
    let req = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: "dev".into(),
        title: "Docker publicar desde el host".into(),
        body: "cuerpo".into(),
        verify_cmd: Some(verify_cmd),
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/docker-pub".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: ak_domain::EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let issue_id = {
        let mut conn = pool.acquire().await.unwrap();
        ak_store::issues::request(&mut conn, &req).await.unwrap().id
    };

    let mut w = worker(&pool, config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Done), "{report:?}");
    let published = report
        .published_commit
        .as_deref()
        .expect("published_commit presente");
    assert_eq!(report.saved_commit.as_deref(), Some(published));

    let full_ref = format!(
        "refs/heads/{}",
        ak_worker::repo::issue_branch_name(issue_id)
    );
    assert_eq!(run_git(&remote, &["rev-parse", &full_ref]), published);

    let creds: Vec<(bool, Option<String>)> =
        sqlx::query_as("SELECT publish, revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(creds, vec![(true, Some("publish_done".to_owned()))]);

    let leftovers = docker().owned(&owner).unwrap();
    assert!(
        leftovers.is_empty(),
        "quedaron contenedores propios tras publicar en Docker: {leftovers:?}"
    );
}

/// ADR-0078 (T-21d): corrida completa del worker en Docker configurada con `AK_AGENT_ENV` real
/// (`WorkerConfig::from_lookup` con `CLAUDE_CODE_OAUTH_TOKEN`), comprobando:
/// 1. FD 3 recibido como socket por `fake-claude`, subproceso hijo limpio en `env`/`printenv`/
///    `set`/`export -p` y `/proc/self/environ`, `/proc/1/environ` → `EACCES`,
///    `/proc/<cli>/fd/3` no se puede abrir, `CapEff == 0`, y la corrida cierra en `done`.
/// 2. La memoria del rol rechaza el valor del token (`memory.rejected`) porque `secret_values`
///    lo conserva desde `config.agent_env` (el escaneo previo a publicar punta a punta con el
///    worker se cubre en `crates/ak-worker/tests/oauth_token.rs`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn worker_docker_with_ak_agent_env_oauth_token_scrubs_env_and_keeps_secret_scan(
    pool: PgPool,
) {
    use std::collections::BTreeMap;

    const OAUTH_VAL: &str = "ak-test-docker-worker-oauth-0123456789";

    let s = setup("oauth_tool_env", None);
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner.clone());
    common::write_role(
        &s.roles,
        "name = \"dev\"\n\
         tools = [\"Bash\", \"Read\"]\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n\
         [context]\n\
         memory = true\n",
    );

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in client_env().iter() {
        env_map.insert(k.to_owned(), v.to_owned());
    }
    env_map.insert("AK_CLAUDE_BIN".into(), FAKE.into());
    env_map.insert(
        "AK_ROLES_DIR".into(),
        s.roles.path().to_string_lossy().into_owned(),
    );
    env_map.insert(
        "AK_WORKSPACES_DIR".into(),
        s.workspaces.path().to_string_lossy().into_owned(),
    );
    let traces_dir = tempfile::tempdir().unwrap();
    env_map.insert(
        "AK_TRACES_DIR".into(),
        traces_dir.path().to_string_lossy().into_owned(),
    );
    env_map.insert(
        "AK_PRICES_FILE".into(),
        s.config.prices_file.to_string_lossy().into_owned(),
    );
    env_map.insert("AK_PRICE_VERSION".into(), "fixture-prices".into());
    env_map.insert(
        "AK_POLICIES_DIR".into(),
        s.config.policies_dir.to_string_lossy().into_owned(),
    );
    env_map.insert("AK_ENV".into(), "dev".into());
    env_map.insert("AK_SANDBOX".into(), "docker".into());
    env_map.insert("AK_SANDBOX_IMAGE".into(), image());
    env_map.insert("AK_SANDBOX_CPUS".into(), "1".into());
    env_map.insert("AK_SANDBOX_MEMORY".into(), "256m".into());
    env_map.insert("AK_SANDBOX_PIDS".into(), "128".into());
    env_map.insert("AK_SANDBOX_NETWORK".into(), "none".into());
    env_map.insert("AK_WORKER_ID".into(), "worker-docker-oauth-test".into());
    env_map.insert("AK_MAX_RUNS_PER_DAY".into(), "50".into());
    env_map.insert(
        "AK_AGENT_ENV".into(),
        "FAKE_CLAUDE_SCENARIO,FAKE_CLAUDE_RECORD,FAKE_CLAUDE_AUTH,CLAUDE_CODE_OAUTH_TOKEN".into(),
    );
    env_map.insert("FAKE_CLAUDE_SCENARIO".into(), "oauth_tool_env".into());
    env_map.insert("FAKE_CLAUDE_RECORD".into(), "/workspace/.record".into());
    env_map.insert("FAKE_CLAUDE_AUTH".into(), "oauth_token".into());
    env_map.insert("CLAUDE_CODE_OAUTH_TOKEN".into(), OAUTH_VAL.into());

    let mut config = WorkerConfig::from_lookup(|k| env_map.get(k).cloned()).unwrap();
    config.routing_file = None;

    let id = new_issue(&pool, "Docker worker con AK_AGENT_ENV OAuth", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].outcome, "completed", "{reports:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let record = s
        .workspaces
        .path()
        .join(reports[0].run_id.to_string())
        .join(".record");
    let read = |f: &str| std::fs::read_to_string(record.join(f)).unwrap();
    assert_eq!(read("oauth_fd").trim(), "received socket");
    let env_keys = read("env_keys");
    let tool_env = read("tool_env");
    let proc_checks = read("proc_checks");
    assert!(tool_env.contains("PATH="), "tool_env vacío: {tool_env}");
    for forbidden in [
        OAUTH_VAL,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(!env_keys.contains(forbidden), "{forbidden} en env_keys");
        assert!(!tool_env.contains(forbidden), "{forbidden} en tool_env");
        assert!(
            !proc_checks.contains(forbidden),
            "{forbidden} en /proc/self/environ"
        );
    }
    assert!(
        proc_checks.contains("PROC_1_ENVIRON=EACCES"),
        "esperaba PROC_1_ENVIRON=EACCES: {proc_checks}"
    );
    assert!(
        proc_checks.contains("PARENT_FD3=ENOENT")
            || proc_checks.contains("PARENT_FD3=ENXIO")
            || proc_checks.contains("PARENT_FD3=EACCES"),
        "FD 3 del padre no debía poderse abrir: {proc_checks}"
    );
    assert!(
        proc_checks.contains("CAP_EFF=0000000000000000"),
        "CapEff debía ser 0: {proc_checks}"
    );

    // Con la misma configuración, la memoria del rol rechaza un handoff/nota con el token
    // (`memory.rejected`) y `config.agent_env` lo conserva para `secret_values`/`secret_scan`.
    assert_eq!(
        config.agent_env.get(ak_drivers::OAUTH_TOKEN_ENV),
        Some(OAUTH_VAL)
    );

    let mut leak_config = config.clone();
    leak_config
        .agent_env
        .set("FAKE_CLAUDE_SCENARIO", "declared")
        .set("FAKE_TOUCH_PATH", "memory/outbox/leaked.md")
        .set(
            "FAKE_TOUCH_TEXT",
            format!(
                "---\nkind: decision\ntitle: nota filtrada\n---\ntoken filtrado: {OAUTH_VAL}\n"
            ),
        );
    leak_config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH".into(), "FAKE_TOUCH_TEXT".into()]);
    let ev_id = ak_domain::EventId::from_uuid(uuid::Uuid::now_v7());
    let mut conn = pool.acquire().await.unwrap();
    ak_store::events::append(
        &mut conn,
        &ak_domain::CanonicalEvent {
            id: ev_id,
            source: ak_domain::EventSource::Internal,
            kind: ak_domain::EventKind::new("issue.requested"),
            occurred_at: chrono::Utc::now(),
            tenant_id: ak_domain::TenantId::INTERNAL,
            subject: ak_domain::Subject {
                repo: Some("org/docker-oauth-mem".into()),
                ..ak_domain::Subject::default()
            },
            payload: serde_json::json!({}),
            dedupe_key: ak_domain::DedupeKey::new(format!("docker-oauth-mem-{ev_id}")),
            correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
            raw_ref: ak_domain::RawRef::new("test"),
        },
    )
    .await
    .unwrap();
    ak_store::issues::create(
        &mut conn,
        &ak_store::issues::NewIssue {
            tenant_id: ak_domain::TenantId::INTERNAL,
            title: "Docker memoria con token OAuth".into(),
            body: "Probar rechazo de memoria en Docker".into(),
            risk_class: ak_domain::RiskClass::R1,
            role: "dev".into(),
            priority: 0,
            created_from_event: Some(ev_id),
            fingerprint: None,
            correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
            max_attempts: 3,
            max_pending_reentries: 3,
            objective_id: None,
        },
    )
    .await
    .unwrap();
    drop(conn);

    let mut w_mem = worker(&pool, leak_config).await;
    let mem_reports = w_mem.run_until_idle().await.unwrap();
    assert_eq!(mem_reports.len(), 1, "{mem_reports:?}");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'memory.rejected'"
        )
        .await,
        1,
        "la nota en memory/outbox con el token OAuth debía rechazarse en Docker"
    );
    assert!(docker().owned(&owner).unwrap().is_empty());
}

/// ADR-0078 (T-21e): con el binario falso legible (`/opt/fake-claude/fake-claude`), `Worker::new`
/// falla cerrado en `AK_ENV=prod` y `AK_ENV=staging` informando qué falló y cómo arreglarlo; con
/// `/usr/local/bin/claude` (`0711 root:root`) y un valor inventado (solo `--version` y `auth
/// status --json` sin red, nunca `-p`), `Worker::new` arranca también en `prod`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn worker_docker_enforces_non_dumpable_cli_in_prod_and_staging(pool: PgPool) {
    for strict_env in ["prod", "staging"] {
        let (_s, mut config) = docker_config("success", "256m");
        config.policy_env = strict_env.into();
        let err = match ak_worker::Worker::new(
            config,
            common::app_pool(&pool).await,
            ak_telemetry::Metrics::new().unwrap(),
        )
        .await
        {
            Ok(_) => panic!("en {strict_env} el worker no debía arrancar con fake-claude legible"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains(&format!("AK_ENV={strict_env}")),
            "{strict_env}: {err}"
        );
        assert!(
            err.contains("just sandbox-build"),
            "{strict_env}: falta remediación: {err}"
        );
        assert!(
            err.contains("permisos del binario de la CLI"),
            "{strict_env}: falta condición de permisos: {err}"
        );
        assert!(
            err.contains("/proc/<pid>/{mem,environ,fd}"),
            "{strict_env}: falta condición de prueba negativa: {err}"
        );
    }

    // Con el binario real 0711 de la imagen (sin red y valor inventado: solo --version y auth status).
    let (_s, mut real_cfg) = docker_config("success", "256m");
    real_cfg.policy_env = "prod".into();
    real_cfg.claude_bin = "/usr/local/bin/claude".into();
    real_cfg.agent_env = SandboxEnv::new().with(
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ak-verify-worker-startup-0123456789",
    );
    real_cfg.allowed_env = vec!["CLAUDE_CODE_OAUTH_TOKEN".into()];
    ak_worker::Worker::new(
        real_cfg,
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .expect("con /usr/local/bin/claude 0711 root:root, Worker::new debe arrancar en prod");
}

/// ADR-0076 §4 (Docker real): con una red de sandbox con proxy levantada, un verificador
/// `command` corre con `--network none` y sin variables de proxy (no puede conectarse al proxy ni
/// ve otra interfaz que `lo`), mientras que la corrida del agente sí llega al proxy (control
/// positivo, L-1031).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker, ak-sandbox-test:dev y ak-egress:dev (just test-sandbox)"]
async fn verifier_cannot_reach_proxy_while_agent_run_can(pool: PgPool) {
    struct SandboxNet(String);

    impl SandboxNet {
        fn up() -> Self {
            let name = format!("ak-t26b1-{}", uuid::Uuid::now_v7().simple());
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../scripts/sandbox-net.sh");
            let status = Command::new(&script)
                .args(["up", &name])
                .status()
                .expect("ejecutar sandbox-net.sh up");
            assert!(status.success(), "sandbox-net.sh up {name} falló");
            Self(name)
        }

        fn proxy_ip(&self) -> String {
            let fmt = format!(
                "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
                self.0
            );
            let out = Command::new("docker")
                .args(["inspect", "-f", &fmt, &format!("{}-egress", self.0)])
                .output()
                .expect("docker inspect del proxy");
            assert!(
                out.status.success(),
                "docker inspect falló: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let ip = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            assert!(!ip.is_empty(), "IP del proxy vacía en la red {}", self.0);
            ip
        }
    }

    impl Drop for SandboxNet {
        fn drop(&mut self) {
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../scripts/sandbox-net.sh");
            let _ = Command::new(&script).args(["down", &self.0]).status();
        }
    }

    let net = SandboxNet::up();
    let proxy_ip = net.proxy_ip();
    let proxy_url = format!("http://{}-egress:3128", net.0);

    let (s, mut config) = docker_config("egress", "256m");
    let owner = owner_of(&s);
    let _cleanup = Cleanup(owner);
    if let SandboxMode::Docker(ref mut ds) = config.sandbox {
        ds.network = net.0.clone();
        ds.proxy = Some(proxy_url);
    }
    config
        .agent_env
        .set("FAKE_EGRESS_HOSTS", "example.com api.anthropic.com");
    config.allowed_env.push("FAKE_EGRESS_HOSTS".into());

    // El verificador `command` comprueba dentro de `ak-verify-*`:
    // 1. ninguna de las cinco variables de proxy está definida;
    // 2. no hay interfaz `eth0` ni rutas en `/proc/net/route` (solo `lo`);
    // 3. abrir una conexión TCP a `<proxy_ip>:3128` falla (sin ruta al proxy).
    let verify_cmd = format!(
        "perl -MIO::Socket::INET -e '\
         for my $v (qw(HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NO_PROXY)) {{ \
             die \"proxy_env_present:$v=$ENV{{$v}}\" if exists $ENV{{$v}}; \
         }} \
         die \"eth0_present\" if -e \"/sys/class/net/eth0\"; \
         open(my $rfh, \"<\", \"/proc/net/route\") or die \"route:$!\"; \
         my @routes = <$rfh>; close($rfh); \
         die \"unexpected_routes:\" . scalar(@routes) if @routes > 1; \
         my $sock = IO::Socket::INET->new(PeerHost => \"{proxy_ip}\", PeerPort => 3128, Proto => \"tcp\", Timeout => 3); \
         die \"proxy_reachable\" if $sock; \
         print \"isolated_ok\\n\";'"
    );

    let id = new_issue(
        &pool,
        "Verificador sin red con proxy activo",
        Some(&verify_cmd),
        1,
    )
    .await;
    let mut w = worker(&pool, config).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed");
    assert_eq!(
        issue(&pool, id).await.state,
        IssueState::Done,
        "el verificador debía pasar comprobando ausencia de red y de proxy; veredicto={:?}",
        report.verdict
    );

    // Control positivo (L-1031): la corrida del agente sí llegó al proxy de la red del sandbox.
    let egress = std::fs::read_to_string(
        s.workspaces
            .path()
            .join(report.run_id.to_string())
            .join(".record/egress"),
    )
    .expect("leer .record/egress de la corrida");
    assert!(!egress.contains("abierto"), "{egress}");
    assert!(
        egress.contains("proxy example.com: HTTP/1.1 403"),
        "la corrida debía llegar al proxy y recibir 403 para example.com: {egress}"
    );
    let allowed = egress
        .lines()
        .find(|l| l.starts_with("proxy api.anthropic.com"))
        .expect("faltó línea de api.anthropic.com en .record/egress");
    assert!(
        !allowed.contains("403"),
        "api.anthropic.com debía pasar el filtro del proxy: {egress}"
    );

    drop(net);
}
