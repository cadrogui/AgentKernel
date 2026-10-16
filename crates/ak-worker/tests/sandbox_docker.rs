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
             run = \"git init -q -b main && {BASE_COMMIT} && mkdir -p infra/prod && echo x > infra/prod/main.tf && echo infra/prod/ >> .git/info/exclude && echo '* binary' > .gitattributes\"\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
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
    cmd.arg("--until-idle")
        .env_clear()
        .env("AK_APP_DATABASE_URL", app_url_for(pool))
        .env("AK_CLAUDE_BIN", FAKE)
        .env("AK_ROLES_DIR", s.roles.path())
        .env("AK_PRICES_FILE", config.prices_file.as_os_str())
        .env("AK_PRICE_VERSION", "fixture-prices")
        .env("AK_WORKSPACES_DIR", s.workspaces.path())
        .env("AK_WORKER_ID", id)
        .env("AK_LEASE_TTL_SECS", "10")
        .env("AK_LEASE_GRACE_SECS", "0")
        .env("AK_RUN_TIMEOUT_SECS", "300")
        .env("AK_MAX_RUNS_PER_DAY", "50")
        .env("AK_SANDBOX", "docker")
        .env("AK_SANDBOX_IMAGE", image())
        .env("AK_SANDBOX_MEMORY", "128m")
        .env(
            "AK_AGENT_ENV",
            "FAKE_CLAUDE_SCENARIO,FAKE_CLAUDE_RECORD,FAKE_CLAUDE_AUTH",
        )
        .env("FAKE_CLAUDE_SCENARIO", "hang")
        .env("FAKE_CLAUDE_RECORD", "/workspace/.record")
        .env("FAKE_CLAUDE_AUTH", "oauth_token")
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
    // Uno por vez: `--until-idle` de un worker que arranca mientras otro está creando los jobs
    // puede no ver ninguno y terminar (carrera del esqueleto, ajena al sandbox).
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
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let recorded = count(
                &pool,
                "SELECT count(*) FROM runs WHERE sandbox_container IS NOT NULL AND ended_at IS NULL",
            )
            .await;
            let running = docker().owned(&owner).unwrap().len();
            if recorded == n + 1 && running == usize::try_from(n + 1).unwrap() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no arrancó la corrida {n} ({recorded}, {running})"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    // kill -9 de los cinco workers: los contenedores siguen vivos.
    children.kill_all();
    tokio::time::sleep(Duration::from_secs(1)).await;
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
    assert_eq!(
        count(&pool, "SELECT count(DISTINCT run_id) FROM ledger_entries").await,
        5
    );
}
