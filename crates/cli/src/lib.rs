#![forbid(unsafe_code)]
//! `akctl` (E9-S2, ADR-0024): operar AgentKernel desde la terminal.
//!
//! Transporte por tipo de operación:
//! - lecturas y operaciones (`status`, `issues`, `issue`, `runs`, `stats`, `events replay`,
//!   `approve`/`reject`) van por la API v1 con una API key (`AK_API_URL`, `AK_API_KEY`): misma
//!   auth, scopes, tenant y auditoría que cualquier otro cliente;
//! - la administración de keys (`key create|revoke`) va directo a la base con el rol
//!   administrativo (`AK_ADMIN_DATABASE_URL`): es lo que da origen a las keys, así que no puede
//!   depender de una; el alta y la baja de hooks salientes (`hooks add|disable`, ADR-0032) también:
//!   registrar un destino es poder humano (L-077). La DLQ (`hooks dlq`) se lee por la API; y
//!   la carga del catálogo de credenciales (`credentials sync`, ADR-0043): el riesgo y el scope
//!   de cada credencial los fija un humano, nunca la app;
//! - presupuestos y reset del breaker (`budget`, `budget set`, `breaker reset`) van a la base con
//!   el rol de operador (`AK_OPERATOR_DATABASE_URL`, ADR-0022): son poder humano;
//! - `policy check` es local y sin red: lee `policies/` y decide con el PDP (E6-S2, ADR-0038).
//! - la pausa manual (`pause`, `resume`, E7-S4, ADR-0060) va por la API con una key `control`: el
//!   humano es el dueño de la key.

mod operator;
mod policy;

pub use operator::{
    BreakerTarget, BudgetRequest, BudgetView, OPERATOR_URL_VAR, budget_report,
    halt_platform_direct, render_budgets, reset_breaker, resume_platform_direct, set_budget,
};
pub use policy::{EXIT_APPROVAL_REQUIRED, PolicyCheck, run as policy_check};

use std::fmt::Write as _;

use ak_api::Scope;
use ak_api::approvals::{Approval, ApprovalDecision, ApprovalPage, ApprovalStateDto, ApprovalVia};
use ak_api::control::{
    MAX_HALT_REASON_CHARS, PlatformHaltRequest, PlatformHaltResponse, PlatformResumeRequest,
    PlatformResumeResponse,
};
use ak_api::dto::{
    CreateIssue, DeadLetter, DeadLetterPage, Event, EventPage, Issue, IssuePage, IssueStateDto,
    LedgerPage, Run, RunCacheDiagnosis, RunPage, SkillUsageReport, Stats, StatsPeriodDto,
};
use ak_api::error::ErrorBody;
use ak_api::experiments::{
    ExperimentAction, ExperimentAnalysis, ExperimentList, ExperimentVerdict,
};
use ak_api::memory::{MemoryKindDto, MemoryPage, MemoryPurgeRequest, MemoryPurgeResult};
use ak_api::objectives::{
    ComparatorDto, CreateKeyResult, CreateObjective, KeyResult, MetricSourceDto, Objective,
    ObjectivePage, ObjectiveStatusDto,
};
use ak_api::world::{IncidentState, Neighborhood, NodeKindDto, WorldNode, WorldNodeList};
use ak_domain::TenantId;
use ak_store::{PgPool, StoreError, api_keys, credentials, hooks};
use ak_telemetry::Secret;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

pub const DEFAULT_API_URL: &str = "http://127.0.0.1:8080";
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
const DEFAULT_LIST_LIMIT: u32 = 20;
const MAX_LIST_LIMIT: u32 = 1000;
const API_PAGE: u32 = 200;
const RECENT: u32 = 10;
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Códigos de salida (contrato de scripts y del PEP; README).
pub const EXIT_OK: u8 = 0;
pub const EXIT_FAILURE: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_UNAUTHENTICATED: u8 = 3;
pub const EXIT_FORBIDDEN: u8 = 4;
pub const EXIT_NOT_FOUND: u8 = 5;
pub const EXIT_CONFLICT: u8 = 6;
pub const EXIT_PENDING: u8 = 7;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("configuración: {0}")]
    Config(String),
    #[error("{command}: pendiente de {story}; todavía no hay estado que operar")]
    Pending {
        command: &'static str,
        story: &'static str,
    },
    #[error("la API respondió {status} {code}: {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    #[error("no se pudo hablar con la API: {0}")]
    Http(#[from] reqwest::Error),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no se pudo generar la key: {0}")]
    Random(String),
    #[error("no hay una key vigente con prefijo {0}")]
    KeyNotFound(String),
    #[error("no hay una suscripción habilitada con nombre {0}")]
    HookNotFound(String),
    #[error("ledger: {0}")]
    Ledger(String),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::Config(_) => EXIT_USAGE,
            Self::Pending { .. } => EXIT_PENDING,
            Self::KeyNotFound(_) | Self::HookNotFound(_) => EXIT_NOT_FOUND,
            Self::Api { status, .. } => match status {
                400 | 422 => EXIT_USAGE,
                401 => EXIT_UNAUTHENTICATED,
                403 => EXIT_FORBIDDEN,
                404 => EXIT_NOT_FOUND,
                409 => EXIT_CONFLICT,
                501 => EXIT_PENDING,
                _ => EXIT_FAILURE,
            },
            Self::Http(_)
            | Self::Store(_)
            | Self::Db(_)
            | Self::Json(_)
            | Self::Random(_)
            | Self::Ledger(_) => EXIT_FAILURE,
        }
    }
}

pub const USAGE: &str = "uso: akctl <subcomando> [--json]
  status                                   resumen del tenant de la key
  issues [--state <s>] [--role <r>] [--limit <n>]
  issue create --role <rol> --title <t> [--body <b>] [--verify-cmd <cmd>]
               [--max-attempts <n>] [--priority <n>] [--objective <id>] [--repo <dueño/repo>]
  issue show <id>
  objectives [--status active|done|closed] [--limit <n>]
  objective show <id>
  objective create --title <t> --owner-role <rol> --kr '<métrica> <op> <target> <fuente> <consulta>'
                   [--kr ...] [--description <d>] [--deadline <RFC 3339>]
                   [--stall-after-runs <n>] [--stall-after-days <n>]
  objective kr add <id> --metric <m> --op <op> --target <n> --source <fuente> --query <q>
  objective close <id>                     cierre humano (operate)
  world node --kind <service|repo|env|deploy|incident|decision|procedure> --key <clave> [--limit <n>]
                                           nodo del modelo del mundo y sus aristas, con procedencia
  world last-healthy <servicio>            último deploy sano del servicio
  world incidents <servicio> [--state firing|resolved] [--limit <n>]
                   op: <, <=, >, >=, ==; fuente: verifier, prometheus, forge
  issue reopen <id> [--comment <c>]        reapertura humana de un issue blocked (operate);
                                           el comentario es la respuesta a un needs_human
  runs [--issue <id>] [--limit <n>]
  cache <run_id>
  experiments                              experimentos A/B con corridas (E13-S2)
  experiment show <id> [--min-issues <n>] [--since <rfc3339>]
                                           brazos, intervalos y decisión (sin ganador claro,
                                           la palanca queda apagada; activar es un PR en roles/)
  skills promote --dry-run [--role <r>] [--days <n>]
                                           skills candidatas a L0 (> 80% de las corridas
                                           medidas en la ventana, 30 días); promover es un PR
  stats [--period day|month|all]
  events replay [--after <seq>] [--kind <k>] [--limit <n>]
  approvals [--state requested|approved|rejected|expired|superseded|consumed] [--limit <n>]
  approval show <id>                       pedido R3 con su comando, hash y vencimiento
  approve <id> --hash <sha256> [--confirm <recurso>] [--comment <c>]
                                           decisión humana (approve); --confirm para destrucción
  reject <id> --hash <sha256> [--changes] [--comment <c>]
                                           --changes: rechazo que pide replantear el plan
  budget                                   presupuestos con consumo y remanente
  budget set --scope <tenant|objective:<uuid>|role:<rol>|procedure:<n>> --period <day|month>
             --limit <tokens ponderados> --actor <humano> [--cost-limit <µUSD>] [--soft <%>] [--hard <%>]
  breaker reset (--issue <id> | --role <rol>) --actor <humano>
  pause (--role <rol> | --issue <id>)      pausa manual (control): nadie toma sus jobs
  resume (--role <rol> | --issue <id>)     levanta la pausa manual (no la del breaker ni la cuota)
  halt --reason <motivo> [--direct --actor <humano>]
                                           parada de emergencia de la plataforma (operate)
  resume-all [--reason <motivo>] [--direct --actor <humano>]
                                           levanta la parada de emergencia (operate)
  policy check --tool <t> --input <json> [--role <r>] [--env <e>] [--tenant <t>]
               [--approval-id <id>] [--policies <dir>] [--cwd <dir>]
                                           PDP local, sin red (AK_ROLE, AK_ENV, AK_POLICIES_DIR);
                                           sale 0 allow, 4 deny, 8 approval_required
  key create --owner <humano> --scopes <read,operate,control,approve> [--label <texto>]
  key revoke <prefijo> --by <humano>
  hooks add --name <n> --url <https://...> --kinds <issue.*,run.finished,...> --by <humano>
  hooks disable <nombre> --by <humano>
  hooks dlq [--limit <n>]                  entregas de hooks salientes que agotaron los intentos
  credentials sync --file <credentials.toml> --by <humano> [--allow-empty]
                                           carga el catálogo revisado en la base (altas, cambios
                                           y bajas); vaciarlo exige --allow-empty
API: AK_API_URL (por defecto http://127.0.0.1:8080) y AK_API_KEY. Keys, hooks add|disable y
credentials sync: AK_ADMIN_DATABASE_URL.
Presupuestos, breaker y halt/resume-all --direct: AK_OPERATOR_DATABASE_URL.
Salida: 0 ok, 1 falla, 2 uso, 3 sin auth, 4 sin scope, 5 no existe, 6 conflicto, 7 pendiente.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub role: String,
    pub title: String,
    pub body: String,
    /// Verificador mínimo del issue (manda sobre el del rol). Viaja en el evento de origen.
    pub verify_cmd: Option<String>,
    pub max_attempts: u32,
    pub priority: i32,
    /// Objetivo al que contribuye el issue (E8-S3).
    pub objective_id: Option<Uuid>,
    /// Repositorio gestionado (`dueño/repo`, ADR-0074 §1).
    pub repo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRequest {
    /// Humano dueño de la key: su identidad queda en lo que la key haga (p. ej. reabrir).
    pub owner: String,
    pub scopes: Vec<Scope>,
    pub label: String,
}

/// Alta de un hook saliente (rol administrativo, ADR-0032).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookRequest {
    pub name: String,
    pub url: String,
    pub kinds: Vec<String>,
    /// Humano que la registra (queda en `hook_subscription.created`).
    pub by: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Status,
    Issues {
        state: Option<IssueStateDto>,
        role: Option<String>,
        limit: u32,
    },
    IssueShow(Uuid),
    CreateIssue(IssueRequest),
    ReopenIssue {
        id: Uuid,
        comment: Option<String>,
    },
    Runs {
        issue: Option<Uuid>,
        limit: u32,
    },
    /// Diagnóstico de cache de una corrida (E10-S4, ADR-0064).
    RunCache(Uuid),
    /// Experimentos A/B con corridas (E13-S2, ADR-0073).
    Experiments,
    /// Análisis de un experimento.
    ExperimentShow {
        id: String,
        min_issues: Option<u32>,
        since: Option<String>,
    },
    /// Candidatas a promoción a L0 (E10-S2, ADR-0065). Siempre en seco: promover es un PR.
    SkillsPromote {
        role: Option<String>,
        days: u32,
    },
    Stats(StatsPeriodDto),
    EventsReplay {
        after: Option<i64>,
        kind: Option<String>,
        limit: Option<u32>,
    },
    Approvals {
        state: Option<ApprovalStateDto>,
        limit: u32,
    },
    ApprovalShow(Uuid),
    Decide {
        approve: bool,
        id: Uuid,
        decision: ApprovalDecision,
    },
    /// Pausa manual (`pause`) o su vuelta (`resume`) de un rol o un issue, por la API.
    ManualPause {
        pause: bool,
        target: BreakerTarget,
    },
    CreateKey(KeyRequest),
    RevokeKey {
        prefix: String,
        by: String,
    },
    AddHook(HookRequest),
    DisableHook {
        name: String,
        by: String,
    },
    HooksDlq {
        limit: u32,
    },
    /// Carga `policies/credentials.toml` en `credential_catalog` (rol administrativo).
    SyncCredentials {
        file: String,
        by: String,
        /// Un archivo sin entradas vacía el catálogo: solo a propósito (D12-4, ADR-0048).
        allow_empty: bool,
    },
    Objectives {
        status: Option<ObjectiveStatusDto>,
        limit: u32,
    },
    ObjectiveShow(Uuid),
    CreateObjective(CreateObjective),
    AddKeyResult {
        objective: Uuid,
        key_result: CreateKeyResult,
    },
    CloseObjective(Uuid),
    /// Modelo del mundo (E12-S5, ADR-0067): solo lectura por la API.
    WorldNode {
        kind: NodeKindDto,
        key: String,
        limit: Option<u32>,
    },
    WorldLastHealthy(String),
    WorldIncidents {
        service: String,
        state: Option<IncidentState>,
        limit: Option<u32>,
    },
    Budgets,
    SetBudget(BudgetRequest),
    ResetBreaker {
        target: BreakerTarget,
        actor: String,
    },
    PolicyCheck(PolicyCheck),
    /// Memoria de los agentes (E10-S5, ADR-0037): lectura por la API.
    Memory {
        role: Option<String>,
        project: Option<String>,
        kind: Option<MemoryKindDto>,
        query: Option<String>,
        /// También purgadas y vencidas.
        all: bool,
        limit: u32,
    },
    /// Purga humana (`operate`): todas las vigentes de (rol, proyecto) o solo `id`.
    MemoryPurge(MemoryPurgeRequest),
    /// Parada de emergencia de la plataforma (ADR-0075 §7 y §9).
    PlatformHalt {
        reason: String,
        direct: bool,
        actor: Option<String>,
    },
    /// Levanta la parada de emergencia de la plataforma (ADR-0075 §7 y §9).
    PlatformResume {
        reason: Option<String>,
        direct: bool,
        actor: Option<String>,
    },
}

impl Command {
    /// Transporte que necesita el comando (decide qué variables de entorno se leen).
    pub fn transport(&self) -> Transport {
        match self {
            Self::CreateKey(_)
            | Self::RevokeKey { .. }
            | Self::AddHook(_)
            | Self::DisableHook { .. }
            | Self::SyncCredentials { .. } => Transport::AdminDatabase,
            Self::Budgets
            | Self::SetBudget(_)
            | Self::ResetBreaker { .. }
            | Self::PlatformHalt { direct: true, .. }
            | Self::PlatformResume { direct: true, .. } => Transport::OperatorDatabase,
            Self::PolicyCheck(_) => Transport::None,
            Self::Status
            | Self::Issues { .. }
            | Self::IssueShow(_)
            | Self::CreateIssue(_)
            | Self::ReopenIssue { .. }
            | Self::Runs { .. }
            | Self::RunCache(_)
            | Self::Experiments
            | Self::ExperimentShow { .. }
            | Self::SkillsPromote { .. }
            | Self::Stats(_)
            | Self::EventsReplay { .. }
            | Self::Approvals { .. }
            | Self::ApprovalShow(_)
            | Self::Decide { .. }
            | Self::HooksDlq { .. }
            | Self::Objectives { .. }
            | Self::ObjectiveShow(_)
            | Self::CreateObjective(_)
            | Self::AddKeyResult { .. }
            | Self::CloseObjective(_)
            | Self::WorldNode { .. }
            | Self::WorldLastHealthy(_)
            | Self::WorldIncidents { .. }
            | Self::ManualPause { .. }
            | Self::Memory { .. }
            | Self::MemoryPurge(_)
            | Self::PlatformHalt { direct: false, .. }
            | Self::PlatformResume { direct: false, .. } => Transport::Api,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Api,
    AdminDatabase,
    /// Rol `agentkernel_operator`: presupuestos y reset del breaker (ADR-0022).
    OperatorDatabase,
    None,
}

/// Comando y si la salida va en JSON (`--json` en cualquier posición).
#[derive(Debug, Clone, PartialEq)]
pub struct Invocation {
    pub command: Command,
    pub json: bool,
}

fn usage(msg: &str) -> CliError {
    CliError::Usage(format!("{msg}\n{USAGE}"))
}

/// Opciones `--flag valor` de `rest`; toda opción lleva valor y solo se aceptan las de `allowed`.
fn flags<'a>(rest: &'a [String], allowed: &[&str]) -> Result<Vec<(&'a str, &'a str)>, CliError> {
    let mut out = Vec::new();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        if !allowed.contains(&flag.as_str()) {
            return Err(usage(&format!("opción desconocida {flag}")));
        }
        let value = it
            .next()
            .ok_or_else(|| usage(&format!("falta el valor de {flag}")))?;
        out.push((flag.as_str(), value.as_str()));
    }
    Ok(out)
}

fn one(found: &[(&str, &str)], name: &str) -> Option<String> {
    found
        .iter()
        .rev()
        .find(|(f, _)| *f == name)
        .map(|(_, v)| (*v).to_owned())
}

fn parse_uuid(raw: &str, what: &str) -> Result<Uuid, CliError> {
    raw.parse()
        .map_err(|_| usage(&format!("{what} inválido: no es un uuid")))
}

fn parse_limit(raw: Option<String>) -> Result<Option<u32>, CliError> {
    raw.map(|v| match v.parse::<u32>() {
        Ok(n) if (1..=MAX_LIST_LIMIT).contains(&n) => Ok(n),
        _ => Err(usage(&format!(
            "--limit debe ser un entero de 1 a {MAX_LIST_LIMIT}"
        ))),
    })
    .transpose()
}

/// Un servicio va en la ruta: una palabra ASCII sin `/` (la API valida el resto).
fn world_service(raw: &str) -> Result<String, CliError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@'))
    {
        return Err(usage(&format!("servicio inválido: {raw:?}")));
    }
    Ok(raw.to_owned())
}

fn parse_enum<T: DeserializeOwned>(raw: &str, flag: &str, valid: &str) -> Result<T, CliError> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .map_err(|_| usage(&format!("{flag} acepta {valid}")))
}

/// Parser a mano: los subcomandos son pocos y planos; no justifican una dependencia.
pub fn parse_args(args: &[String]) -> Result<Invocation, CliError> {
    let json = args.iter().any(|a| a == "--json");
    let args: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let word = |i: usize| args.get(i).map(String::as_str);
    let command = match (word(0), word(1)) {
        (Some("status"), _) => match &args[1..] {
            [] => Command::Status,
            _ => return Err(usage("status no lleva argumentos")),
        },
        (Some("issues"), _) => {
            let f = flags(&args[1..], &["--state", "--role", "--limit"])?;
            Command::Issues {
                state: one(&f, "--state")
                    .map(|s| {
                        parse_enum(
                            &s,
                            "--state",
                            "open, queued, leased, verifying, waiting_approval, blocked, \
                             paused, merging, awaiting_tool, awaiting_pr, done y failed",
                        )
                    })
                    .transpose()?,
                role: one(&f, "--role"),
                limit: parse_limit(one(&f, "--limit"))?.unwrap_or(DEFAULT_LIST_LIMIT),
            }
        }
        (Some("issue"), Some("create")) => Command::CreateIssue(parse_issue_create(&args[2..])?),
        (Some("issue"), Some("show")) => match &args[2..] {
            [id] => Command::IssueShow(parse_uuid(id, "id")?),
            _ => return Err(usage("uso: akctl issue show <id>")),
        },
        (Some("memory"), Some("list")) => {
            let all = args[2..].iter().any(|a| a == "--all");
            let rest: Vec<String> = args[2..]
                .iter()
                .filter(|a| *a != "--all")
                .cloned()
                .collect();
            let f = flags(&rest, &["--role", "--project", "--kind", "--q", "--limit"])?;
            Command::Memory {
                role: one(&f, "--role"),
                project: one(&f, "--project"),
                kind: one(&f, "--kind")
                    .map(|k| {
                        parse_enum(
                            &k,
                            "--kind",
                            "progress, concern, blocker, verdict, handoff, qa, decision, bugfix \
                             y note",
                        )
                    })
                    .transpose()?,
                query: one(&f, "--q"),
                all,
                limit: parse_limit(one(&f, "--limit"))?.unwrap_or(DEFAULT_LIST_LIMIT),
            }
        }
        (Some("memory"), Some("purge")) => {
            let f = flags(&args[2..], &["--role", "--project", "--id"])?;
            let (Some(role), Some(project)) = (one(&f, "--role"), one(&f, "--project")) else {
                return Err(usage(
                    "uso: akctl memory purge --role <rol> --project <proyecto> [--id <id>]",
                ));
            };
            Command::MemoryPurge(MemoryPurgeRequest {
                role,
                project,
                id: one(&f, "--id")
                    .map(|v| parse_uuid(&v, "--id"))
                    .transpose()?,
            })
        }
        (Some("objectives"), _) => {
            let f = flags(&args[1..], &["--status", "--limit"])?;
            Command::Objectives {
                status: one(&f, "--status")
                    .map(|s| parse_enum(&s, "--status", "active, done y closed"))
                    .transpose()?,
                limit: parse_limit(one(&f, "--limit"))?.unwrap_or(DEFAULT_LIST_LIMIT),
            }
        }
        (Some("world"), Some("node")) => {
            let f = flags(&args[2..], &["--kind", "--key", "--limit"])?;
            Command::WorldNode {
                kind: parse_enum(
                    &one(&f, "--kind").ok_or_else(|| usage("falta --kind"))?,
                    "--kind",
                    "service, repo, env, deploy, incident, decision y procedure",
                )?,
                key: one(&f, "--key").ok_or_else(|| usage("falta --key"))?,
                limit: parse_limit(one(&f, "--limit"))?,
            }
        }
        (Some("world"), Some("last-healthy")) => match &args[2..] {
            [service] => Command::WorldLastHealthy(world_service(service)?),
            _ => return Err(usage("uso: akctl world last-healthy <servicio>")),
        },
        (Some("world"), Some("incidents")) => {
            let Some(service) = args.get(2) else {
                return Err(usage("uso: akctl world incidents <servicio> [--state ...]"));
            };
            let f = flags(&args[3..], &["--state", "--limit"])?;
            Command::WorldIncidents {
                service: world_service(service)?,
                state: one(&f, "--state")
                    .map(|s| parse_enum(&s, "--state", "firing y resolved"))
                    .transpose()?,
                limit: parse_limit(one(&f, "--limit"))?,
            }
        }
        (Some("objective"), Some("show")) => match &args[2..] {
            [id] => Command::ObjectiveShow(parse_uuid(id, "id")?),
            _ => return Err(usage("uso: akctl objective show <id>")),
        },
        (Some("objective"), Some("close")) => match &args[2..] {
            [id] => Command::CloseObjective(parse_uuid(id, "id")?),
            _ => return Err(usage("uso: akctl objective close <id>")),
        },
        (Some("objective"), Some("create")) => {
            Command::CreateObjective(parse_objective_create(&args[2..])?)
        }
        (Some("objective"), Some("kr")) if word(2) == Some("add") => {
            let objective = parse_uuid(
                args.get(3)
                    .ok_or_else(|| usage("uso: akctl objective kr add <id> ..."))?,
                "id",
            )?;
            Command::AddKeyResult {
                objective,
                key_result: parse_kr_flags(&args[4..])?,
            }
        }
        (Some("issue"), Some("reopen")) => match &args[2..] {
            [id, rest @ ..] if !id.starts_with("--") => {
                let f = flags(rest, &["--comment"])?;
                Command::ReopenIssue {
                    id: parse_uuid(id, "id")?,
                    comment: one(&f, "--comment"),
                }
            }
            _ => return Err(usage("uso: akctl issue reopen <id> [--comment <c>]")),
        },
        (Some("runs"), _) => {
            let f = flags(&args[1..], &["--issue", "--limit"])?;
            Command::Runs {
                issue: one(&f, "--issue")
                    .map(|v| parse_uuid(&v, "--issue"))
                    .transpose()?,
                limit: parse_limit(one(&f, "--limit"))?.unwrap_or(DEFAULT_LIST_LIMIT),
            }
        }
        (Some("experiments"), _) => match &args[1..] {
            [] => Command::Experiments,
            _ => return Err(usage("uso: akctl experiments")),
        },
        (Some("experiment"), Some("show")) => match &args[2..] {
            [id, rest @ ..] if !id.starts_with("--") => {
                let f = flags(rest, &["--min-issues", "--since"])?;
                let min_issues = one(&f, "--min-issues")
                    .map(|v| {
                        v.parse::<u32>()
                            .map_err(|_| usage("--min-issues tiene que ser un entero"))
                    })
                    .transpose()?;
                let since = one(&f, "--since");
                if let Some(v) = &since {
                    chrono::DateTime::parse_from_rfc3339(v)
                        .map_err(|_| usage("--since tiene que ser una fecha RFC 3339"))?;
                }
                Command::ExperimentShow {
                    id: id.clone(),
                    min_issues,
                    since,
                }
            }
            _ => {
                return Err(usage(
                    "uso: akctl experiment show <id> [--min-issues <n>] [--since <rfc3339>]",
                ));
            }
        },
        (Some("cache"), _) => match &args[1..] {
            [id] => Command::RunCache(parse_uuid(id, "run_id")?),
            _ => return Err(usage("uso: akctl cache <run_id>")),
        },
        (Some("skills"), Some("promote")) => {
            let rest: Vec<String> = args[2..]
                .iter()
                .filter(|a| a.as_str() != "--dry-run")
                .cloned()
                .collect();
            if rest.len() == args.len() - 2 {
                return Err(usage(
                    "akctl skills promote solo corre con --dry-run: la promoción a L0 es un PR en roles/ (preload_skills)",
                ));
            }
            let f = flags(&rest, &["--role", "--days"])?;
            Command::SkillsPromote {
                role: one(&f, "--role"),
                days: match one(&f, "--days") {
                    None => 30,
                    Some(v) => match v.parse::<u32>() {
                        Ok(n) if (1..=365).contains(&n) => n,
                        _ => return Err(usage("--days debe ser un entero entre 1 y 365")),
                    },
                },
            }
        }
        (Some("stats"), _) => {
            let f = flags(&args[1..], &["--period"])?;
            Command::Stats(
                one(&f, "--period")
                    .map(|p| parse_enum(&p, "--period", "day, month y all"))
                    .transpose()?
                    .unwrap_or_default(),
            )
        }
        (Some("events"), Some("replay")) => {
            let f = flags(&args[2..], &["--after", "--kind", "--limit"])?;
            Command::EventsReplay {
                after: one(&f, "--after")
                    .map(|v| match v.parse::<i64>() {
                        Ok(n) if n >= 0 => Ok(n),
                        _ => Err(usage("--after debe ser un seq (entero ≥ 0)")),
                    })
                    .transpose()?,
                kind: one(&f, "--kind"),
                limit: parse_limit(one(&f, "--limit"))?,
            }
        }
        (Some("approvals"), _) => {
            let f = flags(&args[1..], &["--state", "--limit"])?;
            Command::Approvals {
                state: one(&f, "--state")
                    .map(|s| {
                        parse_enum(
                            &s,
                            "--state",
                            "requested, approved, rejected, expired, superseded y consumed",
                        )
                    })
                    .transpose()?,
                limit: parse_limit(one(&f, "--limit"))?.unwrap_or(DEFAULT_LIST_LIMIT),
            }
        }
        (Some("approval"), Some("show")) => match &args[2..] {
            [id] => Command::ApprovalShow(parse_uuid(id, "id")?),
            _ => return Err(usage("uso: akctl approval show <id>")),
        },
        (Some(verb @ ("approve" | "reject")), Some(id)) => {
            let id = parse_uuid(id, "id")?;
            let approve = verb == "approve";
            let changes = !approve && args[2..].iter().any(|a| a == "--changes");
            let rest: Vec<String> = args[2..]
                .iter()
                .filter(|a| approve || *a != "--changes")
                .cloned()
                .collect();
            let allowed: &[&str] = if approve {
                &["--hash", "--comment", "--confirm"]
            } else {
                &["--hash", "--comment"]
            };
            let f = flags(&rest, allowed)?;
            Command::Decide {
                approve,
                id,
                decision: ApprovalDecision {
                    artifact_hash: one(&f, "--hash")
                        .filter(|h| !h.trim().is_empty())
                        .ok_or_else(|| usage("falta --hash (el hash del artefacto)"))?,
                    comment: one(&f, "--comment"),
                    confirmation: one(&f, "--confirm"),
                    changes_requested: changes,
                    via: Some(ApprovalVia {
                        channel: "cli".to_owned(),
                        team_id: None,
                        user_id: None,
                    }),
                },
            }
        }
        (Some("budget"), Some("set")) => {
            Command::SetBudget(operator::parse_budget_set(&args[2..]).map_err(|m| usage(&m))?)
        }
        (Some("budget"), None) => Command::Budgets,
        (Some("budget"), _) => return Err(usage("uso: akctl budget [set ...]")),
        (Some("breaker"), Some("reset")) => {
            let (target, actor) =
                operator::parse_breaker_reset(&args[2..]).map_err(|m| usage(&m))?;
            Command::ResetBreaker { target, actor }
        }
        (Some(verb @ ("pause" | "resume")), _) => Command::ManualPause {
            pause: verb == "pause",
            target: operator::parse_target(&args[1..]).map_err(|m| {
                usage(&format!(
                    "{m}; uso: akctl {verb} (--role <rol> | --issue <id>)"
                ))
            })?,
        },
        (Some("halt"), _) => parse_platform_halt(&args[1..])?,
        (Some("resume-all"), _) => parse_platform_resume(&args[1..])?,
        (Some("policy"), Some("check")) => Command::PolicyCheck(
            policy::parse(&flags(&args[2..], policy::FLAGS)?).map_err(|m| usage(&m))?,
        ),
        (Some("key"), Some("create")) => Command::CreateKey(parse_key_create(&args[2..])?),
        (Some("key"), Some("revoke")) => match &args[2..] {
            [prefix, flag, by] if flag == "--by" && !by.trim().is_empty() => Command::RevokeKey {
                prefix: prefix.clone(),
                by: by.clone(),
            },
            _ => return Err(usage("uso: akctl key revoke <prefijo> --by <humano>")),
        },
        (Some("hooks"), Some("add")) => Command::AddHook(parse_hook_add(&args[2..])?),
        (Some("hooks"), Some("disable")) => match &args[2..] {
            [name, flag, by] if flag == "--by" && !by.trim().is_empty() => Command::DisableHook {
                name: name.clone(),
                by: by.clone(),
            },
            _ => return Err(usage("uso: akctl hooks disable <nombre> --by <humano>")),
        },
        (Some("credentials"), Some("sync")) => {
            let rest: Vec<String> = args[2..]
                .iter()
                .filter(|a| a.as_str() != "--allow-empty")
                .cloned()
                .collect();
            let allow_empty = rest.len() != args[2..].len();
            let f = flags(&rest, &["--file", "--by"])?;
            match (one(&f, "--file"), one(&f, "--by")) {
                (Some(file), Some(by)) if !file.trim().is_empty() && !by.trim().is_empty() => {
                    Command::SyncCredentials {
                        file: file.to_owned(),
                        by: by.trim().to_owned(),
                        allow_empty,
                    }
                }
                _ => {
                    return Err(usage(
                        "uso: akctl credentials sync --file <credentials.toml> --by <humano> [--allow-empty]",
                    ));
                }
            }
        }
        (Some("hooks"), Some("dlq")) => {
            let f = flags(&args[2..], &["--limit"])?;
            Command::HooksDlq {
                limit: parse_limit(one(&f, "--limit"))?.unwrap_or(DEFAULT_LIST_LIMIT),
            }
        }
        _ => return Err(usage("subcomando desconocido")),
    };
    Ok(Invocation { command, json })
}

fn parse_issue_create(rest: &[String]) -> Result<IssueRequest, CliError> {
    let f = flags(
        rest,
        &[
            "--role",
            "--title",
            "--body",
            "--verify-cmd",
            "--max-attempts",
            "--priority",
            "--objective",
            "--repo",
        ],
    )?;
    let required = |name: &str| {
        one(&f, name)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| usage(&format!("falta {name}")))
    };
    Ok(IssueRequest {
        role: required("--role")?,
        title: required("--title")?,
        body: one(&f, "--body").unwrap_or_default(),
        verify_cmd: one(&f, "--verify-cmd").filter(|c| !c.trim().is_empty()),
        max_attempts: one(&f, "--max-attempts")
            .map(|v| {
                v.parse()
                    .map_err(|_| usage("--max-attempts debe ser un entero de 1 a 20"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_MAX_ATTEMPTS),
        priority: one(&f, "--priority")
            .map(|v| {
                v.parse()
                    .map_err(|_| usage("--priority debe ser un entero"))
            })
            .transpose()?
            .unwrap_or(0),
        objective_id: one(&f, "--objective")
            .map(|v| parse_uuid(&v, "--objective"))
            .transpose()?,
        repo: one(&f, "--repo").filter(|r| !r.trim().is_empty()),
    })
}

fn parse_comparator(raw: &str) -> Result<ComparatorDto, CliError> {
    parse_enum(raw, "el comparador", "<, <=, >, >= y ==")
}

fn parse_source(raw: &str) -> Result<MetricSourceDto, CliError> {
    parse_enum(raw, "la fuente", "verifier, prometheus y forge")
}

fn parse_target(raw: &str) -> Result<f64, CliError> {
    raw.parse::<f64>()
        .ok()
        .filter(|t| t.is_finite())
        .ok_or_else(|| usage("el target debe ser un número finito"))
}

/// `--kr '<métrica> <op> <target> <fuente> <consulta>'`: la consulta es el resto (puede tener
/// espacios).
fn parse_kr_spec(spec: &str) -> Result<CreateKeyResult, CliError> {
    let mut rest = spec;
    let mut next = |what: &str| {
        let trimmed = rest.trim_start();
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let (word, tail) = trimmed.split_at(end);
        rest = tail;
        if word.is_empty() {
            Err(usage(&format!(
                "--kr: falta {what} ('<métrica> <op> <target> <fuente> <consulta>')"
            )))
        } else {
            Ok(word)
        }
    };
    let metric = next("la métrica")?.to_owned();
    let comparator = parse_comparator(next("el comparador")?)?;
    let target = parse_target(next("el target")?)?;
    let source = parse_source(next("la fuente")?)?;
    let query = rest.trim().to_owned();
    if query.is_empty() {
        return Err(usage("--kr: falta la consulta"));
    }
    Ok(CreateKeyResult {
        metric,
        comparator,
        target,
        source,
        query,
    })
}

fn parse_kr_flags(rest: &[String]) -> Result<CreateKeyResult, CliError> {
    let f = flags(
        rest,
        &["--metric", "--op", "--target", "--source", "--query"],
    )?;
    let required = |name: &str| {
        one(&f, name)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| usage(&format!("falta {name}")))
    };
    Ok(CreateKeyResult {
        metric: required("--metric")?,
        comparator: parse_comparator(&required("--op")?)?,
        target: parse_target(&required("--target")?)?,
        source: parse_source(&required("--source")?)?,
        query: required("--query")?,
    })
}

fn parse_objective_create(rest: &[String]) -> Result<CreateObjective, CliError> {
    let f = flags(
        rest,
        &[
            "--title",
            "--owner-role",
            "--description",
            "--deadline",
            "--stall-after-runs",
            "--stall-after-days",
            "--kr",
        ],
    )?;
    let required = |name: &str| {
        one(&f, name)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| usage(&format!("falta {name}")))
    };
    let number = |name: &str| {
        one(&f, name)
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|_| usage(&format!("{name} debe ser un entero positivo")))
            })
            .transpose()
    };
    let key_results = f
        .iter()
        .filter(|(flag, _)| *flag == "--kr")
        .map(|(_, spec)| parse_kr_spec(spec))
        .collect::<Result<Vec<_>, _>>()?;
    if key_results.is_empty() {
        return Err(usage("un objetivo lleva al menos un --kr"));
    }
    Ok(CreateObjective {
        title: required("--title")?,
        description: one(&f, "--description").unwrap_or_default(),
        owner_role: required("--owner-role")?,
        deadline: one(&f, "--deadline")
            .map(|d| {
                DateTime::parse_from_rfc3339(&d)
                    .map(|d| d.with_timezone(&Utc))
                    .map_err(|_| usage("--deadline va en RFC 3339 (2026-12-31T00:00:00Z)"))
            })
            .transpose()?,
        stall_after_runs: number("--stall-after-runs")?,
        stall_after_days: number("--stall-after-days")?,
        key_results,
    })
}

fn parse_hook_add(rest: &[String]) -> Result<HookRequest, CliError> {
    let f = flags(rest, &["--name", "--url", "--kinds", "--by"])?;
    let required = |name: &str| {
        one(&f, name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| usage(&format!("falta {name}")))
    };
    let name = required("--name")?;
    if !ak_hooks::config::valid_name(&name) {
        return Err(usage(
            "--name: minúsculas, dígitos y guiones, empezando con letra (≤ 63)",
        ));
    }
    let kinds: Vec<String> = required("--kinds")?
        .split(',')
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty())
        .collect();
    if kinds.is_empty()
        || !kinds
            .iter()
            .all(|k| ak_hooks::config::valid_kind_pattern(k))
    {
        return Err(usage(
            "--kinds acepta kinds exactos o `familia.*` de issue, run, approval y objective",
        ));
    }
    Ok(HookRequest {
        name,
        url: required("--url")?,
        kinds,
        by: required("--by")?,
    })
}

struct DirectPlatformArgs {
    direct: bool,
    reason: Option<String>,
    actor: Option<String>,
}

fn parse_direct_and_actor(rest: &[String]) -> Result<DirectPlatformArgs, CliError> {
    let direct = rest.iter().any(|a| a == "--direct");
    let filtered: Vec<String> = rest
        .iter()
        .filter(|a| a.as_str() != "--direct")
        .cloned()
        .collect();
    let f = flags(&filtered, &["--reason", "--actor"])?;
    let actor = one(&f, "--actor").map(|a| a.trim().to_owned());
    if direct {
        match actor.as_deref() {
            Some(a) if !a.is_empty() && a.chars().count() <= 200 => {}
            _ => {
                return Err(usage(
                    "con --direct falta --actor (identidad del humano, 1 a 200 caracteres)",
                ));
            }
        }
    } else if actor.is_some() {
        return Err(usage("--actor solo se acepta con --direct"));
    }
    let reason = one(&f, "--reason").map(|v| v.trim().to_owned());
    Ok(DirectPlatformArgs {
        direct,
        reason,
        actor,
    })
}

fn parse_platform_halt(rest: &[String]) -> Result<Command, CliError> {
    let parsed = parse_direct_and_actor(rest)?;
    let reason = parsed
        .reason
        .filter(|r| !r.is_empty() && r.chars().count() <= MAX_HALT_REASON_CHARS)
        .ok_or_else(|| {
            usage(&format!(
                "falta --reason (motivo obligatorio, 1 a {MAX_HALT_REASON_CHARS} caracteres)"
            ))
        })?;
    Ok(Command::PlatformHalt {
        reason,
        direct: parsed.direct,
        actor: parsed.actor,
    })
}

fn parse_platform_resume(rest: &[String]) -> Result<Command, CliError> {
    let parsed = parse_direct_and_actor(rest)?;
    let reason = match parsed.reason {
        Some(r) if r.is_empty() || r.chars().count() > MAX_HALT_REASON_CHARS => {
            return Err(usage(&format!(
                "--reason debe tener entre 1 y {MAX_HALT_REASON_CHARS} caracteres"
            )));
        }
        other => other,
    };
    Ok(Command::PlatformResume {
        reason,
        direct: parsed.direct,
        actor: parsed.actor,
    })
}

fn parse_key_create(rest: &[String]) -> Result<KeyRequest, CliError> {
    let f = flags(rest, &["--owner", "--scopes", "--label"])?;
    let scopes = one(&f, "--scopes")
        .map(|value| {
            value
                .split(',')
                .map(|s| Scope::parse(s.trim()))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| usage("--scopes acepta read, operate, approve y control"))
        })
        .transpose()?;
    Ok(KeyRequest {
        owner: one(&f, "--owner")
            .filter(|o| !o.trim().is_empty())
            .ok_or_else(|| usage("falta --owner"))?,
        scopes: scopes
            .filter(|s| !s.is_empty())
            .ok_or_else(|| usage("falta --scopes"))?,
        label: one(&f, "--label").unwrap_or_default(),
    })
}

/// Cliente de la API v1. La key viaja solo en el header `Authorization`.
pub struct ApiClient {
    base: String,
    key: Secret<String>,
    http: reqwest::Client,
}

impl ApiClient {
    pub fn new(base: &str, key: Secret<String>) -> Result<Self, CliError> {
        let base = base.trim().trim_end_matches('/').to_owned();
        if !base.starts_with("http://") && !base.starts_with("https://") {
            return Err(CliError::Config(format!(
                "AK_API_URL debe empezar con http:// o https:// (es {base:?})"
            )));
        }
        if key.expose().trim().is_empty() {
            return Err(CliError::Config("AK_API_KEY está vacía".to_owned()));
        }
        let http = reqwest::Client::builder().timeout(HTTP_TIMEOUT).build()?;
        Ok(Self { base, key, http })
    }

    /// `AK_API_URL` (por defecto [`DEFAULT_API_URL`]) y `AK_API_KEY` (obligatoria).
    pub fn from_env() -> Result<Self, CliError> {
        let base = std::env::var("AK_API_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_API_URL.to_owned());
        let key = std::env::var("AK_API_KEY").map_err(|_| {
            CliError::Config(
                "falta AK_API_KEY (crear una con `akctl key create`, rol administrativo)"
                    .to_owned(),
            )
        })?;
        Self::new(&base, Secret::new(key))
    }

    async fn send<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, CliError> {
        let response = request.bearer_auth(self.key.expose()).send().await?;
        let status = response.status();
        let bytes = response.bytes().await?;
        if status.is_success() {
            // 204 o cuerpo vacío: `null` (solo lo aceptan los `T` que admiten nulo).
            let body: &[u8] = if bytes.is_empty() { b"null" } else { &bytes };
            return Ok(serde_json::from_slice(body)?);
        }
        let (code, message) = match serde_json::from_slice::<ErrorBody>(&bytes) {
            Ok(body) => (body.error, body.message),
            Err(_) => (
                "unknown".to_owned(),
                String::from_utf8_lossy(&bytes).chars().take(500).collect(),
            ),
        };
        Err(CliError::Api {
            status: status.as_u16(),
            code,
            message,
        })
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, CliError> {
        self.send(self.http.get(format!("{}{path}", self.base)).query(query))
            .await
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, CliError> {
        self.send(self.http.post(format!("{}{path}", self.base)).json(body))
            .await
    }

    /// `POST` sin cuerpo (p. ej. reabrir).
    pub async fn post_empty<T: DeserializeOwned>(&self, path: &str) -> Result<T, CliError> {
        self.send(self.http.post(format!("{}{path}", self.base)))
            .await
    }
}

/// Recorre páginas de una lista de la API hasta juntar `limit` elementos.
async fn collect_pages<P, T>(
    api: &ApiClient,
    path: &str,
    mut query: Vec<(&str, String)>,
    limit: u32,
    split: impl Fn(P) -> (Vec<T>, Option<String>),
) -> Result<Vec<T>, CliError>
where
    P: DeserializeOwned,
{
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let missing = limit.saturating_sub(u32::try_from(items.len()).unwrap_or(u32::MAX));
        if missing == 0 {
            break;
        }
        query.retain(|(k, _)| *k != "cursor" && *k != "limit");
        query.push(("limit", missing.min(API_PAGE).to_string()));
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let (page, next) = split(api.get::<P>(path, &query).await?);
        items.extend(page);
        match next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(items)
}

/// Corrida con lo que asentó en el ledger (para `status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunWithLedger {
    #[serde(flatten)]
    pub run: Run,
    pub ledger_entries: usize,
    pub weighted_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StatusReport {
    pub stats: Stats,
    pub issues: Vec<Issue>,
    pub runs: Vec<RunWithLedger>,
}

pub async fn status(api: &ApiClient) -> Result<StatusReport, CliError> {
    let stats: Stats = api
        .get("/v1/stats", &[("period", "all".to_owned())])
        .await?;
    let issues: IssuePage = api
        .get("/v1/issues", &[("limit", RECENT.to_string())])
        .await?;
    let runs: RunPage = api
        .get("/v1/runs", &[("limit", RECENT.to_string())])
        .await?;
    let mut with_ledger = Vec::new();
    for run in runs.items {
        let entries = collect_pages(
            api,
            "/v1/ledger",
            vec![("run_id", run.id.to_string())],
            MAX_LIST_LIMIT,
            |p: LedgerPage| (p.items, p.next_cursor),
        )
        .await?;
        with_ledger.push(RunWithLedger {
            ledger_entries: entries.len(),
            weighted_tokens: entries.iter().map(|e| e.weighted_tokens).sum(),
            run,
        });
    }
    Ok(StatusReport {
        stats,
        issues: issues.items,
        runs: with_ledger,
    })
}

/// Texto de un enum serializado como string (`IssueStateDto::Done` → `done`).
/// Un pedido R3 en texto: los datos del agente (comando, entrada) van tal cual, entre comillas
/// de Rust (`{:?}`), para que un salto de línea o un escape no armen una línea falsa.
fn render_approval(a: &Approval) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {}  issue {}  rol {}  entorno {}",
        a.id,
        label(&a.state),
        short(a.issue_id),
        a.role,
        a.env
    );
    let _ = writeln!(out, "  acción:   {} {:?}", a.tool, a.command);
    let _ = writeln!(out, "  entrada:  {:?}", a.input.to_string());
    let _ = writeln!(out, "  motivo:   R3 {}", a.risk_reason);
    let _ = writeln!(out, "  hash:     {}", a.artifact_hash);
    if let Some(confirm) = &a.confirm_text {
        let _ = writeln!(out, "  confirmar tipeando: {confirm:?}");
    }
    let _ = writeln!(out, "  vence:    {}", a.expires_at.to_rfc3339());
    if let Some(by) = &a.decided_by {
        let _ = writeln!(
            out,
            "  decidió:  {by:?} ({})",
            a.decision.as_deref().unwrap_or("?")
        );
    }
    if let (Some(at), Some(run)) = (a.consumed_at, a.consumed_run_id) {
        let _ = writeln!(out, "  usada:    corrida {run} ({})", at.to_rfc3339());
    }
    out
}

fn label<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => "?".to_owned(),
    }
}

fn short(id: Uuid) -> String {
    id.to_string()[..8].to_owned()
}

/// Estado visible del agente (`waiting:approval`), o `-` para un issue `open`.
fn agent_label(i: &Issue) -> String {
    match &i.agent_state {
        Some(a) => match &a.reason {
            Some(reason) => format!("{}:{}", label(&a.state), label(reason)),
            None => label(&a.state),
        },
        None => "-".to_owned(),
    }
}

fn issue_line(out: &mut String, i: &Issue) {
    let blocked = i
        .block_reason
        .as_ref()
        .map(|r| format!(" ({})", label(r)))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  {}  {:<16} {:<18} {:<9} intentos {}/{}  {}{blocked}",
        i.id,
        label(&i.state),
        agent_label(i),
        i.role,
        i.attempts,
        i.max_attempts,
        i.title
    );
}

/// Análisis de un experimento en texto: una línea por brazo, una por comparación y la decisión.
fn render_experiment(a: &ExperimentAnalysis) -> String {
    let interval = |i: &Option<ak_api::experiments::IntervalDto>, pct: bool| {
        i.map_or_else(
            || "-".to_owned(),
            |i| {
                if pct {
                    format!("[{:.1}, {:.1}] pts", i.low * 100.0, i.high * 100.0)
                } else {
                    format!("[{:.2}, {:.2}]", i.low, i.high)
                }
            },
        )
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "experimento {}: mínimo {} issues cerrados por brazo; {} excluidos por mezcla",
        a.experiment, a.min_issues_per_arm, a.excluded_mixed_issues
    );
    for arm in &a.arms {
        let per = arm
            .weighted_tokens_per_delivered_issue
            .map_or_else(|| "-".to_owned(), |v| v.to_string());
        let _ = writeln!(
            out,
            "  {:<12} cerrados {}, en curso {}, entregados {}, éxito {} {}, por issue {per}, cache {}, L0 {}",
            arm.arm,
            arm.settled_issues,
            arm.pending_issues,
            arm.delivered_issues,
            ratio(arm.success_rate),
            interval(&arm.success_interval, true),
            ratio(arm.cache_hit_ratio),
            arm.l0_hashes
                .iter()
                .map(|h| h.chars().take(12).collect::<String>())
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    for c in &a.comparisons {
        let verdict = match c.verdict {
            ExperimentVerdict::InsufficientSample => "muestra insuficiente",
            ExperimentVerdict::Better => "mejor",
            ExperimentVerdict::Worse => "peor",
            ExperimentVerdict::NoDifference => "sin diferencia medible",
        };
        let _ = writeln!(
            out,
            "  {} contra control: {verdict}; éxito {}, costo x{}",
            c.arm,
            interval(&c.success_diff, true),
            interval(&c.cost_ratio, false)
        );
    }
    let _ = match (&a.decision.action, &a.decision.arm) {
        (ExperimentAction::Enable, Some(arm)) => {
            writeln!(out, "decisión: activar {arm} (por PR en roles/)")
        }
        _ => writeln!(out, "decisión: queda apagada (control)"),
    };
    out
}

/// Diagnóstico de cache en texto: ratio, tokens y una línea por causa.
fn render_cache(d: &RunCacheDiagnosis) -> String {
    let mut out = String::new();
    let ratio = d
        .cache_hit_ratio
        .map_or_else(|| "sin medir".to_owned(), |r| format!("{:.1}%", r * 100.0));
    let _ = writeln!(
        out,
        "corrida {} (rol {}): cache {ratio}; entrada {}, escritura {}, lectura {}; TTL {} s",
        d.run_id, d.role, d.input_tokens, d.cache_write_tokens, d.cache_read_tokens, d.ttl_secs
    );
    match d.previous_run_id {
        Some(prev) => {
            let _ = writeln!(out, "anterior del rol: {prev}");
        }
        None => {
            let _ = writeln!(out, "anterior del rol: (ninguna)");
        }
    }
    if d.reasons.is_empty() {
        let _ = writeln!(out, "sin causa detectada: el prefijo debería haber pegado");
    }
    for r in &d.reasons {
        let mut line = format!("- {}", label(&r.reason));
        if let Some(offset) = r.offset {
            let _ = write!(line, ": primer byte distinto en {offset}");
            if let Some(section) = &r.section {
                let layer = r.layer.as_deref().unwrap_or("?");
                let _ = write!(line, " (sección {section} de {layer})");
            }
        }
        if let (Some(gap), Some(ttl)) = (r.gap_secs, r.ttl_secs) {
            let _ = write!(line, ": {gap} s desde la anterior, TTL {ttl} s");
        }
        if let (Some(prev), Some(cur)) = (&r.previous_profile, &r.current_profile) {
            let _ = write!(line, ": {prev} -> {cur}");
        }
        if let Some(reason) = &r.wake_reason {
            let _ = write!(line, ": {reason}");
        }
        let _ = writeln!(out, "{line}");
    }
    out
}

fn short_sha(sha: &str) -> &str {
    match sha.char_indices().nth(12) {
        Some((i, _)) => &sha[..i],
        None => sha,
    }
}

fn run_line(r: &Run) -> String {
    let tool = r
        .current_tool
        .as_deref()
        .filter(|_| r.ended_at.is_none())
        .map(|t| format!(" [{t}]"))
        .unwrap_or_default();
    let saved = match (r.workspace_repo.as_deref(), r.saved_commit.as_deref()) {
        (Some(repo), Some(commit)) => format!("  {repo}@{}", short_sha(commit)),
        (Some(repo), None) => format!("  {repo}"),
        (None, Some(commit)) => format!("  commit {}", short_sha(commit)),
        (None, None) => String::new(),
    };
    let published = r
        .published_commit
        .as_deref()
        .map(|commit| format!("  pub {}", short_sha(commit)))
        .unwrap_or_default();
    format!(
        "  {}  issue {}  {:<9} {:<9}{tool} {:<14}{saved}{published}",
        r.id,
        short(r.issue_id),
        r.role,
        label(&r.state),
        r.outcome
            .as_ref()
            .map(label)
            .unwrap_or_else(|| "-".to_owned()),
    )
}

/// Sanea texto humano antes de imprimirlo en una terminal: quita secuencias de escape ANSI
/// (CSI/OSC) y cualquier carácter de control para que no inyecte comandos ni rompa el formato.
pub fn sanitize_terminal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    out.trim().to_owned()
}

pub fn render_platform_halt(r: &PlatformHaltResponse) -> String {
    let by = sanitize_terminal(&r.by);
    let reason = sanitize_terminal(&r.reason);
    if r.changed {
        format!(
            "plataforma parada (id {}, seq {}) por {by}: {reason}\n",
            r.halt_id, r.seq
        )
    } else {
        format!(
            "plataforma: ya estaba parada desde {} por {by}: {reason}\n",
            r.at.to_rfc3339()
        )
    }
}

pub fn render_platform_resume(r: &PlatformResumeResponse) -> String {
    if !r.changed {
        return "plataforma: ya estaba operativa (no había parada activa)\n".to_owned();
    }
    let by = sanitize_terminal(r.by.as_deref().unwrap_or("?"));
    match r.reason.as_deref() {
        Some(reason) => format!(
            "plataforma reanudada por {by}: {}\n",
            sanitize_terminal(reason)
        ),
        None => format!("plataforma reanudada por {by}\n"),
    }
}

pub fn render_status(report: &StatusReport) -> String {
    let mut out = String::new();
    if report.stats.platform_halt.halted {
        let since = report
            .stats
            .platform_halt
            .since
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "?".to_owned());
        let by = sanitize_terminal(report.stats.platform_halt.by.as_deref().unwrap_or("?"));
        let reason = sanitize_terminal(report.stats.platform_halt.reason.as_deref().unwrap_or("?"));
        let _ = writeln!(out, "PLATAFORMA PARADA desde {since} por {by}: {reason}\n");
    }
    let _ = writeln!(out, "Issues por estado:");
    if report.stats.issues_by_state.is_empty() {
        let _ = writeln!(out, "  (ninguno)");
    }
    for c in &report.stats.issues_by_state {
        let _ = writeln!(out, "  {:<17} {}", c.key, c.count);
    }
    let _ = writeln!(out, "\nÚltimos issues:");
    for i in &report.issues {
        issue_line(&mut out, i);
    }
    let _ = writeln!(out, "\nÚltimas corridas:");
    if report.runs.is_empty() {
        let _ = writeln!(out, "  (ninguna)");
    }
    for r in &report.runs {
        let line = run_line(&r.run);
        let _ = writeln!(
            out,
            "{line} asientos {}  ponderados {}",
            r.ledger_entries, r.weighted_tokens
        );
    }
    let _ = writeln!(out, "\nWorkers:");
    if report.stats.workers.is_empty() {
        let _ = writeln!(out, "  (ninguno)");
    }
    for w in &report.stats.workers {
        let _ = writeln!(
            out,
            "  {:<24} {:<16} {:<10} último latido {}",
            w.worker_id,
            w.host,
            w.version,
            w.last_seen_at.to_rfc3339()
        );
    }
    let s = &report.stats;
    let _ = writeln!(
        out,
        "\nLedger: {} asientos, {} tokens ponderados, {} unpriced, costo {} µUSD",
        s.ledger_entries, s.weighted_tokens, s.unpriced_entries, s.cost_micros
    );
    out
}

/// Candidatas a promoción (`akctl skills promote --dry-run`).
pub fn render_skill_promotions(r: &SkillUsageReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Skills usadas en más del {}% de las corridas medidas (mínimo {}) en {} días:",
        r.threshold_pct, r.min_runs, r.days
    );
    let mut any = false;
    for role in &r.roles {
        for s in role.skills.iter().filter(|s| s.promote) {
            any = true;
            let _ = writeln!(
                out,
                "  {}  {}  {}/{} ({}%)",
                role.role, s.skill, s.runs, role.measured_runs, s.pct
            );
        }
    }
    if !any {
        let _ = writeln!(out, "  (ninguna)");
    } else {
        let _ = writeln!(
            out,
            "Promover = PR en roles/ que agrega la skill a preload_skills (revisión humana)."
        );
    }
    out
}

pub fn render_stats(s: &Stats) -> String {
    let mut out = String::new();
    let since = s
        .since
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "el principio".to_owned());
    let _ = writeln!(out, "Período {} (desde {since})", label(&s.period));
    let _ = writeln!(out, "Issues entregados: {}", s.delivered_issues);
    let _ = writeln!(
        out,
        "Tokens ponderados: {} ({} asientos, {} unpriced, costo {} µUSD)",
        s.weighted_tokens, s.ledger_entries, s.unpriced_entries, s.cost_micros
    );
    let _ = writeln!(
        out,
        "Ponderados por issue entregado: {}",
        s.weighted_tokens_per_delivered_issue
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_owned())
    );
    let _ = writeln!(out, "Cache leído / prompt: {}", ratio(s.cache_hit_ratio));
    let _ = writeln!(out, "Wakes ociosos: {}", s.wakes_idle_total);
    let _ = writeln!(out, "Corridas sin progreso: {}", s.runs_without_progress);
    let _ = writeln!(out, "Bytes ahorrados por RTK: {}", s.rtk_bytes_saved_total);
    let _ = writeln!(out, "Corridas por resultado:");
    if s.runs_by_outcome.is_empty() {
        let _ = writeln!(out, "  (ninguna)");
    }
    for c in &s.runs_by_outcome {
        let _ = writeln!(out, "  {:<17} {}", c.key, c.count);
    }
    let _ = writeln!(out, "Por rol:");
    if s.by_role.is_empty() {
        let _ = writeln!(out, "  (sin actividad)");
    }
    for r in &s.by_role {
        let per_issue = r
            .weighted_tokens_per_delivered_issue
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let _ = writeln!(
            out,
            "  {:<12} entregados {}, ponderados {}, por issue {per_issue}, cache {}, \
             corridas {}, sin progreso {}, ociosos {}, rtk {} B",
            r.role,
            r.delivered_issues,
            r.weighted_tokens,
            ratio(r.cache_hit_ratio),
            r.runs,
            r.runs_without_progress,
            r.wakes_idle,
            r.rtk_bytes_saved
        );
    }
    out
}

/// Ratio como porcentaje con un decimal; `-` si no hay con qué medirlo.
fn ratio(value: Option<f64>) -> String {
    value
        .map(|v| format!("{:.1}%", v * 100.0))
        .unwrap_or_else(|| "-".to_owned())
}

fn to_json<T: Serialize>(value: &T) -> Result<String, CliError> {
    Ok(format!("{}\n", serde_json::to_string_pretty(value)?))
}

fn render_world_node(n: &WorldNode) -> String {
    format!(
        "{} {}  {}  · {} · {} · ev:{}\n",
        label(&n.kind),
        n.key,
        n.attrs,
        n.provenance.via,
        n.provenance.occurred_at.to_rfc3339(),
        n.provenance.event_id
    )
}

fn render_objective(o: &Objective) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {}  {:<7} rol {:<9} «{}»",
        o.id,
        label(&o.status),
        o.owner_role,
        o.title
    );
    let stalled = o
        .stalled_at
        .map(|t| format!(", estancado desde {}", t.to_rfc3339()))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "      corridas sin progreso {}/{}{stalled}",
        o.runs_without_progress, o.stall_after_runs
    );
    for k in &o.key_results {
        let current = k
            .current
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let error = k
            .last_error
            .as_deref()
            .map(|e| format!("  error: {e}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "      KR {} {} {}  actual {current}  {}  [{}]{error}",
            k.metric,
            label(&k.comparator),
            k.target,
            if k.met { "cumplido" } else { "pendiente" },
            label(&k.source)
        );
    }
    out
}

fn render_issue(i: &Issue) -> String {
    let mut out = String::new();
    issue_line(&mut out, i);
    out
}

/// Ejecuta un comando de la API y devuelve lo que se imprime en stdout.
pub async fn run_api(api: &ApiClient, command: &Command, json: bool) -> Result<String, CliError> {
    match command {
        Command::Status => {
            let report = status(api).await?;
            if json {
                to_json(&report)
            } else {
                Ok(render_status(&report))
            }
        }
        Command::Issues { state, role, limit } => {
            let mut query = Vec::new();
            if let Some(s) = state {
                query.push(("state", label(s)));
            }
            if let Some(r) = role {
                query.push(("role", r.clone()));
            }
            let items = collect_pages(api, "/v1/issues", query, *limit, |p: IssuePage| {
                (p.items, p.next_cursor)
            })
            .await?;
            if json {
                return to_json(&items);
            }
            let mut out = String::new();
            if items.is_empty() {
                let _ = writeln!(out, "(ningún issue)");
            }
            for i in &items {
                issue_line(&mut out, i);
            }
            Ok(out)
        }
        Command::IssueShow(id) => {
            let issue: Issue = api.get(&format!("/v1/issues/{id}"), &[]).await?;
            if json {
                return to_json(&issue);
            }
            let mut out = render_issue(&issue);
            let _ = writeln!(out, "\n{}", issue.body);
            Ok(out)
        }
        Command::CreateIssue(request) => {
            let issue: Issue = api
                .post(
                    "/v1/issues",
                    &CreateIssue {
                        role: request.role.clone(),
                        title: request.title.clone(),
                        body: request.body.clone(),
                        verify_cmd: request.verify_cmd.clone(),
                        max_attempts: Some(request.max_attempts),
                        priority: Some(request.priority),
                        objective_id: request.objective_id,
                        repo: request.repo.clone(),
                    },
                )
                .await?;
            if json {
                return to_json(&issue);
            }
            Ok(format!(
                "issue {} creado (rol {}, estado {}, intentos máx. {})\n",
                issue.id,
                issue.role,
                label(&issue.state),
                issue.max_attempts
            ))
        }
        Command::ReopenIssue { id, comment } => {
            let path = format!("/v1/issues/{id}/reopen");
            let issue: Issue = match comment {
                Some(comment) => {
                    api.post(&path, &serde_json::json!({ "comment": comment }))
                        .await?
                }
                None => api.post_empty(&path).await?,
            };
            if json {
                return to_json(&issue);
            }
            Ok(format!(
                "issue {} reabierto (estado {})\n",
                issue.id,
                label(&issue.state)
            ))
        }
        Command::Runs { issue, limit } => {
            let query = issue
                .map(|i| vec![("issue_id", i.to_string())])
                .unwrap_or_default();
            let items = collect_pages(api, "/v1/runs", query, *limit, |p: RunPage| {
                (p.items, p.next_cursor)
            })
            .await?;
            if json {
                return to_json(&items);
            }
            let mut out = String::new();
            if items.is_empty() {
                let _ = writeln!(out, "(ninguna corrida)");
            }
            for r in &items {
                let line = run_line(r);
                let _ = writeln!(out, "{line} {}", r.started_at.to_rfc3339());
            }
            Ok(out)
        }
        Command::Experiments => {
            let list: ExperimentList = api.get("/v1/experiments", &[]).await?;
            if json {
                return to_json(&list);
            }
            let mut out = String::new();
            if list.items.is_empty() {
                let _ = writeln!(out, "(ningún experimento con corridas)");
            }
            for e in &list.items {
                let _ = writeln!(
                    out,
                    "{} (rol {}): brazos {}; {} corridas, {} .. {}",
                    e.experiment,
                    e.role,
                    e.arms.join(", "),
                    e.runs,
                    e.first_run.to_rfc3339(),
                    e.last_run.to_rfc3339()
                );
            }
            Ok(out)
        }
        Command::ExperimentShow {
            id,
            min_issues,
            since,
        } => {
            let mut query = Vec::new();
            if let Some(n) = min_issues {
                query.push(("min_issues", n.to_string()));
            }
            if let Some(since) = since {
                query.push(("since", since.clone()));
            }
            let a: ExperimentAnalysis = api.get(&format!("/v1/experiments/{id}"), &query).await?;
            if json {
                to_json(&a)
            } else {
                Ok(render_experiment(&a))
            }
        }
        Command::RunCache(id) => {
            let d: RunCacheDiagnosis = api.get(&format!("/v1/runs/{id}/cache"), &[]).await?;
            if json {
                to_json(&d)
            } else {
                Ok(render_cache(&d))
            }
        }
        Command::SkillsPromote { role, days } => {
            let mut query = vec![("days", days.to_string())];
            if let Some(role) = role {
                query.push(("role", role.clone()));
            }
            let report: SkillUsageReport = api.get("/v1/skills/usage", &query).await?;
            if json {
                to_json(&report)
            } else {
                Ok(render_skill_promotions(&report))
            }
        }
        Command::Stats(period) => {
            let stats: Stats = api.get("/v1/stats", &[("period", label(period))]).await?;
            if json {
                to_json(&stats)
            } else {
                Ok(render_stats(&stats))
            }
        }
        Command::EventsReplay { after, kind, limit } => {
            events_replay(api, *after, kind.as_deref(), *limit, json).await
        }
        Command::Approvals { state, limit } => {
            let query = state
                .map(|s| vec![("state", label(&s))])
                .unwrap_or_default();
            let items = collect_pages(api, "/v1/approvals", query, *limit, |p: ApprovalPage| {
                (p.items, p.next_cursor)
            })
            .await?;
            if json {
                return to_json(&items);
            }
            let mut out = String::new();
            if items.is_empty() {
                let _ = writeln!(out, "(ninguna aprobación)");
            }
            for a in &items {
                out.push_str(&render_approval(a));
            }
            Ok(out)
        }
        Command::Memory {
            role,
            project,
            kind,
            query,
            all,
            limit,
        } => {
            let mut params = Vec::new();
            if let Some(role) = role {
                params.push(("role", role.clone()));
            }
            if let Some(project) = project {
                params.push(("project", project.clone()));
            }
            if let Some(kind) = kind {
                params.push(("kind", label(kind)));
            }
            if let Some(q) = query {
                params.push(("q", q.clone()));
            }
            if *all {
                params.push(("include_inactive", "true".to_owned()));
            }
            let items = collect_pages(api, "/v1/memory", params, *limit, |p: MemoryPage| {
                (p.items, p.next_cursor)
            })
            .await?;
            if json {
                return to_json(&items);
            }
            let mut out = String::new();
            if items.is_empty() {
                let _ = writeln!(out, "(sin entradas)");
            }
            for e in &items {
                let _ = writeln!(
                    out,
                    "{} · {} · {} · {} · {}/{} · {}{}",
                    e.id,
                    label(&e.kind),
                    e.created_at.format("%Y-%m-%d"),
                    label(&e.provenance),
                    e.role,
                    e.project,
                    e.title,
                    match &e.purged_by {
                        Some(by) => format!(" (purgada por {by})"),
                        None => String::new(),
                    }
                );
            }
            Ok(out)
        }
        Command::MemoryPurge(request) => {
            let result: MemoryPurgeResult = api.post("/v1/memory/purge", request).await?;
            if json {
                return to_json(&result);
            }
            Ok(format!("{} entrada(s) purgada(s)\n", result.count))
        }
        Command::ApprovalShow(id) => {
            let a: Approval = api.get(&format!("/v1/approvals/{id}"), &[]).await?;
            if json {
                to_json(&a)
            } else {
                Ok(render_approval(&a))
            }
        }
        Command::Decide {
            approve,
            id,
            decision,
        } => {
            let action = if *approve { "approve" } else { "reject" };
            let a: Approval = api
                .post(&format!("/v1/approvals/{id}/{action}"), decision)
                .await?;
            if json {
                return to_json(&a);
            }
            Ok(format!(
                "aprobación {id}: {} por {}\n",
                label(&a.state),
                a.decided_by.as_deref().unwrap_or("?")
            ))
        }
        Command::HooksDlq { limit } => {
            let items = collect_pages(
                api,
                "/v1/hooks/dead-letters",
                Vec::new(),
                *limit,
                |p: DeadLetterPage| (p.items, p.next_cursor),
            )
            .await?;
            if json {
                return to_json(&items);
            }
            let mut out = String::new();
            if items.is_empty() {
                let _ = writeln!(out, "(DLQ vacía)");
            }
            for d in &items {
                dead_letter_line(&mut out, d);
            }
            Ok(out)
        }
        Command::Objectives { status, limit } => {
            let query = status
                .map(|s| vec![("status", label(&s))])
                .unwrap_or_default();
            let items = collect_pages(api, "/v1/objectives", query, *limit, |p: ObjectivePage| {
                (p.items, p.next_cursor)
            })
            .await?;
            if json {
                return to_json(&items);
            }
            let mut out = String::new();
            if items.is_empty() {
                let _ = writeln!(out, "(ningún objetivo)");
            }
            for o in &items {
                out.push_str(&render_objective(o));
            }
            Ok(out)
        }
        Command::WorldNode { kind, key, limit } => {
            let mut query = vec![("kind", label(kind)), ("key", key.clone())];
            if let Some(limit) = limit {
                query.push(("limit", limit.to_string()));
            }
            let n: Neighborhood = api.get("/v1/world/neighborhood", &query).await?;
            if json {
                return to_json(&n);
            }
            let mut out = render_world_node(&n.node);
            for e in &n.edges {
                let _ = writeln!(
                    out,
                    "  {} {} {} {} {}  · {} · ev:{}",
                    label(&e.from.kind),
                    e.from.key,
                    label(&e.rel),
                    label(&e.to.kind),
                    e.to.key,
                    e.provenance.via,
                    e.provenance.event_id
                );
            }
            if n.truncated {
                let _ = writeln!(out, "  (hay más aristas: subí --limit)");
            }
            Ok(out)
        }
        Command::WorldLastHealthy(service) => {
            let n: WorldNode = api
                .get(
                    &format!("/v1/world/services/{service}/last-healthy-deploy"),
                    &[],
                )
                .await?;
            if json {
                to_json(&n)
            } else {
                Ok(render_world_node(&n))
            }
        }
        Command::WorldIncidents {
            service,
            state,
            limit,
        } => {
            let mut query = Vec::new();
            if let Some(state) = state {
                query.push(("state", label(state)));
            }
            if let Some(limit) = limit {
                query.push(("limit", limit.to_string()));
            }
            let list: WorldNodeList = api
                .get(&format!("/v1/world/services/{service}/incidents"), &query)
                .await?;
            if json {
                return to_json(&list);
            }
            if list.items.is_empty() {
                return Ok("(ningún incidente)\n".to_owned());
            }
            Ok(list.items.iter().map(render_world_node).collect())
        }
        Command::ObjectiveShow(id) => {
            let o: Objective = api.get(&format!("/v1/objectives/{id}"), &[]).await?;
            if json {
                to_json(&o)
            } else {
                Ok(render_objective(&o))
            }
        }
        Command::CreateObjective(request) => {
            let o: Objective = api.post("/v1/objectives", request).await?;
            if json {
                to_json(&o)
            } else {
                Ok(format!("objetivo creado\n{}", render_objective(&o)))
            }
        }
        Command::AddKeyResult {
            objective,
            key_result,
        } => {
            let kr: KeyResult = api
                .post(
                    &format!("/v1/objectives/{objective}/key_results"),
                    key_result,
                )
                .await?;
            if json {
                to_json(&kr)
            } else {
                Ok(format!("KR {} agregado al objetivo {objective}\n", kr.id))
            }
        }
        Command::CloseObjective(id) => {
            let o: Objective = api
                .post_empty(&format!("/v1/objectives/{id}/close"))
                .await?;
            if json {
                to_json(&o)
            } else {
                Ok(format!(
                    "objetivo {} cerrado (estado {})\n",
                    o.id,
                    label(&o.status)
                ))
            }
        }
        Command::ManualPause { pause, target } => {
            let verb = if *pause { "pause" } else { "resume" };
            let (path, what) = match target {
                BreakerTarget::Role(role) => {
                    (format!("/v1/roles/{role}/{verb}"), format!("rol {role}"))
                }
                BreakerTarget::Issue(id) => {
                    (format!("/v1/issues/{id}/{verb}"), format!("issue {id}"))
                }
            };
            let body: serde_json::Value = api.post_empty(&path).await?;
            if json {
                return to_json(&body);
            }
            Ok(match (pause, target) {
                (true, BreakerTarget::Role(_)) if body["changed"] == false => {
                    format!("{what}: ya estaba en pausa manual\n")
                }
                (true, _) => format!("{what}: en pausa manual hasta un resume\n"),
                (false, _) => format!("{what}: pausa manual levantada\n"),
            })
        }
        Command::PolicyCheck(_) => Err(CliError::Usage(
            "policy check es local: no va por la API".to_owned(),
        )),
        Command::CreateKey(_)
        | Command::RevokeKey { .. }
        | Command::AddHook(_)
        | Command::DisableHook { .. }
        | Command::SyncCredentials { .. } => Err(CliError::Usage(
            "la administración de keys, hooks y credenciales va por la base, no por la API"
                .to_owned(),
        )),
        Command::Budgets
        | Command::SetBudget(_)
        | Command::ResetBreaker { .. }
        | Command::PlatformHalt { direct: true, .. }
        | Command::PlatformResume { direct: true, .. } => Err(CliError::Usage(
            "presupuestos, breaker y halt/resume-all --direct van por la base con el rol de operador"
                .to_owned(),
        )),
        Command::PlatformHalt {
            reason,
            direct: false,
            ..
        } => {
            let body = PlatformHaltRequest {
                reason: reason.clone(),
                via: None,
            };
            let result: PlatformHaltResponse = api.post("/v1/platform/halt", &body).await?;
            if json {
                to_json(&result)
            } else {
                Ok(render_platform_halt(&result))
            }
        }
        Command::PlatformResume {
            reason,
            direct: false,
            ..
        } => {
            let body = PlatformResumeRequest {
                reason: reason.clone(),
                via: None,
            };
            let result: PlatformResumeResponse = api.post("/v1/platform/resume", &body).await?;
            if json {
                to_json(&result)
            } else {
                Ok(render_platform_resume(&result))
            }
        }
    }
}

fn dead_letter_line(out: &mut String, d: &DeadLetter) {
    let status = d
        .last_status
        .map_or_else(|| "---".to_owned(), |s| s.to_string());
    let _ = writeln!(
        out,
        "{}  {:<16} {:<22} seq={:<6} intentos={:<3} {status} {}  evento {}",
        d.dead_at.to_rfc3339(),
        d.subscription,
        d.kind,
        d.seq,
        d.attempts,
        d.last_error.as_deref().unwrap_or(""),
        d.event_id,
    );
}

/// Suscripción creada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreatedHook {
    pub id: Uuid,
    pub name: String,
    /// Variable donde `ak-server` espera el secreto de firma.
    pub secret_var: String,
}

/// Registra el hook con el rol administrativo. Antes valida la URL como lo hará el despachador:
/// `https` (o `http` con `AK_HOOKS_ALLOW_HTTP=true`) y, si el host es una IP literal, la guarda
/// SSRF con la allowlist de `AK_HOOKS_ALLOW_CIDRS`. Los nombres de host se verifican en cada
/// entrega.
pub async fn add_hook(
    admin: &PgPool,
    tenant: TenantId,
    request: &HookRequest,
    allow_http: bool,
    allow_cidrs: &[ak_hooks::config::IpNet],
) -> Result<CreatedHook, CliError> {
    ak_hooks::guard::check_destination(&request.url, allow_http, allow_cidrs)
        .map_err(|err| CliError::Usage(format!("--url: {err}")))?;
    let mut conn = admin.acquire().await?;
    let id = hooks::create_subscription(
        &mut conn,
        &hooks::NewSubscription {
            tenant_id: tenant,
            name: request.name.clone(),
            url: request.url.clone(),
            kinds: request.kinds.clone(),
            created_by: request.by.clone(),
        },
    )
    .await?;
    Ok(CreatedHook {
        id,
        name: request.name.clone(),
        secret_var: ak_hooks::config::secret_var(&request.name),
    })
}

/// Resultado de `credentials sync`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CredentialSync {
    /// Altas y cambios (cada uno dejó `credential.catalog_set`).
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
    /// Bajas: estaban en la base y no en el archivo (`credential.catalog_removed`).
    pub removed: Vec<String>,
}

/// Lee y valida el catálogo revisado (`policies/credentials.toml`). Un archivo inválido es
/// error de uso: no se toca la base.
pub fn load_credential_catalog(path: &str) -> Result<ak_broker::Catalog, CliError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| CliError::Usage(format!("{path}: {e}")))?;
    ak_broker::Catalog::parse(&text).map_err(|e| CliError::Usage(format!("{path}: {e}")))
}

/// Deja `credential_catalog` igual al archivo, en una transacción y con el rol administrativo.
/// Un archivo sin entradas vaciaría el catálogo (y revocaría todo lo vigente): sin
/// `allow_empty` es error de uso y no toca la base (D12-4).
pub async fn sync_credentials(
    admin: &PgPool,
    catalog: &ak_broker::Catalog,
    by: &str,
    allow_empty: bool,
) -> Result<CredentialSync, CliError> {
    if catalog.specs().next().is_none() && !allow_empty {
        return Err(CliError::Usage(
            "el archivo no declara ninguna credencial: vaciar el catálogo exige --allow-empty"
                .to_owned(),
        ));
    }
    let mut tx = admin.begin().await?;
    let mut report = CredentialSync::default();
    for spec in catalog.specs() {
        if credentials::catalog_set(&mut tx, &spec.to_entry(), by).await? {
            report.changed.push(spec.name.clone());
        } else {
            report.unchanged.push(spec.name.clone());
        }
    }
    for entry in credentials::catalog_list(&mut tx).await? {
        if catalog.get(&entry.name).is_none()
            && credentials::catalog_remove(&mut tx, &entry.name, by).await?
        {
            report.removed.push(entry.name);
        }
    }
    tx.commit().await?;
    Ok(report)
}

pub async fn disable_hook(admin: &PgPool, name: &str, by: &str) -> Result<(), CliError> {
    let mut conn = admin.acquire().await?;
    if hooks::disable_subscription(&mut conn, name, by).await? {
        Ok(())
    } else {
        Err(CliError::HookNotFound(name.to_owned()))
    }
}

/// Recorre el event log del tenant en orden de `seq`, desde `after` (exclusive). En JSON, una
/// línea por evento (JSON Lines), para poder encadenarlo con otras herramientas.
async fn events_replay(
    api: &ApiClient,
    after: Option<i64>,
    kind: Option<&str>,
    limit: Option<u32>,
    json: bool,
) -> Result<String, CliError> {
    let mut out = String::new();
    let mut cursor = after.map(|s| s.to_string());
    let mut seen: u32 = 0;
    loop {
        let missing = limit.map_or(API_PAGE, |l| l.saturating_sub(seen).min(API_PAGE));
        if missing == 0 {
            break;
        }
        let mut query = vec![("limit", missing.to_string())];
        if let Some(k) = kind {
            query.push(("kind", k.to_owned()));
        }
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let page: EventPage = api.get("/v1/events", &query).await?;
        for event in &page.items {
            seen += 1;
            if json {
                let _ = writeln!(out, "{}", serde_json::to_string(event)?);
            } else {
                event_line(&mut out, event);
            }
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    if !json && seen == 0 {
        let _ = writeln!(out, "(ningún evento)");
    }
    Ok(out)
}

fn event_line(out: &mut String, e: &Event) {
    let _ = writeln!(
        out,
        "{:>6}  {}  {:<9} {:<22} {}",
        e.seq,
        e.occurred_at.to_rfc3339(),
        label(&e.source),
        e.kind,
        e.payload
    );
}

/// Key creada: el prefijo (público, para revocar) y la key completa, que no se vuelve a mostrar.
pub struct CreatedKey {
    pub id: Uuid,
    pub prefix: String,
    pub token: Secret<String>,
}

/// Crea la key con el rol administrativo (`create_api_key`, SECURITY DEFINER; la aplicación no
/// tiene EXECUTE, ADR-0024).
pub async fn create_key(
    admin: &PgPool,
    tenant: TenantId,
    request: &KeyRequest,
) -> Result<CreatedKey, CliError> {
    let generated = ak_api::generate_key().map_err(|e| CliError::Random(e.to_string()))?;
    let mut conn = admin.acquire().await?;
    let id = api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: tenant,
            prefix: generated.prefix.clone(),
            secret_sha256: generated.secret_sha256,
            owner: request.owner.trim().to_owned(),
            label: request.label.clone(),
            scopes: request
                .scopes
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
        },
    )
    .await?;
    Ok(CreatedKey {
        id,
        prefix: generated.prefix,
        token: generated.token,
    })
}

/// Revoca con el rol administrativo; error [`CliError::KeyNotFound`] si no había una vigente.
pub async fn revoke_key(admin: &PgPool, prefix: &str, by: &str) -> Result<(), CliError> {
    let mut conn = admin.acquire().await?;
    if api_keys::revoke(&mut conn, prefix, by).await? {
        Ok(())
    } else {
        Err(CliError::KeyNotFound(prefix.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parse(list: &[&str]) -> Result<Command, CliError> {
        parse_args(&args(list)).map(|i| i.command)
    }

    #[test]
    fn parses_issue_create_with_verify_cmd() {
        let cmd = parse(&[
            "issue",
            "create",
            "--role",
            "dev",
            "--title",
            "Arreglar",
            "--body",
            "Detalle",
            "--verify-cmd",
            "test -f x",
        ])
        .unwrap();
        assert_eq!(
            cmd,
            Command::CreateIssue(IssueRequest {
                role: "dev".into(),
                title: "Arreglar".into(),
                body: "Detalle".into(),
                verify_cmd: Some("test -f x".into()),
                max_attempts: DEFAULT_MAX_ATTEMPTS,
                priority: 0,
                objective_id: None,
                repo: None,
            })
        );

        let with_repo = parse_args(&args(&[
            "issue",
            "create",
            "--role",
            "dev",
            "--title",
            "Con repo",
            "--repo",
            "limceron-lang/limceron",
        ]))
        .unwrap();
        assert!(matches!(
            with_repo.command,
            Command::CreateIssue(IssueRequest {
                repo: Some(ref r),
                ..
            }) if r == "limceron-lang/limceron"
        ));
    }

    #[test]
    fn json_flag_goes_anywhere() {
        let inv = parse_args(&args(&["--json", "stats", "--period", "month"])).unwrap();
        assert_eq!(
            inv,
            Invocation {
                command: Command::Stats(StatsPeriodDto::Month),
                json: true
            }
        );
        let inv = parse_args(&args(&["issues", "--state", "blocked", "--json"])).unwrap();
        assert!(inv.json);
        assert_eq!(
            inv.command,
            Command::Issues {
                state: Some(IssueStateDto::Blocked),
                role: None,
                limit: DEFAULT_LIST_LIMIT
            }
        );
    }

    #[test]
    fn parses_key_create_and_revoke() {
        assert_eq!(
            parse(&[
                "key",
                "create",
                "--owner",
                "ana",
                "--scopes",
                "read,operate",
                "--label",
                "ui",
            ])
            .unwrap(),
            Command::CreateKey(KeyRequest {
                owner: "ana".into(),
                scopes: vec![Scope::Read, Scope::Operate],
                label: "ui".into(),
            })
        );
        assert_eq!(
            parse(&["key", "revoke", "0123456789abcdef", "--by", "ana"]).unwrap(),
            Command::RevokeKey {
                prefix: "0123456789abcdef".into(),
                by: "ana".into(),
            }
        );
    }

    #[test]
    fn parses_hooks_commands() {
        assert_eq!(
            parse(&[
                "hooks",
                "add",
                "--name",
                "crm",
                "--url",
                "https://x.example.com/h",
                "--kinds",
                "issue.*, run.finished",
                "--by",
                "ana",
            ])
            .unwrap(),
            Command::AddHook(HookRequest {
                name: "crm".to_owned(),
                url: "https://x.example.com/h".to_owned(),
                kinds: vec!["issue.*".to_owned(), "run.finished".to_owned()],
                by: "ana".to_owned(),
            })
        );
        let disable = parse(&["hooks", "disable", "crm", "--by", "ana"]).unwrap();
        assert_eq!(disable.transport(), Transport::AdminDatabase);
        let dlq = parse(&["hooks", "dlq", "--limit", "5"]).unwrap();
        assert_eq!(dlq, Command::HooksDlq { limit: 5 });
        assert_eq!(dlq.transport(), Transport::Api);
    }

    #[test]
    fn parses_objective_commands() {
        let id = "6f1a0000-0000-7000-8000-000000000000";
        let uuid: Uuid = id.parse().unwrap();
        let cmd = parse(&[
            "objective",
            "create",
            "--title",
            "API rápida",
            "--owner-role",
            "dev",
            "--kr",
            "p95_latency_ms < 300 prometheus histogram_quantile(0.95, sum(rate(x[5m])) by (le))",
            "--kr",
            "issues >= 2 verifier issues_done",
            "--stall-after-runs",
            "3",
        ])
        .unwrap();
        let Command::CreateObjective(o) = &cmd else {
            panic!("{cmd:?}");
        };
        assert_eq!(o.stall_after_runs, Some(3));
        assert_eq!(o.key_results.len(), 2);
        assert_eq!(o.key_results[0].comparator, ComparatorDto::Lt);
        assert_eq!(o.key_results[0].target, 300.0);
        assert_eq!(o.key_results[0].source, MetricSourceDto::Prometheus);
        assert_eq!(
            o.key_results[0].query,
            "histogram_quantile(0.95, sum(rate(x[5m])) by (le))"
        );
        assert_eq!(o.key_results[1].query, "issues_done");
        assert_eq!(cmd.transport(), Transport::Api);
        assert_eq!(
            parse(&["objective", "close", id]).unwrap(),
            Command::CloseObjective(uuid)
        );
        assert_eq!(
            parse(&["objectives", "--status", "done"]).unwrap(),
            Command::Objectives {
                status: Some(ObjectiveStatusDto::Done),
                limit: DEFAULT_LIST_LIMIT
            }
        );
        assert!(matches!(
            parse(&[
                "objective", "kr", "add", id, "--metric", "m", "--op", ">=", "--target", "1",
                "--source", "forge", "--query", "repo:x is:merged"
            ])
            .unwrap(),
            Command::AddKeyResult { objective, .. } if objective == uuid
        ));
        let issue = parse(&[
            "issue",
            "create",
            "--role",
            "dev",
            "--title",
            "t",
            "--objective",
            id,
        ]);
        assert!(matches!(
            issue.unwrap(),
            Command::CreateIssue(IssueRequest { objective_id: Some(o), .. }) if o == uuid
        ));
        for bad in [
            &["objective", "create", "--title", "t", "--owner-role", "dev"][..],
            &[
                "objective",
                "create",
                "--title",
                "t",
                "--owner-role",
                "dev",
                "--kr",
                "m < 1",
            ],
            &[
                "objective",
                "create",
                "--title",
                "t",
                "--owner-role",
                "dev",
                "--kr",
                "m => 1 forge q",
            ],
            &[
                "objective",
                "create",
                "--title",
                "t",
                "--owner-role",
                "dev",
                "--kr",
                "m < inf forge q",
            ],
            &[
                "objective",
                "create",
                "--title",
                "t",
                "--owner-role",
                "dev",
                "--kr",
                "m < 1 jira q",
            ],
            &["objective", "show", "no-uuid"],
            &["objective", "close"],
            &["objective", "kr", "add", id, "--metric", "m"],
            &["objectives", "--status", "dormido"],
            &[
                "issue",
                "create",
                "--role",
                "d",
                "--title",
                "t",
                "--objective",
                "x",
            ],
        ] {
            let err = parse(bad).unwrap_err();
            assert_eq!(err.exit_code(), EXIT_USAGE, "{bad:?}: {err}");
        }
    }

    #[test]
    fn manual_pause_goes_through_the_api() {
        let cmd = parse(&["pause", "--role", "dev"]).unwrap();
        assert_eq!(
            cmd,
            Command::ManualPause {
                pause: true,
                target: BreakerTarget::Role("dev".into())
            }
        );
        assert_eq!(cmd.transport(), Transport::Api);
        for bad in [
            &["pause"][..],
            &["pause", "dev"],
            &["resume", "--role", "a b"],
            &["resume", "--issue", "x"],
            &[
                "pause",
                "--role",
                "dev",
                "--issue",
                "0193a000-0000-7000-8000-000000000001",
            ],
            &["pause", "--role", "dev", "--actor", "ana"],
        ] {
            assert_eq!(parse(bad).unwrap_err().exit_code(), EXIT_USAGE, "{bad:?}");
        }
    }

    #[test]
    fn rejects_bad_arguments_as_usage_errors() {
        for list in [
            &["issue", "create", "--title", "x"][..],
            &["issue", "create", "--role", "d", "--bogus", "1"],
            &["status", "--yaml"],
            &["issues", "--state", "dormido"],
            &["issues", "--limit", "0"],
            &["issues", "--limit"],
            &["issue", "show", "no-uuid"],
            &["runs", "--issue", "x"],
            &["stats", "--period", "year"],
            &["events", "replay", "--after", "-1"],
            &["events"],
            &["approve", "6f1a0000-0000-7000-8000-000000000000"],
            &["reject", "x", "--hash", "h"],
            &["key", "create", "--owner", "ana"],
            &["key", "create", "--owner", "ana", "--scopes", "root"],
            &["key", "revoke", "abc"],
            &[
                "hooks",
                "add",
                "--name",
                "crm",
                "--url",
                "https://x.example.com/",
                "--by",
                "a",
            ],
            &[
                "hooks",
                "add",
                "--name",
                "CRM",
                "--url",
                "https://x/",
                "--kinds",
                "issue.*",
                "--by",
                "a",
            ],
            &[
                "hooks",
                "add",
                "--name",
                "crm",
                "--url",
                "https://x/",
                "--kinds",
                "api_key.*",
                "--by",
                "a",
            ],
            &["hooks", "disable", "crm"],
            &["hooks", "dlq", "--limit", "0"],
            &["hooks"],
            &["nada"],
            &[],
        ] {
            let err = parse(list).unwrap_err();
            assert_eq!(err.exit_code(), EXIT_USAGE, "{list:?}: {err}");
        }
    }

    #[test]
    fn exit_codes_follow_the_http_status() {
        let api = |status| CliError::Api {
            status,
            code: String::new(),
            message: String::new(),
        };
        for (status, code) in [
            (400, EXIT_USAGE),
            (401, EXIT_UNAUTHENTICATED),
            (403, EXIT_FORBIDDEN),
            (404, EXIT_NOT_FOUND),
            (409, EXIT_CONFLICT),
            (422, EXIT_USAGE),
            (500, EXIT_FAILURE),
            (501, EXIT_PENDING),
        ] {
            assert_eq!(api(status).exit_code(), code, "{status}");
        }
    }

    #[test]
    fn budget_and_breaker_go_to_the_operator_database() {
        assert_eq!(parse(&["budget"]).unwrap(), Command::Budgets);
        let cmd = parse(&[
            "budget", "set", "--scope", "role:dev", "--period", "day", "--limit", "500000",
            "--soft", "70", "--actor", "mikel",
        ])
        .unwrap();
        assert_eq!(cmd.transport(), Transport::OperatorDatabase);
        assert_eq!(
            cmd,
            Command::SetBudget(BudgetRequest {
                scope: ak_ledger::budgets::BudgetScope::Role,
                scope_id: "dev".into(),
                period: ak_ledger::budgets::BudgetPeriod::Day,
                limit_weighted: 500_000,
                limit_cost_micros: None,
                soft_pct: 70,
                hard_pct: 100,
                actor: "mikel".into(),
            })
        );
        let reset = parse(&["breaker", "reset", "--role", "dev", "--actor", "mikel"]).unwrap();
        assert_eq!(reset.transport(), Transport::OperatorDatabase);
        // Sin humano no hay presupuesto ni reset.
        for list in [
            &[
                "budget", "set", "--scope", "tenant", "--period", "day", "--limit", "1",
            ][..],
            &["breaker", "reset", "--role", "dev"],
            &["breaker", "reset", "--issue", "x", "--actor", "a"],
            &["budget", "show"],
        ] {
            let err = parse(list).unwrap_err();
            assert_eq!(err.exit_code(), EXIT_USAGE, "{list:?}");
        }
    }

    #[test]
    fn sanitize_terminal_strips_ansi_and_control_chars() {
        let hostile = "bucle\x1b[31m rojo\x1b[0m\nsegunda\tlinea\x07\x1b]0;titulo\x07\x00 fin";
        let clean = sanitize_terminal(hostile);
        assert_eq!(clean, "bucle rojo segunda linea fin");
        assert!(!clean.chars().any(|c| c.is_control()));
    }
}
