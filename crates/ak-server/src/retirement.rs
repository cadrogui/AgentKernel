//! Chequeo semanal de retiro de modelos (E5-S5, ADR-0036 §3). Sin LLM: baja la fuente oficial
//! de deprecaciones (URL y formato en `infra/versions.toml`), la cruza con los modelos de la
//! tabla de precios y de los perfiles de `AK_ROLES_DIR` y emite eventos. Nunca toca `policies/`
//! ni `roles/`: el cambio de modelo es un PR humano (invariante 7).
//!
//! Eventos (fuente `internal`, tenant interno):
//! - `model.retirement_checked`: la fuente se leyó (marca la última corrida y cierra el episodio
//!   de fallas).
//! - `model.retirement_scheduled`: uno por modelo, fecha y canal (`notify`), así que una corrida
//!   posterior no lo repite y el paso del digest al tiempo real avisa una vez más.
//! - `model.retirement_check_failed`: fuente caída, formato desconocido o sin configurar; uno por
//!   episodio (la clave cuelga del último `checked`). Nunca se emite un `checked` sin leer.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_ledger::retirement::{self, Finding, SourceConfig};
use ak_store::{PgPool, StoreError, events};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

pub const CHECKED: &str = "model.retirement_checked";
pub const SCHEDULED: &str = "model.retirement_scheduled";
pub const FAILED: &str = "model.retirement_check_failed";

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RetirementConfig {
    pub versions_file: PathBuf,
    pub prices_file: PathBuf,
    /// Cada cuánto se considera vencida la última corrida buena (una semana).
    pub interval: Duration,
    /// Cada cuánto se mira si toca correr; también es el reintento mientras la fuente falla.
    pub tick: Duration,
    pub tenant: TenantId,
    /// Acepta una fuente `file://` (tests y demos sin red).
    pub allow_file_source: bool,
}

impl RetirementConfig {
    /// `None` con `AK_RETIREMENT_CHECK=off`. `AK_VERSIONS_FILE` (`infra/versions.toml`),
    /// `AK_PRICES_FILE` (`policies/prices.toml`), `AK_RETIREMENT_INTERVAL_SECS` (604800) y
    /// `AK_RETIREMENT_TICK_SECS` (3600).
    pub fn from_env() -> Result<Option<Self>, String> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if var("AK_RETIREMENT_CHECK").is_some_and(|v| v.trim() == "off") {
            return Ok(None);
        }
        let secs = |name: &str, default: u64| -> Result<Duration, String> {
            match var(name) {
                None => Ok(Duration::from_secs(default)),
                Some(v) => v
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .map(Duration::from_secs)
                    .ok_or_else(|| format!("valor inválido en {name}: {v:?}")),
            }
        };
        Ok(Some(Self {
            versions_file: var("AK_VERSIONS_FILE")
                .unwrap_or_else(|| "infra/versions.toml".into())
                .into(),
            prices_file: var("AK_PRICES_FILE")
                .unwrap_or_else(|| "policies/prices.toml".into())
                .into(),
            interval: secs("AK_RETIREMENT_INTERVAL_SECS", 7 * 24 * 3600)?,
            tick: secs("AK_RETIREMENT_TICK_SECS", 3600)?,
            tenant: TenantId::INTERNAL,
            allow_file_source: var("AK_RETIREMENT_ALLOW_FILE").is_some_and(|v| v.trim() == "true"),
        }))
    }
}

/// Resultado de una corrida, para logs y tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Checked { findings: usize, emitted: usize },
    Failed { reason: &'static str, emitted: bool },
}

/// Modelos en uso → quién los usa (`prices`, `role:<nombre>`).
pub fn used_models(
    prices_toml: &str,
    roles: &[ak_api::dto::Role],
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let version = ak_ledger::PriceVersion::new("retirement-check").map_err(|e| e.to_string())?;
    let table = ak_ledger::PriceTable::parse(prices_toml, version).map_err(|e| e.to_string())?;
    let mut used: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for model in table.models() {
        used.entry(model.to_owned())
            .or_default()
            .insert("prices".into());
    }
    for role in roles {
        for profile in &role.profiles {
            used.entry(profile.model.clone())
                .or_default()
                .insert(format!("role:{}", role.name));
        }
    }
    Ok(used)
}

/// Baja la fuente: `https://` sin redirecciones y con tope de tamaño; `file://` solo con
/// `allow_file` (tests y demos sin red, `AK_RETIREMENT_ALLOW_FILE=true`).
pub async fn fetch(url: &str, allow_file: bool) -> Result<String, String> {
    if let Some(path) = url.strip_prefix("file://") {
        if !allow_file {
            return Err("file:// exige AK_RETIREMENT_ALLOW_FILE=true".into());
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        if text.len() > MAX_SOURCE_BYTES {
            return Err(format!("fuente de {} bytes", text.len()));
        }
        return Ok(text);
    }
    if !url.starts_with("https://") {
        return Err("la fuente debe ser https://".into());
    }
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.without_url().to_string())?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_SOURCE_BYTES as u64)
    {
        return Err("Content-Length sobre el tope de 2 MiB".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| e.without_url().to_string())?
    {
        if body.len() + chunk.len() > MAX_SOURCE_BYTES {
            return Err("respuesta sobre el tope de 2 MiB".into());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "respuesta no es UTF-8".into())
}

/// ¿Toca correr? Sí si nunca hubo un `checked` o si el último tiene más de `interval`. Cubre la
/// ventana perdida: al volver el server, corre una vez (ADR-0034 §3).
pub async fn due(pool: &PgPool, config: &RetirementConfig) -> Result<bool, StoreError> {
    let mut conn = pool.acquire().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let last = events::latest_of_kind(&mut conn, config.tenant, CHECKED).await?;
    Ok(last.is_none_or(|(_, at)| (now - at).to_std().unwrap_or_default() >= config.interval))
}

/// Una corrida completa con la fuente ya resuelta (`Err` = no se pudo leer o configurar).
pub async fn run_once(
    pool: &PgPool,
    config: &RetirementConfig,
    used: Result<BTreeMap<String, BTreeSet<String>>, String>,
    source: Result<(SourceConfig, String), (&'static str, String)>,
) -> Result<Outcome, StoreError> {
    let mut conn = pool.acquire().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let correlation = CorrelationId::from_uuid(Uuid::now_v7());
    let parsed = source.and_then(|(cfg, text)| {
        let used = used.map_err(|e| ("config", e))?;
        retirement::parse_source(cfg.format, &text)
            .map(|entries| (cfg, used, entries))
            .map_err(|e| ("unknown_format", e.to_string()))
    });
    let (cfg, used, entries) = match parsed {
        Ok(ok) => ok,
        Err((reason, detail)) => {
            let after = events::latest_of_kind(&mut conn, config.tenant, CHECKED)
                .await?
                .map_or(0, |(seq, _)| seq);
            tracing::warn!(reason, %detail, "chequeo de retiro de modelos: no se pudo leer la fuente");
            let event = internal(
                config.tenant,
                FAILED,
                format!("{FAILED}:after:{after}"),
                correlation,
                now,
                json!({"reason": reason, "detail": truncate(&detail), "notify": "realtime"}),
            );
            let emitted = matches!(
                events::append(&mut conn, &event).await?,
                events::AppendOutcome::Inserted { .. }
            );
            return Ok(Outcome::Failed { reason, emitted });
        }
    };
    let findings = retirement::assess(&used, &entries, now.date_naive());
    let mut emitted = 0;
    for finding in &findings {
        let event = internal(
            config.tenant,
            SCHEDULED,
            format!(
                "{SCHEDULED}:{}:{}:{}",
                finding.model,
                finding.retires_on,
                finding.notify.as_str()
            ),
            correlation,
            now,
            scheduled_payload(finding),
        );
        if matches!(
            events::append(&mut conn, &event).await?,
            events::AppendOutcome::Inserted { .. }
        ) {
            emitted += 1;
            tracing::warn!(model = %finding.model, retires_on = %finding.retires_on, days_left = finding.days_left, "modelo en uso con retiro programado");
        }
    }
    let checked = internal(
        config.tenant,
        CHECKED,
        format!("{CHECKED}:{}", correlation.as_uuid()),
        correlation,
        now,
        json!({
            "source": cfg.url,
            "models_checked": used.len(),
            "findings": findings.len(),
            "new_notices": emitted,
        }),
    );
    events::append(&mut conn, &checked).await?;
    Ok(Outcome::Checked {
        findings: findings.len(),
        emitted,
    })
}

fn scheduled_payload(f: &Finding) -> Value {
    let roles: Vec<&str> = f
        .used_by
        .iter()
        .filter_map(|u| u.strip_prefix("role:"))
        .collect();
    json!({
        "model": f.model,
        "source_model": f.source_model,
        "state": f.state,
        "retires_on": f.retires_on.to_string(),
        "tentative": f.tentative,
        "days_left": f.days_left,
        "used_by": f.used_by,
        "roles": roles,
        "notify": f.notify.as_str(),
        "action": "PR humano: migrar el modelo en roles/ y policies/prices.toml (invariante 7)",
    })
}

fn truncate(text: &str) -> String {
    text.chars().take(300).collect()
}

fn internal(
    tenant_id: TenantId,
    kind: &str,
    dedupe_key: String,
    correlation_id: CorrelationId,
    now: DateTime<Utc>,
    payload: Value,
) -> CanonicalEvent {
    let id = Uuid::now_v7();
    CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(dedupe_key),
        correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new(format!("internal:retirement-check/{id}")),
    }
}

/// Lee configuración y fuente, y corre. Un error de lectura es una falla del chequeo, no del
/// server.
pub async fn check(
    pool: &PgPool,
    config: &RetirementConfig,
    roles: &[ak_api::dto::Role],
) -> Result<Outcome, StoreError> {
    let used = std::fs::read_to_string(&config.prices_file)
        .map_err(|e| format!("{}: {e}", config.prices_file.display()))
        .and_then(|text| used_models(&text, roles));
    let source = match std::fs::read_to_string(&config.versions_file)
        .map_err(|e| e.to_string())
        .and_then(|text| SourceConfig::from_versions_toml(&text).map_err(|e| e.to_string()))
    {
        Err(e) => Err(("not_configured", e)),
        Ok(cfg) => match fetch(&cfg.url, config.allow_file_source).await {
            Ok(text) => Ok((cfg, text)),
            Err(e) => Err(("source_unavailable", e)),
        },
    };
    run_once(pool, config, used, source).await
}

/// Lazo del server: mira cada `tick` si toca correr.
pub async fn run(
    pool: PgPool,
    config: RetirementConfig,
    roles: Vec<ak_api::dto::Role>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) -> Result<(), StoreError> {
    loop {
        match due(&pool, &config).await {
            Ok(true) => match check(&pool, &config, &roles).await {
                Ok(outcome) => tracing::info!(?outcome, "chequeo de retiro de modelos"),
                Err(err) => tracing::error!(error = %err, "chequeo de retiro de modelos"),
            },
            Ok(false) => {}
            Err(err) => tracing::error!(error = %err, "chequeo de retiro de modelos"),
        }
        tokio::select! {
            _ = tokio::time::sleep(config.tick) => {}
            _ = stopped.wait_for(|stop| *stop) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "| API model name | Current state | Deprecated | Tentative retirement date |\n\
|:--|:--|:--|:--|\n\
| claude-opus-5-5 | Active | N/A | Not sooner than September 22, 2027 |\n\
| claude-sonnet-5-5 | Deprecated | {DEP} | {RET} |\n";

    const PRICES: &str = "[models.\"claude-opus-5-5\"]\ninput = 4.0\ncache_write_5m = 5.0\ncache_write_1h = 8.0\ncache_read = 0.2\noutput = 20.0\n";

    fn config() -> RetirementConfig {
        RetirementConfig {
            versions_file: "/nonexistent".into(),
            prices_file: "/nonexistent".into(),
            interval: Duration::from_secs(7 * 24 * 3600),
            tick: Duration::from_secs(3600),
            tenant: TenantId::INTERNAL,
            allow_file_source: true,
        }
    }

    fn roles() -> Vec<ak_api::dto::Role> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ak-worker/tests/fixtures/roles");
        ak_api::load_roles_dir(&dir).unwrap()
    }

    async fn app(pool: &PgPool) -> PgPool {
        let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
        ak_store::connect_with(options, 2).await.unwrap()
    }

    async fn count(pool: &PgPool, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
            .bind(kind)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// Fuente falsa y local: el sonnet del rol dev se retira en `days` días.
    async fn source_in(pool: &PgPool, days: i64) -> (SourceConfig, String) {
        let today: chrono::NaiveDate =
            sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
                .fetch_one(pool)
                .await
                .unwrap();
        let ret = (today + chrono::Days::new(days as u64))
            .format("%B %-d, %Y")
            .to_string();
        let text = SOURCE
            .replace("{DEP}", "October 1, 2026")
            .replace("{RET}", &ret);
        let cfg = SourceConfig {
            url: "file:///fake".into(),
            format: retirement::SourceFormat::AnthropicModelStatusMdV1,
        };
        (cfg, text)
    }

    #[sqlx::test(migrator = "ak_store::MIGRATOR")]
    async fn a_role_model_retiring_in_20_days_is_announced_once_in_real_time(pool: PgPool) {
        let app = app(&pool).await;
        let used = || used_models(PRICES, &roles());
        let first = run_once(&app, &config(), used(), Ok(source_in(&pool, 20).await))
            .await
            .unwrap();
        assert_eq!(
            first,
            Outcome::Checked {
                findings: 1,
                emitted: 1
            }
        );
        let payload: Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1")
            .bind(SCHEDULED)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(payload["model"], "claude-sonnet-5-5");
        assert_eq!(payload["notify"], "realtime");
        assert_eq!(payload["days_left"], 20);
        assert_eq!(payload["roles"], json!(["dev"]));
        assert!(payload["retires_on"].as_str().unwrap().len() == 10);

        let second = run_once(&app, &config(), used(), Ok(source_in(&pool, 20).await))
            .await
            .unwrap();
        assert_eq!(
            second,
            Outcome::Checked {
                findings: 1,
                emitted: 0
            }
        );
        assert_eq!(count(&pool, SCHEDULED).await, 1);
        assert_eq!(count(&pool, CHECKED).await, 2);
        assert!(!due(&app, &config()).await.unwrap());
    }

    #[sqlx::test(migrator = "ak_store::MIGRATOR")]
    async fn far_retirements_go_to_the_digest(pool: PgPool) {
        let app = app(&pool).await;
        run_once(
            &app,
            &config(),
            used_models(PRICES, &roles()),
            Ok(source_in(&pool, 45).await),
        )
        .await
        .unwrap();
        let notify: Value =
            sqlx::query_scalar("SELECT payload->'notify' FROM events WHERE kind = $1")
                .bind(SCHEDULED)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(notify, "digest");
    }

    #[sqlx::test(migrator = "ak_store::MIGRATOR")]
    async fn a_broken_source_fails_once_per_episode_and_never_reports_checked(pool: PgPool) {
        let app = app(&pool).await;
        let used = || used_models(PRICES, &roles());
        let unknown = || {
            Ok((
                SourceConfig {
                    url: "file:///fake".into(),
                    format: retirement::SourceFormat::AnthropicModelStatusMdV1,
                },
                "<html>otra página</html>".to_owned(),
            ))
        };
        let down = || Err(("source_unavailable", "HTTP 503".to_owned()));
        let a = run_once(&app, &config(), used(), unknown()).await.unwrap();
        assert_eq!(
            a,
            Outcome::Failed {
                reason: "unknown_format",
                emitted: true
            }
        );
        let b = run_once(&app, &config(), used(), down()).await.unwrap();
        assert_eq!(
            b,
            Outcome::Failed {
                reason: "source_unavailable",
                emitted: false
            }
        );
        assert_eq!(count(&pool, FAILED).await, 1);
        assert_eq!(count(&pool, CHECKED).await, 0);
        assert!(due(&app, &config()).await.unwrap());

        // Se recupera (cierra el episodio) y vuelve a fallar: un aviso nuevo.
        run_once(&app, &config(), used(), Ok(source_in(&pool, 20).await))
            .await
            .unwrap();
        run_once(&app, &config(), used(), down()).await.unwrap();
        assert_eq!(count(&pool, FAILED).await, 2);
    }

    #[tokio::test]
    async fn file_sources_need_the_explicit_flag() {
        let err = fetch("file:///etc/hosts", false).await.unwrap_err();
        assert!(err.contains("AK_RETIREMENT_ALLOW_FILE"), "{err}");
        assert!(fetch("http://example.invalid/x", true).await.is_err());
    }

    #[sqlx::test(migrator = "ak_store::MIGRATOR")]
    async fn without_source_configuration_the_check_fails_honestly(pool: PgPool) {
        let app = app(&pool).await;
        let outcome = check(&app, &config(), &roles()).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Failed {
                reason: "not_configured",
                emitted: true
            }
        );
    }

    fn snapshot(dir: &std::path::Path) -> BTreeMap<PathBuf, Vec<u8>> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
            .collect()
    }

    #[sqlx::test(migrator = "ak_store::MIGRATOR")]
    async fn a_detected_retirement_leaves_policies_and_roles_untouched(pool: PgPool) {
        let app = app(&pool).await;
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dirs = [repo.join("policies"), repo.join("roles")];
        let before: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();

        let tmp = std::env::temp_dir().join(format!("ak-retirement-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();
        let (_, text) = source_in(&pool, 3).await;
        let text = text.replace("claude-sonnet-5-5", "claude-haiku-4-5-20251001");
        std::fs::write(tmp.join("source.md"), text).unwrap();
        let versions = format!(
            "[model-deprecations]\nurl = \"file://{}\"\nformat = \"anthropic-model-status-md-v1\"\n",
            tmp.join("source.md").display()
        );
        std::fs::write(tmp.join("versions.toml"), versions).unwrap();
        let config = RetirementConfig {
            versions_file: tmp.join("versions.toml"),
            prices_file: repo.join("policies/prices.toml"),
            ..config()
        };
        let outcome = check(&app, &config, &roles()).await.unwrap();
        // El alias y el id con fecha de Haiku 4.5 de la tabla de precios.
        assert_eq!(
            outcome,
            Outcome::Checked {
                findings: 2,
                emitted: 2
            }
        );

        let after: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();
        assert_eq!(before, after);
        std::fs::remove_dir_all(tmp).unwrap();
    }
}
