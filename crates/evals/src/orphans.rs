//! Limpieza de bases `ak_evals_*` huérfanas al arrancar `ak-evals` (RH-14, ADR-0063).
//!
//! Cada base creada por `ak-evals` guarda en `COMMENT ON DATABASE` quién es su proceso dueño
//! (`host`, `pid`, `process_started_at` y `keep` para `--keep-db`). Al arrancar, antes de crear
//! su base nueva, `ak-evals` borra solo las bases cuyo nombre cumple exactamente el formato
//! `ak_evals_<perfil>_<14 dígitos>_<pid>`, pertenecen a este host, no fueron marcadas con
//! `--keep-db` y cuyo proceso dueño ya no existe (comprobado por pid e instante de arranque para
//! resistir la reutilización de pids).

use std::process::Command;

use rustix::process::{Pid, test_kill_process};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::EvalError;

/// Prefijo obligatorio de las bases creadas por `ak-evals`.
pub const DB_PREFIX: &str = "ak_evals_";

/// Versión del formato JSON guardado en `COMMENT ON DATABASE`.
pub const OWNER_TAG_VERSION: u32 = 1;

const MAX_PG_IDENT_LEN: usize = 63;
const MAX_PROFILE_LEN: usize = 30;
const STAMP_LEN: usize = 14;
const MAX_PID_LEN: usize = 10;

/// Política de limpieza de bases huérfanas al arrancar (`--orphans`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OrphanMode {
    /// Borra las bases huérfanas comprobadas (valor por defecto).
    #[default]
    Clean,
    /// Lista qué bases borraría y cuáles conservaría, sin borrar ninguna.
    DryRun,
    /// No inspecciona ni borra bases huérfanas.
    Skip,
}

impl OrphanMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "clean" => Ok(Self::Clean),
            "dry-run" => Ok(Self::DryRun),
            "skip" => Ok(Self::Skip),
            other => Err(format!(
                "valor inválido para --orphans: {other:?} (se espera clean, dry-run o skip)"
            )),
        }
    }
}

/// Marca de propiedad que `ak-evals` escribe en `COMMENT ON DATABASE` al crear su base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbOwnerTag {
    pub ak_evals: u32,
    pub host: String,
    pub pid: u32,
    pub process_started_at: String,
    #[serde(default)]
    pub keep: bool,
}

impl DbOwnerTag {
    /// Construye la marca para el proceso actual.
    pub fn for_current_process(keep: bool) -> Result<Self, String> {
        let pid = std::process::id();
        let started_at = process_started_at(pid)?;
        Ok(Self {
            ak_evals: OWNER_TAG_VERSION,
            host: current_host(),
            pid,
            process_started_at: started_at,
            keep,
        })
    }

    /// Parsea y valida la marca leída de `COMMENT ON DATABASE`.
    pub fn parse_comment(comment: &str) -> Option<Self> {
        let tag: Self = serde_json::from_str(comment).ok()?;
        if tag.ak_evals != OWNER_TAG_VERSION
            || tag.host.trim().is_empty()
            || tag.pid == 0
            || tag.process_started_at.trim().is_empty()
        {
            return None;
        }
        Some(tag)
    }

    pub fn to_comment(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }
}

/// Estado del proceso dueño de una base en este host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessLiveness {
    /// El proceso con ese pid sigue vivo y tiene el mismo instante de arranque.
    Alive,
    /// El proceso no existe o el pid fue reutilizado por otro proceso con distinto arranque.
    Dead,
    /// No se pudo comprobar con certeza; por seguridad la base no se borra.
    Unknown(String),
}

/// Qué decidió el barrido sobre cada base con formato válido encontrada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanOutcome {
    Dropped { pid: u32 },
    WouldDrop { pid: u32 },
    SkippedAlive { pid: u32 },
    SkippedKept,
    SkippedOtherHost { host: String },
    SkippedUntagged,
    SkippedUnknown { pid: u32, reason: String },
    DropFailed { pid: u32, error: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanEntry {
    pub database: String,
    pub outcome: OrphanOutcome,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrphanReport {
    pub entries: Vec<OrphanEntry>,
}

/// Nombre del host actual (el mismo que usa `ak-worker` para `spool_ref`).
pub fn current_host() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .chars()
        .take(255)
        .collect()
}

/// Comprueba estrictamente que `name` cumple el formato exacto `ak_evals_<perfil>_<14 dígitos>_<pid>`
/// (≤ 63 bytes, solo `[a-z0-9_]`, sin caracteres especiales). Toda interpolación SQL de un nombre
/// de base pasa por esta validación.
pub fn is_valid_eval_db_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_PG_IDENT_LEN
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    let Some(rest) = name.strip_prefix(DB_PREFIX) else {
        return false;
    };
    let mut parts = rest.rsplitn(3, '_');
    let (Some(pid_str), Some(stamp_str), Some(profile_str)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if profile_str.is_empty() || profile_str.len() > MAX_PROFILE_LEN {
        return false;
    }
    if stamp_str.len() != STAMP_LEN || !stamp_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if pid_str.is_empty()
        || pid_str.len() > MAX_PID_LEN
        || pid_str.starts_with('0')
        || !pid_str.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    pid_str.parse::<u32>().is_ok_and(|pid| pid > 0)
}

/// Lee el instante de arranque del proceso `pid` en UTC con `ps -p <pid> -o lstart=`.
pub fn process_started_at(pid: u32) -> Result<String, String> {
    let out = Command::new("ps")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .output()
        .map_err(|e| format!("no se pudo ejecutar ps para pid {pid}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ps devolvió {} para pid {pid}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let started = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if started.is_empty() {
        return Err(format!("ps no informó lstart para pid {pid}"));
    }
    Ok(started)
}

const LSTART_TOLERANCE_SECS: i64 = 2;

/// Parsea la fecha UTC de `LC_ALL=C TZ=UTC ps -o lstart=` (formato `ctime`: `Day Mon DD HH:MM:SS YYYY`).
fn parse_lstart(raw: &str) -> Option<chrono::NaiveDateTime> {
    chrono::NaiveDateTime::parse_from_str(raw.trim(), "%a %b %e %H:%M:%S %Y").ok()
}

/// Compara dos instantes `lstart` aceptando ±2 s de tolerancia para absorber derivas de reloj
/// (NTP o redondeo de `btime` en Linux). Devuelve `None` si no se pueden parsear y difieren.
fn lstart_matches(actual: &str, expected: &str) -> Option<bool> {
    if let (Some(a), Some(e)) = (parse_lstart(actual), parse_lstart(expected)) {
        return Some((a - e).num_seconds().abs() <= LSTART_TOLERANCE_SECS);
    }
    if actual.trim() == expected.trim() {
        Some(true)
    } else {
        None
    }
}

/// Comprueba si el proceso `pid` con instante de arranque `expected_started_at` sigue vivo en
/// este host. Si el pid ya no existe o fue reutilizado por otro proceso con distinto arranque,
/// devuelve [`ProcessLiveness::Dead`]. Ante cualquier error inesperado devuelve
/// [`ProcessLiveness::Unknown`] para fallar cerrado (no borrar).
pub fn check_process_liveness(pid: u32, expected_started_at: &str) -> ProcessLiveness {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return ProcessLiveness::Dead;
    };
    let Some(rpid) = Pid::from_raw(raw_pid) else {
        return ProcessLiveness::Dead;
    };
    match test_kill_process(rpid) {
        Err(rustix::io::Errno::SRCH) => return ProcessLiveness::Dead,
        Ok(()) | Err(rustix::io::Errno::PERM) => {}
        Err(err) => return ProcessLiveness::Unknown(format!("kill(0) falló: {err}")),
    }
    match Command::new("ps")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .output()
    {
        Ok(out) if out.status.success() => {
            let actual = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if actual.is_empty() {
                // El proceso pudo morir entre `kill(0)` y `ps`; confirmamos una vez más.
                if matches!(test_kill_process(rpid), Err(rustix::io::Errno::SRCH)) {
                    ProcessLiveness::Dead
                } else {
                    ProcessLiveness::Unknown("ps devolvió lstart vacío para un pid vivo".into())
                }
            } else {
                match lstart_matches(&actual, expected_started_at) {
                    Some(true) => ProcessLiveness::Alive,
                    Some(false) => {
                        // El pid existe pero arrancó en otro instante: el pid fue reutilizado.
                        ProcessLiveness::Dead
                    }
                    None => ProcessLiveness::Unknown(format!(
                        "no se pudo parsear lstart para comparar arranque ({actual:?} vs {:?})",
                        expected_started_at.trim()
                    )),
                }
            }
        }
        Ok(out) => {
            if matches!(test_kill_process(rpid), Err(rustix::io::Errno::SRCH)) {
                ProcessLiveness::Dead
            } else {
                ProcessLiveness::Unknown(format!(
                    "ps falló ({}) para pid {pid}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }
        Err(err) => ProcessLiveness::Unknown(format!("no se pudo ejecutar ps: {err}")),
    }
}

/// Crea una base de evals validando su nombre y escribe su marca de dueño en `COMMENT ON DATABASE`.
pub async fn create_eval_database(
    conn: &mut PgConnection,
    db_name: &str,
    tag: &DbOwnerTag,
) -> Result<(), EvalError> {
    validate_db_name(db_name)?;
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut *conn)
        .await?;
    set_database_tag(conn, db_name, tag).await
}

/// Escribe o actualiza la marca de dueño en `COMMENT ON DATABASE`.
pub async fn set_database_tag(
    conn: &mut PgConnection,
    db_name: &str,
    tag: &DbOwnerTag,
) -> Result<(), EvalError> {
    validate_db_name(db_name)?;
    let json = tag.to_comment().map_err(EvalError::Invalid)?;
    if json.contains('\0') {
        return Err(EvalError::Invalid(
            "la marca de dueño no puede contener bytes nulos".into(),
        ));
    }
    let escaped = json.replace('\'', "''");
    sqlx::query(&format!("COMMENT ON DATABASE \"{db_name}\" IS '{escaped}'"))
        .execute(conn)
        .await?;
    Ok(())
}

/// Borra una base huérfana de evals tras validar estrictamente su nombre, **sin** `WITH (FORCE)`:
/// si todavía tiene conexiones activas (p. ej. otro proceso vivo con el mismo hostname), Postgres
/// rechaza el `DROP` y el barrido lo informa como aviso sin destruir una base en uso.
pub async fn drop_eval_database(conn: &mut PgConnection, db_name: &str) -> Result<(), EvalError> {
    validate_db_name(db_name)?;
    sqlx::query(&format!("DROP DATABASE IF EXISTS \"{db_name}\""))
        .execute(conn)
        .await?;
    Ok(())
}

/// Borra la base **propia** creada por este proceso al finalizar `ak-evals` (`WITH (FORCE)` para
/// cerrar cualquier conexión rezagada del propio pool).
pub async fn drop_own_eval_database(
    conn: &mut PgConnection,
    db_name: &str,
) -> Result<(), EvalError> {
    validate_db_name(db_name)?;
    sqlx::query(&format!(
        "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
    ))
    .execute(conn)
    .await?;
    Ok(())
}

fn validate_db_name(db_name: &str) -> Result<(), EvalError> {
    if !is_valid_eval_db_name(db_name) {
        return Err(EvalError::Invalid(format!(
            "nombre de base de evals inválido: {db_name:?}"
        )));
    }
    Ok(())
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 8);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Inspecciona y (según `mode`) borra bases huérfanas de evals.
///
/// `name_prefix` acota las bases consultadas: en producción es `None` (usa `ak_evals_`); en
/// tests se inyecta un prefijo propio y único para no tocar nunca bases reales del servidor
/// compartido.
pub async fn sweep_orphans(
    conn: &mut PgConnection,
    mode: OrphanMode,
    current_host: &str,
    name_prefix: Option<&str>,
) -> Result<OrphanReport, EvalError> {
    if mode == OrphanMode::Skip {
        return Ok(OrphanReport::default());
    }
    let prefix = name_prefix.unwrap_or(DB_PREFIX);
    let pattern = format!("{}%", escape_like_prefix(prefix));
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT d.datname, pg_catalog.shobj_description(d.oid, 'pg_database') AS comment \
         FROM pg_catalog.pg_database d \
         WHERE d.datname LIKE $1 ESCAPE '\\' \
         ORDER BY d.datname",
    )
    .bind(&pattern)
    .fetch_all(&mut *conn)
    .await?;

    let mut report = OrphanReport::default();
    for (datname, comment) in rows {
        if !is_valid_eval_db_name(&datname) {
            continue;
        }
        let Some(tag) = comment.as_deref().and_then(DbOwnerTag::parse_comment) else {
            report.entries.push(OrphanEntry {
                database: datname,
                outcome: OrphanOutcome::SkippedUntagged,
            });
            continue;
        };
        if tag.keep {
            report.entries.push(OrphanEntry {
                database: datname,
                outcome: OrphanOutcome::SkippedKept,
            });
            continue;
        }
        if tag.host != current_host {
            report.entries.push(OrphanEntry {
                database: datname,
                outcome: OrphanOutcome::SkippedOtherHost { host: tag.host },
            });
            continue;
        }
        let outcome = match check_process_liveness(tag.pid, &tag.process_started_at) {
            ProcessLiveness::Alive => OrphanOutcome::SkippedAlive { pid: tag.pid },
            ProcessLiveness::Unknown(reason) => OrphanOutcome::SkippedUnknown {
                pid: tag.pid,
                reason,
            },
            ProcessLiveness::Dead => match mode {
                OrphanMode::DryRun => OrphanOutcome::WouldDrop { pid: tag.pid },
                OrphanMode::Clean => match drop_eval_database(&mut *conn, &datname).await {
                    Ok(()) => OrphanOutcome::Dropped { pid: tag.pid },
                    Err(err) => OrphanOutcome::DropFailed {
                        pid: tag.pid,
                        error: err.to_string(),
                    },
                },
                OrphanMode::Skip => unreachable!(),
            },
        };
        report.entries.push(OrphanEntry {
            database: datname,
            outcome,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_eval_db_names_are_accepted() {
        assert!(is_valid_eval_db_name(
            "ak_evals_fake_host_20261225183000_12345"
        ));
        assert!(is_valid_eval_db_name("ak_evals_a_20261225183000_1"));
        let max_profile = "a".repeat(MAX_PROFILE_LEN);
        assert!(is_valid_eval_db_name(&format!(
            "ak_evals_{max_profile}_20261225183000_42949672"
        )));
    }

    #[test]
    fn invalid_or_malicious_db_names_are_rejected() {
        for bad in [
            "",
            "agentkernel",
            "postgres",
            "ak_evals",
            "ak_evals_",
            "ak_evals_x; drop",
            "ak_evals_fake_host_20261225183000_1; DROP DATABASE postgres",
            "ak_evals_fake_host_2026122518300_123", // 13 dígitos
            "ak_evals_fake_host_202612251830001_123", // 15 dígitos
            "ak_evals_fake_host_20261225183000_0",  // pid 0
            "ak_evals_fake_host_20261225183000_0123", // pid con cero inicial
            "ak_evals_fake_host_20261225183000_abc", // pid no numérico
            "ak_evals__20261225183000_123",         // perfil vacío
            "ak_evals_Fake_Host_20261225183000_123", // mayúsculas
            "ak_evals_fake-host_20261225183000_123", // guion
            "other_ak_evals_p_20261225183000_123",  // otro prefijo
        ] {
            assert!(!is_valid_eval_db_name(bad), "debería rechazarse: {bad:?}");
        }
        let too_long_profile = "a".repeat(MAX_PROFILE_LEN + 1);
        assert!(!is_valid_eval_db_name(&format!(
            "ak_evals_{too_long_profile}_20261225183000_12"
        )));
    }

    #[test]
    fn current_process_is_alive_and_wrong_start_time_is_dead() {
        let tag = DbOwnerTag::for_current_process(false).unwrap();
        assert_eq!(
            check_process_liveness(tag.pid, &tag.process_started_at),
            ProcessLiveness::Alive
        );
        // Simula reutilización de pid: mismo pid vivo pero distinto instante de arranque.
        assert_eq!(
            check_process_liveness(tag.pid, "Mon Jan  1 00:00:00 2001"),
            ProcessLiveness::Dead
        );
    }

    #[test]
    fn lstart_comparison_allows_two_second_drift_and_rejects_larger_diff() {
        assert_eq!(
            lstart_matches("Fri Dec 25 18:00:00 2026", "Fri Dec 25 18:00:00 2026"),
            Some(true)
        );
        assert_eq!(
            lstart_matches("Fri Dec 25 18:00:01 2026", "Fri Dec 25 18:00:00 2026"),
            Some(true)
        );
        assert_eq!(
            lstart_matches("Fri Dec 25 17:59:58 2026", "Fri Dec 25 18:00:00 2026"),
            Some(true)
        );
        assert_eq!(
            lstart_matches("Mon Jan  1 00:00:02 2001", "Mon Jan  1 00:00:00 2001"),
            Some(true)
        );
        assert_eq!(
            lstart_matches("Fri Dec 25 18:00:03 2026", "Fri Dec 25 18:00:00 2026"),
            Some(false)
        );
        assert_eq!(
            lstart_matches("formato-desconocido-a", "formato-desconocido-b"),
            None
        );
    }

    #[test]
    fn owner_tag_round_trips_and_rejects_incomplete() {
        let tag = DbOwnerTag {
            ak_evals: OWNER_TAG_VERSION,
            host: "mi-host".into(),
            pid: 42,
            process_started_at: "Fri Dec 25 21:00:00 2026".into(),
            keep: true,
        };
        let comment = tag.to_comment().unwrap();
        assert_eq!(DbOwnerTag::parse_comment(&comment), Some(tag));
        assert_eq!(DbOwnerTag::parse_comment("not json"), None);
        assert_eq!(
            DbOwnerTag::parse_comment(
                r#"{"ak_evals":2,"host":"h","pid":1,"process_started_at":"t"}"#
            ),
            None
        );
        assert_eq!(
            DbOwnerTag::parse_comment(
                r#"{"ak_evals":1,"host":"","pid":1,"process_started_at":"t"}"#
            ),
            None
        );
    }
}
