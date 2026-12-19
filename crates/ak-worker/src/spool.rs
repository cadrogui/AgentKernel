//! Spool local de cada corrida (ADR-0018): lo que hace falta para no perder el uso ni dejar
//! procesos vivos si el worker o la base fallan.
//!
//! - `AK_WORKSPACES_DIR/<run_id>/`: `cwd` del agente, con `.home/` (su `HOME` aislado en modo
//!   host). Es lo único que el agente puede escribir (en Docker, montado en `/workspace`).
//! - `AK_WORKSPACES_DIR/.spool/<run_id>/` (0700, fuera del `cwd`):
//!   - `input/`: `l0_l1.txt` y `settings.json` (en Docker, montado de solo lectura en `/ak`);
//!   - `stream.jsonl`: stdout redactado a medida que llega (lo escribe el arnés);
//!   - `usage.json`: borradores de asiento finales (lo escribe el worker antes del ledger).
//!
//! Qué matar de cada corrida (grupo de procesos o contenedor) no está acá sino en `runs`
//! (ADR-0019, deuda R2). En modo host el agente corre con el mismo uid y podría escribir el
//! spool: por eso la recuperación nunca toca corridas vivas y toma el máximo entre
//! `usage.json` y el stream. En Docker el spool no está montado en el contenedor.

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use ak_drivers::{LedgerContext, RunUsage, TokenCounts, TurnUsage, ledger_drafts};
use ak_ledger::EntryDraft;
use rustix::process::{Pid, test_kill_process_group};
use serde::{Deserialize, Serialize};

const KILL_CONFIRM: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct RunPaths {
    pub workdir: PathBuf,
    pub home: PathBuf,
    pub spool: PathBuf,
    /// Prompt y settings de la corrida (lo único del spool que ve el agente).
    pub input: PathBuf,
    /// El directorio de trabajo es el de otra corrida del issue, que esta reanuda (E4-S4).
    pub reused_workdir: bool,
}

impl RunPaths {
    pub fn new(workspaces: &Path, run_id: RunId) -> Self {
        let workdir = workspaces.join(run_id.to_string());
        let spool = workspaces.join(".spool").join(run_id.to_string());
        Self {
            home: workdir.join(".home"),
            input: spool.join("input"),
            spool,
            workdir,
            reused_workdir: false,
        }
    }

    /// Spool propio y el directorio de trabajo (con su `.home`, donde la CLI guardó la sesión)
    /// de `workspace_run`, la corrida que se reanuda (E4-S4, ADR-0051).
    pub fn resuming(workspaces: &Path, run_id: RunId, workspace_run: RunId) -> Self {
        let own = Self::new(workspaces, run_id);
        let workdir = workspaces.join(workspace_run.to_string());
        Self {
            home: workdir.join(".home"),
            workdir,
            reused_workdir: true,
            ..own
        }
    }

    /// ¿Sigue en el host el directorio de trabajo de `run_id`, con su `.home`? Sin seguir enlaces
    /// (el agente escribe adentro, L-410).
    pub fn workdir_available(workspaces: &Path, run_id: RunId) -> bool {
        let paths = Self::new(workspaces, run_id);
        let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
        is_dir(&paths.workdir) && is_dir(&paths.home)
    }

    /// Crea `cwd` (nuevo), `.home`, el spool con modo 0700 y su `input/` legible (0755: en
    /// Docker lo lee el usuario `agent` por el montaje).
    pub fn create(&self) -> std::io::Result<()> {
        self.create_spool()?;
        if self.reused_workdir {
            let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
            if !is_dir(&self.workdir) || !is_dir(&self.home) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "el directorio de trabajo de la sesión ya no está",
                ));
            }
            return Ok(());
        }
        std::fs::create_dir(&self.workdir)?;
        let mut private = std::fs::DirBuilder::new();
        private.mode(0o700);
        private.create(&self.home)
    }

    /// Crea el spool (`0700` + `input/` `0755`) y `.home` (`0700`) dentro de un `workdir` recién
    /// clonado por `ak_worker::repo::prepare_run_workspace`.
    pub fn create_spool_and_home(&self) -> std::io::Result<()> {
        self.create_spool()?;
        let mut private = std::fs::DirBuilder::new();
        private.mode(0o700);
        private.create(&self.home)
    }

    fn create_spool(&self) -> std::io::Result<()> {
        let mut private = std::fs::DirBuilder::new();
        private.mode(0o700);
        if let Some(root) = self.spool.parent() {
            private.recursive(true).create(root)?;
        }
        private.recursive(false).create(&self.spool)?;
        std::fs::DirBuilder::new().mode(0o755).create(&self.input)
    }

    pub fn usage_file(&self) -> PathBuf {
        self.spool.join("usage.json")
    }

    pub fn stream_file(&self) -> PathBuf {
        self.spool.join("stream.jsonl")
    }
}

/// Borrador de asiento serializable (espejo de `EntryDraft`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SpoolDraft {
    tenant_id: TenantId,
    run_id: RunId,
    role: String,
    profile: String,
    provider: String,
    model: String,
    usage: Usage,
    #[serde(default)]
    rtk_bytes_saved: Option<u64>,
}

pub fn write_usage(paths: &RunPaths, drafts: &[EntryDraft]) -> std::io::Result<()> {
    let drafts: Vec<SpoolDraft> = drafts
        .iter()
        .map(|d| SpoolDraft {
            tenant_id: d.tenant_id,
            run_id: d.run_id,
            role: d.role.clone(),
            profile: d.profile.clone(),
            provider: d.provider.clone(),
            model: d.model.clone(),
            usage: d.usage,
            rtk_bytes_saved: d.rtk_bytes_saved,
        })
        .collect();
    let json = serde_json::to_vec_pretty(&drafts).map_err(std::io::Error::other)?;
    // Escritura atómica: un `usage.json` a medias no se confunde con uno final.
    let tmp = paths.spool.join("usage.json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, paths.usage_file())
}

pub fn read_usage(paths: &RunPaths) -> Option<Vec<EntryDraft>> {
    let bytes = std::fs::read(paths.usage_file()).ok()?;
    let drafts: Vec<SpoolDraft> = serde_json::from_slice(&bytes).ok()?;
    Some(
        drafts
            .into_iter()
            .map(|d| EntryDraft {
                tenant_id: d.tenant_id,
                run_id: d.run_id,
                role: d.role,
                profile: d.profile,
                provider: d.provider,
                model: d.model,
                usage: d.usage,
                rtk_bytes_saved: d.rtk_bytes_saved,
            })
            .collect(),
    )
}

pub fn read_stream(paths: &RunPaths) -> Option<String> {
    std::fs::read_to_string(paths.stream_file()).ok()
}

/// Borradores para recuperar una corrida: por modelo, el **máximo campo a campo** entre lo que
/// dice `usage.json` y lo reconstruido desde el stream. Un `usage.json` adulterado (p. ej. en
/// cero) no puede bajar lo que el stream muestra. Metadatos (rol, perfil, costo del
/// proveedor) del contexto, nunca del archivo. El ahorro de RTK sale del stream (la línea
/// `ak_rtk_gain`); si no está, del archivo.
pub fn recovered_drafts(
    ctx: &LedgerContext,
    from_file: Option<&[EntryDraft]>,
    from_stream: Option<&RunUsage>,
) -> Vec<EntryDraft> {
    let mut by_model: BTreeMap<String, TokenCounts> = BTreeMap::new();
    for d in from_file.unwrap_or_default() {
        let u = d.usage;
        let mut c = TokenCounts {
            input: u.input_tokens,
            cache_read: u.cache_read_tokens,
            output: u.output_tokens,
            ..TokenCounts::default()
        };
        match u.cache_write_ttl {
            CacheTtl::OneHour => c.cache_write_1h = u.cache_write_tokens,
            CacheTtl::FiveMinutes | CacheTtl::None => c.cache_write_5m = u.cache_write_tokens,
        }
        let e = by_model.entry(d.model.clone()).or_default();
        *e = *e + c;
    }
    if let Some(usage) = from_stream {
        for (model, counts) in usage.billable_by_model() {
            let e = by_model.entry(model).or_default();
            *e = e.max_each(&counts);
        }
    }
    let rtk = from_stream.and_then(|u| u.rtk).or_else(|| {
        from_file
            .unwrap_or_default()
            .iter()
            .find_map(|d| d.rtk_bytes_saved)
            .map(|bytes| ak_drivers::RtkGain {
                saved_tokens: bytes / 4,
                input_tokens: bytes / 4,
                ..ak_drivers::RtkGain::default()
            })
    });
    let usage = RunUsage {
        rtk,
        turns: by_model
            .into_iter()
            .map(|(model, counts)| TurnUsage {
                message_id: "recuperado".to_owned(),
                model,
                counts,
            })
            .collect(),
        ..RunUsage::default()
    };
    ledger_drafts(ctx, &usage)
}

fn group_alive(pgid: Pid) -> bool {
    test_kill_process_group(pgid).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupState {
    /// No había grupo vivo (o no hay `pgid`).
    NotRunning,
    /// Estaba vivo, se mató y se confirmó que murió.
    Killed,
    /// Sigue vivo después de matarlo: la corrida no se toca en esta vuelta.
    StillAlive,
}

/// Se asegura de que el grupo de procesos (de `runs.sandbox_pgid`) esté muerto: si vive, lo
/// mata y espera a confirmarlo. Riesgo aceptado: si el pid se reutilizó antes de llegar acá,
/// se mataría otro grupo; se acota con `runs.sandbox_released_at` y llamando solo para
/// corridas muertas.
pub async fn ensure_group_dead(pgid: i32) -> GroupState {
    let Some(pid) = Pid::from_raw(pgid).filter(|_| pgid > 1) else {
        return GroupState::NotRunning;
    };
    if !group_alive(pid) {
        return GroupState::NotRunning;
    }
    ak_drivers::kill_group(pgid);
    let deadline = Instant::now() + KILL_CONFIRM;
    while group_alive(pid) {
        if Instant::now() >= deadline {
            return GroupState::StillAlive;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    GroupState::Killed
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn ctx() -> LedgerContext {
        LedgerContext {
            tenant_id: TenantId::INTERNAL,
            run_id: RunId::from_uuid(Uuid::from_u128(9)),
            role: "dev".into(),
            profile: "p".into(),
            provider: "subscription".into(),
            default_model: "m".into(),
            provider_cost_micros: Some(0),
        }
    }

    fn counts(input: u64, w5: u64, read: u64, output: u64) -> TokenCounts {
        TokenCounts {
            input,
            cache_write_5m: w5,
            cache_write_1h: 0,
            cache_read: read,
            output,
        }
    }

    fn usage_of(model: &str, c: TokenCounts) -> RunUsage {
        RunUsage {
            turns: vec![TurnUsage {
                message_id: "x".into(),
                model: model.into(),
                counts: c,
            }],
            ..RunUsage::default()
        }
    }

    #[test]
    fn tampered_zero_file_cannot_lower_the_stream() {
        let real = usage_of("m", counts(58, 9_300, 18_300, 285));
        let zero = ledger_drafts(&ctx(), &RunUsage::default());
        let drafts = recovered_drafts(&ctx(), Some(&zero), Some(&real));
        let total = |f: fn(&Usage) -> u64| drafts.iter().map(|d| f(&d.usage)).sum::<u64>();
        assert_eq!(total(|u| u.input_tokens), 58);
        assert_eq!(total(|u| u.cache_write_tokens), 9_300);
        assert_eq!(total(|u| u.cache_read_tokens), 18_300);
        assert_eq!(total(|u| u.output_tokens), 285);
    }

    #[test]
    fn file_above_a_cut_stream_is_kept_and_never_double_counted() {
        // El stream se cortó (worker caído) y el archivo final tiene más: manda el archivo.
        let full = ledger_drafts(&ctx(), &usage_of("m", counts(100, 50, 10, 40)));
        let cut = usage_of("m", counts(60, 50, 10, 20));
        let drafts = recovered_drafts(&ctx(), Some(&full), Some(&cut));
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].usage.input_tokens, 100);
        assert_eq!(drafts[0].usage.output_tokens, 40);
        assert_eq!(drafts[0].usage.cache_write_tokens, 50);
        // Sin nada, un asiento en cero.
        assert_eq!(recovered_drafts(&ctx(), None, None).len(), 1);
    }
}
