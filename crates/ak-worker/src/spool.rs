//! Spool local de cada corrida (ADR-0018): lo que hace falta para no perder el uso ni dejar
//! procesos vivos si el worker o la base fallan.
//!
//! `AK_WORKSPACES_DIR/<run_id>/` es el `cwd` del agente y contiene:
//! - `.home/`: `HOME` aislado de la corrida (nunca el del usuario);
//! - `.ak/l0_l1.txt` y `.ak/settings.json`: prompt y settings;
//! - `.ak/pgid`: grupo de procesos de la CLI (lo escribe el arnés);
//! - `.ak/stream.jsonl`: stdout redactado a medida que llega (lo escribe el arnés);
//! - `.ak/usage.json`: borradores de asiento finales (lo escribe el worker antes del ledger).

use std::path::{Path, PathBuf};

use ak_domain::{RunId, TenantId, Usage};
use ak_ledger::EntryDraft;
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct RunPaths {
    pub workdir: PathBuf,
    pub spool: PathBuf,
    pub home: PathBuf,
}

impl RunPaths {
    pub fn new(workspaces: &Path, run_id: RunId) -> Self {
        let workdir = workspaces.join(run_id.to_string());
        Self {
            spool: workdir.join(".ak"),
            home: workdir.join(".home"),
            workdir,
        }
    }

    pub fn usage_file(&self) -> PathBuf {
        self.spool.join("usage.json")
    }

    pub fn stream_file(&self) -> PathBuf {
        self.spool.join("stream.jsonl")
    }

    pub fn pgid_file(&self) -> PathBuf {
        self.spool.join("pgid")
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
            })
            .collect(),
    )
}

pub fn read_stream(paths: &RunPaths) -> Option<String> {
    std::fs::read_to_string(paths.stream_file()).ok()
}

/// Mata el grupo de procesos de la corrida si sigue vivo. Devuelve `true` si había uno.
/// Riesgo aceptado: si el pgid se reutilizó, se mataría otro grupo; se llama solo para
/// corridas abiertas cuyo worker murió o perdió el lease.
pub fn kill_run_group(paths: &RunPaths) -> bool {
    let Some(pgid) = std::fs::read_to_string(paths.pgid_file())
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 1)
        .and_then(Pid::from_raw)
    else {
        return false;
    };
    kill_process_group(pgid, Signal::KILL).is_ok()
}
