//! Roles que expone `GET /v1/roles`: los `*.toml` de `AK_ROLES_DIR`, los mismos archivos que
//! carga el worker. Acá solo se leen los campos públicos; la validación completa del rol (perfiles
//! válidos, login) es del worker al arrancar.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::dto::{Role, RoleProfile};

#[derive(Debug, thiserror::Error)]
#[error("roles en {path}: {message}")]
pub struct RolesError {
    pub path: String,
    pub message: String,
}

#[derive(Deserialize)]
struct RoleFile {
    name: String,
    tools: Vec<String>,
    #[serde(default)]
    run_timeout_secs: Option<u64>,
    #[serde(default)]
    verify_command: Option<String>,
    profiles: Vec<ProfileEntry>,
}

#[derive(Deserialize)]
struct ProfileEntry {
    name: String,
    harness: String,
    provider: String,
    model: String,
    max_turns: u32,
}

/// Lee los `*.toml` del directorio (nunca `*.example`), ordenados por nombre de archivo.
pub fn load_dir(dir: &Path) -> Result<Vec<Role>, RolesError> {
    let err = |path: &Path, message: String| RolesError {
        path: path.display().to_string(),
        message,
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| err(dir, e.to_string()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|path| {
            let src = std::fs::read_to_string(path).map_err(|e| err(path, e.to_string()))?;
            let file: RoleFile = toml::from_str(&src).map_err(|e| err(path, e.to_string()))?;
            Ok(Role {
                name: file.name,
                tools: file.tools,
                run_timeout_secs: file.run_timeout_secs,
                verify_command: file.verify_command.filter(|c| !c.trim().is_empty()),
                profiles: file
                    .profiles
                    .into_iter()
                    .map(|p| RoleProfile {
                        name: p.name,
                        harness: p.harness,
                        provider: p.provider,
                        model: p.model,
                        max_turns: p.max_turns,
                    })
                    .collect(),
            })
        })
        .collect()
}
