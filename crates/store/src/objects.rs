//! Object store de blobs inmutables (trazas de corridas, E3-S5, ADR-0028). El puerto
//! [`ObjectStore`] tiene la semántica mínima de S3/R2 (put entero, get, list por prefijo,
//! delete); [`FsObjectStore`] lo implementa en un directorio local, sin servicios externos.
//! Un adaptador S3 implementa el mismo trait sin tocar a quien llama.
//!
//! Síncrono a propósito: el arnés y el worker lo usan desde hilos bloqueantes; desde código
//! async se llama dentro de `spawn_blocking`.

use std::fmt;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};

#[derive(Debug, thiserror::Error)]
pub enum ObjectStoreError {
    #[error("clave de objeto inválida: {0:?}")]
    InvalidKey(String),
    #[error("object store {path}: {message}")]
    Io { path: String, message: String },
}

/// Clave de un objeto: segmentos `[A-Za-z0-9._-]` separados por `/`, sin `.`/`..` ni
/// segmentos vacíos. Es válida a la vez como clave de S3 y como ruta relativa segura.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey(String);

impl ObjectKey {
    pub fn parse(key: &str) -> Result<Self, ObjectStoreError> {
        let valid_segment = |s: &str| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        if key.len() > 512 || !key.split('/').all(valid_segment) {
            return Err(ObjectStoreError::InvalidKey(key.to_owned()));
        }
        Ok(Self(key.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub key: ObjectKey,
    pub size: u64,
    pub last_modified: DateTime<Utc>,
}

pub trait ObjectStore: Send + Sync + fmt::Debug {
    /// Escribe el objeto completo. Atómico: un lector ve el objeto anterior o el nuevo,
    /// nunca uno a medias.
    fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<(), ObjectStoreError>;
    /// `None` si no existe (nunca existió o lo borró la retención).
    fn get(&self, key: &ObjectKey) -> Result<Option<Vec<u8>>, ObjectStoreError>;
    /// Objetos cuya clave empieza con `prefix` (prefijo de segmentos completos, p. ej.
    /// `traces/`).
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>, ObjectStoreError>;
    /// Borra el objeto; no existir no es un error.
    fn delete(&self, key: &ObjectKey) -> Result<(), ObjectStoreError>;
}

/// Object store en disco: `<root>/<clave>`. Directorios 0700 y objetos 0600: las trazas
/// están redactadas, pero describen el trabajo de los agentes.
#[derive(Debug, Clone)]
pub struct FsObjectStore {
    root: PathBuf,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl FsObjectStore {
    /// Crea `root` si no existe.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, ObjectStoreError> {
        let root = root.into();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .map_err(|e| io_err(&root, e))?;
        // Raíz canónica: `get` exige que la ruta resuelta quede debajo (QA D7).
        let root = std::fs::canonicalize(&root).map_err(|e| io_err(&root, e))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, key: &ObjectKey) -> PathBuf {
        self.root.join(key.as_str())
    }
}

fn io_err(path: &Path, e: std::io::Error) -> ObjectStoreError {
    ObjectStoreError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    }
}

impl ObjectStore for FsObjectStore {
    fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<(), ObjectStoreError> {
        let path = self.path(key);
        let dir = path.parent().unwrap_or(&self.root);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| io_err(dir, e))?;
        // Temporal en el mismo directorio y `rename`: atómico en el mismo filesystem.
        let tmp = dir.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
            .and_then(|()| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(io_err(&path, e));
        }
        Ok(())
    }

    fn get(&self, key: &ObjectKey) -> Result<Option<Vec<u8>>, ObjectStoreError> {
        let path = self.path(key);
        // Un enlace simbólico (en el objeto o en un directorio) que saque la ruta de la raíz
        // no se sigue (QA D7).
        let resolved = match std::fs::canonicalize(&path) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path, e)),
        };
        if !resolved.starts_with(&self.root) || resolved != path {
            return Err(ObjectStoreError::InvalidKey(key.to_string()));
        }
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(&path, e)),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>, ObjectStoreError> {
        let mut out = Vec::new();
        walk(&self.root, &self.root, &mut out)?;
        out.retain(|m| m.key.as_str().starts_with(prefix));
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    fn delete(&self, key: &ObjectKey) -> Result<(), ObjectStoreError> {
        let path = self.path(key);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(&path, e)),
        }
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<ObjectMeta>) -> Result<(), ObjectStoreError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(dir, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let path = entry.path();
        let meta = entry.metadata().map_err(|e| io_err(&path, e))?;
        if meta.is_dir() {
            walk(root, &path, out)?;
            continue;
        }
        // Temporales de un `put` en curso y cualquier cosa que no sea una clave válida.
        let Some(key) = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .filter(|k| !k.rsplit('/').next().unwrap_or(k).starts_with(".tmp-"))
            .and_then(|k| ObjectKey::parse(k).ok())
        else {
            continue;
        };
        let modified = meta.modified().map_err(|e| io_err(&path, e))?;
        out.push(ObjectMeta {
            key,
            size: meta.len(),
            last_modified: DateTime::<Utc>::from(modified),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_store() -> (tempfile::TempDir, FsObjectStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = FsObjectStore::open(dir.path().join("objects")).unwrap();
        (dir, store)
    }

    #[test]
    fn keys_reject_traversal_and_odd_bytes() {
        for bad in [
            "",
            "/abs",
            "a//b",
            "../x",
            "a/../b",
            "a/./b",
            "a b",
            "a\\b",
            "trailing/",
        ] {
            assert!(ObjectKey::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ObjectKey::parse("traces/t-1/2026-10-06/r_1.jsonl").is_ok());
    }

    #[test]
    fn put_get_list_delete_round_trip() {
        let (_dir, store) = tmp_store();
        let a = ObjectKey::parse("traces/a/1.jsonl").unwrap();
        let b = ObjectKey::parse("other/2.jsonl").unwrap();
        store.put(&a, b"uno").unwrap();
        store.put(&b, b"dos").unwrap();
        store.put(&a, b"uno-bis").unwrap();
        assert_eq!(store.get(&a).unwrap().as_deref(), Some(&b"uno-bis"[..]));
        let listed = store.list("traces/").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, a);
        assert_eq!(listed[0].size, 7);
        store.delete(&a).unwrap();
        store.delete(&a).unwrap();
        assert_eq!(store.get(&a).unwrap(), None);
        assert_eq!(store.list("").unwrap().len(), 1);
    }

    #[test]
    fn symlinks_are_never_followed() {
        let (dir, store) = tmp_store();
        let outside = dir.path().join("secreto");
        std::fs::write(&outside, b"fuera de la raiz").unwrap();
        std::fs::create_dir_all(store.root().join("traces/t")).unwrap();
        std::os::unix::fs::symlink(&outside, store.root().join("traces/t/x.jsonl")).unwrap();
        std::os::unix::fs::symlink(dir.path(), store.root().join("traces/d")).unwrap();
        assert!(
            store
                .get(&ObjectKey::parse("traces/t/x.jsonl").unwrap())
                .is_err()
        );
        assert!(
            store
                .get(&ObjectKey::parse("traces/d/secreto").unwrap())
                .is_err()
        );
    }

    #[test]
    fn objects_are_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = tmp_store();
        let key = ObjectKey::parse("traces/x/y.jsonl").unwrap();
        store.put(&key, b"z").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.root().join("traces/x/y.jsonl")), 0o600);
        assert_eq!(mode(&store.root().join("traces/x")), 0o700);
    }
}
