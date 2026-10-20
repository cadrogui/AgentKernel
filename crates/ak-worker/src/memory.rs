//! Memoria del rol en el sandbox (E10-S5, ADR-0037, ADR-0068): la instantánea de solo lectura
//! y el outbox de notas del agente.
//!
//! - Instantánea: `input/memory/` del spool (`index.md` + `entries/<id>.md`). En docker es
//!   `/ak/memory`, dentro del montaje de solo lectura; en host, archivos 0444 en directorios
//!   0555 (el agente corre con el mismo uid: es la misma frontera débil que el resto del modo
//!   host). Se borra al terminar la corrida; la fuente de verdad es la base.
//! - Outbox: `<cwd>/memory/outbox/`. Todo lo que hay ahí lo escribió el agente: se lee sin
//!   seguir enlaces, solo archivos regulares con un único enlace y con tope de bytes antes de
//!   leer; después se borra (con un `cwd` reanudado, la corrida siguiente no lo reingresa).

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ak_context::{ENTRIES_DIR, INDEX_FILE, MemoryItem, MemorySnapshot};
use ak_domain::memory::{
    MAX_NOTES_PER_RUN, MemoryDraft, MemoryKind, MemoryProvenance, NOTE_MAX_BYTES, NoteRejection,
    OUTBOX_MAX_FILES, SecretRule, parse_note,
};
use ak_drivers::SandboxEnv;
use ak_store::memory::MemoryEntry;

/// `memory/` dentro de `input/` (spool) y de `cwd`.
pub const MEMORY_DIR: &str = "memory";
pub const OUTBOX_DIR: &str = "outbox";

/// Lo que una corrida con memoria necesita: el proyecto (clave de la memoria) y la instantánea.
#[derive(Debug, Clone)]
pub struct MemoryRun {
    pub project: String,
    pub snapshot: MemorySnapshot,
}

pub fn items(entries: &[MemoryEntry]) -> Vec<MemoryItem> {
    entries
        .iter()
        .map(|e| MemoryItem {
            id: e.id.to_string(),
            kind: e.kind,
            provenance: e.provenance,
            date: e.created_at.format("%Y-%m-%d").to_string(),
            expires: e.expires_at.format("%Y-%m-%d").to_string(),
            source_run: e.source_run_id.to_string(),
            title: e.title.clone(),
            body: e.body.clone(),
        })
        .collect()
}

pub fn snapshot_dir(input: &Path) -> PathBuf {
    input.join(MEMORY_DIR)
}

pub fn outbox_dir(workdir: &Path) -> PathBuf {
    workdir.join(MEMORY_DIR).join(OUTBOX_DIR)
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Escribe la instantánea en `input/memory/` y la deja de solo lectura.
pub fn write_snapshot(input: &Path, snapshot: &MemorySnapshot) -> std::io::Result<()> {
    let dir = snapshot_dir(input);
    let entries = dir.join(ENTRIES_DIR);
    std::fs::create_dir(&dir)?;
    std::fs::create_dir(&entries)?;
    std::fs::write(dir.join(INDEX_FILE), snapshot.index_md())?;
    for item in &snapshot.items {
        let file = entries.join(format!("{}.md", item.id));
        std::fs::write(&file, MemorySnapshot::entry_md(item))?;
        set_mode(&file, 0o444)?;
    }
    set_mode(&dir.join(INDEX_FILE), 0o444)?;
    set_mode(&entries, 0o555)?;
    set_mode(&dir, 0o555)
}

/// Borra la instantánea (devuelve los permisos para poder borrar). No sigue enlaces: si algo
/// no es un directorio real, se borra el enlace y nada más.
pub fn remove_snapshot(input: &Path) {
    let dir = snapshot_dir(input);
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if !is_dir(&dir) {
        let _ = std::fs::remove_file(&dir);
        return;
    }
    let entries = dir.join(ENTRIES_DIR);
    let _ = set_mode(&dir, 0o755);
    if is_dir(&entries) {
        let _ = set_mode(&entries, 0o755);
    }
    if let Err(err) = std::fs::remove_dir_all(&dir) {
        tracing::warn!(path = %dir.display(), error = %err, "no se pudo borrar la instantánea de memoria");
    }
}

/// Crea `<cwd>/memory/outbox/` vacío. Lo que hubiera (de una corrida cuyo outbox no se leyó)
/// se borra sin seguir enlaces; un `memory` u `outbox` que no es un directorio real se borra
/// y se crea de nuevo. `shared`: en docker el usuario del contenedor no es el del worker.
pub fn prepare_outbox(workdir: &Path, shared: bool) -> std::io::Result<()> {
    let parent = workdir.join(MEMORY_DIR);
    let outbox = outbox_dir(workdir);
    for dir in [&parent, &outbox] {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                std::fs::remove_file(dir)?;
                std::fs::create_dir(dir)?;
            }
            Err(_) => std::fs::create_dir(dir)?,
        }
    }
    clear_outbox(&outbox);
    let mode = if shared { 0o777 } else { 0o700 };
    set_mode(&parent, mode)?;
    set_mode(&outbox, mode)
}

fn clear_outbox(outbox: &Path) {
    let Ok(read) = std::fs::read_dir(outbox) else {
        return;
    };
    for entry in read.flatten() {
        let path = entry.path();
        // Un archivo o un enlace se borran (borrar un enlace no toca su destino); un
        // subdirectorio se deja: nunca se recorre lo que armó el agente.
        if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_dir()) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Una nota del outbox: su posición (orden por nombre) y el resultado de validarla. Nunca
/// guarda el nombre del archivo (lo eligió el agente).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxNote {
    pub position: usize,
    pub result: Result<MemoryDraft, NoteRejection>,
}

/// Lee y valida el outbox, redacta con el entorno de la corrida y aplica el escáner de
/// secretos (lo que dispara el escáner se rechaza entero). Como mucho
/// [`MAX_NOTES_PER_RUN`] válidas; el resto es `OverLimit`. Después borra los archivos.
pub fn take_outbox(workdir: &Path, screen: Screen<'_>) -> Vec<OutboxNote> {
    let outbox = outbox_dir(workdir);
    let real_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if !real_dir(&workdir.join(MEMORY_DIR)) || !real_dir(&outbox) {
        return Vec::new();
    }
    let Ok(read) = std::fs::read_dir(&outbox) else {
        return Vec::new();
    };
    let mut names: Vec<_> = read.flatten().map(|e| e.file_name()).collect();
    names.sort();
    let mut notes = Vec::new();
    let mut accepted = 0usize;
    for (position, name) in names.iter().enumerate() {
        let path = outbox.join(name);
        let result = if position >= OUTBOX_MAX_FILES {
            Err(NoteRejection::OverLimit)
        } else {
            read_note(&path, screen)
        };
        let result = match result {
            Ok(_) if accepted >= MAX_NOTES_PER_RUN => Err(NoteRejection::OverLimit),
            Ok(draft) => {
                accepted += 1;
                Ok(draft)
            }
            Err(reason) => Err(reason),
        };
        notes.push(OutboxNote { position, result });
    }
    clear_outbox(&outbox);
    let _ = std::fs::remove_dir(&outbox);
    let _ = std::fs::remove_dir(workdir.join(MEMORY_DIR));
    notes
}

fn read_note(path: &Path, screen: Screen<'_>) -> Result<MemoryDraft, NoteRejection> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| NoteRejection::NotAFile)?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(NoteRejection::NotAFile);
    }
    if meta.len() > NOTE_MAX_BYTES {
        return Err(NoteRejection::TooLarge);
    }
    let file = std::fs::File::open(path).map_err(|_| NoteRejection::NotAFile)?;
    // El archivo abierto tiene que ser el que se revisó (sin cambio por un enlace en el medio).
    let opened = file.metadata().map_err(|_| NoteRejection::NotAFile)?;
    if opened.ino() != meta.ino() || opened.dev() != meta.dev() || !opened.is_file() {
        return Err(NoteRejection::NotAFile);
    }
    let mut bytes = Vec::new();
    file.take(NOTE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NoteRejection::NotAFile)?;
    if bytes.len() as u64 > NOTE_MAX_BYTES {
        return Err(NoteRejection::TooLarge);
    }
    let text = String::from_utf8(bytes).map_err(|_| NoteRejection::NotUtf8)?;
    let draft = parse_note(&text)?;
    screen.check(draft).map_err(|_| NoteRejection::Secret)
}

/// Con qué se revisa una entrada antes de guardarla.
#[derive(Debug, Clone, Copy)]
pub struct Screen<'a> {
    /// Todo el entorno de la corrida: lo que coincide se tapa (`***`).
    pub redactor: &'a SandboxEnv,
    /// Credenciales del broker y variables con nombre de secreto: si aparecen, la entrada se
    /// rechaza entera (no se guarda una versión "limpia").
    pub secrets: &'a SandboxEnv,
}

/// ¿El nombre de una variable del entorno del agente es de un secreto?
pub fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "KEY",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
    ]
    .iter()
    .any(|w| upper.contains(w))
}

impl Screen<'_> {
    /// Valores secretos del entorno → rechazo; resto del entorno → redacción; después, el
    /// escáner de secretos sobre lo redactado (ADR-0037 §2).
    pub fn check(&self, draft: MemoryDraft) -> Result<MemoryDraft, SecretRule> {
        let hides = |text: &str| self.secrets.redact(text) != text;
        if hides(&draft.title) || hides(&draft.body) {
            return Err(SecretRule::EnvironmentValue);
        }
        let draft = MemoryDraft {
            title: self.redactor.redact(&draft.title),
            body: self.redactor.redact(&draft.body),
            ..draft
        };
        match draft.secret() {
            Some(rule) => Err(rule),
            None => Ok(draft),
        }
    }
}

/// `progress`: el último checkpoint guardado (ya redactado y acotado por el worker).
pub fn progress(checkpoint: &str) -> Option<MemoryDraft> {
    MemoryDraft::clipped(
        MemoryKind::Progress,
        MemoryProvenance::Agent,
        checkpoint,
        checkpoint,
    )
}

/// `concern` / `blocker` desde `AK-STATUS` con motivo.
pub fn declared(status: &str, reason: &str) -> Option<MemoryDraft> {
    let kind = match status {
        "done_with_concerns" => MemoryKind::Concern,
        "blocked" | "needs_context" => MemoryKind::Blocker,
        _ => return None,
    };
    if reason.trim().is_empty() {
        return None;
    }
    MemoryDraft::clipped(
        kind,
        MemoryProvenance::Agent,
        reason,
        &format!("AK-STATUS: {status} — {reason}"),
    )
}

/// `handoff`: lo pendiente, el siguiente paso, los bloqueos y las decisiones (sin el resumen
/// ni los archivos, que ya están en el repo y en la traza).
pub fn handoff(h: &ak_drivers::Handoff) -> Option<MemoryDraft> {
    let title = if h.next_step.trim().is_empty() {
        h.pending
            .first()
            .cloned()
            .unwrap_or_else(|| "handoff de la corrida".to_owned())
    } else {
        h.next_step.clone()
    };
    let mut body = String::new();
    let mut section = |label: &str, items: &[String]| {
        if !items.is_empty() {
            body.push_str(label);
            for item in items {
                body.push_str("\n- ");
                body.push_str(item);
            }
            body.push_str("\n\n");
        }
    };
    section("Pendiente:", &h.pending);
    section("Bloqueos:", &h.blockers);
    section("Decisiones:", &h.decisions);
    if !h.next_step.trim().is_empty() {
        body.push_str(&format!("Siguiente paso: {}", h.next_step));
    }
    if body.trim().is_empty() {
        return None;
    }
    MemoryDraft::clipped(MemoryKind::Handoff, MemoryProvenance::Agent, &title, &body)
}

/// `verdict`: checks que fallaron y su motivo, nunca la evidencia (salida cruda).
pub fn verdict(v: &ak_verifiers::Verdict) -> Option<MemoryDraft> {
    if v.passed {
        return None;
    }
    let failed: Vec<_> = v.checks.iter().filter(|c| !c.passed).collect();
    let reason = |c: &ak_verifiers::CheckResult| {
        c.reason
            .and_then(|r| serde_json::to_value(r).ok())
            .and_then(|r| r.as_str().map(str::to_owned))
            .unwrap_or_else(|| "sin_motivo".to_owned())
    };
    let title = format!(
        "verificación en rojo: {}",
        failed
            .iter()
            .map(|c| format!("{} ({})", c.name, reason(c)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let body = v
        .checks
        .iter()
        .map(|c| {
            format!(
                "- {} [{}]: {}",
                c.name,
                c.kind,
                if c.passed { "ok".to_owned() } else { reason(c) }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    MemoryDraft::clipped(
        MemoryKind::Verdict,
        MemoryProvenance::Platform,
        &title,
        &body,
    )
}

/// `qa`: la pregunta `AK-NEEDS-HUMAN` y la respuesta de la reapertura.
pub fn qa(question: &str, answer: Option<&str>) -> Option<MemoryDraft> {
    let answer = answer
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .unwrap_or("(el humano reabrió sin responder)");
    MemoryDraft::clipped(
        MemoryKind::Qa,
        MemoryProvenance::AgentHuman,
        question,
        &format!(
            "Pregunta: {}\n\nRespuesta humana: {answer}",
            question.trim()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(kind: &str, title: &str) -> String {
        format!("---\nkind: {kind}\ntitle: {title}\n---\ncuerpo\n")
    }

    #[test]
    fn outbox_keeps_five_valid_and_counts_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        prepare_outbox(dir.path(), false).unwrap();
        let outbox = outbox_dir(dir.path());
        for n in 0..8 {
            std::fs::write(
                outbox.join(format!("{n}.md")),
                note("decision", &format!("d{n}")),
            )
            .unwrap();
        }
        std::fs::write(outbox.join("x-bad.md"), "sin frontmatter").unwrap();
        std::fs::create_dir(outbox.join("y-dir")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", outbox.join("z-link.md")).unwrap();
        let none = SandboxEnv::new();
        let screen = Screen {
            redactor: &none,
            secrets: &none,
        };
        let notes = take_outbox(dir.path(), screen);
        let ok = notes.iter().filter(|n| n.result.is_ok()).count();
        assert_eq!(ok, 5);
        let reasons: Vec<_> = notes
            .iter()
            .filter_map(|n| n.result.clone().err())
            .collect();
        assert_eq!(
            reasons
                .iter()
                .filter(|r| **r == NoteRejection::OverLimit)
                .count(),
            3
        );
        assert!(reasons.contains(&NoteRejection::Format));
        assert_eq!(
            reasons
                .iter()
                .filter(|r| **r == NoteRejection::NotAFile)
                .count(),
            2
        );
        // Se borró lo leído (el subdirectorio del agente queda: nunca se recorre).
        assert!(
            std::fs::read_dir(&outbox)
                .unwrap()
                .all(|e| e.unwrap().path().is_dir())
        );
        assert!(std::path::Path::new("/etc/hosts").exists());
    }

    #[test]
    fn redacted_env_value_or_scanner_hit_rejects_the_whole_note() {
        let dir = tempfile::tempdir().unwrap();
        prepare_outbox(dir.path(), false).unwrap();
        let outbox = outbox_dir(dir.path());
        let mut env = SandboxEnv::new();
        env.set("AK_TEST_SECRET", "valor-del-entorno-123");
        env.set("PATH", "/usr/bin:/bin");
        let secrets = SandboxEnv::new().with("AK_TEST_SECRET", "valor-del-entorno-123");
        std::fs::write(
            outbox.join("a.md"),
            "---\nkind: note\ntitle: t\n---\nusé valor-del-entorno-123",
        )
        .unwrap();
        std::fs::write(
            outbox.join("a2.md"),
            "---\nkind: note\ntitle: t\n---\nPATH=/usr/bin:/bin",
        )
        .unwrap();
        let token = format!("ghp_{}", "Q7X9".repeat(10));
        std::fs::write(
            outbox.join("b.md"),
            format!("---\nkind: note\ntitle: t\n---\n{token}"),
        )
        .unwrap();
        std::fs::write(outbox.join("c.md"), vec![b'x'; NOTE_MAX_BYTES as usize + 1]).unwrap();
        let screen = Screen {
            redactor: &env,
            secrets: &secrets,
        };
        let notes = take_outbox(dir.path(), screen);
        let reasons: Vec<_> = notes.iter().map(|n| n.result.clone().err()).collect();
        assert_eq!(
            reasons,
            [
                Some(NoteRejection::Secret),
                None,
                Some(NoteRejection::Secret),
                Some(NoteRejection::TooLarge)
            ]
        );
        // Un valor común del entorno se tapa; no rechaza la nota.
        assert_eq!(notes[1].result.as_ref().unwrap().body, "PATH=***");
    }

    /// QA E10-S5: un enlace duro a un archivo ajeno y un FIFO se descartan sin leerlos ni
    /// bloquear, y el original del enlace duro queda intacto.
    #[test]
    fn hard_links_and_fifos_in_the_outbox_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        prepare_outbox(dir.path(), false).unwrap();
        let outbox = outbox_dir(dir.path());
        let outside = dir.path().join("ajeno.md");
        std::fs::write(&outside, note("note", "de otro")).unwrap();
        std::fs::hard_link(&outside, outbox.join("a-hard.md")).unwrap();
        let fifo = outbox.join("b-fifo.md");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let none = SandboxEnv::new();
        let screen = Screen {
            redactor: &none,
            secrets: &none,
        };
        let notes = take_outbox(dir.path(), screen);
        let reasons: Vec<_> = notes.iter().map(|n| n.result.clone().err()).collect();
        assert_eq!(
            reasons,
            [Some(NoteRejection::NotAFile), Some(NoteRejection::NotAFile)]
        );
        assert!(outside.exists());
        assert!(!outbox.exists());
    }

    #[test]
    fn a_symlinked_outbox_is_replaced_and_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        std::fs::write(victim.path().join("keep.txt"), "x").unwrap();
        std::fs::create_dir(dir.path().join(MEMORY_DIR)).unwrap();
        std::os::unix::fs::symlink(victim.path(), outbox_dir(dir.path())).unwrap();
        let none = SandboxEnv::new();
        let screen = Screen {
            redactor: &none,
            secrets: &none,
        };
        assert!(take_outbox(dir.path(), screen).is_empty());
        prepare_outbox(dir.path(), false).unwrap();
        assert!(victim.path().join("keep.txt").exists());
        assert!(
            std::fs::symlink_metadata(outbox_dir(dir.path()))
                .unwrap()
                .is_dir()
        );
    }

    #[test]
    fn snapshot_is_read_only_and_removable() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = MemorySnapshot::new(
            vec![MemoryItem {
                id: "0190a000-0000-7000-8000-000000000001".into(),
                kind: MemoryKind::Note,
                provenance: MemoryProvenance::Agent,
                date: "2026-10-20".into(),
                expires: "2027-01-18".into(),
                source_run: "r".into(),
                title: "t".into(),
                body: "b".into(),
            }],
            "/ak/memory".into(),
            "/workspace/memory/outbox".into(),
        );
        write_snapshot(dir.path(), &snapshot).unwrap();
        let index = snapshot_dir(dir.path()).join(INDEX_FILE);
        assert!(std::fs::write(&index, "x").is_err());
        assert!(std::fs::write(snapshot_dir(dir.path()).join("nuevo.md"), "x").is_err());
        assert!(std::fs::remove_file(&index).is_err());
        remove_snapshot(dir.path());
        assert!(!snapshot_dir(dir.path()).exists());
    }

    #[test]
    fn verdict_entry_has_checks_and_reason_not_the_evidence() {
        let v = ak_verifiers::Verdict {
            passed: false,
            checks: vec![
                ak_verifiers::CheckResult {
                    name: "tests".into(),
                    kind: "command".into(),
                    passed: false,
                    reason: Some(ak_verifiers::FailReason::ExitCode),
                    evidence: serde_json::json!({ "stdout": "SALIDA-CRUDA-DEL-TEST" }),
                },
                ak_verifiers::CheckResult {
                    name: "lint".into(),
                    kind: "command".into(),
                    passed: true,
                    reason: None,
                    evidence: serde_json::json!({ "stdout": "ok" }),
                },
            ],
        };
        let draft = verdict(&v).unwrap();
        assert_eq!(draft.provenance, MemoryProvenance::Platform);
        assert!(draft.title.contains("tests (exit_code)"), "{}", draft.title);
        assert!(draft.body.contains("- lint [command]: ok"));
        assert!(!draft.title.contains("SALIDA-CRUDA") && !draft.body.contains("SALIDA-CRUDA"));
        assert!(
            verdict(&ak_verifiers::Verdict {
                passed: true,
                checks: vec![]
            })
            .is_none()
        );
    }
}
