//! Skills bajo demanda en la corrida (E10-S2, ADR-0065): el worker deja el cuerpo cercado de
//! cada skill del rol en `input/skills/` (en Docker, `/ak/skills`, de solo lectura) y, al
//! terminar, saca del stream qué skills leyó el agente con `Read`.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ak_context::{RoleContext, Skill};
use serde_json::Value;

/// Subdirectorio de `input/` con los cuerpos.
pub const INPUT_DIR: &str = "skills";

/// Skills que se cargan bajo demanda (las promovidas ya están en L0).
pub fn on_demand(role: &RoleContext) -> impl Iterator<Item = &Skill> {
    role.skills.iter().filter(|s| !s.preload)
}

/// Escribe `input/skills/<nombre>.md` (0644, directorio 0755: en Docker lo lee `agent`). Sin
/// skills bajo demanda no crea nada.
pub fn write_bodies(role: &RoleContext, input: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut skills = on_demand(role).peekable();
    if skills.peek().is_none() {
        return Ok(None);
    }
    let dir = input.join(INPUT_DIR);
    std::fs::DirBuilder::new().mode(0o755).create(&dir)?;
    for skill in skills {
        let path = dir.join(skill.file_name());
        std::fs::write(&path, skill.fenced_body())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(Some(dir))
}

/// Skills del rol que el agente leyó: un `tool_use` de `Read` cuyo `file_path` es exactamente
/// `<dir>/<nombre>.md`. Ordenadas y sin repetir.
pub fn loads_from_stream(stream: &str, dir: &str, role: &RoleContext) -> Vec<String> {
    let dir = dir.trim_end_matches('/');
    let mut loaded: Vec<String> = Vec::new();
    for line in stream.lines() {
        let Ok(event) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if event.get("type").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        let Some(content) = event.pointer("/message/content").and_then(Value::as_array) else {
            continue;
        };
        for block in content {
            if block.get("type").and_then(Value::as_str) != Some("tool_use")
                || block.get("name").and_then(Value::as_str) != Some("Read")
            {
                continue;
            }
            let Some(path) = block.pointer("/input/file_path").and_then(Value::as_str) else {
                continue;
            };
            let Some(file) = path
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
            else {
                continue;
            };
            if let Some(skill) = on_demand(role).find(|s| s.file_name() == file)
                && !loaded.contains(&skill.name)
            {
                loaded.push(skill.name.clone());
            }
        }
    }
    loaded.sort();
    loaded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role() -> (tempfile::TempDir, RoleContext) {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a-skill", "b-skill"] {
            let d = dir.path().join("skills").join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("SKILL.md"),
                format!(
                    "---\nname: {name}\ndescription: d\nlicense: MIT\nsource: propia\n---\nCuerpo de {name}.\n"
                ),
            )
            .unwrap();
        }
        let path = dir.path().join("r.toml");
        std::fs::write(
            &path,
            "name = \"r\"\ntools = [\"Read\"]\n[context]\nskills = [\"a-skill\", \"b-skill\"]\n",
        )
        .unwrap();
        let role = RoleContext::load_file(&path).unwrap();
        (dir, role)
    }

    fn read(path: &str) -> String {
        serde_json::json!({
            "type": "assistant",
            "message": { "content": [
                { "type": "tool_use", "id": "t", "name": "Read", "input": { "file_path": path } }
            ]}
        })
        .to_string()
    }

    #[test]
    fn writes_fenced_bodies_readable_by_the_sandbox() {
        let (_d, role) = role();
        let input = tempfile::tempdir().unwrap();
        let dir = write_bodies(&role, input.path()).unwrap().unwrap();
        let text = std::fs::read_to_string(dir.join("a-skill.md")).unwrap();
        assert!(text.contains("~~~~ dato:skill\nCuerpo de a-skill.\n~~~~ fin:skill"));
        let mode = std::fs::metadata(dir.join("a-skill.md"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn counts_only_reads_of_the_run_skill_files() {
        let (_d, role) = role();
        let stream = [
            read("/ak/skills/b-skill.md"),
            read("/ak/skills/b-skill.md"),
            read("/ak/skills/otra.md"),
            read("/workspace/a-skill.md"),
            read("/ak/skills/../skills/a-skill.md"),
            "no json".into(),
            serde_json::json!({"type":"user","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"/ak/skills/a-skill.md"}}]}}).to_string(),
        ]
        .join("\n");
        assert_eq!(loads_from_stream(&stream, "/ak/skills", &role), ["b-skill"]);
        let both = format!("{}\n{}", read("/ak/skills/a-skill.md"), stream);
        assert_eq!(
            loads_from_stream(&both, "/ak/skills/", &role),
            ["a-skill", "b-skill"]
        );
    }
}
