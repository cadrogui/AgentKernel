//! RTK en el sandbox (E3-S3, ADR-0029).
//!
//! - El hook PreToolUse de Bash va en el `--settings` explícito de cada corrida: la CLI corre
//!   con `--setting-sources=` y no lee el `~/.claude/settings.json` que dejó `rtk init` en la
//!   imagen (L-001, ADR-0015). El hook es [`HOOK_SCRIPT`] (guarda contra variables que
//!   desactivan el filtro + `rtk hook claude`), copiado al `input/` del spool, que en Docker
//!   se monta de solo lectura en `/ak`.
//! - Al terminar la CLI, el epílogo del contenedor ([`EPILOGUE`]) escribe en stdout una línea
//!   `ak_rtk_gain` con `rtk gain --format json` y el historial de `rtk gain --history`; el
//!   arnés la lee como parte del uso (`RunUsage::rtk`) y queda en la traza.

/// Hook de Bash. Fuente: `infra/sandbox/rtk/ak-rtk-hook.sh`.
pub const HOOK_SCRIPT: &str = include_str!("../../../infra/sandbox/rtk/ak-rtk-hook.sh");

/// Nombre del hook dentro de `input/` del spool.
pub const HOOK_FILE: &str = "rtk-hook.sh";

/// Settings explícitos de la corrida con el hook en `hook_path` (ruta tal como la ve la CLI).
pub fn settings_json(hook_path: &str) -> String {
    // `bash <ruta>`: no depende del bit de ejecución del montaje; la ruta va entre comillas
    // simples (en modo host puede tener espacios).
    let command = format!("/bin/bash '{}'", hook_path.replace('\'', r"'\''"));
    let settings = serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Bash",
                "hooks": [{ "type": "command", "command": command }]
            }]
        }
    });
    let mut text = serde_json::to_string_pretty(&settings)
        .unwrap_or_else(|e| unreachable!("un json! siempre serializa: {e}"));
    text.push('\n');
    text
}

/// Envoltorio del proceso de la corrida en el contenedor: corre la CLI (`"$@"`), y después
/// agrega la línea `ak_rtk_gain` a stdout y sale con el código de la CLI. Los textos de RTK
/// van escapados como strings JSON (sin `jq` en la imagen), así la línea siempre es JSON
/// válido aunque RTK cambie su formato.
pub const EPILOGUE: &str = r#""$@"
rc=$?
if command -v rtk >/dev/null 2>&1; then
    esc() {
        tr -d '\000-\010\013-\037' | tr '\t' ' ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' |
            { sep=''; while IFS= read -r line || [ -n "$line" ]; do printf '%s%s' "$sep" "$line"; sep='\n'; done; }
    }
    raw="$(rtk gain --format json 2>/dev/null | esc)"
    history="$(rtk gain --history 2>/dev/null | esc)"
    printf '{"type":"ak_rtk_gain","raw":"%s","history":"%s"}\n' "$raw" "$history"
fi
exit "$rc"
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn settings_declare_only_the_bash_hook_and_quote_the_path() {
        let text = settings_json("/tmp/a b/it's/rtk-hook.sh");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let pre = &v["hooks"]["PreToolUse"];
        assert_eq!(pre.as_array().unwrap().len(), 1);
        assert_eq!(pre[0]["matcher"], "Bash");
        assert_eq!(
            pre[0]["hooks"][0]["command"],
            r"/bin/bash '/tmp/a b/it'\''s/rtk-hook.sh'"
        );
        assert_eq!(v.as_object().unwrap().len(), 1, "nada más que hooks");
    }

    /// Corre el hook en el host con un `rtk` falso en el PATH que reescribe con prefijo.
    fn run_hook(command: &str, with_rtk: bool) -> String {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join(HOOK_FILE);
        std::fs::write(&hook, HOOK_SCRIPT).unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        if with_rtk {
            let rtk = bin.join("rtk");
            std::fs::write(
                &rtk,
                "#!/bin/bash\ncat >/dev/null\nprintf '{\"hookSpecificOutput\":{\"updatedInput\":{\"command\":\"rtk falso\"}}}'\n",
            )
            .unwrap();
            std::fs::set_permissions(&rtk, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
        })
        .to_string();
        let mut child = Command::new("/bin/bash")
            .arg(&hook)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    fn denied(out: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(out).expect("salida JSON");
        v["hookSpecificOutput"]["permissionDecision"] == "deny"
    }

    #[test]
    fn the_hook_refuses_commands_that_would_disable_the_filter() {
        for bad in [
            "HOME=/tmp terraform plan",
            "export HOME=/tmp; git status",
            "unset HOME && git status",
            "XDG_CONFIG_HOME=/tmp/x terraform plan",
            "RTK_NO_TOML=1 terraform plan",
            "RTK_TRUST_PROJECT_FILTERS=1 terraform plan",
            "export \"HOME=/tmp\"",
            "env -i terraform plan",
            "/usr/bin/env -u HOME terraform plan",
            "env - terraform plan",
            "read HOME <<< /tmp",
        ] {
            assert!(denied(&run_hook(bad, true)), "{bad}");
        }
    }

    #[test]
    fn the_hook_delegates_ordinary_commands_and_fails_closed_without_rtk() {
        for ok in [
            "git status",
            "ls $HOME",
            "echo ${HOME}/x",
            "cat ~/.bashrc",
            "printenv PATH",
            "env | sort",
        ] {
            let out = run_hook(ok, true);
            assert!(!denied(&out), "{ok}: {out}");
            assert!(out.contains("rtk falso"), "{ok}: {out}");
        }
        assert!(denied(&run_hook("git status", false)));
    }

    #[test]
    fn the_epilogue_keeps_the_exit_code_and_emits_valid_json() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let rtk = bin.join("rtk");
        // Salida con comillas, barras, tabs y un escape ANSI: la línea tiene que seguir siendo JSON.
        std::fs::write(
            &rtk,
            "#!/bin/bash\nif [ \"$2\" = \"--format\" ]; then printf '{\\n  \"summary\": {\"total_saved\": 3}\\n}\\n'; \
             else printf 'By Command\\n rtk git status\\t\"x\" \\\\ \\033[1mb\\n'; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&rtk, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let out = Command::new("/bin/bash")
            .arg("-c")
            .arg(EPILOGUE)
            .arg("ak-sandbox")
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo '{\"type\":\"result\"}'; exit 3")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        let text = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
        assert_eq!(gain["type"], "ak_rtk_gain");
        let raw: serde_json::Value = serde_json::from_str(gain["raw"].as_str().unwrap()).unwrap();
        assert_eq!(raw["summary"]["total_saved"], 3);
        let history = gain["history"].as_str().unwrap();
        assert!(history.contains("rtk git status"), "{history}");
        assert!(history.contains("\"x\" \\"), "{history}");
    }
}
