//! PEP en el sandbox (E6-S5, ADR-0045): el hook `PreToolUse` de todas las herramientas, junto al
//! de RTK, en los settings explícitos de la corrida.
//!
//! El binario `ak-pep` es de la imagen (root, 0755) y su configuración va en `/ak` (solo lectura):
//! el agente no puede cambiar ni el hook ni la política. `|| exit 2` convierte cualquier salida
//! que no sea una decisión explícita (binario ausente, señal, código inesperado) en bloqueo: la
//! CLI trata los demás códigos como error no bloqueante, es decir, fallaría abierto (ADR-0029 D4).

/// Binario del PEP dentro de la imagen.
pub const PEP_BIN: &str = "/usr/local/bin/ak-pep";
/// Configuración del PEP dentro de `input/` del spool (`/ak/pep.json`).
pub const CONFIG_FILE: &str = "pep.json";
/// Directorio de políticas dentro de `input/` del spool (`/ak/policies`).
pub const POLICIES_DIR: &str = "policies";
/// Directorio del spool, montado de lectura y escritura, donde el PEP deja sus decisiones.
pub const LOG_DIR: &str = "pep";
/// Dónde lo ve el contenedor.
pub const CONTAINER_LOG_DIR: &str = "/ak-pep";
pub const LOG_FILE: &str = "decisions.jsonl";
/// Segundos que la CLI espera al hook. `ak-pep` corta solo a los 5 s, mucho antes.
pub const HOOK_TIMEOUT_SECS: u64 = 30;

/// Comando del hook con la configuración en `config_path` (ruta como la ve la CLI).
pub fn hook_command(config_path: &str) -> String {
    format!(
        "{PEP_BIN} hook --config '{}' || exit 2",
        config_path.replace('\'', r"'\''")
    )
}

/// Settings explícitos de la corrida: primero el hook de Bash de RTK, después el PEP para toda
/// herramienta. Con varios hooks la CLI aplica el más restrictivo: un deny del PEP gana.
pub fn settings_json(rtk_hook_path: &str, pep_config_path: &str) -> String {
    let rtk = format!("/bin/bash '{}'", rtk_hook_path.replace('\'', r"'\''"));
    let settings = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [{ "type": "command", "command": rtk }]
                },
                {
                    "matcher": "*",
                    "hooks": [{
                        "type": "command",
                        "command": hook_command(pep_config_path),
                        "timeout": HOOK_TIMEOUT_SECS
                    }]
                }
            ]
        }
    });
    let mut text = serde_json::to_string_pretty(&settings)
        .unwrap_or_else(|e| unreachable!("un json! siempre serializa: {e}"));
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_carry_rtk_first_and_the_pep_for_every_tool() {
        let v: serde_json::Value =
            serde_json::from_str(&settings_json("/ak/rtk-hook.sh", "/ak/pep.json")).unwrap();
        let pre = v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        assert_eq!(pre[0]["hooks"][0]["command"], "/bin/bash '/ak/rtk-hook.sh'");
        assert_eq!(pre[1]["matcher"], "*");
        assert_eq!(
            pre[1]["hooks"][0]["command"],
            "/usr/local/bin/ak-pep hook --config '/ak/pep.json' || exit 2"
        );
        assert_eq!(pre[1]["hooks"][0]["timeout"], 30);
    }

    /// El envoltorio: un binario ausente o un código inesperado terminan en 2 (bloqueo).
    #[test]
    fn anything_but_an_explicit_answer_blocks() {
        let run = |cmd: &str| {
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(cmd)
                .output()
                .unwrap()
                .status
                .code()
        };
        assert_eq!(run("/no/existe/ak-pep hook || exit 2"), Some(2));
        assert_eq!(run("(exit 101) || exit 2"), Some(2));
        assert_eq!(run("/bin/sh -c 'kill -9 $$' || exit 2"), Some(2));
        assert_eq!(run("true || exit 2"), Some(0));
    }
}
