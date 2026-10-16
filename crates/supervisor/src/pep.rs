//! PEP en el sandbox (E6-S5, ADR-0045): el hook `PreToolUse` de todas las herramientas, después
//! del de RTK y de la guarda de `Read` (E3-S6, ADR-0046), en los settings explícitos de la corrida.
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

/// Suma el PEP, para toda herramienta (`matcher: "*"`), al final de los settings que ya armaron
/// RTK (Bash) y la guarda de `Read` (E3-S6). No reemplaza a ninguno: la CLI corre todos los hooks
/// que coinciden y un bloqueo de cualquiera gana sobre el `allow` de otro (ADR-0045).
pub fn add_to_settings(settings: &str, config_path: &str) -> Result<String, String> {
    let entry = serde_json::json!({
        "matcher": "*",
        "hooks": [{
            "type": "command",
            "command": hook_command(config_path),
            "timeout": HOOK_TIMEOUT_SECS
        }]
    });
    crate::read_guard::push_pre_tool_use(settings, entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pep_goes_last_without_replacing_rtk_or_the_read_guard() {
        let base = crate::rtk::settings_json("/ak/rtk-hook.sh");
        let base = crate::read_guard::add_to_settings(&base, 400).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&add_to_settings(&base, "/ak/pep.json").unwrap()).unwrap();
        let pre = v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 3);
        assert_eq!(pre[0]["matcher"], "Bash");
        assert_eq!(pre[0]["hooks"][0]["command"], "/bin/bash '/ak/rtk-hook.sh'");
        assert_eq!(pre[1]["matcher"], "Read");
        assert_eq!(pre[2]["matcher"], "*");
        assert_eq!(
            pre[2]["hooks"][0]["command"],
            "/usr/local/bin/ak-pep hook --config '/ak/pep.json' || exit 2"
        );
        assert_eq!(pre[2]["hooks"][0]["timeout"], 30);
        // Con la guarda apagada por el rol, el PEP sigue.
        let base = crate::read_guard::add_to_settings("{}", 0).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&add_to_settings(&base, "/ak/pep.json").unwrap()).unwrap();
        assert_eq!(v["hooks"]["PreToolUse"][0]["matcher"], "*");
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
