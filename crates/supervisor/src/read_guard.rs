//! Guarda de lecturas grandes (E3-S6, ADR-0034 §5, ADR-0046).
//!
//! Hook PreToolUse de `Read` en los settings explícitos de la corrida, junto al de RTK. El
//! ejecutable es `ak-sandbox-hook` (fuente: `infra/sandbox/hook/ak-sandbox-hook.rs`), que la
//! imagen compila e instala en [`HOOK_BIN`]. El worker prueba al arrancar que la imagen lo
//! trae ([`crate::DockerClient::check_hook`]): si faltara, la CLI trataría el error del hook
//! como no bloqueante y la guarda quedaría abierta.

use serde_json::Value;

/// Ruta del ejecutable de hooks dentro de la imagen (absoluta: no depende de `PATH`).
pub const HOOK_BIN: &str = "/usr/local/bin/ak-sandbox-hook";

/// Comando del hook para un tope de `max_lines` líneas.
pub fn command(max_lines: u32) -> String {
    format!("{HOOK_BIN} read-guard --max-lines {max_lines}")
}

/// Suma el hook de `Read` a los settings de la corrida. Con `max_lines == 0` (guarda apagada
/// por el rol) devuelve los settings sin cambios.
pub fn add_to_settings(settings: &str, max_lines: u32) -> Result<String, String> {
    if max_lines == 0 {
        return Ok(settings.to_owned());
    }
    let entry = serde_json::json!({
        "matcher": "Read",
        "hooks": [{ "type": "command", "command": command(max_lines) }]
    });
    push_pre_tool_use(settings, entry)
}

/// Agrega `entry` al final de `hooks.PreToolUse`, sin tocar los hooks que ya estaban (RTK, la
/// guarda de `Read`, el PEP): ninguno reemplaza a otro.
pub(crate) fn push_pre_tool_use(settings: &str, entry: Value) -> Result<String, String> {
    let mut v: Value = serde_json::from_str(settings).map_err(|e| e.to_string())?;
    let Some(root) = v.as_object_mut() else {
        return Err("los settings no son un objeto JSON".to_owned());
    };
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(pre) = hooks
        .as_object_mut()
        .map(|h| {
            h.entry("PreToolUse")
                .or_insert_with(|| Value::Array(vec![]))
        })
        .and_then(Value::as_array_mut)
    else {
        return Err("hooks.PreToolUse no es una lista".to_owned());
    };
    pre.push(entry);
    let mut text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_read_hook_goes_next_to_the_rtk_hook() {
        let base = crate::rtk::settings_json("/ak/rtk-hook.sh");
        let v: Value = serde_json::from_str(&add_to_settings(&base, 400).unwrap()).unwrap();
        let pre = v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        assert_eq!(pre[0]["matcher"], "Bash");
        assert_eq!(pre[1]["matcher"], "Read");
        assert_eq!(
            pre[1]["hooks"][0]["command"],
            "/usr/local/bin/ak-sandbox-hook read-guard --max-lines 400"
        );
    }

    #[test]
    fn zero_leaves_the_settings_alone_and_garbage_is_an_error() {
        assert_eq!(add_to_settings("{}\n", 0).unwrap(), "{}\n");
        let v: Value = serde_json::from_str(&add_to_settings("{}", 7).unwrap()).unwrap();
        assert_eq!(v["hooks"]["PreToolUse"][0]["matcher"], "Read");
        assert!(add_to_settings("[]", 7).is_err());
        assert!(add_to_settings(r#"{"hooks":{"PreToolUse":{}}}"#, 7).is_err());
    }
}
