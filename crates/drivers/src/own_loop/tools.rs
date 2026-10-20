//! Herramientas del loop propio: las definiciones que viajan a la API y cómo se traduce cada
//! llamada a un pedido del servidor del sandbox. Los nombres son los canónicos de la CLI (`Bash`,
//! `Read`, `Write`, `Edit`): así `risk.toml` y Cedar clasifican igual que con la CLI (ADR-0045).

use serde_json::{Value, json};

/// Herramienta de búsqueda de la API que acompaña a las diferidas (ADR-0066 §6).
pub const TOOL_SEARCH_TYPE: &str = "tool_search_tool_regex_20251119";
pub const TOOL_SEARCH_NAME: &str = "tool_search_tool_regex";

/// Herramientas que el servidor del sandbox sabe ejecutar.
pub const SUPPORTED: [&str; 4] = ["Bash", "Edit", "Read", "Write"];

fn definition(name: &str) -> Option<Value> {
    let (description, schema) = match name {
        "Bash" => (
            "Ejecuta un comando de shell en el directorio de trabajo del sandbox y devuelve stdout y stderr juntos (recortados en origen) y el código de salida.",
            json!({
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Comando a ejecutar."},
                    "timeout": {"type": "integer", "description": "Tope opcional en milisegundos."}
                },
                "required": ["command"],
                "additionalProperties": false
            }),
        ),
        "Read" => (
            "Lee un archivo de texto y devuelve sus líneas numeradas. Para archivos grandes, usar offset y limit.",
            json!({
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Ruta del archivo."},
                    "offset": {"type": "integer", "description": "Primera línea (desde 1)."},
                    "limit": {"type": "integer", "description": "Cantidad de líneas."}
                },
                "required": ["file_path"],
                "additionalProperties": false
            }),
        ),
        "Write" => (
            "Escribe (o reemplaza) un archivo con el contenido dado; crea los directorios que falten.",
            json!({
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Ruta del archivo."},
                    "content": {"type": "string", "description": "Contenido completo."}
                },
                "required": ["file_path", "content"],
                "additionalProperties": false
            }),
        ),
        "Edit" => (
            "Reemplaza un texto exacto en un archivo. Falla si old_string no aparece o aparece más de una vez (salvo replace_all).",
            json!({
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Ruta del archivo."},
                    "old_string": {"type": "string", "description": "Texto a reemplazar."},
                    "new_string": {"type": "string", "description": "Texto nuevo."},
                    "replace_all": {"type": "boolean", "description": "Reemplazar todas las apariciones."}
                },
                "required": ["file_path", "old_string", "new_string"],
                "additionalProperties": false
            }),
        ),
        _ => return None,
    };
    Some(json!({"name": name, "description": description, "input_schema": schema}))
}

/// Definiciones de la corrida, ordenadas por nombre (van antes del system prompt en el prefijo
/// cacheado: el orden no puede depender de nada variable). Las diferidas llevan
/// `defer_loading` solo si el perfil tiene búsqueda y queda al menos una cargada; entonces se
/// agrega la herramienta de búsqueda. Devuelve también las que el loop no soporta (no se
/// declaran: el modelo no las ve).
pub fn definitions(
    enabled: &[String],
    deferred: &[String],
    tool_search: bool,
) -> (Vec<Value>, Vec<String>) {
    let mut names: Vec<&str> = enabled.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    let unsupported: Vec<String> = names
        .iter()
        .filter(|n| definition(n).is_none())
        .map(|n| (*n).to_owned())
        .collect();
    let known: Vec<&str> = names
        .into_iter()
        .filter(|n| definition(n).is_some())
        .collect();
    let is_deferred = |n: &str| tool_search && deferred.iter().any(|d| d == n);
    let any_loaded = known.iter().any(|n| !is_deferred(n));
    let any_deferred = any_loaded && known.iter().any(|n| is_deferred(n));
    let mut defs: Vec<Value> = known
        .iter()
        .filter_map(|n| {
            let mut def = definition(n)?;
            if any_deferred && is_deferred(n) {
                def["defer_loading"] = Value::Bool(true);
            }
            Some(def)
        })
        .collect();
    if any_deferred {
        defs.push(json!({"type": TOOL_SEARCH_TYPE, "name": TOOL_SEARCH_NAME}));
    }
    (defs, unsupported)
}

/// Pedido al servidor del sandbox para una llamada (`id` lo pone quien envía). `Err` con el
/// texto para el modelo si la entrada no sirve.
pub fn server_request(name: &str, input: &Value, tool_timeout_secs: u64) -> Result<Value, String> {
    if !input.is_object() {
        return Err("la entrada de la herramienta no es un objeto".into());
    }
    if input.get(super::messages::INVALID_INPUT).is_some() {
        return Err("la entrada de la herramienta llegó incompleta (JSON inválido); reintentá con una entrada más corta".into());
    }
    let s = |field: &str| input.get(field).and_then(Value::as_str);
    let u = |field: &str| input.get(field).and_then(Value::as_u64);
    let required = |field: &str| s(field).ok_or_else(|| format!("falta {field} (texto)"));
    match name {
        "Bash" => {
            // `timeout` de la CLI está en milisegundos; el servidor acota al tope de la corrida.
            let secs = u("timeout").map_or(tool_timeout_secs, |ms| {
                ms.div_ceil(1000).clamp(1, tool_timeout_secs)
            });
            Ok(json!({"op": "bash", "command": required("command")?, "timeout_secs": secs}))
        }
        "Read" => Ok(json!({
            "op": "read",
            "file_path": required("file_path")?,
            "offset": u("offset"),
            "limit": u("limit"),
        })),
        "Write" => Ok(json!({
            "op": "write",
            "file_path": required("file_path")?,
            "content": required("content")?,
        })),
        "Edit" => Ok(json!({
            "op": "edit",
            "file_path": required("file_path")?,
            "old_string": required("old_string")?,
            "new_string": required("new_string")?,
            "replace_all": input.get("replace_all").and_then(Value::as_bool).unwrap_or(false),
        })),
        other => Err(format!(
            "la herramienta {other} no está disponible en esta corrida"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[String]) -> Vec<String> {
        v.to_vec()
    }

    #[test]
    fn definitions_are_sorted_and_unknown_are_reported() {
        let (defs, unsupported) = definitions(
            &names(&["Write".into(), "Bash".into(), "mcp__x".into()]),
            &[],
            true,
        );
        let got: Vec<&str> = defs.iter().map(|d| d["name"].as_str().unwrap()).collect();
        assert_eq!(got, ["Bash", "Write"]);
        assert_eq!(unsupported, ["mcp__x"]);
    }

    #[test]
    fn deferred_only_with_search_and_never_all() {
        let enabled = names(&["Bash".into(), "Edit".into(), "Read".into()]);
        let deferred = names(&["Edit".into()]);
        let (defs, _) = definitions(&enabled, &deferred, true);
        assert_eq!(defs.last().unwrap()["type"], TOOL_SEARCH_TYPE);
        assert_eq!(defs[1]["defer_loading"], true);
        assert!(defs[0].get("defer_loading").is_none());
        let (defs, _) = definitions(&enabled, &deferred, false);
        assert!(defs.iter().all(|d| d.get("defer_loading").is_none()));
        assert_eq!(defs.len(), 3);
        // Todas diferidas: la API devolvería 400, así que se cargan todas.
        let (defs, _) = definitions(&deferred, &deferred, true);
        assert_eq!(defs.len(), 1);
        assert!(defs[0].get("defer_loading").is_none());
    }

    #[test]
    fn requests_validate_input() {
        assert!(server_request("Bash", &json!({}), 300).is_err());
        let r = server_request(
            "Bash",
            &json!({"command": "ls", "timeout": 999_999_999}),
            300,
        )
        .unwrap();
        assert_eq!(r["timeout_secs"], 300);
        assert!(server_request("Glob", &json!({"pattern": "*"}), 300).is_err());
        assert!(
            server_request(
                "Read",
                &json!({super::super::messages::INVALID_INPUT: true}),
                300
            )
            .is_err()
        );
    }
}
