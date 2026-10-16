//! Señal de vida de la corrida (E7-S5, ADR-0033 §2): el worker mira el stream del spool (ya
//! redactado y con topes por el arnés) y actualiza `runs.last_activity_at` y
//! `runs.current_tool` como máximo cada [`ACTIVITY_INTERVAL`]. De cada `tool_use` se toma solo
//! el nombre: la entrada de la herramienta nunca sale del spool.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ak_domain::RunId;
use ak_store::{PgPool, runs};
use serde_json::Value;

pub const ACTIVITY_INTERVAL: Duration = Duration::from_secs(30);
/// Cola del stream que se lee en cada vistazo.
const TAIL_BYTES: u64 = 64 * 1024;

/// Nombre de la última herramienta pedida por el loop principal en `tail`. La primera línea
/// puede estar cortada y se ignora si no parsea.
pub fn last_tool(tail: &str) -> Option<String> {
    let mut last = None;
    for line in tail.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value["type"] != "assistant" || !value["parent_tool_use_id"].is_null() {
            continue;
        }
        let Some(content) = value["message"]["content"].as_array() else {
            continue;
        };
        for block in content {
            if block["type"] == "tool_use"
                && let Some(name) = block["name"].as_str()
                && runs::is_tool_name(name)
            {
                last = Some(name.to_owned());
            }
        }
    }
    last
}

/// Vigila el crecimiento del stream de una corrida.
pub struct Watcher {
    path: PathBuf,
    seen: u64,
}

impl Watcher {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            seen: 0,
        }
    }

    /// `Some(herramienta)` si el stream creció desde el último vistazo; `None` si no.
    pub fn poll(&mut self) -> Option<Option<String>> {
        let mut file = std::fs::File::open(&self.path).ok()?;
        let len = file.metadata().ok()?.len();
        if len <= self.seen {
            return None;
        }
        self.seen = len;
        let start = len.saturating_sub(TAIL_BYTES);
        file.seek(SeekFrom::Start(start)).ok()?;
        let mut bytes = Vec::with_capacity(usize::try_from(len - start).unwrap_or(0));
        file.take(TAIL_BYTES).read_to_end(&mut bytes).ok()?;
        Some(last_tool(&String::from_utf8_lossy(&bytes)))
    }
}

/// Un vistazo: si hubo actividad, la registra. Un error de la base se loguea y no corta nada.
pub async fn record(pool: &PgPool, run_id: RunId, watcher: &mut Watcher) {
    let Some(tool) = watcher.poll() else {
        return;
    };
    let result = match pool.acquire().await {
        Ok(mut conn) => runs::record_activity(&mut conn, run_id, tool.as_deref()).await,
        Err(err) => Err(err.into()),
    };
    if let Err(err) = result {
        tracing::warn!(run_id = %run_id, error = %err, "no se pudo registrar la actividad de la corrida");
    }
}

/// Loop de la corrida: un vistazo cada `interval` hasta que lo aborten.
pub async fn activity_loop(pool: PgPool, run_id: RunId, mut watcher: Watcher, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        record(&pool, run_id, &mut watcher).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_tool_name_of_the_main_loop_is_taken() {
        let tail = concat!(
            "ial\",\"cortada\"}\n",
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"/secreto"}}]},"parent_tool_use_id":null}"#,
            "\n",
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Task","input":{}}]},"parent_tool_use_id":"toolu_9"}"#,
            "\n",
            r#"{"type":"user","message":{"content":[{"type":"tool_result","content":"rm -rf"}]}}"#,
            "\n",
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"x"},{"type":"tool_use","name":"Bash","input":{"command":"cat /etc/passwd"}}]}}"#,
            "\n",
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash; rm","input":{}}]}}"#,
            "\n",
        );
        assert_eq!(last_tool(tail).as_deref(), Some("Bash"));
        assert_eq!(last_tool("{}\n"), None);
    }

    #[test]
    fn the_watcher_reports_growth_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stream.jsonl");
        let mut watcher = Watcher::new(&path);
        assert_eq!(watcher.poll(), None, "sin archivo no hay actividad");
        std::fs::write(&path, "{\"type\":\"system\"}\n").unwrap();
        assert_eq!(watcher.poll(), Some(None));
        assert_eq!(watcher.poll(), None);
        std::fs::write(
            &path,
            "{\"type\":\"system\"}\n{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"name\":\"Edit\",\"input\":{}}]}}\n",
        )
        .unwrap();
        assert_eq!(watcher.poll(), Some(Some("Edit".to_owned())));
    }
}
