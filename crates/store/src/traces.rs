//! Trazas de corridas en el object store (E3-S5, ADR-0028): dónde vive cada una, su
//! referencia en `runs.trace_ref` y la retención.
//!
//! La traza es el `stream.jsonl` de la corrida (turnos, tool calls y salidas), redactado y
//! con tope de tamaño antes de escribirse (lo hace el arnés en el spool, ver
//! `ak_drivers::TraceLimits`). Acá solo se guarda y se recupera.

use ak_domain::{RunId, TenantId};
use chrono::{DateTime, Duration, Utc};
use sqlx::PgConnection;

use crate::StoreError;
use crate::objects::{ObjectKey, ObjectStore, ObjectStoreError};

/// Prefijo de todas las trazas: lo que barre la retención (y la regla de ciclo de vida
/// equivalente en S3/R2).
pub const PREFIX: &str = "traces/";

/// `traces/<tenant>/<YYYY-MM-DD>/<run_id>.jsonl`, con la fecha UTC de captura.
pub fn key(tenant: TenantId, run_id: RunId, at: DateTime<Utc>) -> ObjectKey {
    let key = format!(
        "{PREFIX}{}/{}/{run_id}.jsonl",
        tenant.as_uuid(),
        at.format("%Y-%m-%d")
    );
    ObjectKey::parse(&key).unwrap_or_else(|e| unreachable!("uuid y fecha forman una clave: {e}"))
}

/// Borra las trazas escritas antes de `now - retention`. Devuelve cuántas borró. La
/// referencia en `runs.trace_ref` queda: pedir esa traza responde "vencida".
pub fn purge_expired(
    store: &dyn ObjectStore,
    now: DateTime<Utc>,
    retention: Duration,
) -> Result<usize, ObjectStoreError> {
    let cutoff = now - retention;
    let mut purged = 0;
    for meta in store.list(PREFIX)? {
        if meta.last_modified < cutoff {
            store.delete(&meta.key)?;
            purged += 1;
        }
    }
    Ok(purged)
}

pub async fn set_ref(
    conn: &mut PgConnection,
    run_id: RunId,
    key: &ObjectKey,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET trace_ref = $2 WHERE id = $1")
        .bind(run_id.as_uuid())
        .bind(key.as_str())
        .execute(conn)
        .await?;
    Ok(())
}

/// Referencia de la traza de una corrida del tenant: `None` si la corrida no existe (o es
/// de otro tenant); `Some(None)` si existe sin traza capturada.
pub async fn get_ref(
    conn: &mut PgConnection,
    tenant: TenantId,
    run_id: RunId,
) -> Result<Option<Option<String>>, StoreError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT trace_ref FROM runs WHERE id = $1 AND tenant_id = $2")
            .bind(run_id.as_uuid())
            .bind(tenant.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.map(|(r,)| r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::FsObjectStore;
    use uuid::Uuid;

    #[test]
    fn key_has_tenant_day_and_run() {
        let run = RunId::from_uuid(Uuid::from_u128(7));
        let at = DateTime::parse_from_rfc3339("2026-10-06T23:59:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let k = key(TenantId::INTERNAL, run, at);
        assert_eq!(
            k.as_str(),
            format!(
                "traces/{}/2026-10-06/{}.jsonl",
                TenantId::INTERNAL.as_uuid(),
                run
            )
        );
    }

    fn now() -> DateTime<Utc> {
        DateTime::<Utc>::from(std::time::SystemTime::now())
    }

    #[test]
    fn retention_deletes_only_old_traces() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsObjectStore::open(dir.path()).unwrap();
        let run = RunId::from_uuid(Uuid::from_u128(1));
        let trace = key(TenantId::INTERNAL, run, now());
        let other = ObjectKey::parse("other/x.jsonl").unwrap();
        store.put(&trace, b"{}").unwrap();
        store.put(&other, b"{}").unwrap();
        // Con retención de 1 día nada se borra; "dentro de 2 días" la traza ya venció.
        assert_eq!(purge_expired(&store, now(), Duration::days(1)).unwrap(), 0);
        let later = now() + Duration::days(2);
        assert_eq!(purge_expired(&store, later, Duration::days(1)).unwrap(), 1);
        assert_eq!(store.get(&trace).unwrap(), None);
        // Fuera del prefijo de trazas no se toca.
        assert!(store.get(&other).unwrap().is_some());
    }
}
