//! Veredictos de los verificadores (E8-S1, ADR-0042): una fila append-only por corrida
//! verificada. El store no conoce el framework: recibe el JSON ya armado.

use ak_domain::{CorrelationId, IssueId, RunId};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::StoreError;

#[derive(Debug, Clone, PartialEq)]
pub struct VerificationRecord {
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub passed: bool,
    pub verdict: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Registra el veredicto de `run_id`. La base exige que la corrida sea del issue y haya
/// terminado, que el issue esté en `verifying` y que `passed` coincida con el JSON.
pub async fn insert(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    passed: bool,
    verdict: &serde_json::Value,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict) VALUES ($1, $2, $3, $4)",
    )
    .bind(run_id.as_uuid())
    .bind(issue_id.as_uuid())
    .bind(passed)
    .bind(verdict)
    .execute(conn)
    .await?;
    Ok(())
}

/// Último veredicto del issue (el que va a L2 del wake siguiente si falló).
pub async fn last_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<VerificationRecord>, StoreError> {
    let row: Option<(Uuid, Uuid, bool, serde_json::Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT run_id, issue_id, passed, verdict, created_at FROM verifications
         WHERE issue_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(run, issue, passed, verdict, created_at)| VerificationRecord {
            run_id: RunId::from_uuid(run),
            issue_id: IssueId::from_uuid(issue),
            passed,
            verdict,
            created_at,
        },
    ))
}

/// `head_sha` más reciente de un evento de GitHub del issue (el de origen o uno asociado por el
/// router). Solo eventos `source = github` (webhook firmado): el agente no elige qué commit se
/// verifica.
pub async fn head_sha(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT e.payload ->> 'head_sha' FROM events e
         WHERE e.source = 'github' AND jsonb_typeof(e.payload -> 'head_sha') = 'string'
           AND (e.id IN (SELECT ie.event_id FROM issue_events ie WHERE ie.issue_id = $1)
                OR e.id = (SELECT i.created_from_event FROM issues i WHERE i.id = $1))
         ORDER BY e.seq DESC LIMIT 1",
    )
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?)
}

/// Obligaciones de verificación (`@verifiers` de Cedar, ADR-0038) de las decisiones `allow` de
/// la correlación del issue. Solo endurecen la verificación: cada una tiene que estar cubierta.
pub async fn obligations(
    conn: &mut PgConnection,
    correlation_id: CorrelationId,
) -> Result<Vec<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT v FROM events e,
             jsonb_array_elements_text(
                 CASE WHEN jsonb_typeof(e.payload -> 'verifiers') = 'array'
                      THEN e.payload -> 'verifiers' ELSE '[]'::jsonb END) AS v
         WHERE e.kind = 'policy.decided' AND e.source = 'internal'
           AND e.correlation_id = $1 AND e.payload ->> 'decision' = 'allow'
         ORDER BY v",
    )
    .bind(correlation_id.as_uuid())
    .fetch_all(conn)
    .await?)
}
