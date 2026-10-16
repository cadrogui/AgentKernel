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

/// Push de la identidad del agente al repo de un verificador `github_checks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPush {
    pub git_ref: String,
    pub after: String,
}

/// Último push de cada rama hecho por la identidad del agente (`subject.self_actor`, que
/// ingress solo pone tras verificar la firma del webhook) en `repo` desde que empezó la
/// corrida, con la hora de la base en los dos lados. El commit lo dice la forja, no el agente,
/// y un evento de GitHub que no es su push (un `check_suite` de otro commit, un push humano)
/// nunca decide qué se verifica (E8-S6). Más de una rama: quien llama decide (ambiguo).
pub async fn agent_pushes(
    conn: &mut PgConnection,
    run_id: RunId,
    repo: &str,
) -> Result<Vec<AgentPush>, StoreError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT ON (e.payload ->> 'ref') e.payload ->> 'ref', e.payload ->> 'after'
         FROM runs r JOIN events e ON e.tenant_id = r.tenant_id
         WHERE r.id = $1
           AND e.source = 'github' AND e.kind = 'push'
           AND e.subject -> 'self_actor' = 'true'::jsonb
           AND e.subject ->> 'repo' = $2
           AND e.received_at >= r.started_at
           AND jsonb_typeof(e.payload -> 'ref') = 'string'
           AND jsonb_typeof(e.payload -> 'after') = 'string'
           AND e.payload ->> 'after' ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
           AND e.payload ->> 'after' !~ '^0+$'
           AND e.payload -> 'deleted' IS DISTINCT FROM 'true'::jsonb
         ORDER BY e.payload ->> 'ref', e.seq DESC",
    )
    .bind(run_id.as_uuid())
    .bind(repo)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(git_ref, after)| AgentPush { git_ref, after })
        .collect())
}

/// Lease de la verificación de `run_id` (E8-S6): nace con la transición a `verifying`.
pub async fn insert_lease(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO verification_leases (run_id, issue_id, tenant_id, worker_id, lease_until)
         SELECT $1, $2, r.tenant_id, $3, $4 FROM runs r WHERE r.id = $1",
    )
    .bind(run_id.as_uuid())
    .bind(issue_id.as_uuid())
    .bind(worker_id)
    .bind(lease_until)
    .execute(conn)
    .await?;
    Ok(())
}

/// Renueva el lease de verificación. `None`: ya no es de este worker (el reaper la cerró).
pub async fn extend_lease(
    conn: &mut PgConnection,
    run_id: RunId,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    Ok(sqlx::query_scalar(
        "UPDATE verification_leases SET lease_until = $3
         WHERE run_id = $1 AND worker_id = $2 RETURNING lease_until",
    )
    .bind(run_id.as_uuid())
    .bind(worker_id)
    .bind(lease_until)
    .fetch_optional(conn)
    .await?)
}

/// Borra el lease de verificación de `run_id`; `false` si no había (otro lo cerró).
pub async fn take_lease(conn: &mut PgConnection, run_id: RunId) -> Result<bool, StoreError> {
    Ok(
        sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// Verificación trabada: issue en `verifying` cuya última corrida terminó sin veredicto y
/// cuyo lease venció antes de `cutoff` (o no tiene lease y terminó antes de `cutoff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleVerification {
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub worker_id: Option<String>,
    pub lease_until: Option<DateTime<Utc>>,
}

/// Bloquea (`SKIP LOCKED`) hasta `limit` verificaciones trabadas. Orden de locks: issue.
pub async fn lock_stale(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<StaleVerification>, StoreError> {
    type Row = (Uuid, Uuid, Option<String>, Option<DateTime<Utc>>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.id, r.id, l.worker_id, l.lease_until
         FROM issues i
         JOIN LATERAL (SELECT id, ended_at FROM runs WHERE issue_id = i.id
                       ORDER BY started_at DESC, id DESC LIMIT 1) r ON true
         LEFT JOIN verification_leases l ON l.run_id = r.id
         WHERE i.state = 'verifying'
           AND r.ended_at IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM verifications v WHERE v.run_id = r.id)
           AND COALESCE(l.lease_until, r.ended_at) < $1
         ORDER BY COALESCE(l.lease_until, r.ended_at), i.id
         LIMIT $2
         FOR UPDATE OF i SKIP LOCKED",
    )
    .bind(cutoff)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(issue, run, worker_id, lease_until)| StaleVerification {
            issue_id: IssueId::from_uuid(issue),
            run_id: RunId::from_uuid(run),
            worker_id,
            lease_until,
        })
        .collect())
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
