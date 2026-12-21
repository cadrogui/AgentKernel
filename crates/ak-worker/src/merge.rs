//! Merge autónomo (E8-S5, ADR-0052): la parte que sale a la red. El scheduler decide qué
//! pedido toca (`merge_step`) y aplica el resultado (`merge_resolve`); acá se consulta la
//! forja (PR del commit verificado, archivos, revisiones), decide el PDP (`action = merge`) y,
//! si permite, se mergea con una credencial del broker que se revoca apenas se usa. El agente
//! no participa: ni elige el PR ni el commit ni ve la credencial.

use ak_broker::{Broker, BrokerError};
use ak_policy::{MergeRequest as PdpMerge, Verdict as PdpVerdict};
use ak_scheduler::merges::{MergeResolution, MergeTiming};
use ak_store::merges::{self, MergeRequest};
use ak_store::{PgPool, issues, policies};
use ak_verifiers::forge::{GithubForge, MergeOutcome};
use ak_verifiers::merge::{MergeRules, MergeSpec};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) struct Merger {
    pub(crate) specs: BTreeMap<String, MergeSpec>,
    pub(crate) rules: MergeRules,
    pub(crate) forge: GithubForge,
    pub(crate) broker: Arc<Broker>,
    /// Token de lectura de la forja (`AK_GITHUB_TOKEN`), el mismo de `github_checks`.
    pub(crate) read_token: Option<String>,
    pub(crate) self_logins: Vec<String>,
    pub(crate) timing: MergeTiming,
}

fn block(pr: Option<i64>, reason: &str, decision: serde_json::Value) -> MergeResolution {
    MergeResolution::Block {
        pr,
        reason: reason.to_owned(),
        decision,
    }
}

impl Merger {
    pub(crate) async fn evaluate(&self, pool: &PgPool, mr: &MergeRequest) -> MergeResolution {
        match self.try_evaluate(pool, mr).await {
            Ok(resolution) => resolution,
            Err(error) => MergeResolution::Retry {
                pr: mr.pr_number,
                error,
            },
        }
    }

    async fn try_evaluate(
        &self,
        pool: &PgPool,
        mr: &MergeRequest,
    ) -> Result<MergeResolution, String> {
        let db = |e: ak_store::StoreError| e.to_string();
        let issue = {
            let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
            issues::get(&mut conn, mr.issue_id)
                .await
                .map_err(db)?
                .ok_or_else(|| "issue inexistente".to_owned())?
        };
        let Some(spec) = self.specs.get(&issue.role) else {
            return Ok(block(None, "role_without_merge", serde_json::json!({})));
        };
        if spec.repo != mr.repo {
            return Ok(block(None, "repo_mismatch", serde_json::json!({})));
        }
        let token = self.read_token.as_deref();

        // PR: el que ya se fijó o el único abierto con el commit verificado como cabeza.
        let pr = match mr.pr_number {
            Some(n) => n,
            None => {
                let open = self
                    .forge
                    .open_prs_for_commit(&mr.repo, &mr.head_sha, token)
                    .await?;
                match open.as_slice() {
                    [one] => i64::try_from(one.number).map_err(|e| e.to_string())?,
                    [] => return Ok(block(None, "no_open_pr", serde_json::json!({}))),
                    _ => {
                        let prs: Vec<u64> = open.iter().map(|p| p.number).collect();
                        return Ok(block(None, "ambiguous_pr", serde_json::json!({"prs": prs})));
                    }
                }
            }
        };
        let number = u64::try_from(pr).map_err(|e| e.to_string())?;
        let current = self.forge.pr(&mr.repo, number, token).await?;
        if current.merged == Some(true) {
            // Lo mergeó alguien (o un intento anterior de este pedido): falta el webhook.
            return Ok(MergeResolution::Requested {
                pr,
                decision: serde_json::json!({"already_merged": true}),
            });
        }
        if current.state != "open" {
            return Ok(block(Some(pr), "pr_closed", serde_json::json!({})));
        }
        if current.head.sha != mr.head_sha {
            return Ok(block(
                Some(pr),
                "head_moved",
                serde_json::json!({
                    "verified": mr.head_sha,
                    "head": current.head.sha.chars().take(64).collect::<String>(),
                }),
            ));
        }

        // Revisión humana: archivos y aprobaciones según la forja, nunca el workspace.
        let files = self.forge.files(&mr.repo, number, token).await?;
        let (human_review, marked, files_listed, patterns) = match &files {
            Some(files) => {
                let marked = self.rules.review_count(&mr.repo, files);
                let patterns = self.rules.review_patterns(&mr.repo, files);
                (marked > 0, marked, Some(files.len()), patterns)
            }
            None => (true, 0, None, Vec::new()),
        };
        let human_approved = if human_review {
            self.forge
                .human_approved(&mr.repo, number, &mr.head_sha, &self.self_logins, token)
                .await?
        } else {
            false
        };

        let engine = self.broker.engine();
        let tenant = mr.tenant_id.as_uuid().to_string();
        let decision = engine.decide_merge(&PdpMerge {
            role: &issue.role,
            env: self.broker.env(),
            tenant: &tenant,
            repo: &mr.repo,
            risk: issue.risk_class,
            human_review,
            human_approved,
        });
        let payload = serde_json::json!({
            "action": "merge",
            "role": issue.role,
            "env": self.broker.env(),
            "repo": mr.repo,
            "pr": pr,
            "head_sha": mr.head_sha,
            "merge_request_id": mr.id,
            "decision": decision.decision.as_str(),
            "reason": decision.reason,
            "policies": decision.policies,
            "policy_digest": engine.digest(),
            "human_review": human_review,
            "human_approved": human_approved,
            "review_patterns": patterns,
            "review_files": marked,
            "files_listed": files_listed,
            "merge_rules_digest": self.rules.digest(),
        });
        {
            let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
            policies::record_decision(
                &mut conn,
                mr.tenant_id,
                issue.correlation_id,
                payload.clone(),
            )
            .await
            .map_err(db)?;
        }
        match decision.decision {
            PdpVerdict::Allow => {}
            PdpVerdict::ApprovalRequired => {
                return Ok(block(Some(pr), "approval_required", payload));
            }
            PdpVerdict::Deny if decision.reason == "human_review_required" => {
                let cursor = {
                    let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
                    let with_pr = MergeRequest {
                        pr_number: Some(pr),
                        ..mr.clone()
                    };
                    merges::last_pr_event_seq(&mut conn, &with_pr)
                        .await
                        .map_err(db)?
                };
                return Ok(MergeResolution::AwaitReview {
                    pr,
                    cursor,
                    decision: payload,
                });
            }
            PdpVerdict::Deny => {
                return Ok(block(Some(pr), "policy_denied", payload));
            }
        }

        let credential = match self
            .broker
            .issue_for_merge(mr.id, mr.run_id, &spec.credential)
            .await
        {
            Ok(credential) => credential,
            Err(BrokerError::Denied { reason }) if reason == "platform_halted" => {
                return Err("broker: plataforma parada (se reintenta al reanudar)".to_owned());
            }
            Err(BrokerError::Denied { reason }) => {
                let mut decision = payload;
                decision["credential_denied"] = serde_json::Value::from(reason);
                return Ok(block(Some(pr), "credential_denied", decision));
            }
            Err(err) => return Err(format!("broker: {err}")),
        };
        let outcome = self
            .forge
            .merge(
                &mr.repo,
                number,
                &mr.head_sha,
                spec.method,
                credential.secret().expose(),
            )
            .await;
        if let Err(err) = self.broker.revoke_merge(&credential).await {
            tracing::warn!(merge_request = %mr.id, error = %err, "revocación de la credencial del merge");
        }
        drop(credential);
        Ok(match outcome {
            MergeOutcome::Merged => MergeResolution::Requested {
                pr,
                decision: payload,
            },
            MergeOutcome::Rejected { status } => {
                // Un intento anterior pudo haber mergeado ya (worker caído tras el PUT).
                match self.forge.pr(&mr.repo, number, token).await {
                    Ok(p) if p.merged == Some(true) => MergeResolution::Requested {
                        pr,
                        decision: payload,
                    },
                    _ => {
                        let mut decision = payload;
                        decision["forge_status"] = serde_json::Value::from(status);
                        block(Some(pr), "forge_rejected", decision)
                    }
                }
            }
            MergeOutcome::Unavailable(error) => MergeResolution::Retry {
                pr: Some(pr),
                error,
            },
        })
    }
}
