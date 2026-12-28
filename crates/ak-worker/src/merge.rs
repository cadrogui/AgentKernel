//! Merge autónomo (E8-S5, ADR-0052): la parte que sale a la red. El scheduler decide qué
//! pedido toca (`merge_step`) y aplica el resultado (`merge_resolve`); acá se consulta la
//! forja (PR del commit verificado, archivos, revisiones), decide el PDP (`action = merge`) y,
//! si permite, se mergea con una credencial del broker que se revoca apenas se usa. El agente
//! no participa: ni elige el PR ni el commit ni ve la credencial.

use ak_broker::{Broker, BrokerError};
use ak_domain::RiskClass;
use ak_policy::{MergeRequest as PdpMerge, Verdict as PdpVerdict};
use ak_scheduler::merges::{MergeResolution, MergeTiming};
use ak_store::merges::{self, MergeRequest};
use ak_store::{PgPool, issues, policies};
use ak_verifiers::forge::{GithubForge, MergeOutcome};
use ak_verifiers::merge::{MERGE_CREDENTIAL_NAME, MergeRules, MergeSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(crate) struct Merger {
    pub(crate) specs: BTreeMap<String, MergeSpec>,
    pub(crate) rules: MergeRules,
    pub(crate) forge: GithubForge,
    pub(crate) broker: Arc<Broker>,
    /// Token de lectura de la forja (`AK_GITHUB_TOKEN`), el mismo de `github_checks`.
    pub(crate) read_token: Option<String>,
    pub(crate) self_logins: Vec<String>,
    /// Credenciales `publish_credential` registradas en `repos.toml`: nunca pueden usarse para
    /// merge (RH-17).
    pub(crate) publish_credentials: BTreeSet<String>,
    pub(crate) timing: MergeTiming,
}

fn risk_rank(r: RiskClass) -> u8 {
    match r {
        RiskClass::R0 => 0,
        RiskClass::R1 => 1,
        RiskClass::R2 => 2,
        RiskClass::R3 => 3,
    }
}

fn risk_str(r: RiskClass) -> &'static str {
    match r {
        RiskClass::R0 => "R0",
        RiskClass::R1 => "R1",
        RiskClass::R2 => "R2",
        RiskClass::R3 => "R3",
    }
}

fn max_risk(a: RiskClass, b: RiskClass) -> RiskClass {
    if risk_rank(a) >= risk_rank(b) { a } else { b }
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

        // RH-17 (criterio 1): ramas base permitidas por repo (falla cerrado si no está listada).
        if !self
            .rules
            .base_branch_allowed(&mr.repo, &current.base.git_ref)
        {
            return Ok(block(
                Some(pr),
                "disallowed_base_branch",
                serde_json::json!({
                    "base_branch": current.base.git_ref.chars().take(128).collect::<String>(),
                    "merge_rules_digest": self.rules.digest(),
                }),
            ));
        }

        // Revisión humana y riesgo R3: archivos, diff y aprobaciones según la forja, nunca el workspace.
        let files = self.forge.files(&mr.repo, number, token).await?;
        let pr_diff = self.forge.pr_diff(&mr.repo, number, token).await?;
        let (human_review, marked, files_listed, patterns) = match &files {
            Some(files) => {
                let marked = self.rules.review_count(&mr.repo, files);
                let patterns = self.rules.review_patterns(&mr.repo, files);
                (marked > 0, marked, Some(files.len()), patterns)
            }
            None => (true, 0, None, Vec::new()),
        };

        // RH-17 (criterio 2): aprobador humano por identidad explícita en `merge.toml`
        // (falla cerrado si la lista está vacía o el aprobador no está listado).
        let allowed_approvers = self.rules.approvers(&mr.repo);
        let approved_by = if human_review {
            self.forge
                .human_approved(
                    &mr.repo,
                    number,
                    &mr.head_sha,
                    &self.self_logins,
                    &allowed_approvers,
                    token,
                )
                .await?
        } else {
            None
        };
        let human_approved = approved_by.is_some();

        // RH-17 (criterio 4): R3 se decide también con el contenido real del PR (archivos y diff),
        // fallando cerrado si los archivos o el diff completo no se pudieron leer.
        let engine = self.broker.engine();
        let pr_content_risk = engine.classify_pr_content(files.as_deref(), pr_diff.as_deref());
        let effective_risk = max_risk(issue.risk_class, pr_content_risk.class);

        let tenant = mr.tenant_id.as_uuid().to_string();
        let decision = engine.decide_merge(&PdpMerge {
            role: &issue.role,
            env: self.broker.env(),
            tenant: &tenant,
            repo: &mr.repo,
            risk: effective_risk,
            human_review,
            human_approved,
        });
        let payload = serde_json::json!({
            "action": "merge",
            "role": issue.role,
            "env": self.broker.env(),
            "repo": mr.repo,
            "pr": pr,
            "base_branch": current.base.git_ref.chars().take(128).collect::<String>(),
            "head_sha": mr.head_sha,
            "merge_request_id": mr.id,
            "decision": decision.decision.as_str(),
            "reason": decision.reason,
            "policies": decision.policies,
            "policy_digest": engine.digest(),
            "issue_risk": risk_str(issue.risk_class),
            "pr_content_risk": risk_str(pr_content_risk.class),
            "pr_content_reason": pr_content_risk.reason.as_str(),
            "pr_content_detail": pr_content_risk.detail,
            "effective_risk": risk_str(effective_risk),
            "human_review": human_review,
            "human_approved": human_approved,
            "approved_by": approved_by,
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

        // RH-17 (criterio 5): credencial dedicada `github-merge`, nunca `publish_credential`.
        if spec.credential != MERGE_CREDENTIAL_NAME {
            let mut decision = payload;
            decision["credential_denied"] = serde_json::Value::from("invalid_merge_credential");
            return Ok(block(Some(pr), "invalid_merge_credential", decision));
        }
        if self.publish_credentials.contains(&spec.credential) {
            let mut decision = payload;
            decision["credential_denied"] = serde_json::Value::from("merge_credential_is_publish");
            return Ok(block(Some(pr), "merge_credential_is_publish", decision));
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
