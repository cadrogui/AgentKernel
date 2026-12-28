#![forbid(unsafe_code)]
//! Decisiones del router sin base: compilación de la tabla, cobertura de `kind` conocidos y
//! reglas de E2-S1.

use std::path::PathBuf;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, RiskClass,
    Subject, TenantId,
};
use ak_rules::{ConfigError, Decision, Router};
use chrono::DateTime;
use serde::Deserialize;
use uuid::Uuid;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn table() -> Router {
    Router::load(&fixtures().join("routing.toml")).unwrap()
}

/// Tabla de producción (D4): `policies/routing.toml`, valor por defecto de `AK_ROUTING_FILE`.
fn production_table_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../policies/routing.toml")
}

#[derive(Deserialize)]
struct Known {
    source: EventSource,
    kind: String,
    #[serde(default)]
    subject: Subject,
    payload: serde_json::Value,
}

fn event(
    source: EventSource,
    kind: &str,
    subject: Subject,
    payload: serde_json::Value,
) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: TenantId::INTERNAL,
        source,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(Uuid::new_v4().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject,
        payload,
        raw_ref: RawRef::new("s3://raw"),
    }
}

fn pr_subject() -> Subject {
    Subject {
        repo: Some("acme/api".into()),
        pr: Some(12),
        ..Subject::default()
    }
}

fn known_events() -> Vec<CanonicalEvent> {
    let text = std::fs::read_to_string(fixtures().join("known_events.json")).unwrap();
    let known: Vec<Known> = serde_json::from_str(&text).unwrap();
    known
        .into_iter()
        .map(|k| event(k.source, &k.kind, k.subject, k.payload))
        .collect()
}

/// Criterio 3 de E2-S1: cada `kind` conocido tiene al menos una regla o una exclusión
/// explícita (`ignore` con motivo), y ninguno termina en `rules.unmatched`.
/// Corre sobre la tabla de referencia de los tests y sobre la de producción (D4).
#[test]
fn every_known_kind_has_a_rule_or_an_explicit_exclusion() {
    let events = known_events();
    assert!(
        events.len() >= 20,
        "catálogo de eventos conocidos incompleto"
    );
    for path in [fixtures().join("routing.toml"), production_table_path()] {
        let router = Router::load(&path).unwrap();
        for (i, e) in events.iter().enumerate() {
            assert!(
                router.first_rule_for(e).is_some(),
                "{}: {} ({:?}) sin regla",
                path.display(),
                e.kind.as_str(),
                e.source
            );
            let decision = router.route(e, i64::try_from(i).unwrap() + 1);
            assert_ne!(
                decision,
                Decision::Unmatched,
                "{}: {}",
                path.display(),
                e.kind.as_str()
            );
        }
    }
}

/// Criterio 1 de E2-S1 (parte pura): un check suite fallido sobre un PR produce `update_issue`
/// sobre la huella del PR, con el resumen de los checks fallidos y no el payload completo.
#[test]
fn failed_check_suite_updates_the_pr_issue_with_failed_checks() {
    let e = event(
        EventSource::Github,
        "check_suite.completed",
        pr_subject(),
        serde_json::json!({
            "conclusion": "failure",
            "failed": true,
            "check_suite_id": 5,
            "head_sha": "abc",
            "checks_url": "https://ci/1",
            "noise": "no debería viajar",
        }),
    );
    let Decision::UpdateIssue {
        rule,
        target,
        role,
        class,
        summary,
        ..
    } = table().route(&e, 7)
    else {
        panic!("se esperaba update_issue");
    };
    assert_eq!(rule, "ci-failed-on-pr");
    assert_eq!(target.fingerprint(), Some("github:pr:acme/api#12"));
    assert_eq!((role.as_str(), class.as_str()), ("dev", "ci"));
    assert_eq!(summary["seq"], 7);
    assert_eq!(summary["fields"]["payload.checks_url"], "https://ci/1");
    assert!(summary["fields"].get("payload.noise").is_none());
    assert!(!summary.to_string().contains("no debería viajar"));

    let green = event(
        EventSource::Github,
        "check_suite.completed",
        pr_subject(),
        serde_json::json!({"conclusion": "success"}),
    );
    assert!(matches!(table().route(&green, 8), Decision::Ignore { .. }));
}

#[test]
fn unknown_kind_is_unmatched() {
    let e = event(
        EventSource::Hook,
        "inventado.algo",
        Subject::default(),
        serde_json::json!({}),
    );
    assert_eq!(table().route(&e, 1), Decision::Unmatched);
}

/// Criterio 4 de E2-S1 (parte pura): un evento de GitHub marcado por ingress como del propio
/// actor (`subject.self_actor`) se anota aunque la regla pida `update_issue`. La marca no se
/// puede falsificar: `payload.actor` no tiene efecto y `subject.self_actor` solo vale para
/// fuentes que verifican al emisor (QA, ADR-0020).
#[test]
fn own_actor_events_are_always_annotations() {
    let router = table();
    let mut own = pr_subject();
    own.self_actor = true;
    let comment = event(
        EventSource::Github,
        "issue_comment.created",
        own,
        serde_json::json!({"author": "agentkernel-bot", "body": "listo"}),
    );
    let Decision::Annotate {
        rule,
        fingerprint,
        own_actor,
        ..
    } = router.route(&comment, 3)
    else {
        panic!("se esperaba annotate");
    };
    assert!(own_actor);
    assert_eq!(rule.as_deref(), Some("pr-comment"));
    assert_eq!(fingerprint.as_deref(), Some("github:pr:acme/api#12"));

    let internal_own = Subject {
        self_actor: true,
        ..Subject::default()
    };
    let unknown = event(
        EventSource::Internal,
        "inventado",
        internal_own,
        serde_json::json!({}),
    );
    assert!(matches!(
        router.route(&unknown, 5),
        Decision::Annotate {
            own_actor: true,
            rule: None,
            ..
        }
    ));
}

#[test]
fn own_actor_mark_cannot_be_forged() {
    let router = table();
    let alert_subject = |self_actor| Subject {
        service: Some("api".into()),
        fingerprint: Some("f".into()),
        self_actor,
        ..Subject::default()
    };
    // Una alerta critical con `payload.actor = "self"` crea su issue igual.
    let by_payload = event(
        EventSource::Alertmanager,
        "alert.firing",
        alert_subject(false),
        serde_json::json!({"actor": "self", "alertname": "x", "severity": "critical", "summary": ""}),
    );
    assert!(
        matches!(router.route(&by_payload, 4), Decision::CreateIssue { ref rule, .. } if rule == "incident-critical")
    );
    // Y con `subject.self_actor = true` desde alertmanager, también: esa fuente no verifica.
    let by_subject = event(
        EventSource::Alertmanager,
        "alert.firing",
        alert_subject(true),
        serde_json::json!({"alertname": "x", "severity": "critical", "summary": ""}),
    );
    assert!(matches!(
        router.route(&by_subject, 5),
        Decision::CreateIssue { .. }
    ));
    for source in [EventSource::Grafana, EventSource::Hook] {
        let mut e = by_subject.clone();
        e.source = source;
        assert!(!ak_rules::is_own_actor(&e), "{source:?}");
    }
    // Un comentario de GitHub con `payload.actor = "self"` pero sin la marca de ingress es trabajo.
    let forged = event(
        EventSource::Github,
        "issue_comment.created",
        pr_subject(),
        serde_json::json!({"actor": "self", "author": "x", "body": "y"}),
    );
    assert!(matches!(
        router.route(&forged, 6),
        Decision::UpdateIssue { .. }
    ));
}

/// Los `check_run.completed` fallidos y su `check_suite.completed` comparten clave de
/// agrupación (`check_suite_id`): salen en un solo job.
#[test]
fn failed_check_runs_share_the_suite_coalesce_key() {
    let router = table();
    let run = event(
        EventSource::Github,
        "check_run.completed",
        pr_subject(),
        serde_json::json!({"conclusion": "failure", "failed": true, "check_suite_id": 77, "name": "test"}),
    );
    let suite = event(
        EventSource::Github,
        "check_suite.completed",
        pr_subject(),
        serde_json::json!({"conclusion": "failure", "failed": true, "check_suite_id": 77}),
    );
    for e in [run, suite] {
        let Decision::UpdateIssue { coalesce_key, .. } = router.route(&e, 1) else {
            panic!("{}", e.kind.as_str());
        };
        assert_eq!(coalesce_key.as_deref(), Some("ci:suite:77"));
    }
}

#[test]
fn operator_request_takes_its_fields_from_the_payload() {
    let e = event(
        EventSource::Internal,
        "issue.requested",
        Subject::default(),
        serde_json::json!({"role": "dev", "title": "T", "body": "B", "priority": 7, "max_attempts": 50}),
    );
    let Decision::CreateIssue { draft, .. } = table().route(&e, 1) else {
        panic!("se esperaba create_issue");
    };
    assert_eq!(
        (
            draft.role.as_str(),
            draft.title.as_str(),
            draft.body.as_str()
        ),
        ("dev", "T", "B")
    );
    assert_eq!((draft.priority, draft.risk), (7, RiskClass::R1));
    assert_eq!(draft.max_attempts, 20, "acotado al tope de la base");
    assert_eq!(draft.fingerprint, None);

    // Un pedido externo con el mismo `kind` no es de confianza: no aplica la regla.
    let external = event(
        EventSource::Hook,
        "issue.requested",
        Subject::default(),
        serde_json::json!({"role": "dev", "title": "T", "body": "B", "priority": 7, "max_attempts": 3}),
    );
    assert_eq!(table().route(&external, 2), Decision::Unmatched);
}

/// La clase urgente siempre tiene ventana 0; el resto, la configurada por rol y clase.
#[test]
fn windows_by_role_and_class() {
    let router = table();
    assert_eq!(router.window_secs("dev", "ci"), 300);
    assert_eq!(router.window_secs("sre", "incident"), 60);
    assert_eq!(router.window_secs("sre", "urgent"), 0);
    assert_eq!(router.window_secs("dev", "desconocida"), 0);
}

/// El arranque falla con una regla inválida.
#[test]
fn invalid_tables_fail_at_startup() {
    let base = r#"
        [[rule]]
        name = "r"
        kind = "x.y"
        action = "update_issue"
        role = "dev"
        priority = 1
        risk = "R1"
        class = "ci"
        fingerprint = "f:{subject.repo}"
    "#;
    assert!(Router::from_toml(base).is_ok());
    for severity in ["low", "normal", "high", "critical"] {
        let text =
            format!("{base}\n        severity = \"{severity}\"\n        human_mention = true");
        assert!(Router::from_toml(&text).is_ok(), "{severity}");
    }
    // La huella de la tabla cambia con el texto (el reconciliador distingue un cambio de tabla).
    let other = Router::from_toml(&base.replace("priority = 1", "priority = 2")).unwrap();
    assert_ne!(
        Router::from_toml(base).unwrap().table_hash(),
        other.table_hash()
    );
    assert_eq!(other.table_hash().len(), 16);
    let cases = [
        // falta el rol
        base.replace("role = \"dev\"", ""),
        // falta la prioridad
        base.replace("priority = 1", ""),
        // riesgo inválido
        base.replace("\"R1\"", "\"R9\""),
        // acción desconocida
        base.replace("update_issue", "borrar_todo"),
        // campo desconocido
        format!("{base}\n        extra = 1"),
        // plantilla inválida
        base.replace("{subject.repo}", "{subject.owner}"),
        // kind inválido
        base.replace("x.y", "x*y"),
        // sin huella en update_issue
        base.replace("fingerprint = \"f:{subject.repo}\"", ""),
        // nombre repetido
        format!("{base}\n{base}"),
        // ignore sin motivo
        "[[rule]]\nname = \"i\"\nkind = \"a\"\naction = \"ignore\"".to_owned(),
        // ignore con campos de trabajo
        "[[rule]]\nname = \"i\"\nkind = \"a\"\naction = \"ignore\"\nreason = \"x\"\nrole = \"dev\""
            .to_owned(),
        // ventana urgente > 0
        "[[window]]\nrole = \"dev\"\nclass = \"urgent\"\nsecs = 5".to_owned(),
        // ventana > 24 h
        "[[window]]\nrole = \"dev\"\nclass = \"ci\"\nsecs = 90000".to_owned(),
        // condición sobre una ruta inválida
        base.replace("action =", "when = { \"nope\" = \"x\" }\n        action ="),
        // fuente desconocida
        base.replace("action =", "source = \"jira\"\n        action ="),
        // severidad desconocida (E2-S4)
        format!("{base}\n        severity = \"urgentisima\""),
        // mención humana que no es booleana
        format!("{base}\n        human_mention = \"si\""),
        // severidad en una regla que no crea trabajo
        "[[rule]]\nname = \"i\"\nkind = \"a\"\naction = \"ignore\"\nreason = \"x\"\nseverity = \"high\""
            .to_owned(),
        base.replace("update_issue", "annotate") + "\n        human_mention = true",
    ];
    for (i, text) in cases.iter().enumerate() {
        let err = Router::from_toml(text).err();
        assert!(
            matches!(
                err,
                Some(ConfigError::Parse(_) | ConfigError::Rule { .. } | ConfigError::Window { .. })
            ),
            "caso {i} debería fallar:\n{text}"
        );
    }
}

/// E7-S4: un comentario humano va al issue por id (los pedidos de un operador no tienen huella).
/// Sin mención respeta la ventana del rol; con mención es urgente y cuenta como mención humana.
#[test]
fn human_comments_target_the_issue_by_id_and_mentions_skip_the_window() {
    let issue = Uuid::from_u128(42);
    for path in [fixtures().join("routing.toml"), production_table_path()] {
        let router = Router::load(&path).unwrap();
        let comment = |mention: bool| {
            event(
                EventSource::Slack,
                "comment.human",
                Subject::default(),
                serde_json::json!({"issue_id": issue, "role": "dev", "text": "ojo", "mention": mention}),
            )
        };
        let Decision::UpdateIssue {
            rule,
            target,
            class,
            human_mention,
            summary,
            ..
        } = router.route(&comment(false), 1)
        else {
            panic!("se esperaba update_issue");
        };
        assert_eq!(rule, "human-comment");
        assert_eq!(target, ak_rules::UpdateTarget::Issue(issue));
        assert!(!human_mention);
        assert_eq!(router.window_secs("dev", &class), 600);
        assert_eq!(summary["fields"]["payload.text"], "ojo");
        let Decision::UpdateIssue {
            rule,
            class,
            human_mention,
            ..
        } = router.route(&comment(true), 2)
        else {
            panic!("se esperaba update_issue");
        };
        assert_eq!(rule, "human-comment-mention");
        assert!(human_mention);
        assert_eq!(router.window_secs("dev", &class), 0);
        // Un id que no es uuid: la regla no aplica.
        let bad = event(
            EventSource::Slack,
            "comment.human",
            Subject::default(),
            serde_json::json!({"issue_id": "no-es-uuid", "role": "dev", "mention": false}),
        );
        assert_eq!(router.route(&bad, 3), Decision::Unmatched);
    }
}

#[test]
fn issue_target_is_only_for_update_issue_and_excludes_fingerprint() {
    let rule = |extra: &str, action: &str| {
        format!(
            "[[rule]]\nname = \"r\"\nkind = \"comment.human\"\naction = \"{action}\"\nrole = \"dev\"\n\
             priority = 1\nrisk = \"R1\"\nclass = \"c\"\n{extra}\n"
        )
    };
    assert!(Router::from_toml(&rule("issue = \"{payload.issue_id}\"", "update_issue")).is_ok());
    for (extra, action) in [
        (
            "issue = \"{payload.issue_id}\"\nfingerprint = \"x\"",
            "update_issue",
        ),
        ("issue = \"{payload.issue_id}\"", "annotate"),
        (
            "issue = \"{payload.issue_id}\"\ntitle = \"t\"",
            "create_issue",
        ),
    ] {
        assert!(
            matches!(
                Router::from_toml(&rule(extra, action)),
                Err(ConfigError::Rule { .. })
            ),
            "{action}: {extra}"
        );
    }
}

fn both_tables() -> [(PathBuf, Router); 2] {
    [fixtures().join("routing.toml"), production_table_path()].map(|path| {
        let router = Router::load(&path).unwrap();
        (path, router)
    })
}

/// ADR-0077 §4.3: orden y precedencia de `pr_review.submitted` en ambas tablas.
#[test]
fn pr_review_routing_follows_adr_0077_table() {
    for (path, router) in both_tables() {
        let label = path.display();

        // Aprobación siempre gana sobre las demás reglas (confiable o no).
        for trusted in [true, false] {
            let approved = event(
                EventSource::Github,
                "pr_review.submitted",
                pr_subject(),
                serde_json::json!({
                    "author": "ana",
                    "author_trusted": trusted,
                    "body_empty": true,
                    "state": "approved",
                    "body": null,
                    "html_url": "https://github.com/acme/api/pull/12#r1"
                }),
            );
            assert!(
                matches!(
                    router.route(&approved, 1),
                    Decision::Annotate {
                        rule: Some(ref r),
                        own_actor: false,
                        ..
                    } if r == "pr-review-approved"
                ),
                "{label} approved trusted={trusted}"
            );
        }

        // Autor no confiable o bot → anota (`pr-review-untrusted`), no despierta.
        let untrusted = event(
            EventSource::Github,
            "pr_review.submitted",
            pr_subject(),
            serde_json::json!({
                "author": "externo",
                "author_trusted": false,
                "body_empty": false,
                "state": "changes_requested",
                "body": "cambiar esto",
                "html_url": "https://github.com/acme/api/pull/12#r2"
            }),
        );
        assert!(
            matches!(
                router.route(&untrusted, 2),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-review-untrusted"
            ),
            "{label} untrusted"
        );

        // Revisión `commented` sin cuerpo de autor confiable → anota (`pr-review-empty-comment`).
        let empty_comment = event(
            EventSource::Github,
            "pr_review.submitted",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "author_trusted": true,
                "body_empty": true,
                "state": "commented",
                "body": "",
                "html_url": "https://github.com/acme/api/pull/12#r3"
            }),
        );
        assert!(
            matches!(
                router.route(&empty_comment, 3),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-review-empty-comment"
            ),
            "{label} empty comment"
        );

        // Revisión confiable con `changes_requested` (con o sin cuerpo general) o `commented`
        // con cuerpo → despierta por `pr-review`.
        for (state, body_empty, body) in [
            (
                "changes_requested",
                false,
                serde_json::json!("falta un test"),
            ),
            ("changes_requested", true, serde_json::Value::Null),
            ("commented", false, serde_json::json!("revisar timeout")),
        ] {
            let trusted = event(
                EventSource::Github,
                "pr_review.submitted",
                pr_subject(),
                serde_json::json!({
                    "author": "ana",
                    "author_trusted": true,
                    "body_empty": body_empty,
                    "state": state,
                    "body": body,
                    "html_url": "https://github.com/acme/api/pull/12#r4"
                }),
            );
            let Decision::UpdateIssue {
                rule,
                target,
                role,
                class,
                human_mention,
                ..
            } = router.route(&trusted, 4)
            else {
                panic!("{label} {state} body_empty={body_empty}: se esperaba update_issue");
            };
            assert_eq!(rule, "pr-review");
            assert_eq!(target.fingerprint(), Some("github:pr:acme/api#12"));
            assert_eq!((role.as_str(), class.as_str()), ("dev", "review"));
            assert!(human_mention);
        }

        // Sin `author_trusted` → falla cerrado en `pr-review-fallback`.
        let missing = event(
            EventSource::Github,
            "pr_review.submitted",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "state": "changes_requested",
                "body": "sin campo de confianza",
                "html_url": "https://github.com/acme/api/pull/12#r5"
            }),
        );
        assert!(
            matches!(
                router.route(&missing, 5),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-review-fallback"
            ),
            "{label} fallback"
        );
    }
}

/// ADR-0077 §4.3: orden y respaldo fail-closed de `pr_comment.created` en ambas tablas.
#[test]
fn pr_comment_routing_follows_adr_0077_table() {
    for (path, router) in both_tables() {
        let label = path.display();

        let untrusted = event(
            EventSource::Github,
            "pr_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "externo",
                "author_trusted": false,
                "body": "hola",
                "html_url": "https://github.com/acme/api/pull/12#c1"
            }),
        );
        assert!(
            matches!(
                router.route(&untrusted, 1),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-comment-untrusted"
            ),
            "{label} untrusted"
        );

        let trusted = event(
            EventSource::Github,
            "pr_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "author_trusted": true,
                "body": "agregar test",
                "html_url": "https://github.com/acme/api/pull/12#c2"
            }),
        );
        let Decision::UpdateIssue {
            rule,
            target,
            role,
            class,
            ..
        } = router.route(&trusted, 2)
        else {
            panic!("{label} trusted: se esperaba update_issue");
        };
        assert_eq!(rule, "pr-review-comment");
        assert_eq!(target.fingerprint(), Some("github:pr:acme/api#12"));
        assert_eq!((role.as_str(), class.as_str()), ("dev", "review"));

        let missing = event(
            EventSource::Github,
            "pr_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "body": "sin campo de confianza",
                "html_url": "https://github.com/acme/api/pull/12#c3"
            }),
        );
        assert!(
            matches!(
                router.route(&missing, 3),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-comment-fallback"
            ),
            "{label} fallback"
        );
    }
}

/// ADR-0077 §4.3: comentarios inline `pr_review_comment.*` en ambas tablas.
#[test]
fn pr_review_comment_routing_follows_adr_0077_table() {
    for (path, router) in both_tables() {
        let label = path.display();

        let untrusted = event(
            EventSource::Github,
            "pr_review_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "externo",
                "author_trusted": false,
                "path": "src/lib.rs",
                "line": 45,
                "diff_hunk": "@@ -42,3 +42,4 @@",
                "body": "nit",
                "html_url": "https://github.com/acme/api/pull/12#discussion_r1"
            }),
        );
        assert!(
            matches!(
                router.route(&untrusted, 1),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-inline-comment-untrusted"
            ),
            "{label} untrusted"
        );

        let trusted = event(
            EventSource::Github,
            "pr_review_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "author_trusted": true,
                "path": "src/payments/client.rs",
                "line": 45,
                "diff_hunk": "@@ -42,3 +42,4 @@\n+retry()",
                "body": "acotar reintentos a 5xx",
                "html_url": "https://github.com/acme/api/pull/12#discussion_r2"
            }),
        );
        let Decision::UpdateIssue {
            rule,
            target,
            role,
            class,
            human_mention,
            summary,
            ..
        } = router.route(&trusted, 2)
        else {
            panic!("{label} trusted: se esperaba update_issue");
        };
        assert_eq!(rule, "pr-inline-comment");
        assert_eq!(target.fingerprint(), Some("github:pr:acme/api#12"));
        assert_eq!((role.as_str(), class.as_str()), ("dev", "review"));
        assert!(human_mention);
        assert_eq!(summary["fields"]["payload.author"], "ana");
        assert_eq!(summary["fields"]["payload.path"], "src/payments/client.rs");
        assert_eq!(summary["fields"]["payload.line"], 45);
        assert_eq!(
            summary["fields"]["payload.diff_hunk"],
            "@@ -42,3 +42,4 @@\n+retry()"
        );
        assert_eq!(summary["fields"]["payload.body"], "acotar reintentos a 5xx");
        assert_eq!(
            summary["fields"]["payload.html_url"],
            "https://github.com/acme/api/pull/12#discussion_r2"
        );

        // Comentario sobre el archivo entero (sin línea ni diff_hunk) de autor confiable →
        // despierta por `pr-inline-comment`.
        let file_level = event(
            EventSource::Github,
            "pr_review_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "author_trusted": true,
                "path": "src/payments/client.rs",
                "line": null,
                "diff_hunk": null,
                "body": "dividir este módulo",
                "html_url": "https://github.com/acme/api/pull/12#discussion_r2b"
            }),
        );
        let Decision::UpdateIssue {
            rule,
            target,
            role,
            class,
            human_mention,
            summary,
            ..
        } = router.route(&file_level, 20)
        else {
            panic!("{label} file-level: se esperaba update_issue");
        };
        assert_eq!(rule, "pr-inline-comment");
        assert_eq!(target.fingerprint(), Some("github:pr:acme/api#12"));
        assert_eq!((role.as_str(), class.as_str()), ("dev", "review"));
        assert!(human_mention);
        assert_eq!(summary["fields"]["payload.path"], "src/payments/client.rs");
        assert_eq!(summary["fields"]["payload.body"], "dividir este módulo");

        let missing = event(
            EventSource::Github,
            "pr_review_comment.created",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "path": "src/lib.rs",
                "line": 10,
                "diff_hunk": "@@ -1 +1 @@",
                "body": "sin campo de confianza",
                "html_url": "https://github.com/acme/api/pull/12#discussion_r3"
            }),
        );
        assert!(
            matches!(
                router.route(&missing, 3),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-inline-comment-fallback"
            ),
            "{label} fallback"
        );

        for kind in ["pr_review_comment.edited", "pr_review_comment.deleted"] {
            let other = event(
                EventSource::Github,
                kind,
                pr_subject(),
                serde_json::json!({"author": "ana", "author_trusted": true}),
            );
            assert!(
                matches!(
                    router.route(&other, 4),
                    Decision::Ignore { ref rule, .. } if rule == "pr-review-comment-other"
                ),
                "{label} {kind}"
            );
        }

        // Eco propio en comentario inline → se anota con own_actor = true.
        let mut own = pr_subject();
        own.self_actor = true;
        let echo = event(
            EventSource::Github,
            "pr_review_comment.created",
            own,
            serde_json::json!({
                "author": "agentkernel[bot]",
                "author_trusted": false,
                "path": "src/lib.rs",
                "line": 10,
                "body": "resuelto"
            }),
        );
        assert!(
            matches!(
                router.route(&echo, 5),
                Decision::Annotate {
                    own_actor: true,
                    ..
                }
            ),
            "{label} own_actor"
        );
    }
}

/// ADR-0077 §5: `pr_watch.*` internos se ignoran; externos no coinciden.
#[test]
fn pr_watch_internal_events_are_ignored() {
    for (path, router) in both_tables() {
        let label = path.display();
        for kind in [
            "pr_watch.waiting",
            "pr_watch.merged",
            "pr_watch.closed",
            "pr_watch.blocked",
            "pr_watch.superseded",
            "pr_watch.stale",
        ] {
            let internal = event(
                EventSource::Internal,
                kind,
                Subject::default(),
                serde_json::json!({"repo": "acme/api", "pr": 12}),
            );
            assert!(
                matches!(
                    router.route(&internal, 1),
                    Decision::Ignore { ref rule, .. } if rule == "pr-watches"
                ),
                "{label} {kind}"
            );
        }
        let external = event(
            EventSource::Hook,
            "pr_watch.stale",
            Subject::default(),
            serde_json::json!({"repo": "acme/api", "pr": 12}),
        );
        assert_eq!(router.route(&external, 2), Decision::Unmatched, "{label}");
    }
}

/// H3 (ADR-0077 §4.3): `review.state = "APPROVED"` en mayúsculas se normaliza a `"approved"`
/// en ingress y gana `pr-review-approved` (anota, no despierta) en ambas tablas.
#[test]
fn github_uppercase_approved_review_normalizes_and_annotates() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../ingress/fixtures/github/pull_request_review.submitted.json");
    let mut body: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture_path).unwrap()).unwrap();
    body["review"]["state"] = serde_json::json!("APPROVED");
    let normalized = ak_ingress::normalize_github(
        "pull_request_review",
        "delivery-approved-upper",
        &serde_json::to_vec(&body).unwrap(),
        &ak_ingress::SelfIdentity::new(["agentkernel[bot]".to_string()], vec![777_777]),
        &ak_ingress::EventContext {
            id: EventId::from_uuid(Uuid::new_v4()),
            tenant: TenantId::INTERNAL,
            correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
            received_at: DateTime::from_timestamp(1_791_460_800, 0).unwrap(),
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(normalized.payload["state"], "approved");

    for (path, router) in both_tables() {
        let label = path.display();
        assert!(
            matches!(
                router.route(&normalized, 1),
                Decision::Annotate {
                    rule: Some(ref r),
                    own_actor: false,
                    ..
                } if r == "pr-review-approved"
            ),
            "{label} APPROVED"
        );
    }
}

/// H4 (ADR-0022): `budget.*` y `breaker.*` internos se ignoran en ambas tablas; externos no coinciden.
#[test]
fn budget_and_breaker_internal_events_are_ignored() {
    for (path, router) in both_tables() {
        let label = path.display();
        for (kind, expected_rule) in [
            ("budget.set", "budgets"),
            ("budget.soft_threshold", "budgets"),
            ("budget.exhausted", "budgets"),
            ("breaker.tripped", "breakers"),
            ("breaker.reset", "breakers"),
        ] {
            let internal = event(
                EventSource::Internal,
                kind,
                Subject::default(),
                serde_json::json!({"scope": "role", "role": "dev"}),
            );
            assert!(
                matches!(
                    router.route(&internal, 1),
                    Decision::Ignore { ref rule, .. } if rule == expected_rule
                ),
                "{label} {kind} => {:?}",
                router.route(&internal, 1)
            );
            let external = event(
                EventSource::Hook,
                kind,
                Subject::default(),
                serde_json::json!({"scope": "role", "role": "dev"}),
            );
            assert_eq!(
                router.route(&external, 2),
                Decision::Unmatched,
                "{label} externo {kind}"
            );
        }
    }
}

/// RH-27: una regla `ignore` con `kind = "*"` y `source = "gitlab"` atrapa cualquier `object_kind`
/// de GitLab sin regla específica sin afectar otras fuentes ni las reglas previas de GitLab;
/// `kind = "*"` sin `source` o con otra acción se rechaza al compilar.
#[test]
fn wildcard_ignore_rule_catches_unknown_gitlab_object_kinds() {
    let toml = r#"
[[rule]]
name = "gitlab-mr-comment"
kind = "pr_comment.created"
source = "gitlab"
action = "update_issue"
role = "dev"
priority = 40
risk = "R1"
class = "review"
fingerprint = "gitlab:pr:{subject.repo}#{subject.pr}"

[[rule]]
name = "gitlab-other"
kind = "*"
source = "gitlab"
action = "ignore"
reason = "object_kind de GitLab sin regla específica"
"#;
    let router = Router::from_toml(toml).unwrap();

    // Reglas específicas de GitLab siguen ganando antes del comodín.
    let comment = event(
        EventSource::Gitlab,
        "pr_comment.created",
        pr_subject(),
        serde_json::json!({"body": "revisá esto"}),
    );
    assert!(matches!(
        router.route(&comment, 1),
        Decision::UpdateIssue { ref rule, .. } if rule == "gitlab-mr-comment"
    ));

    // Cualquier object_kind sin regla de GitLab cae en `gitlab-other` (ignore, nunca unmatched).
    for unknown_kind in ["release.create", "feature_flag", "emoji.award", "member"] {
        let gl = event(
            EventSource::Gitlab,
            unknown_kind,
            Subject {
                repo: Some("acme/api".into()),
                ..Subject::default()
            },
            serde_json::json!({"action": null}),
        );
        assert!(
            matches!(
                router.route(&gl, 2),
                Decision::Ignore { ref rule, .. } if rule == "gitlab-other"
            ),
            "{unknown_kind}"
        );
    }

    // Otra fuente no coincide con el comodín de GitLab.
    let gh = event(
        EventSource::Github,
        "release.created",
        Subject::default(),
        serde_json::json!({}),
    );
    assert_eq!(router.route(&gh, 3), Decision::Unmatched);

    // `kind = "*"` sin `source` o con acción distinta de `ignore` se rechaza.
    let missing_source = r#"
[[rule]]
name = "too-broad"
kind = "*"
action = "ignore"
reason = "demasiado amplio"
"#;
    assert!(matches!(
        Router::from_toml(missing_source),
        Err(ConfigError::Rule { .. })
    ));

    let non_ignore = r#"
[[rule]]
name = "bad-create"
kind = "*"
source = "gitlab"
action = "create_issue"
role = "dev"
priority = 10
risk = "R1"
class = "review"
title = "x"
"#;
    assert!(matches!(
        Router::from_toml(non_ignore),
        Err(ConfigError::Rule { .. })
    ));

    // RH-27 r2 (B2): `kind = "*"` está prohibido para `internal` y `hook`.
    for forbidden_source in ["internal", "hook"] {
        let forbidden = format!(
            r#"
[[rule]]
name = "bad-{forbidden_source}"
kind = "*"
source = "{forbidden_source}"
action = "ignore"
reason = "no permitido"
"#
        );
        assert!(
            matches!(Router::from_toml(&forbidden), Err(ConfigError::Rule { .. })),
            "source = {forbidden_source} debería rechazarse con kind = \"*\""
        );
    }

    // RH-27 r2 (B2): ninguna regla posterior para la misma `source` (o sin `source`) puede
    // quedar sombreada por un `kind = "*"` incondicional (sin `when`).
    let shadowed_same_source = r#"
[[rule]]
name = "gitlab-other"
kind = "*"
source = "gitlab"
action = "ignore"
reason = "catch-all"

[[rule]]
name = "gitlab-late"
kind = "pr.opened"
source = "gitlab"
action = "ignore"
reason = "inalcanzable"
"#;
    assert!(matches!(
        Router::from_toml(shadowed_same_source),
        Err(ConfigError::Rule { ref rule, .. }) if rule == "gitlab-late"
    ));

    let shadowed_no_source = r#"
[[rule]]
name = "gitlab-other"
kind = "*"
source = "gitlab"
action = "ignore"
reason = "catch-all"

[[rule]]
name = "any-source-late"
kind = "pr.opened"
action = "ignore"
reason = "sombreada para gitlab"
"#;
    assert!(matches!(
        Router::from_toml(shadowed_no_source),
        Err(ConfigError::Rule { ref rule, .. }) if rule == "any-source-late"
    ));

    // Una regla posterior de otra fuente o tras un `kind = "*"` condicional (`when`) sí es válida.
    let other_source_after = r#"
[[rule]]
name = "gitlab-other"
kind = "*"
source = "gitlab"
action = "ignore"
reason = "catch-all"

[[rule]]
name = "github-ok"
kind = "pr.opened"
source = "github"
action = "ignore"
reason = "otra fuente"
"#;
    assert!(Router::from_toml(other_source_after).is_ok());

    let conditional_wildcard = r#"
[[rule]]
name = "gitlab-draft-ignore"
kind = "*"
source = "gitlab"
when = { "payload.action" = "draft" }
action = "ignore"
reason = "condicional"

[[rule]]
name = "gitlab-specific"
kind = "pr.opened"
source = "gitlab"
action = "ignore"
reason = "alcanzable"
"#;
    assert!(Router::from_toml(conditional_wildcard).is_ok());
}

/// RH-19 (H32): `alert.firing` con severidad `info` se ignora explícitamente y no crea issue;
/// `critical`, `error` y `warning` sí crean issue; una severidad desconocida no crea issue.
#[test]
fn alert_firing_filters_by_severity_and_ignores_info() {
    let alert_subject = || Subject {
        service: Some("api".into()),
        fingerprint: Some("fp-alert".into()),
        ..Subject::default()
    };
    for (path, router) in both_tables() {
        let label = path.display();
        for source in [EventSource::Alertmanager, EventSource::Grafana] {
            let info = event(
                source,
                "alert.firing",
                alert_subject(),
                serde_json::json!({
                    "alertname": "DeployNotice",
                    "severity": "info",
                    "annotations": {"summary": "deploy completado"},
                }),
            );
            assert!(
                matches!(
                    router.route(&info, 1),
                    Decision::Ignore { ref rule, .. } if rule == "incident-info"
                ),
                "{label} {source:?} info => {:?}",
                router.route(&info, 1)
            );

            for (sev, expected_rule, expected_class) in [
                ("critical", "incident-critical", "urgent"),
                ("error", "incident-error", "incident"),
                ("warning", "incident", "incident"),
            ] {
                let real = event(
                    source,
                    "alert.firing",
                    alert_subject(),
                    serde_json::json!({
                        "alertname": "HighLatency",
                        "severity": sev,
                        "annotations": {"summary": "p99 alto"},
                    }),
                );
                let Decision::CreateIssue { rule, draft, .. } = router.route(&real, 2) else {
                    panic!("{label} {source:?} {sev}: se esperaba create_issue");
                };
                assert_eq!(rule, expected_rule, "{label} {source:?} {sev}");
                assert_eq!(draft.role, "sre");
                assert_eq!(draft.class, expected_class);
            }

            let unknown = event(
                source,
                "alert.firing",
                alert_subject(),
                serde_json::json!({
                    "alertname": "Odd",
                    "severity": "debug",
                }),
            );
            assert_eq!(
                router.route(&unknown, 3),
                Decision::Unmatched,
                "{label} {source:?} severidad desconocida no debe crear issue"
            );
        }
    }
}

/// RH-19 (H23): las reglas `human-comment*` solo aceptan `slack`, `teams` e `internal` (las
/// fuentes que emite `POST /v1/issues/{id}/comments`); cualquier fuente externa falsificada no
/// actualiza el issue.
#[test]
fn human_comment_rules_filter_by_source_and_reject_forged_external_sources() {
    let issue = Uuid::from_u128(99);
    for (path, router) in both_tables() {
        let label = path.display();
        for (source, mention, expected_rule) in [
            (EventSource::Slack, false, "human-comment"),
            (EventSource::Slack, true, "human-comment-mention"),
            (EventSource::Teams, false, "human-comment-teams"),
            (EventSource::Teams, true, "human-comment-teams-mention"),
            (EventSource::Internal, false, "human-comment-internal"),
            (
                EventSource::Internal,
                true,
                "human-comment-internal-mention",
            ),
        ] {
            let e = event(
                source,
                "comment.human",
                Subject::default(),
                serde_json::json!({
                    "issue_id": issue,
                    "role": "sre",
                    "text": "revisar logs",
                    "mention": mention,
                    "by": "mikel",
                }),
            );
            let Decision::UpdateIssue {
                rule,
                target,
                role,
                human_mention,
                ..
            } = router.route(&e, 1)
            else {
                panic!("{label} {source:?} mention={mention}: se esperaba update_issue");
            };
            assert_eq!(rule, expected_rule, "{label} {source:?} mention={mention}");
            assert_eq!(target, ak_rules::UpdateTarget::Issue(issue));
            assert_eq!(role, "sre");
            assert_eq!(human_mention, mention);
        }

        // Fuentes externas falsificadas nunca actualizan el issue.
        for forged_source in [
            EventSource::Hook,
            EventSource::Github,
            EventSource::Alertmanager,
            EventSource::Grafana,
        ] {
            for mention in [false, true] {
                let forged = event(
                    forged_source,
                    "comment.human",
                    Subject::default(),
                    serde_json::json!({
                        "issue_id": issue,
                        "role": "dev",
                        "text": "inyectado",
                        "mention": mention,
                    }),
                );
                assert_eq!(
                    router.route(&forged, 2),
                    Decision::Unmatched,
                    "{label} {forged_source:?} mention={mention}"
                );
            }
        }

        // Desde GitLab cae en `gitlab-other` (ignore), nunca en `update_issue`.
        let forged_gitlab = event(
            EventSource::Gitlab,
            "comment.human",
            Subject::default(),
            serde_json::json!({
                "issue_id": issue,
                "role": "dev",
                "text": "inyectado",
                "mention": true,
            }),
        );
        assert!(
            matches!(
                router.route(&forged_gitlab, 3),
                Decision::Ignore { ref rule, .. } if rule == "gitlab-other"
            ),
            "{label} gitlab forged comment"
        );
    }
}

/// RH-19 (H23): la ventana de `human_comment` aplica a todos los roles (no solo `dev`), mientras
/// que las menciones (`urgent`) siguen en 0 y una ventana específica de rol prevalece sobre `*`.
#[test]
fn human_comment_window_applies_to_all_roles() {
    for (path, router) in both_tables() {
        let label = path.display();
        for role in [
            "dev",
            "sre",
            "reviewer",
            "security",
            "planner",
            "auditor",
            "custom-role",
        ] {
            assert_eq!(
                router.window_secs(role, "human_comment"),
                600,
                "{label} role={role}"
            );
            assert_eq!(router.window_secs(role, "urgent"), 0, "{label} role={role}");
        }
    }

    // Una ventana específica de rol gana sobre el respaldo `role = "*"`.
    let custom = Router::from_toml(
        r#"
[[window]]
role = "*"
class = "human_comment"
secs = 600

[[window]]
role = "sre"
class = "human_comment"
secs = 120
"#,
    )
    .unwrap();
    assert_eq!(custom.window_secs("sre", "human_comment"), 120);
    assert_eq!(custom.window_secs("dev", "human_comment"), 600);
    assert_eq!(custom.window_secs("reviewer", "human_comment"), 600);
}

/// RH-27: en ambas tablas de ruteo (`policies/routing.toml` y `fixtures/routing.toml`),
/// `gitlab-other` atrapa cualquier `object_kind` desconocido de GitLab sin sombrear ninguna regla
/// existente de GitLab ni afectar otras fuentes.
#[test]
fn production_and_fixture_tables_route_unknown_gitlab_kinds_to_gitlab_other() {
    for (path, router) in both_tables() {
        let label = path.display();

        // object_kind desconocidos de GitLab → `gitlab-other` (ignore, nunca unmatched).
        for unknown_kind in ["release.create", "feature_flag", "emoji.award", "member"] {
            let gl = event(
                EventSource::Gitlab,
                unknown_kind,
                Subject {
                    repo: Some("acme/api".into()),
                    ..Subject::default()
                },
                serde_json::json!({"action": null}),
            );
            assert!(
                matches!(
                    router.route(&gl, 1),
                    Decision::Ignore { ref rule, .. } if rule == "gitlab-other"
                ),
                "{label} {unknown_kind} => {:?}",
                router.route(&gl, 1)
            );
        }

        // Reglas específicas de GitLab y reglas sin `source` siguen ganando antes de `gitlab-other`.
        let gl_comment = event(
            EventSource::Gitlab,
            "pr_comment.created",
            pr_subject(),
            serde_json::json!({"author": "ana", "body": "revisar", "html_url": "https://gl/1"}),
        );
        assert!(
            matches!(
                router.route(&gl_comment, 2),
                Decision::UpdateIssue { ref rule, .. } if rule == "gitlab-mr-comment"
            ),
            "{label} gitlab-mr-comment"
        );

        let gl_pr_open = event(
            EventSource::Gitlab,
            "pr.opened",
            pr_subject(),
            serde_json::json!({"action": "open"}),
        );
        assert!(
            matches!(
                router.route(&gl_pr_open, 3),
                Decision::Ignore { ref rule, .. } if rule == "pr-lifecycle"
            ),
            "{label} pr-lifecycle"
        );

        // Otra fuente desconocida sigue siendo `Unmatched`.
        let gh_unknown = event(
            EventSource::Github,
            "release.created",
            Subject::default(),
            serde_json::json!({}),
        );
        assert_eq!(router.route(&gh_unknown, 4), Decision::Unmatched, "{label}");
    }
}
