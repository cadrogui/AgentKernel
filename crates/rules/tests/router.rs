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
