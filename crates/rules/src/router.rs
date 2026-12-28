//! Tabla de ruteo (Content-Based Router, E2-S1): reglas declarativas en TOML compiladas a tipos
//! al arrancar. Decidir es una función pura del evento; aplicar la decisión es de
//! [`crate::RouterConsumer`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;

use ak_domain::{CanonicalEvent, EventSource, RiskClass};
use ak_store::issue_events::Severity;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::template::{Path, Template, source_name};

/// Clase reservada: su ventana es siempre 0 (se despacha sin esperar).
pub const URGENT_CLASS: &str = "urgent";
/// Ventana máxima de coalescing (la base la limita igual).
pub const MAX_WINDOW_SECS: u32 = 86_400;
const MAX_ISSUE_ATTEMPTS: i64 = 20;
const DEFAULT_ISSUE_ATTEMPTS: u32 = 3;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("no se pudo leer {path}: {message}")]
    Read { path: String, message: String },
    #[error("tabla de ruteo inválida: {0}")]
    Parse(String),
    #[error("regla {rule:?}: {message}")]
    Rule { rule: String, message: String },
    #[error("ventana {role}/{class}: {message}")]
    Window {
        role: String,
        class: String,
        message: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    #[serde(default, rename = "rule")]
    rules: Vec<RawRule>,
    #[serde(default, rename = "window")]
    windows: Vec<RawWindow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindow {
    role: String,
    class: String,
    secs: u32,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RawAction {
    CreateIssue,
    UpdateIssue,
    Annotate,
    Ignore,
    DirectAction,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawInt {
    Fixed(i64),
    Template(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    name: String,
    kind: String,
    source: Option<EventSource>,
    #[serde(default)]
    when: BTreeMap<String, String>,
    action: RawAction,
    role: Option<String>,
    priority: Option<RawInt>,
    risk: Option<RiskClass>,
    class: Option<String>,
    title: Option<String>,
    body: Option<String>,
    fingerprint: Option<String>,
    /// Solo `update_issue`: plantilla del id del issue destino (en lugar de la huella).
    issue: Option<String>,
    max_attempts: Option<RawInt>,
    summary: Option<Vec<String>>,
    coalesce_key: Option<String>,
    procedure: Option<String>,
    reason: Option<String>,
    severity: Option<String>,
    human_mention: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KindPattern {
    Exact(String),
    /// `prefijo.*`
    Prefix(String),
    /// `*` (solo `action = "ignore"` con `source` explícita, RH-27)
    Any,
}

impl KindPattern {
    fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Err("kind vacío".into());
        }
        if text == "*" {
            return Ok(Self::Any);
        }
        match text.strip_suffix(".*") {
            Some(prefix) if !prefix.is_empty() && !prefix.contains('*') => {
                Ok(Self::Prefix(format!("{prefix}.")))
            }
            Some(_) => Err(format!("kind inválido {text:?}")),
            None if text.contains('*') => Err(format!(
                "kind inválido {text:?}: '*' solo como '.*' final o '*'"
            )),
            None => Ok(Self::Exact(text.to_owned())),
        }
    }

    fn matches(&self, kind: &str) -> bool {
        match self {
            Self::Exact(exact) => kind == exact,
            Self::Prefix(prefix) => kind.starts_with(prefix.as_str()),
            Self::Any => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IntSpec {
    Fixed(i64),
    Template(Template),
}

impl IntSpec {
    fn compile(raw: Option<RawInt>, default: i64) -> Result<Self, String> {
        Ok(match raw {
            None => Self::Fixed(default),
            Some(RawInt::Fixed(n)) => Self::Fixed(n),
            Some(RawInt::Template(t)) => Self::Template(Template::parse(&t)?),
        })
    }

    fn eval(&self, event: &CanonicalEvent) -> Option<i64> {
        match self {
            Self::Fixed(n) => Some(*n),
            Self::Template(t) => t.render(event)?.trim().parse().ok(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    role: Template,
    priority: IntSpec,
    risk: RiskClass,
    class: String,
    key: TargetKey,
    severity: Severity,
    human_mention: bool,
}

/// Cómo encuentra una regla su issue destino.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TargetKey {
    /// El issue activo con esa huella.
    Fingerprint(Template),
    /// El issue activo con ese id (solo `update_issue`; p. ej. un comentario humano, E7-S4).
    Issue(Template),
}

/// Issue destino de un `update_issue` ya evaluado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateTarget {
    Fingerprint(String),
    Issue(uuid::Uuid),
}

impl UpdateTarget {
    pub fn fingerprint(&self) -> Option<&str> {
        match self {
            Self::Fingerprint(fp) => Some(fp),
            Self::Issue(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleAction {
    CreateIssue {
        role: Template,
        priority: IntSpec,
        risk: RiskClass,
        class: String,
        title: Template,
        body: Option<Template>,
        fingerprint: Option<Template>,
        max_attempts: IntSpec,
        severity: Severity,
        human_mention: bool,
    },
    UpdateIssue(Target),
    Annotate(Target),
    Ignore {
        reason: String,
    },
    DirectAction {
        role: Template,
        priority: IntSpec,
        risk: RiskClass,
        procedure: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    name: String,
    kind: KindPattern,
    source: Option<EventSource>,
    when: Vec<(Path, String)>,
    summary: Option<Vec<(String, Path)>>,
    /// Clave de agrupación propia (p. ej. el `check_suite_id`); sin ella, `<clase>:<huella>`.
    coalesce_key: Option<Template>,
    action: RuleAction,
}

impl Rule {
    fn matches(&self, event: &CanonicalEvent) -> bool {
        self.kind.matches(event.kind.as_str())
            && self.source.is_none_or(|s| s == event.source)
            && self
                .when
                .iter()
                .all(|(path, expected)| path.scalar(event).as_deref() == Some(expected.as_str()))
    }

    fn coalesce_key(&self, event: &CanonicalEvent) -> Option<String> {
        self.coalesce_key
            .as_ref()
            .and_then(|t| t.render(event))
            .and_then(non_empty)
    }

    fn summary(&self, event: &CanonicalEvent, seq: i64) -> Value {
        let mut fields = Map::new();
        match &self.summary {
            None => {
                fields.insert("payload".into(), event.payload.clone());
            }
            Some(paths) => {
                for (name, path) in paths {
                    if let Some(value) = path.value(event) {
                        fields.insert(name.clone(), value);
                    }
                }
            }
        }
        serde_json::json!({
            "kind": event.kind.as_str(),
            "source": source_name(event.source),
            "seq": seq,
            "occurred_at": event.occurred_at,
            "subject": event.subject,
            "fields": fields,
        })
    }
}

/// Issue que pide crear una regla `create_issue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueDraft {
    pub role: String,
    pub title: String,
    pub body: String,
    pub priority: i32,
    pub risk: RiskClass,
    pub class: String,
    /// Con huella, si ya hay un issue activo con ella el evento se le suma en vez de crear otro.
    pub fingerprint: Option<String>,
    pub max_attempts: u32,
    /// Severidad y mención humana del evento: entran en la prioridad del job (E2-S4).
    pub severity: Severity,
    pub human_mention: bool,
}

/// Qué hacer con un evento. Puro: no toca la base.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    CreateIssue {
        rule: String,
        draft: IssueDraft,
        coalesce_key: Option<String>,
        summary: Value,
    },
    UpdateIssue {
        rule: String,
        target: UpdateTarget,
        role: String,
        class: String,
        coalesce_key: Option<String>,
        summary: Value,
        severity: Severity,
        human_mention: bool,
    },
    /// Se registra en el issue (si se encuentra) sin crear trabajo. `own_actor`: el evento lo
    /// causó el propio actor de la plataforma ([`is_own_actor`]), y por eso se anota aunque la
    /// regla pida otra cosa: nunca se asocia ni dispara `PendingEvents`.
    Annotate {
        rule: Option<String>,
        fingerprint: Option<String>,
        summary: Value,
        own_actor: bool,
    },
    Ignore {
        rule: String,
        reason: String,
    },
    /// Acción directa sin agente (procedimiento cristalizado). El ejecutor llega en la fase 3:
    /// por ahora la decisión queda registrada y no se ejecuta nada.
    DirectAction {
        rule: String,
        procedure: String,
        role: String,
        risk: RiskClass,
    },
    Unmatched,
}

impl Decision {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::CreateIssue { .. } => "create_issue",
            Self::UpdateIssue { .. } => "update_issue",
            Self::Annotate { .. } => "annotate",
            Self::Ignore { .. } => "ignore",
            Self::DirectAction { .. } => "direct_action",
            Self::Unmatched => "unmatched",
        }
    }

    /// Regla que decidió (ninguna para `unmatched` y para el eco propio sin regla).
    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::CreateIssue { rule, .. }
            | Self::UpdateIssue { rule, .. }
            | Self::Ignore { rule, .. }
            | Self::DirectAction { rule, .. } => Some(rule),
            Self::Annotate { rule, .. } => rule.as_deref(),
            Self::Unmatched => None,
        }
    }
}

/// Fuentes cuyo ingress puede verificar la identidad del emisor (login de la GitHub App o del
/// bot configurado, usuario de GitLab tras `X-Gitlab-Token`; los internos los escribe la
/// plataforma). Para las demás la marca se ignora.
pub const SELF_ACTOR_SOURCES: [EventSource; 3] = [
    EventSource::Github,
    EventSource::Gitlab,
    EventSource::Internal,
];

/// El evento lo causó la identidad del propio agente (comentario, push o review): contrato con
/// ingress (E1-S2), `subject.self_actor = true` escrito después de verificar al emisor, y solo
/// para [`SELF_ACTOR_SOURCES`]. `payload.actor` no tiene efecto: el payload no se verifica.
/// Ver ADR-0020.
pub fn is_own_actor(event: &CanonicalEvent) -> bool {
    event.subject.self_actor && SELF_ACTOR_SOURCES.contains(&event.source)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    rules: Vec<Rule>,
    windows: BTreeMap<(String, String), u32>,
    /// Huella del texto de la tabla (SHA-256, 16 hex): queda en cada resultado del router y el
    /// reconciliador distingue un cambio de tabla de una decisión falsa (ADR-0031).
    table_hash: String,
}

impl Router {
    pub fn load(path: &FsPath) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        Self::from_toml(&text)
    }

    /// Compila la tabla; falla con la primera regla o ventana inválida.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let raw: RawTable = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let mut names = BTreeSet::new();
        let mut rules = Vec::with_capacity(raw.rules.len());
        let mut unconditional_wildcards: Vec<(EventSource, String)> = Vec::new();
        for rule in raw.rules {
            let name = rule.name.clone();
            if name.trim().is_empty() {
                return Err(ConfigError::Parse("regla sin nombre".into()));
            }
            if !names.insert(name.clone()) {
                return Err(ConfigError::Rule {
                    rule: name,
                    message: "nombre repetido".into(),
                });
            }
            let compiled = compile_rule(rule).map_err(|message| ConfigError::Rule {
                rule: name.clone(),
                message,
            })?;
            if let Some((wild_source, wild_name)) =
                unconditional_wildcards.iter().find(|(wild_source, _)| {
                    compiled.source.is_none() || compiled.source == Some(*wild_source)
                })
            {
                let message = if compiled.source.is_some() {
                    format!(
                        "regla inalcanzable: sombreada por {wild_name:?} (kind = \"*\" sin when para source = {:?})",
                        source_name(*wild_source)
                    )
                } else {
                    format!(
                        "regla sin source sombreada para {:?} por {wild_name:?} (kind = \"*\" sin when)",
                        source_name(*wild_source)
                    )
                };
                return Err(ConfigError::Rule {
                    rule: name,
                    message,
                });
            }
            if compiled.kind == KindPattern::Any
                && compiled.when.is_empty()
                && let Some(source) = compiled.source
            {
                unconditional_wildcards.push((source, compiled.name.clone()));
            }
            rules.push(compiled);
        }
        let mut windows = BTreeMap::new();
        for w in raw.windows {
            let err = |message: &str| ConfigError::Window {
                role: w.role.clone(),
                class: w.class.clone(),
                message: message.to_owned(),
            };
            if w.role.trim().is_empty() || w.class.trim().is_empty() {
                return Err(err("rol y clase son obligatorios"));
            }
            if w.class == URGENT_CLASS && w.secs > 0 {
                return Err(err("la clase urgente siempre tiene ventana 0"));
            }
            if w.secs > MAX_WINDOW_SECS {
                return Err(err("ventana mayor a 24 h"));
            }
            if windows
                .insert((w.role.clone(), w.class.clone()), w.secs)
                .is_some()
            {
                return Err(err("ventana repetida"));
            }
        }
        let table_hash = hex::encode(Sha256::digest(text.as_bytes()))[..16].to_owned();
        Ok(Self {
            rules,
            windows,
            table_hash,
        })
    }

    pub fn table_hash(&self) -> &str {
        &self.table_hash
    }

    /// Ventana de coalescing del rol y la clase (0 si no está configurada o es urgente).
    /// Si no hay entrada específica para `(role, class)`, busca el respaldo `("*", class)`.
    pub fn window_secs(&self, role: &str, class: &str) -> u32 {
        if class == URGENT_CLASS {
            return 0;
        }
        self.windows
            .get(&(role.to_owned(), class.to_owned()))
            .or_else(|| self.windows.get(&("*".to_owned(), class.to_owned())))
            .copied()
            .unwrap_or(0)
    }

    /// Nombre de la primera regla que aplica al evento (sin evaluar plantillas). Para el test
    /// de cobertura: cada `kind` conocido tiene una regla o una exclusión explícita (`ignore`).
    pub fn first_rule_for(&self, event: &CanonicalEvent) -> Option<&str> {
        self.rules
            .iter()
            .find(|r| r.matches(event))
            .map(|r| r.name.as_str())
    }

    /// Decide qué hacer con el evento: la primera regla que aplica y cuyas plantillas se pueden
    /// evaluar. Un evento del propio actor siempre se anota.
    pub fn route(&self, event: &CanonicalEvent, seq: i64) -> Decision {
        let own_actor = is_own_actor(event);
        for rule in self.rules.iter().filter(|r| r.matches(event)) {
            let Some(decision) = decide(rule, event, seq) else {
                continue;
            };
            if !own_actor {
                return decision;
            }
            let fingerprint = match &decision {
                Decision::CreateIssue { draft, .. } => draft.fingerprint.clone(),
                Decision::UpdateIssue { target, .. } => target.fingerprint().map(str::to_owned),
                Decision::Annotate { fingerprint, .. } => fingerprint.clone(),
                Decision::Ignore { .. } | Decision::DirectAction { .. } | Decision::Unmatched => {
                    None
                }
            };
            return Decision::Annotate {
                rule: Some(rule.name.clone()),
                fingerprint,
                summary: rule.summary(event, seq),
                own_actor: true,
            };
        }
        if own_actor {
            return Decision::Annotate {
                rule: None,
                fingerprint: None,
                summary: Value::Null,
                own_actor: true,
            };
        }
        Decision::Unmatched
    }
}

/// `None` si falta algún valor que la regla necesita (la regla no aplica).
fn decide(rule: &Rule, event: &CanonicalEvent, seq: i64) -> Option<Decision> {
    let rule_name = rule.name.clone();
    Some(match &rule.action {
        RuleAction::CreateIssue {
            role,
            priority,
            risk,
            class,
            title,
            body,
            fingerprint,
            max_attempts,
            severity,
            human_mention,
        } => {
            let max_attempts = max_attempts.eval(event)?.clamp(1, MAX_ISSUE_ATTEMPTS);
            let draft = IssueDraft {
                role: non_empty(role.render(event)?)?,
                title: non_empty(title.render(event)?)?,
                body: match body {
                    Some(body) => body.render(event)?,
                    None => String::new(),
                },
                priority: i32::try_from(priority.eval(event)?).ok()?,
                risk: *risk,
                class: class.clone(),
                fingerprint: match fingerprint {
                    Some(f) => Some(non_empty(f.render(event)?)?),
                    None => None,
                },
                max_attempts: u32::try_from(max_attempts).ok()?,
                severity: *severity,
                human_mention: *human_mention,
            };
            Decision::CreateIssue {
                rule: rule_name,
                draft,
                coalesce_key: rule.coalesce_key(event),
                summary: rule.summary(event, seq),
            }
        }
        RuleAction::UpdateIssue(target) => {
            target.priority.eval(event)?;
            let key = match &target.key {
                TargetKey::Fingerprint(t) => {
                    UpdateTarget::Fingerprint(non_empty(t.render(event)?)?)
                }
                TargetKey::Issue(t) => UpdateTarget::Issue(t.render(event)?.trim().parse().ok()?),
            };
            Decision::UpdateIssue {
                rule: rule_name,
                target: key,
                role: non_empty(target.role.render(event)?)?,
                class: target.class.clone(),
                coalesce_key: rule.coalesce_key(event),
                summary: rule.summary(event, seq),
                severity: target.severity,
                human_mention: target.human_mention,
            }
        }
        RuleAction::Annotate(target) => Decision::Annotate {
            rule: Some(rule_name),
            fingerprint: Some(match &target.key {
                TargetKey::Fingerprint(t) => non_empty(t.render(event)?)?,
                // `compile_rule` no lo permite en annotate.
                TargetKey::Issue(_) => return None,
            }),
            summary: rule.summary(event, seq),
            own_actor: false,
        },
        RuleAction::Ignore { reason } => Decision::Ignore {
            rule: rule_name,
            reason: reason.clone(),
        },
        RuleAction::DirectAction {
            role,
            priority,
            risk,
            procedure,
        } => {
            priority.eval(event)?;
            Decision::DirectAction {
                rule: rule_name,
                procedure: procedure.clone(),
                role: non_empty(role.render(event)?)?,
                risk: *risk,
            }
        }
    })
}

fn non_empty(text: String) -> Option<String> {
    (!text.trim().is_empty()).then_some(text)
}

fn compile_rule(raw: RawRule) -> Result<Rule, String> {
    let kind = KindPattern::parse(&raw.kind)?;
    if kind == KindPattern::Any {
        if raw.action != RawAction::Ignore || raw.source.is_none() {
            return Err("kind \"*\" solo aplica a action = \"ignore\" con source explícita".into());
        }
        if matches!(raw.source, Some(EventSource::Internal | EventSource::Hook)) {
            return Err("kind \"*\" no aplica a source = \"internal\" ni \"hook\"".into());
        }
    }
    let when = raw
        .when
        .iter()
        .map(|(path, value)| Ok((Path::parse(path)?, value.clone())))
        .collect::<Result<Vec<_>, String>>()?;
    let summary = raw
        .summary
        .as_ref()
        .map(|paths| {
            paths
                .iter()
                .map(|p| Ok((p.clone(), Path::parse(p)?)))
                .collect::<Result<Vec<_>, String>>()
        })
        .transpose()?;
    let coalesce_key = match raw.action {
        RawAction::CreateIssue | RawAction::UpdateIssue => raw
            .coalesce_key
            .as_deref()
            .map(Template::parse)
            .transpose()?,
        RawAction::Annotate | RawAction::Ignore | RawAction::DirectAction => {
            if raw.coalesce_key.is_some() {
                return Err(format!("coalesce_key no aplica a {:?}", raw.action));
            }
            None
        }
    };

    let required = |value: &Option<String>, field: &str| -> Result<String, String> {
        value
            .clone()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| format!("{field} es obligatorio para {:?}", raw.action))
    };
    let forbid = |present: bool, field: &str| -> Result<(), String> {
        if present {
            Err(format!("{field} no aplica a {:?}", raw.action))
        } else {
            Ok(())
        }
    };
    let declared_risk = || {
        raw.risk
            .ok_or_else(|| format!("risk es obligatorio para {:?}", raw.action))
    };
    let declared_priority = |raw_priority: Option<RawInt>| -> Result<IntSpec, String> {
        match raw_priority {
            None => Err(format!("priority es obligatorio para {:?}", raw.action)),
            some => IntSpec::compile(some, 0),
        }
    };
    let severity = match raw.severity.as_deref() {
        None => Severity::Normal,
        Some(text) => Severity::parse(text).ok_or_else(|| {
            format!("severity inválida {text:?} (low | normal | high | critical)")
        })?,
    };
    let human_mention = raw.human_mention.unwrap_or(false);
    let issue_fields_only = |action: RawAction| -> Result<(), String> {
        match action {
            RawAction::CreateIssue | RawAction::UpdateIssue => Ok(()),
            RawAction::Annotate | RawAction::Ignore | RawAction::DirectAction => {
                if raw.severity.is_some() || raw.human_mention.is_some() {
                    Err(format!("severity y human_mention no aplican a {action:?}"))
                } else {
                    Ok(())
                }
            }
        }
    };
    issue_fields_only(raw.action)?;
    let class = |value: &Option<String>| -> Result<String, String> {
        let class = required(value, "class")?;
        if class.contains(char::is_whitespace) {
            return Err(format!("class inválida {class:?}"));
        }
        Ok(class)
    };

    let action = match raw.action {
        RawAction::CreateIssue => {
            forbid(raw.procedure.is_some(), "procedure")?;
            forbid(raw.issue.is_some(), "issue")?;
            forbid(raw.reason.is_some(), "reason")?;
            RuleAction::CreateIssue {
                role: Template::parse(&required(&raw.role, "role")?)?,
                priority: declared_priority(raw.priority)?,
                risk: declared_risk()?,
                class: class(&raw.class)?,
                title: Template::parse(&required(&raw.title, "title")?)?,
                body: raw.body.as_deref().map(Template::parse).transpose()?,
                fingerprint: raw
                    .fingerprint
                    .as_deref()
                    .map(Template::parse)
                    .transpose()?,
                max_attempts: IntSpec::compile(
                    raw.max_attempts,
                    i64::from(DEFAULT_ISSUE_ATTEMPTS),
                )?,
                severity,
                human_mention,
            }
        }
        RawAction::UpdateIssue | RawAction::Annotate => {
            for (present, field) in [
                (raw.title.is_some(), "title"),
                (raw.body.is_some(), "body"),
                (raw.max_attempts.is_some(), "max_attempts"),
                (raw.procedure.is_some(), "procedure"),
                (raw.reason.is_some(), "reason"),
            ] {
                forbid(present, field)?;
            }
            let target = Target {
                role: Template::parse(&required(&raw.role, "role")?)?,
                priority: declared_priority(raw.priority)?,
                risk: declared_risk()?,
                class: class(&raw.class)?,
                key: match (&raw.fingerprint, &raw.issue, raw.action) {
                    (Some(_), Some(_), _) => {
                        return Err("fingerprint e issue son excluyentes".to_owned());
                    }
                    (None, Some(issue), RawAction::UpdateIssue) => TargetKey::Issue(
                        Template::parse(&required(&Some(issue.clone()), "issue")?)?,
                    ),
                    (None, Some(_), _) => {
                        return Err(format!("issue no aplica a {:?}", raw.action));
                    }
                    (_, None, _) => TargetKey::Fingerprint(Template::parse(&required(
                        &raw.fingerprint,
                        "fingerprint",
                    )?)?),
                },
                severity,
                human_mention,
            };
            if raw.action == RawAction::UpdateIssue {
                RuleAction::UpdateIssue(target)
            } else {
                RuleAction::Annotate(target)
            }
        }
        RawAction::Ignore => {
            for (present, field) in [
                (raw.role.is_some(), "role"),
                (raw.priority.is_some(), "priority"),
                (raw.risk.is_some(), "risk"),
                (raw.class.is_some(), "class"),
                (raw.title.is_some(), "title"),
                (raw.body.is_some(), "body"),
                (raw.fingerprint.is_some(), "fingerprint"),
                (raw.issue.is_some(), "issue"),
                (raw.max_attempts.is_some(), "max_attempts"),
                (raw.summary.is_some(), "summary"),
                (raw.procedure.is_some(), "procedure"),
            ] {
                forbid(present, field)?;
            }
            RuleAction::Ignore {
                reason: required(&raw.reason, "reason")?,
            }
        }
        RawAction::DirectAction => {
            for (present, field) in [
                (raw.title.is_some(), "title"),
                (raw.body.is_some(), "body"),
                (raw.fingerprint.is_some(), "fingerprint"),
                (raw.issue.is_some(), "issue"),
                (raw.max_attempts.is_some(), "max_attempts"),
                (raw.reason.is_some(), "reason"),
                (raw.class.is_some(), "class"),
            ] {
                forbid(present, field)?;
            }
            RuleAction::DirectAction {
                role: Template::parse(&required(&raw.role, "role")?)?,
                priority: declared_priority(raw.priority)?,
                risk: declared_risk()?,
                procedure: required(&raw.procedure, "procedure")?,
            }
        }
    };
    Ok(Rule {
        name: raw.name,
        kind,
        source: raw.source,
        when,
        summary,
        coalesce_key,
        action,
    })
}
