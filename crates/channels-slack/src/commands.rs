//! Comandos `/ak` (E7-S4, ADR-0060). Operan la plataforma sin despertar a ningún modelo: cada
//! comando es una llamada a la API v1 y una respuesta efímera con plantilla fija.
//!
//! Quién puede qué lo dice `commands` de `approvers.toml` para la identidad de Slack (workspace +
//! usuario). Pausar, reanudar y resetear el breaker son acciones humanas: van con la key personal
//! de esa persona (`key_env`), así la base registra a su dueño; sin key delegada no se hace nada.
//! `status` y `budget` solo leen y van con la key del adaptador. Fuera de la lista: efímero de no
//! autorizado y ninguna llamada a la API.
//!
//! Lo que viene de la API (nombres, cifras) va en un bloque `plain_text` saneado; el titular es
//! nuestro.

use ak_notify::sanitize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::{AkApi, ApiError, Target, Via};
use crate::approvers::{Approvers, Permission};
use crate::rate_limit::UnauthorizedLimiter;
use crate::socket::Envelope;
use crate::web::SlackWeb;

/// Nombre del comando de barra de la app.
pub const COMMAND: &str = "/ak";

pub const NOT_ALLOWED: &str =
    "No estás autorizado para ese comando de AgentKernel. No se hizo nada.";
pub const NO_PERSONAL_KEY: &str = "Ese comando es una acción humana y va con tu key personal, pero \
     el adaptador no la tiene (key_env en approvers.toml). No se hizo nada: usá akctl.";
pub const NO_OPERATE: &str = "Tu key personal no tiene el scope control. No se hizo nada.";
pub const NOT_FOUND: &str = "No existe ese rol o issue en AgentKernel. No se hizo nada.";
pub const UNAVAILABLE: &str = "AgentKernel no tiene la conexión de operador humano \
     (AK_OPERATOR_DATABASE_URL). No se hizo nada.";
pub const FAILED: &str = "No se pudo completar el comando (error de AgentKernel). Reintentá.";
pub const USAGE: &str = "Uso: /ak status | /ak budget | /ak pause rol:<rol>|issue:<id> | \
     /ak resume rol:<rol>|issue:<id> | /ak breaker reset rol:<rol>|issue:<id>";

/// Un comando ya interpretado (sin efectos; se prueba sin red).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Status,
    Budget,
    Pause(Target),
    Resume(Target),
    BreakerReset(Target),
    Help,
}

impl Command {
    pub const fn permission(&self) -> Option<Permission> {
        match self {
            Self::Status => Some(Permission::Status),
            Self::Budget => Some(Permission::Budget),
            Self::Pause(_) => Some(Permission::Pause),
            Self::Resume(_) => Some(Permission::Resume),
            Self::BreakerReset(_) => Some(Permission::BreakerReset),
            Self::Help => None,
        }
    }

    const fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Budget => "budget",
            Self::Pause(_) => "pause",
            Self::Resume(_) => "resume",
            Self::BreakerReset(_) => "breaker_reset",
            Self::Help => "help",
        }
    }
}

fn valid_role(role: &str) -> bool {
    (1..=64).contains(&role.len())
        && role
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// `rol:<r>`, `role:<r>`, `issue:<uuid>`, o el valor solo (un uuid es un issue; otra cosa, un
/// rol).
pub fn parse_target(token: &str) -> Result<Target, &'static str> {
    let (kind, value) = match token.split_once(':') {
        Some((kind, value)) => (Some(kind.to_ascii_lowercase()), value),
        None => (None, token),
    };
    match kind.as_deref() {
        Some("issue") => value
            .parse::<Uuid>()
            .map(Target::Issue)
            .map_err(|_| "el id del issue no es un uuid"),
        Some("rol" | "role") if valid_role(value) => Ok(Target::Role(value.to_owned())),
        Some("rol" | "role") => Err("rol inválido: 1 a 64 caracteres de [A-Za-z0-9_.-]"),
        Some(_) => Err("se espera rol:<rol> o issue:<id>"),
        None => match value.parse::<Uuid>() {
            Ok(id) => Ok(Target::Issue(id)),
            Err(_) if valid_role(value) => Ok(Target::Role(value.to_owned())),
            Err(_) => Err("se espera rol:<rol> o issue:<id>"),
        },
    }
}

/// El texto después de `/ak`.
pub fn parse_text(text: &str) -> Result<Command, &'static str> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let lower: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    let lower: Vec<&str> = lower.iter().map(String::as_str).collect();
    match lower.as_slice() {
        [] | ["help" | "ayuda"] => Ok(Command::Help),
        ["status" | "estado"] => Ok(Command::Status),
        ["budget" | "presupuesto" | "presupuestos"] => Ok(Command::Budget),
        ["pause" | "pausa" | "pausar", _] => parse_target(words[1]).map(Command::Pause),
        ["resume" | "reanudar", _] => parse_target(words[1]).map(Command::Resume),
        ["breaker", "reset", _] => parse_target(words[2]).map(Command::BreakerReset),
        _ => Err("comando desconocido"),
    }
}

/// Qué pidió el envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Run {
        command: Command,
        team: String,
        user: String,
        channel: String,
    },
    Invalid {
        reason: &'static str,
        user: String,
        channel: String,
    },
    Ignore(&'static str),
}

pub fn parse(envelope: &Envelope) -> Request {
    let p = &envelope.payload;
    if p["command"].as_str() != Some(COMMAND) {
        return Request::Ignore("comando de barra que no es /ak");
    }
    let (Some(team), Some(user), Some(channel)) = (
        p["team_id"].as_str(),
        p["user_id"].as_str(),
        p["channel_id"].as_str(),
    ) else {
        return Request::Ignore("comando sin workspace, usuario o canal");
    };
    match parse_text(p["text"].as_str().unwrap_or_default()) {
        Ok(command) => Request::Run {
            command,
            team: team.to_owned(),
            user: user.to_owned(),
            channel: channel.to_owned(),
        },
        Err(reason) => Request::Invalid {
            reason,
            user: user.to_owned(),
            channel: channel.to_owned(),
        },
    }
}

/// Texto de respaldo y bloques de una respuesta: titular nuestro, datos en `plain_text` saneados.
pub fn reply(title: &str, lines: &[String]) -> (String, Value) {
    let mut blocks = vec![json!({
        "type": "section",
        "text": { "type": "mrkdwn", "text": format!("*{title}*"), "verbatim": true },
    })];
    if !lines.is_empty() {
        let body: Vec<String> = lines.iter().map(|l| sanitize(l)).collect();
        blocks.push(json!({
            "type": "section",
            "text": { "type": "plain_text", "text": body.join("\n"), "emoji": false },
        }));
    }
    (title.to_owned(), Value::Array(blocks))
}

fn num(value: &Value) -> String {
    value
        .as_u64()
        .map(|n| n.to_string())
        .or_else(|| value.as_f64().map(|f| format!("{f:.2}")))
        .unwrap_or_else(|| "-".to_owned())
}

fn counts(value: &Value) -> String {
    let items: Vec<String> = value
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| format!("{} {}", c["key"].as_str().unwrap_or("?"), num(&c["count"])))
        .collect();
    if items.is_empty() {
        "ninguno".to_owned()
    } else {
        items.join(", ")
    }
}

/// Las líneas de `/ak status` a partir de `GET /v1/stats`.
pub fn render_stats(stats: &Value) -> Vec<String> {
    vec![
        format!("Issues por estado: {}", counts(&stats["issues_by_state"])),
        format!("Corridas de hoy: {}", counts(&stats["runs_by_outcome"])),
        format!("Issues entregados hoy: {}", num(&stats["delivered_issues"])),
        format!("Tokens ponderados hoy: {}", num(&stats["weighted_tokens"])),
        format!(
            "Despertares sin trabajo hoy: {}",
            num(&stats["wakes_idle_total"])
        ),
        format!(
            "Workers conocidos: {}",
            stats["workers"].as_array().map_or(0, Vec::len)
        ),
    ]
}

/// Las líneas de `/ak budget` a partir de `GET /v1/budgets`.
pub fn render_budgets(budgets: &Value) -> Vec<String> {
    let items = budgets["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        return vec!["Sin presupuestos (akctl budget set ...).".to_owned()];
    }
    items
        .iter()
        .map(|b| {
            let scope = b["scope"].as_str().unwrap_or("?");
            let scope = if scope == "tenant" {
                scope.to_owned()
            } else {
                format!("{scope}:{}", b["scope_id"].as_str().unwrap_or("?"))
            };
            format!(
                "{scope} {}: {}/{} ponderados, remanente {} [{}]",
                b["period"].as_str().unwrap_or("?"),
                num(&b["spent_weighted"]),
                num(&b["limit_weighted"]),
                num(&b["remaining_weighted"]),
                b["level"].as_str().unwrap_or("?"),
            )
        })
        .collect()
}

fn target_line(target: &Target) -> String {
    match target {
        Target::Role(role) => format!("rol {role}"),
        Target::Issue(id) => format!("issue {id}"),
    }
}

async fn tell(web: &SlackWeb, channel: &str, user: &str, title: &str, lines: &[String]) {
    let (text, blocks) = reply(title, lines);
    if let Err(err) = web
        .post_ephemeral_blocks(channel, user, &text, &blocks)
        .await
    {
        tracing::warn!(error = %err, "no se pudo mandar la respuesta del comando");
    }
}

pub async fn handle(
    envelope: &Envelope,
    approvers: &Approvers,
    api: &AkApi,
    web: &SlackWeb,
    unauthorized: &mut UnauthorizedLimiter,
) {
    let (command, team, user, channel) = match parse(envelope) {
        Request::Ignore(why) => {
            tracing::debug!(envelope_id = %envelope.envelope_id, why, "comando ignorado");
            return;
        }
        Request::Invalid {
            reason,
            user,
            channel,
        } => {
            return tell(web, &channel, &user, USAGE, &[reason.to_owned()]).await;
        }
        Request::Run {
            command,
            team,
            user,
            channel,
        } => (command, team, user, channel),
    };
    let Some(permission) = command.permission() else {
        return tell(web, &channel, &user, USAGE, &[]).await;
    };
    let approver = approvers
        .approver_for(&team, &user)
        .filter(|a| a.may(permission));
    let Some(approver) = approver else {
        if !unauthorized.allow(&team, &user) {
            tracing::debug!(
                slack_team = %team,
                slack_user = %user,
                command = command.name(),
                "comando de slack no autorizado descartado por límite de frecuencia"
            );
            return;
        }
        tracing::warn!(slack_team = %team, slack_user = %user, command = command.name(), "comando de slack sin autorización");
        return tell(web, &channel, &user, NOT_ALLOWED, &[]).await;
    };
    tracing::info!(slack_team = %team, slack_user = %user, human = %approver.human, command = command.name(), "comando de slack");
    let via = Via {
        team: &team,
        user: &user,
        conversation: None,
        message: None,
    };
    match &command {
        Command::Status => match api.stats().await {
            Ok(stats) => {
                tell(
                    web,
                    &channel,
                    &user,
                    "AgentKernel: estado",
                    &render_stats(&stats),
                )
                .await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "no se pudo leer el estado");
                tell(web, &channel, &user, FAILED, &[]).await;
            }
        },
        Command::Budget => match api.budgets().await {
            Ok(budgets) => {
                let lines = render_budgets(&budgets);
                tell(web, &channel, &user, "AgentKernel: presupuestos", &lines).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "no se pudieron leer los presupuestos");
                tell(web, &channel, &user, FAILED, &[]).await;
            }
        },
        Command::Pause(target) | Command::Resume(target) | Command::BreakerReset(target) => {
            let Some(key) = approver.key.as_ref() else {
                return tell(web, &channel, &user, NO_PERSONAL_KEY, &[]).await;
            };
            debug_assert!(permission.needs_personal_key());
            let (action, done, conflict) = match &command {
                Command::Pause(_) => (
                    "pause",
                    "Pausado: no se despierta hasta que lo reanude un humano",
                    "No se pausó: un issue se pausa solo si está en cola",
                ),
                Command::Resume(_) => (
                    "resume",
                    "Reanudado",
                    "No se reanudó: no tiene una pausa manual",
                ),
                _ => (
                    "breaker/reset",
                    "Breaker reseteado",
                    "No se reseteó: no está pausado por el breaker",
                ),
            };
            let line = target_line(target);
            match api.control(key, target, action, &via).await {
                Ok(_) => {
                    tracing::info!(human = %approver.human, action, target = %line, "control desde slack");
                    tell(web, &channel, &user, done, &[line]).await;
                }
                Err(ApiError::Status { status: 409, .. }) => {
                    tell(web, &channel, &user, conflict, &[line]).await;
                }
                Err(ApiError::Status { status: 404, .. }) => {
                    tell(web, &channel, &user, NOT_FOUND, &[line]).await;
                }
                Err(ApiError::Status {
                    status: 401 | 403, ..
                }) => tell(web, &channel, &user, NO_OPERATE, &[]).await,
                Err(ApiError::Status { status: 503, .. }) => {
                    tell(web, &channel, &user, UNAVAILABLE, &[]).await;
                }
                Err(err) => {
                    tracing::warn!(error = %err, action, "no se pudo completar el control");
                    tell(web, &channel, &user, FAILED, &[]).await;
                }
            }
        }
        Command::Help => tell(web, &channel, &user, USAGE, &[]).await,
    }
}

/// Para los tests: el payload de un comando de barra.
pub fn slash_command(team: &str, user: &str, channel: &str, text: &str) -> Value {
    json!({
        "command": COMMAND,
        "text": text,
        "team_id": team,
        "user_id": user,
        "channel_id": channel,
        "trigger_id": "trigger-1",
        "response_url": "https://hooks.slack.invalid/commands/1",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_and_targets_are_parsed_strictly() {
        let id: Uuid = "0193a000-0000-7000-8000-0000000000aa".parse().unwrap();
        assert_eq!(parse_text(""), Ok(Command::Help));
        assert_eq!(parse_text(" Status "), Ok(Command::Status));
        assert_eq!(parse_text("budget"), Ok(Command::Budget));
        assert_eq!(
            parse_text("pause rol:devops"),
            Ok(Command::Pause(Target::Role("devops".into())))
        );
        assert_eq!(
            parse_text("pause devops"),
            Ok(Command::Pause(Target::Role("devops".into())))
        );
        assert_eq!(
            parse_text(&format!("resume issue:{id}")),
            Ok(Command::Resume(Target::Issue(id)))
        );
        assert_eq!(
            parse_text(&format!("resume {id}")),
            Ok(Command::Resume(Target::Issue(id)))
        );
        assert_eq!(
            parse_text("breaker reset role:dev"),
            Ok(Command::BreakerReset(Target::Role("dev".into())))
        );
        for bad in [
            "pause",
            "pause rol:dev otro",
            "pause rol:../../v1/keys",
            "pause rol:<!here>",
            "pause issue:no-uuid",
            "pause cosa:dev",
            "approve x",
            "breaker dev",
        ] {
            assert!(parse_text(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_ak_command_with_identity_is_handled() {
        let envelope = |payload: Value| Envelope {
            envelope_id: "e1".into(),
            kind: "slash_commands".into(),
            payload,
        };
        assert!(matches!(
            parse(&envelope(slash_command("T1", "U1", "C1", "status"))),
            Request::Run {
                command: Command::Status,
                ..
            }
        ));
        let mut other = slash_command("T1", "U1", "C1", "status");
        other["command"] = json!("/otro");
        assert!(matches!(parse(&envelope(other)), Request::Ignore(_)));
        let mut anonymous = slash_command("T1", "U1", "C1", "status");
        anonymous["user_id"] = Value::Null;
        assert!(matches!(parse(&envelope(anonymous)), Request::Ignore(_)));
        assert!(matches!(
            parse(&envelope(slash_command("T1", "U1", "C1", "borrar todo"))),
            Request::Invalid { .. }
        ));
    }

    #[test]
    fn replies_keep_api_data_in_sanitized_plain_text() {
        let budgets = json!({ "items": [{
            "scope": "role", "scope_id": "*dev* <!here> http://x.io", "period": "day",
            "spent_weighted": 10, "limit_weighted": 100, "remaining_weighted": 90, "level": "ok"
        }]});
        let (text, blocks) = reply("AgentKernel: presupuestos", &render_budgets(&budgets));
        assert_eq!(text, "AgentKernel: presupuestos");
        assert_eq!(blocks[0]["text"]["type"], "mrkdwn");
        assert_eq!(blocks[1]["text"]["type"], "plain_text");
        let body = blocks[1]["text"]["text"].as_str().unwrap();
        assert!(body.contains("10/100"), "{body}");
        for raw in ["*dev*", "<!here>", "http://x.io"] {
            assert!(!body.contains(raw), "{body}");
        }
        let stats = json!({
            "issues_by_state": [{"key": "queued", "count": 2}],
            "runs_by_outcome": [], "delivered_issues": 1, "weighted_tokens": 5,
            "wakes_idle_total": 0, "workers": []
        });
        let lines = render_stats(&stats);
        assert_eq!(lines[0], "Issues por estado: queued 2");
        assert_eq!(lines[1], "Corridas de hoy: ninguno");
    }
}
