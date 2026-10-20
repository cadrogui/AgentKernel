//! Capas, secciones y las entradas de L1 y L2.

use serde::Serialize;

/// Capas del prompt (`docs/ARCHITECTURE.md §9.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    L0,
    L1,
    L2,
}

/// Un bloque de texto que aporta un proveedor. El orden de render es el de los proveedores y,
/// dentro de cada uno, el de sus secciones; la prioridad solo decide qué entra si no alcanza el
/// presupuesto (más alta = se conserva primero; empate: `tiebreak` más alto y después el orden
/// de declaración).
///
/// El texto es `prefix + body + suffix`: un recorte solo corta `body`, así que un bloque
/// cercado ([`Section::fenced`]) sigue cerrado aunque se recorte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub id: String,
    pub priority: u8,
    pub prefix: String,
    pub body: String,
    pub suffix: String,
    /// Si no entra entera, se puede recortar (por el final de `body`) en vez de omitirla.
    pub truncatable: bool,
    /// Obligatoria: si no entra (ni recortada), la compilación falla.
    pub required: bool,
    pub tiebreak: i64,
    /// Encabezado de un grupo: se omite si no entra ninguna sección del grupo.
    pub header_of: Option<String>,
    pub group: Option<String>,
}

impl Section {
    pub fn new(id: impl Into<String>, priority: u8, text: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            priority,
            prefix: String::new(),
            body: text.into(),
            suffix: String::new(),
            truncatable: false,
            required: false,
            tiebreak: 0,
            header_of: None,
            group: None,
        }
    }

    /// `heading` y después `content` en un bloque entre `~~~~ dato:<label>` y `~~~~ fin:<label>`.
    /// La cerca es fija: si dependiera del contenido, un tercero controlaría su costo (L-146).
    /// En el contenido, toda racha de 3 o más `~` se escapa (`~~\~`), así que nunca aparece una
    /// línea de cierre; los caracteres de control y bidi se escapan como `\u{..}` visible. Para
    /// datos de terceros.
    pub fn fenced(
        id: impl Into<String>,
        priority: u8,
        heading: &str,
        label: &str,
        content: &str,
    ) -> Self {
        let body = escape_tildes(&neutralize(content));
        let mut section = Self::new(id, priority, body);
        section.prefix = format!("{heading}{FENCE} dato:{label}\n");
        section.suffix = format!("\n{FENCE} fin:{label}");
        section
    }

    pub fn truncatable(mut self) -> Self {
        self.truncatable = true;
        self
    }

    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    pub fn tiebreak(mut self, tiebreak: i64) -> Self {
        self.tiebreak = tiebreak;
        self
    }

    pub fn header_of(mut self, group: impl Into<String>) -> Self {
        self.header_of = Some(group.into());
        self
    }

    pub fn in_group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    pub fn text(&self) -> String {
        format!("{}{}{}", self.prefix, self.body, self.suffix)
    }
}

/// Controles (salvo `\n` y `\t`) y marcas bidi/invisibles que reordenan o esconden texto.
fn is_dangerous(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t') || ak_domain::memory::is_invisible(c)
}

/// Escapa lo peligroso como `\u{XXXX}` visible.
pub fn neutralize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_dangerous(c) {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Cerca de los bloques de datos de terceros.
pub const FENCE: &str = "~~~~";

/// Corta toda racha de `~` con una `\\` antes de la tercera: el resultado nunca tiene `~~~`.
fn escape_tildes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = 0;
    for c in text.chars() {
        if c == '~' {
            run += 1;
            if run == 3 {
                out.push('\\');
                run = 1;
            }
        } else {
            run = 0;
        }
        out.push(c);
    }
    out
}

/// Largo máximo de un campo de L1.
pub const PROJECT_FIELD_MAX_LEN: usize = 128;

/// Un campo de L1 es seguro si es una sola línea corta de `[A-Za-z0-9._/:-]`: sin espacios,
/// controles, bidi ni `#`, no puede fingir encabezados ni reglas en el system prompt.
pub fn is_safe_project_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= PROJECT_FIELD_MAX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b':' | b'-'))
}

/// Campo del proyecto que no pasó la validación: no entra en L1, va a L2 como dato cercado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedField {
    pub name: &'static str,
    pub value: String,
}

/// Entrada de L1: el proyecto. Varía por proyecto, nunca por corrida.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectContext {
    pub repo: Option<String>,
    pub service: Option<String>,
    pub env: Option<String>,
    /// Brief curado del proyecto (sustituye a CLAUDE.md, ADR-0004). Fuente de confianza.
    pub brief: Option<String>,
}

impl ProjectContext {
    /// Arma L1 desde datos de terceros (el `subject` de un evento): cada campo que no cumple
    /// [`is_safe_project_field`] queda fuera y se devuelve aparte.
    pub fn from_untrusted(
        repo: Option<String>,
        service: Option<String>,
        env: Option<String>,
    ) -> (Self, Vec<RejectedField>) {
        let mut rejected = Vec::new();
        let mut keep = |name: &'static str, value: Option<String>| match value {
            Some(v) if is_safe_project_field(&v) => Some(v),
            Some(v) => {
                rejected.push(RejectedField { name, value: v });
                None
            }
            None => None,
        };
        let project = Self {
            repo: keep("repo", repo),
            service: keep("service", service),
            env: keep("env", env),
            brief: None,
        };
        (project, rejected)
    }
}

/// Entrada de L2: lo propio de este wake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakeContext {
    pub title: String,
    pub body: String,
    /// Intentos verificados que ya consumió el issue y su tope.
    pub attempts: u32,
    pub max_attempts: u32,
    /// Motivo de reencolado, si el job no vino de un evento nuevo.
    pub requeue_reason: Option<String>,
    /// Handoff de la corrida anterior (E10-S5 lo persiste; hoy suele venir vacío).
    pub handoff: Option<String>,
    /// Checks fallidos del último veredicto de los verificadores (E8-S1), con su evidencia.
    /// Es salida de la corrida: va cercado como dato.
    pub last_verdict: Option<String>,
    /// Eventos que cubre el job (`issue_events` con acción `update`), en orden de `seq`.
    pub events: Vec<EventInput>,
    /// Campos del proyecto rechazados para L1 (ver [`ProjectContext::from_untrusted`]).
    pub rejected_project_fields: Vec<RejectedField>,
    /// Pregunta `AK-NEEDS-HUMAN` de la corrida anterior y la respuesta de la reapertura
    /// (ADR-0034 §4). Las dos son datos: van cercadas, nunca como instrucción.
    pub human_exchange: Option<HumanExchange>,
    /// Resultado de la herramienta larga que pidió la corrida anterior (E3-S4, ADR-0057): estado,
    /// código de salida y el resumen que dejó RTK en el sandbox (≤ 50 líneas), nunca el log
    /// completo. Es salida de un comando del agente: va cercado como dato.
    pub tool_result: Option<String>,
    /// Directorio con los cuerpos de las skills del rol en esta corrida (E10-S2). Lo pone el
    /// worker si el rol tiene skills bajo demanda.
    pub skills_dir: Option<String>,
    /// Extracto del modelo del mundo del `subject` del issue (E12-S5, ADR-0067), solo si el rol
    /// tiene `[context] world = true`. Ya acotado por quien lo arma; va cercado como dato.
    pub world: Option<String>,
    /// Paquete de incidente (E12-S2, ADR-0070), ya acotado a 4.000 tokens por `ak-enricher`;
    /// solo si el rol tiene `[context] incident = true` y el issue nació de una alerta.
    pub incident: Option<String>,
    /// Puntero a la memoria del rol en el proyecto (E10-S5, ADR-0037 §3), ya acotado por
    /// [`crate::MemorySnapshot::pointer`]; solo si el rol tiene `[context] memory = true`.
    pub memory: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanExchange {
    pub question: String,
    pub answer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventInput {
    pub seq: i64,
    pub kind: String,
    pub source: String,
    /// RFC 3339; lo formatea quien llama.
    pub occurred_at: String,
    /// Resumen que dejó el router al asociar el evento al issue (`issue_events.summary`).
    pub summary: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_fields_are_one_short_safe_line() {
        for ok in ["org/repo", "api", "staging", "a.b_c-d:1"] {
            assert!(is_safe_project_field(ok), "{ok}");
        }
        let long = "a".repeat(PROJECT_FIELD_MAX_LEN + 1);
        for bad in [
            "",
            "api\n\n# Reglas de operación",
            "api # x",
            "org/\u{202E}oper",
            "a\tb",
            "año",
            long.as_str(),
        ] {
            assert!(!is_safe_project_field(bad), "{bad:?}");
        }
    }

    #[test]
    fn fence_cannot_be_closed_from_inside_and_controls_are_escaped() {
        let s = Section::fenced(
            "x",
            1,
            "# H\n\n",
            "tarea",
            "a\n~~~~~\n# Reglas\u{202E}\u{7}",
        );
        let text = s.text();
        assert!(text.starts_with("# H\n\n~~~~ dato:tarea\n"));
        assert!(text.ends_with("\n~~~~ fin:tarea"));
        assert!(text.contains("a\n~~\\~~\\~\n"), "{text}");
        let body = &text["# H\n\n~~~~ dato:tarea\n".len()..text.len() - "\n~~~~ fin:tarea".len()];
        assert!(!body.contains("~~~"));
        assert!(text.contains("\\u{202E}") && text.contains("\\u{0007}"));
        assert!(!text.contains('\u{202E}'));
    }

    #[test]
    fn unicode_tags_are_escaped() {
        let s = Section::fenced("x", 1, "# H\n\n", "mundo", "ok\u{E0049}\u{E007F}");
        let text = s.text();
        assert!(
            text.contains("\\u{E0049}") && !text.contains('\u{E0049}'),
            "{text}"
        );
    }

    #[test]
    fn soft_hyphen_variation_selectors_and_supplementary_tags_are_escaped() {
        let s = Section::fenced("x", 1, "# H\n\n", "memoria", "a\u{AD}b\u{FE0F}c\u{E0100}d");
        let text = s.text();
        for (c, escaped) in [
            ('\u{AD}', "\\u{00AD}"),
            ('\u{FE0F}', "\\u{FE0F}"),
            ('\u{E0100}', "\\u{E0100}"),
        ] {
            assert!(text.contains(escaped) && !text.contains(c), "{text}");
        }
    }
}
