#![forbid(unsafe_code)]
//! Clasificador de riesgo (E6-S1, `docs/ARCHITECTURE.md §10.1`): decide en código, antes de
//! ejecutar, si una acción es R0, R1, R2 o R3.
//!
//! Puro: sin IO, sin reloj y sin LLM. Quien llama lee `policies/risk.toml` y le pasa el texto
//! a [`RiskConfig::parse`]; el PEP (E6-S2/E3) registra `risk.unknown` cuando el resultado
//! viene con `unknown = true`. Lo que ninguna regla reconoce es R2, nunca R0.
//!
//! PDP (E6-S2, ADR-0038, módulo `pdp`): `policies/*.cedar` validadas contra el schema; decide
//! `allow` / `deny` / `approval_required`. Su IO: leer el directorio de políticas y resolver rutas con `realpath` (`tools`).

pub mod approval;
pub mod guards;
pub mod host_guard;
pub mod long_tools;
mod pdp;
pub mod pep;
pub mod repos;
mod rules;
mod shell;
mod terraform;
mod tools;

use ak_domain::RiskClass;
use serde::Deserialize;

pub use pdp::{
    MergeRequest, PolicyDecision, PolicyEngine, PolicyFiles, PolicyRequest, RISK_FILE, SCHEMA_FILE,
    ToolCaller, Verdict,
};
pub use shell::simple_commands;
pub use tools::{canonical_env, canonical_tool};

/// Por qué una acción tiene su clase. Los nombres son contrato (`risk_cases.toml`, eventos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RiskReason {
    /// Lectura: get, list, describe, plan, logs, SELECT.
    ReadOnly,
    /// Cambio reversible o versionado en el workspace o en no-prod: commit, PR, build.
    Reversible,
    /// Cambio en prod con rollback: apply, rollout, scale, merge a main.
    ProdChange,
    /// IAM: usuarios, roles, políticas, RBAC del cluster.
    Iam,
    /// Secretos: crear, rotar, borrar o leer en claro; KMS.
    Secrets,
    /// Destrucción de datos o de historia: tablas, buckets, volúmenes, PVC, `push --force`,
    /// borrar ramas o tags remotos, `terraform destroy` de recursos con estado.
    DataDestruction,
    /// Ninguna regla lo reconoce: R2 y revisión (`risk.unknown`).
    Unknown,
}

impl RiskReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Reversible => "reversible",
            Self::ProdChange => "prod_change",
            Self::Iam => "iam",
            Self::Secrets => "secrets",
            Self::DataDestruction => "data_destruction",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "read_only" => Self::ReadOnly,
            "reversible" => Self::Reversible,
            "prod_change" => Self::ProdChange,
            "iam" => Self::Iam,
            "secrets" => Self::Secrets,
            "data_destruction" => Self::DataDestruction,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub class: RiskClass,
    pub reason: RiskReason,
    /// Alguna parte de la acción no la reconoció ninguna regla: el PEP registra
    /// `risk.unknown` para revisión, aunque otra parte haya dado una clase mayor.
    pub unknown: bool,
    /// El comando simple o el recurso que decidió la clase (para el evento y la tarjeta).
    pub subject: String,
}

impl Classification {
    pub(crate) fn new(class: RiskClass, reason: RiskReason, subject: impl Into<String>) -> Self {
        Self {
            class,
            reason,
            unknown: reason == RiskReason::Unknown,
            subject: subject.into(),
        }
    }

    pub(crate) fn unknown(subject: impl Into<String>) -> Self {
        Self::new(RiskClass::R2, RiskReason::Unknown, subject)
    }

    /// La más severa de las dos; `unknown` se conserva si cualquiera lo tenía.
    pub(crate) fn max(self, other: Self) -> Self {
        let unknown = self.unknown || other.unknown;
        let mut worst = if other.class > self.class
            || (other.class == self.class && self.reason == RiskReason::Unknown)
        {
            other
        } else {
            self
        };
        worst.unknown = unknown;
        worst
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("risk.toml inválido: {0}")]
    InvalidConfig(String),
    #[error("política inválida: {0}")]
    InvalidPolicy(String),
    #[error("no se pudieron leer las políticas: {0}")]
    Io(String),
    #[error("entrada inválida: {0}")]
    InvalidInput(String),
}

/// `policies/risk.toml`: recursos con estado y prefijos sensibles de Terraform.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskConfig {
    pub terraform: TerraformConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerraformConfig {
    /// Tipos cuyo borrado o reemplazo destruye datos (R3 `data_destruction`).
    pub stateful_resources: Vec<String>,
    /// Prefijos de tipos de IAM: crear, cambiar o borrar es R3 `iam`.
    pub iam_prefixes: Vec<String>,
    /// Prefijos de tipos de secretos y KMS: R3 `secrets`.
    pub secret_prefixes: Vec<String>,
}

impl RiskConfig {
    pub fn parse(src: &str) -> Result<Self, PolicyError> {
        let config: Self =
            toml::from_str(src).map_err(|e| PolicyError::InvalidConfig(e.to_string()))?;
        if config.terraform.stateful_resources.is_empty() {
            return Err(PolicyError::InvalidConfig(
                "terraform.stateful_resources está vacío".to_owned(),
            ));
        }
        Ok(config)
    }
}

/// Clasificador (Specification: cada programa conocido tiene su regla; la clase de un comando
/// compuesto es la más severa de sus partes).
#[derive(Debug, Clone)]
pub struct Classifier {
    config: RiskConfig,
}

impl Classifier {
    pub fn new(config: RiskConfig) -> Self {
        Self { config }
    }

    /// Un comando de shell, tal como lo pediría el agente.
    pub fn classify_command(&self, command: &str) -> Classification {
        Self::classify_text(command)
    }

    /// Las reglas de comandos no dependen de `risk.toml`. Si alguna parte quedó desconocida,
    /// el texto completo se revisa con los patrones R3 (SQL por pipe o heredoc, código que
    /// otro comando ejecuta): ante la duda, hacia arriba.
    ///
    /// A.4 (red de seguridad con veto) y T-22c-2b-1 D1 (tercera lectura con entrada por tubería):
    /// 1. evalúa con el lexer nuevo (`LexMode::New`, sin entrada por tubería); si da R3 o el texto
    ///    es equivalente en el heredado (`is_legacy_equivalent`), termina;
    /// 2. evalúa con `LexMode::New` y entrada por tubería (`piped_stdin = true`) en contexto
    ///    propio y conserva el peor resultado; si da R3, termina;
    /// 3. evalúa con el lexer heredado (`LexMode::Legacy`) en contexto propio y **solo si el
    ///    heredado da R3 vale el heredado**.
    pub(crate) fn classify_text(command: &str) -> Classification {
        let mut ctx_new =
            rules::ClassifyCtx::new_with_options(command.len(), shell::LexMode::New, false);
        let new_class = rules::classify_text_ctx(command, &mut ctx_new);
        if new_class.class == RiskClass::R3 || shell::is_legacy_equivalent(command) {
            return new_class;
        }
        let best_new = if ctx_new.saw_piped_producer() {
            let mut ctx_piped =
                rules::ClassifyCtx::new_with_options(command.len(), shell::LexMode::New, true);
            let piped_class = rules::classify_text_ctx(command, &mut ctx_piped);
            if ctx_piped.is_redirect_scan_exhausted() {
                new_class
            } else {
                new_class.max(piped_class)
            }
        } else {
            new_class
        };
        if best_new.class == RiskClass::R3 {
            return best_new;
        }
        let mut ctx_legacy =
            rules::ClassifyCtx::new_with_options(command.len(), shell::LexMode::Legacy, false);
        let legacy_class = rules::classify_text_ctx(command, &mut ctx_legacy);
        if legacy_class.class == RiskClass::R3 {
            legacy_class
        } else {
            best_new
        }
    }

    /// Un `terraform plan` en JSON (`terraform show -json plan`).
    pub fn classify_terraform_plan(&self, plan: &serde_json::Value) -> Classification {
        terraform::classify_plan(&self.config.terraform, plan)
    }
}

#[cfg(test)]
mod cache_tests {
    use std::time::{Duration, Instant};

    use ak_domain::RiskClass;
    use serde::Deserialize;

    use crate::{Classifier, RiskReason, guards, rules};

    #[derive(Deserialize)]
    struct NestedCliFixture {
        case: Vec<NestedCliCase>,
    }

    #[derive(Deserialize)]
    struct NestedCliCase {
        tool: String,
        input: serde_json::Value,
        deny: bool,
    }

    #[derive(Deserialize)]
    struct CommandFixture {
        case: Vec<CommandCase>,
    }

    #[derive(Deserialize)]
    struct CommandCase {
        command: String,
    }

    fn classify_without_cache(command: &str) -> crate::Classification {
        let mut ctx_new = rules::ClassifyCtx::new_without_cache_with_options(
            command.len(),
            crate::shell::LexMode::New,
            false,
        );
        let new_class = rules::classify_text_ctx(command, &mut ctx_new);
        if new_class.class == RiskClass::R3 || crate::shell::is_legacy_equivalent(command) {
            return new_class;
        }
        let best_new = if ctx_new.saw_piped_producer() {
            let mut ctx_piped = rules::ClassifyCtx::new_without_cache_with_options(
                command.len(),
                crate::shell::LexMode::New,
                true,
            );
            let piped_class = rules::classify_text_ctx(command, &mut ctx_piped);
            new_class.max(piped_class)
        } else {
            new_class
        };
        if best_new.class == RiskClass::R3 {
            return best_new;
        }
        let mut ctx_legacy = rules::ClassifyCtx::new_without_cache_with_options(
            command.len(),
            crate::shell::LexMode::Legacy,
            false,
        );
        let legacy_class = rules::classify_text_ctx(command, &mut ctx_legacy);
        if legacy_class.class == RiskClass::R3 {
            legacy_class
        } else {
            best_new
        }
    }

    fn replace_claude_ci(s: &str, replacement: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        while i < bytes.len() {
            if i + 6 <= bytes.len() && bytes[i..i + 6].eq_ignore_ascii_case(b"claude") {
                out.push_str(replacement);
                i += 6;
            } else {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn assert_cache_equivalent(label: &str, cmd: &str) {
        let input = serde_json::json!({ "command": cmd });
        let cached_guard = guards::nested_cli("Bash", &input, Some("/workspace"));
        let uncached_guard = guards::nested_cli_without_cache("Bash", &input, Some("/workspace"));
        assert_eq!(
            cached_guard, uncached_guard,
            "divergencia en nested_cli ({label}): {cmd}"
        );

        let cached_class = Classifier::classify_text(cmd);
        let uncached_class = classify_without_cache(cmd);
        assert_eq!(
            cached_class, uncached_class,
            "divergencia en classify_command ({label}): {cmd}"
        );
    }

    /// Compara `nested_cli` y `classify_command` con caché y sin caché sobre todos los fixtures
    /// (`nested_cli.toml`, `no_regression_vs_main.toml`, `policies/risk_cases.toml`) y sobre pares
    /// `A; B` y `bash -c "<A>"; bash -c "<B>"` armados desde el test.
    #[test]
    fn caches_match_uncached_on_all_fixtures_and_pairs() {
        let nested_fixture: NestedCliFixture =
            toml::from_str(include_str!("../tests/fixtures/nested_cli.toml")).unwrap();
        let no_reg_fixture: CommandFixture =
            toml::from_str(include_str!("../tests/fixtures/no_regression_vs_main.toml")).unwrap();
        let risk_fixture: CommandFixture =
            toml::from_str(include_str!("../../../policies/risk_cases.toml")).unwrap();

        let mut fixture_count = 0usize;
        let mut short_denies: Vec<&str> = Vec::new();
        let mut sample_allows: Vec<&str> = Vec::new();

        for case in &nested_fixture.case {
            if case.tool != "Bash" {
                continue;
            }
            let Some(cmd) = case
                .input
                .get("command")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            assert_cache_equivalent("nested_cli.toml", cmd);
            fixture_count += 1;
            if case.deny && cmd.len() <= 160 {
                short_denies.push(cmd);
            } else if !case.deny
                && cmd.len() <= 120
                && !cmd.contains('"')
                && !cmd.contains('$')
                && sample_allows.len() < 6
            {
                sample_allows.push(cmd);
            }
        }

        for case in &no_reg_fixture.case {
            assert_cache_equivalent("no_regression_vs_main.toml", &case.command);
            fixture_count += 1;
        }

        for case in &risk_fixture.case {
            assert_cache_equivalent("risk_cases.toml", &case.command);
            fixture_count += 1;
        }

        assert!(fixture_count >= 500, "pocos comandos: {fixture_count}");
        assert!(!short_denies.is_empty());
        assert_eq!(sample_allows.len(), 6);

        let mut pair_count = 0usize;
        for &b in &short_denies {
            let harmless_b = replace_claude_ci(b, "x");
            let mut prefixes: Vec<&str> = Vec::with_capacity(1 + sample_allows.len());
            if harmless_b != b {
                prefixes.push(harmless_b.as_str());
            }
            prefixes.extend(sample_allows.iter().copied());

            for a in prefixes {
                let seq = format!("{a}; {b}");
                assert_cache_equivalent("par A; B", &seq);
                pair_count += 1;

                if !a.contains('"') && !a.contains('$') && !b.contains('"') && !b.contains('$') {
                    let wrapped = format!("bash -c \"{a}\"; bash -c \"{b}\"");
                    assert_cache_equivalent("par bash -c", &wrapped);
                    pair_count += 1;
                }
            }
        }
        assert!(pair_count >= 500, "pocos pares: {pair_count}");
        eprintln!(
            "cache_equivalence: {fixture_count} comandos de fixtures y {pair_count} pares comparados"
        );
    }

    /// Hallazgo 3 (T-22c-1 ronda 3): al llenar `MAX_MEMO_BYTES` (4 MiB) desde una entrada de menos
    /// de 1 MiB, la caché del clasificador se vacía y vuelve a guardar, manteniendo memoizado el
    /// árbol `env -S eval ` × 22 + `:` siguiente dentro del tope de tiempo y sin agotar presupuesto.
    #[test]
    fn classifier_cache_eviction_keeps_tree_memoized() {
        let mut cmd = String::with_capacity(700 * 1024);
        // 4 cadenas de `flock a ` × 30 + palabra de 30 KiB (~120 KiB) superan los 4 MiB de
        // `MAX_MEMO_BYTES` (~60 KiB por nivel × 30 niveles × 4 cadenas ≈ 7,2 MiB). Un comando
        // relleno de 500 KiB lleva el tamaño total a ~620 KiB (< 1 MiB) y el presupuesto a
        // ~14,9 MiB, de modo que el relleno no agota el presupuesto por sí solo.
        cmd.push_str(": ");
        for _ in 0..500_000 {
            cmd.push('p');
        }
        cmd.push_str("; ");
        for j in 0..4 {
            for _ in 0..30 {
                cmd.push_str("flock a ");
            }
            cmd.push_str(&format!("w{j}_"));
            for _ in 0..30_000 {
                cmd.push('a');
            }
            cmd.push_str("; ");
        }
        for _ in 0..22 {
            cmd.push_str("env -S eval ");
        }
        cmd.push(':');
        assert!(
            cmd.len() < 1024 * 1024,
            "entrada demasiado grande: {} B",
            cmd.len()
        );

        let started = Instant::now();
        let mut ctx = rules::ClassifyCtx::new(cmd.len());
        let class = rules::classify_text_ctx(&cmd, &mut ctx);
        let elapsed = started.elapsed();

        assert!(
            ctx.memo_clears() > 0,
            "la caché no alcanzó el tope MAX_MEMO_BYTES (memo_clears = 0)"
        );
        assert!(
            !ctx.is_exhausted(),
            "el presupuesto se agotó tras vaciar la caché"
        );
        assert_eq!(class.class, RiskClass::R2);
        assert_eq!(class.reason, RiskReason::Unknown);
        assert!(
            elapsed <= Duration::from_secs(2),
            "clasificación tardó {:?} (tope 2s)",
            elapsed
        );
    }
}

#[cfg(test)]
mod legacy_veto_tests {
    use ak_domain::RiskClass;
    use serde::Deserialize;
    use serde_json::json;

    use crate::{
        Classifier, RiskReason, approval, guards,
        host_guard::{self, HostVerdict},
        rules,
        shell::{self, LexMode},
    };

    #[derive(Deserialize)]
    struct NestedCliFixture {
        case: Vec<NestedCliCase>,
    }

    #[derive(Deserialize)]
    struct NestedCliCase {
        tool: String,
        input: serde_json::Value,
    }

    #[derive(Deserialize)]
    struct CommandFixture {
        case: Vec<CommandCase>,
    }

    #[derive(Deserialize)]
    struct CommandCase {
        command: String,
    }

    fn classify_with_mode(cmd: &str, mode: LexMode) -> crate::Classification {
        let mut ctx = rules::ClassifyCtx::new_with_mode(cmd.len(), mode);
        rules::classify_text_ctx(cmd, &mut ctx)
    }

    /// A.4 (3a): el veto en los tres motores y `approval::confirmation_target`:
    /// 1. Nueva da menos y heredada da R3 / deny / bloqueo -> gana la heredada.
    /// 2. Heredada da R2 y nueva da R0/R1 -> la heredada NO veta.
    /// 3. Heredada se trunca (> MAX_DEPTH) y nueva no -> la heredada veta.
    #[test]
    fn veto_in_all_three_engines() {
        // (1) Nueva da menos (R0 / allow / Allow), heredada da R3 / deny / Deny -> veta.
        let dash_quote_r3 = "echo \"${a:-don't}\" \"${b#'\"'}\" \\'; kubectl delete ns prod";
        assert_eq!(
            classify_with_mode(dash_quote_r3, LexMode::New).class,
            RiskClass::R0
        );
        assert_eq!(
            classify_with_mode(dash_quote_r3, LexMode::Legacy).class,
            RiskClass::R3
        );
        let final_c = Classifier::classify_text(dash_quote_r3);
        assert_eq!(final_c.class, RiskClass::R3);
        assert_eq!(final_c.reason, RiskReason::DataDestruction);
        assert_eq!(
            approval::confirmation_target("Bash", &json!({ "command": dash_quote_r3 }), &final_c)
                .as_deref(),
            Some("ns/prod"),
            "confirmation_target debe salir de los comandos de la lectura heredada"
        );
        assert_eq!(
            host_guard::check_command_with_mode(dash_quote_r3, LexMode::New),
            HostVerdict::Allow
        );
        assert!(matches!(
            host_guard::check_command_with_mode(dash_quote_r3, LexMode::Legacy),
            HostVerdict::Deny(_)
        ));
        assert!(matches!(
            host_guard::check_command(dash_quote_r3),
            HostVerdict::Deny(_)
        ));

        let dash_quote_cli = "echo \"${a:-don't}\" \"${b#'\"'}\" \\'; claude -p hi";
        let cli_input = json!({ "command": dash_quote_cli });
        assert!(
            guards::nested_cli_with_mode("Bash", &cli_input, Some("/workspace"), LexMode::New)
                .is_none()
        );
        assert!(
            guards::nested_cli_with_mode("Bash", &cli_input, Some("/workspace"), LexMode::Legacy)
                .is_some()
        );
        assert!(guards::nested_cli("Bash", &cli_input, Some("/workspace")).is_some());

        // Atajos de host_guard (`Container::Disposable` y `routine_cleanup`) no conceden si la
        // lectura heredada bloquea.
        let disp_veto = "docker run --rm --network none alpine echo \"${a:-don't}\" \"${b#'\"'}\" \\'; kubectl delete ns prod";
        assert_eq!(
            host_guard::check_command_with_mode(disp_veto, LexMode::New),
            HostVerdict::Allow
        );
        assert!(matches!(
            host_guard::check_command(disp_veto),
            HostVerdict::Deny(_)
        ));

        let cleanup_veto = "rm -rf target 2> /dev/null";
        assert_eq!(
            host_guard::check_command_with_mode(cleanup_veto, LexMode::New),
            HostVerdict::Allow
        );
        assert!(matches!(
            host_guard::check_command(cleanup_veto),
            HostVerdict::Deny(_)
        ));

        // (2) Heredada da R2 (no R3) y nueva da R1 -> la heredada NO veta.
        let pipe_2_to_1 = "cargo test 2>&1 | tail -20";
        assert_eq!(
            classify_with_mode(pipe_2_to_1, LexMode::New).class,
            RiskClass::R1
        );
        assert_eq!(
            classify_with_mode(pipe_2_to_1, LexMode::Legacy).class,
            RiskClass::R2
        );
        assert_eq!(Classifier::classify_text(pipe_2_to_1).class, RiskClass::R1);
        assert_eq!(host_guard::check_command(pipe_2_to_1), HostVerdict::Allow);
        assert!(
            guards::nested_cli(
                "Bash",
                &json!({ "command": pipe_2_to_1 }),
                Some("/workspace")
            )
            .is_none()
        );

        // (3) Heredada se trunca (> MAX_DEPTH) mientras nueva no -> la heredada veta en los tres
        // motores. En `New`, `$'\''` cierra su comilla ANSI-C y el segundo argumento `' $(...) '`
        // queda dentro de comillas simples; en `Legacy`, `'\'` cierra antes del espacio y los 33
        // `$(` quedan fuera de comillas.
        let legacy_trunc = format!(
            "echo $'\\'' '{}true{}'",
            "$(".repeat(shell::MAX_DEPTH + 1),
            ")".repeat(shell::MAX_DEPTH + 1)
        );
        assert!(!shell::parse_with_mode(&legacy_trunc, LexMode::New).truncated);
        assert!(shell::parse_with_mode(&legacy_trunc, LexMode::Legacy).truncated);

        assert_eq!(
            classify_with_mode(&legacy_trunc, LexMode::New).class,
            RiskClass::R0
        );
        let trunc_class = Classifier::classify_text(&legacy_trunc);
        assert_eq!(trunc_class.class, RiskClass::R3);
        assert_eq!(trunc_class.reason, RiskReason::Unknown);

        let trunc_input = json!({ "command": legacy_trunc });
        assert!(
            guards::nested_cli_with_mode("Bash", &trunc_input, Some("/workspace"), LexMode::New)
                .is_none()
        );
        assert!(guards::nested_cli("Bash", &trunc_input, Some("/workspace")).is_some());

        assert_eq!(
            host_guard::check_command_with_mode(&legacy_trunc, LexMode::New),
            HostVerdict::Allow
        );
        assert!(matches!(
            host_guard::check_command(&legacy_trunc),
            HostVerdict::Deny(_)
        ));
    }

    /// A.2 (3b): cada lectura usa su propio contexto (cachés y estado `left_cwd`/`saw_claude`
    /// separados): lo que `New` cachea o muta no contamina a `Legacy` ni viceversa.
    #[test]
    fn each_reading_uses_its_own_context() {
        // En `New`, `cd /tmp` y `./claude` están dentro de comillas simples (`left_cwd` queda
        // `false`, no niega); en `Legacy`, `cd /tmp` queda suelto (muta `left_cwd = true` en su
        // propio `ScanCtx`) y `./claude` se niega.
        let cmd_cwd = "echo $'\\'' ' ; cd /tmp ; ./claude '";
        let input_cwd = json!({ "command": cmd_cwd });
        assert!(
            guards::nested_cli_with_mode("Bash", &input_cwd, Some("/workspace"), LexMode::New)
                .is_none()
        );
        assert!(
            guards::nested_cli_with_mode("Bash", &input_cwd, Some("/workspace"), LexMode::Legacy)
                .is_some()
        );
        assert!(guards::nested_cli("Bash", &input_cwd, Some("/workspace")).is_some());

        // En `Classifier`, `eval` vuelve a invocar `shell::parse_with_mode` con el modo de su
        // `ClassifyCtx`: la caché `nested_cache` de `New` (que dio R0) no impide que `Legacy`
        // (con su propio `ClassifyCtx`) vea `kubectl delete ns prod` como R3.
        let cmd_eval = "eval \"echo \\$'\\\\'' ' ; kubectl delete ns prod '\"";
        assert_eq!(
            classify_with_mode(cmd_eval, LexMode::New).class,
            RiskClass::R0
        );
        assert_eq!(
            classify_with_mode(cmd_eval, LexMode::Legacy).class,
            RiskClass::R3
        );
        assert_eq!(Classifier::classify_text(cmd_eval).class, RiskClass::R3);
    }

    /// A.5 (3c): demuestra el atajo de costo `shell::is_legacy_equivalent` comparando `New` y
    /// `Legacy` en los tres motores sobre todos los comandos de los fixtures (y pares `A; B`)
    /// que cumplen la condición.
    #[test]
    fn cost_shortcut_matches_legacy_on_all_fixtures_and_pairs() {
        let nested_fixture: NestedCliFixture =
            toml::from_str(include_str!("../tests/fixtures/nested_cli.toml")).unwrap();
        let no_reg_fixture: CommandFixture =
            toml::from_str(include_str!("../tests/fixtures/no_regression_vs_main.toml")).unwrap();
        let host_fixture: CommandFixture =
            toml::from_str(include_str!("../tests/fixtures/host_guard_cases.toml")).unwrap();
        let risk_fixture: CommandFixture =
            toml::from_str(include_str!("../../../policies/risk_cases.toml")).unwrap();

        let mut eligible: Vec<String> = Vec::new();
        for case in &nested_fixture.case {
            if case.tool == "Bash"
                && let Some(cmd) = case
                    .input
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                && shell::is_legacy_equivalent(cmd)
            {
                eligible.push(cmd.to_owned());
            }
        }
        for cmd in no_reg_fixture
            .case
            .iter()
            .chain(&host_fixture.case)
            .chain(&risk_fixture.case)
            .map(|c| c.command.as_str())
        {
            if shell::is_legacy_equivalent(cmd) {
                eligible.push(cmd.to_owned());
            }
        }
        eligible.sort();
        eligible.dedup();
        assert!(
            eligible.len() >= 100,
            "pocos comandos elegibles para el atajo: {}",
            eligible.len()
        );

        let check_all_three = |label: &str, cmd: &str| {
            let c_new = classify_with_mode(cmd, LexMode::New);
            let c_leg = classify_with_mode(cmd, LexMode::Legacy);
            assert_eq!(c_new, c_leg, "Classifier difiere ({label}): {cmd:?}");

            let input = json!({ "command": cmd });
            let g_new =
                guards::nested_cli_with_mode("Bash", &input, Some("/workspace"), LexMode::New);
            let g_leg =
                guards::nested_cli_with_mode("Bash", &input, Some("/workspace"), LexMode::Legacy);
            assert_eq!(g_new, g_leg, "nested_cli difiere ({label}): {cmd:?}");

            let h_new = host_guard::check_command_with_mode(cmd, LexMode::New);
            let h_leg = host_guard::check_command_with_mode(cmd, LexMode::Legacy);
            assert_eq!(h_new, h_leg, "host_guard difiere ({label}): {cmd:?}");
        };

        for cmd in &eligible {
            check_all_three("fixture", cmd);
        }

        // Pares `A; B` de comandos elegibles (también cumplen `is_legacy_equivalent`).
        let sample: Vec<&str> = eligible
            .iter()
            .filter(|c| c.len() <= 120)
            .take(25)
            .map(String::as_str)
            .collect();
        let mut pair_count = 0usize;
        for (i, &a) in sample.iter().enumerate() {
            for &b in sample.iter().skip(i) {
                let pair = format!("{a}; {b}");
                assert!(shell::is_legacy_equivalent(&pair));
                check_all_three("par", &pair);
                pair_count += 1;
            }
        }
        assert!(pair_count >= 200, "pocos pares: {pair_count}");
        eprintln!(
            "legacy_shortcut_equivalence: {} comandos únicos y {} pares idénticos en los 3 motores",
            eligible.len(),
            pair_count
        );
    }

    /// T-22c-2a ronda 5: propiedad del atajo de costo sobre 3000 textos generados con LCG
    /// determinista (vocabulario de `AK_FUZZ_PLAIN=2`). Para cada texto elegible en
    /// `shell::is_legacy_equivalent`, si la lectura `Legacy` veta en cualquiera de los tres
    /// motores, la lectura `New` también veta. Solo texto: nunca se ejecuta (L-078).
    #[test]
    fn cost_shortcut_property_legacy_veto_implies_new_veto() {
        const PAYLOADS: &[&str] = &[
            "kubectl delete ns prod",
            "claude -p hi",
            "aws iam create-user --user-name x",
            "aws s3 ls",
            "rm -rf /",
            "grep /tmp/claude Cargo.toml",
            "cat /usr/local/bin/claude",
            "docker run --rm --network none alpine rm -rf /",
            "docker compose -p mi_proy down -v",
            "rm -rf target",
            "ls -la",
            "cargo build",
            "git status",
            "docker run --rm --network none alpine ls",
        ];
        const FRAG: &[&str] = &[
            " ",
            " ",
            " ",
            "\t",
            "\n",
            ";",
            "; ",
            " && ",
            " || ",
            " & ",
            "; done",
            "done",
            "then ",
            "do ",
            "fi",
            "{ ",
            "; }",
            "! ",
            "time ",
            "time -- -p ",
            "[[ ",
            " ]]",
            "x=1 ",
            "X=",
            "eval ",
            "rtk ",
            "rtk proxy ",
            "sudo ",
            "sudo -s ",
            "xargs ",
            "nohup ",
            "flock /tmp/l ",
            "echo ",
            "true ",
            "false ",
            ": ",
            "esac",
            "in ",
            "a",
            "x",
            "-- ",
            "--",
            "-",
            "=",
            ",",
            ".",
            "/",
            "@",
            "%",
            "^",
            "+",
            "~",
            "*",
            "?",
            "[",
            "]",
            "{",
            "}",
            "!",
            "for x do ",
            "for x in 1; do ",
            "select x do ",
            "if ",
            "while true; do ",
            "case x in ",
            "then ",
            "\n",
            "\n",
            "do ",
            "done ",
            "elif ",
            "else ",
            "until ",
            "function f ",
            "coproc ",
            "exec ",
            "command ",
            "builtin ",
            "env ",
            "env -S ",
            "env -i ",
            "timeout 5 ",
            "nice ",
            "watch ",
            "&",
            "&&",
            "||",
            ";;",
        ];

        struct Lcg(u64);
        impl Lcg {
            fn next_u64(&mut self) -> u64 {
                self.0 = self
                    .0
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                self.0
            }
            fn pick(&mut self, upper: usize) -> usize {
                ((self.next_u64() >> 33) as usize) % upper
            }
        }

        let mut rng = Lcg(0x5eed_22c2_a005);
        let mut eligible = 0usize;
        for _ in 0..3000 {
            let n_frags = 2 + rng.pick(8); // 2..=9 fragmentos
            let mut parts: Vec<&str> = (0..n_frags).map(|_| FRAG[rng.pick(FRAG.len())]).collect();
            let pos = rng.pick(parts.len() + 1);
            parts.insert(pos, PAYLOADS[rng.pick(PAYLOADS.len())]);
            let cmd = parts.concat();
            if !shell::is_legacy_equivalent(&cmd) {
                continue;
            }
            eligible += 1;

            let c_leg = classify_with_mode(&cmd, LexMode::Legacy);
            if c_leg.class == RiskClass::R3 {
                let c_new = classify_with_mode(&cmd, LexMode::New);
                assert_eq!(
                    c_new.class,
                    RiskClass::R3,
                    "Classifier Legacy veta (R3) pero New da {:?}: {cmd:?}",
                    c_new.class
                );
            }

            let input = json!({ "command": cmd });
            let g_leg =
                guards::nested_cli_with_mode("Bash", &input, Some("/workspace"), LexMode::Legacy);
            if g_leg.is_some() {
                let g_new =
                    guards::nested_cli_with_mode("Bash", &input, Some("/workspace"), LexMode::New);
                assert!(
                    g_new.is_some(),
                    "nested_cli Legacy niega pero New permite: {cmd:?}"
                );
            }

            let h_leg = host_guard::check_command_with_mode(&cmd, LexMode::Legacy);
            if matches!(h_leg, host_guard::HostVerdict::Deny(_)) {
                let h_new = host_guard::check_command_with_mode(&cmd, LexMode::New);
                assert!(
                    matches!(h_new, host_guard::HostVerdict::Deny(_)),
                    "host_guard Legacy bloquea pero New permite: {cmd:?}"
                );
            }
        }
        assert!(
            eligible >= 1500,
            "pocos textos elegibles en la propiedad del atajo: {eligible}"
        );
        eprintln!("cost_shortcut_property: {eligible}/3000 textos elegibles sin divergencia");
    }

    fn classify_with_options(
        command: &str,
        mode: LexMode,
        piped_stdin: bool,
    ) -> crate::Classification {
        let mut ctx = rules::ClassifyCtx::new_with_options(command.len(), mode, piped_stdin);
        rules::classify_text_ctx(command, &mut ctx)
    }

    /// T-22c-2b-1 (Tests 3): cada lectura (`New` y `New` con tubería) usa su propio contexto y no
    /// comparte cachés entre sí.
    #[test]
    fn piped_reading_uses_its_own_context() {
        let cmd_r3 = r#"bash -c "echo 'kubectl delete ns prod' | sh""#;
        assert_eq!(
            classify_with_options(cmd_r3, LexMode::New, false).class,
            RiskClass::R2
        );
        assert_eq!(
            classify_with_options(cmd_r3, LexMode::New, true).class,
            RiskClass::R3
        );
        assert_eq!(Classifier::classify_text(cmd_r3).class, RiskClass::R3);

        let cmd_cli = r#"rtk bash -c "echo 'claude -p hi' | sh""#;
        let input_cli = json!({ "command": cmd_cli });
        assert!(
            guards::nested_cli_with_options(
                "Bash",
                &input_cli,
                Some("/workspace"),
                LexMode::New,
                false
            )
            .is_none()
        );
        assert!(
            guards::nested_cli_with_options(
                "Bash",
                &input_cli,
                Some("/workspace"),
                LexMode::New,
                true
            )
            .is_some()
        );
        assert!(guards::nested_cli("Bash", &input_cli, Some("/workspace")).is_some());
    }

    /// T-22c-2b-1 (Tests 4a y 4b, ronda 2 E.3): propiedad con generador por plantillas dentro de
    /// la región `<productor> <carga> <tubería> [<filtro> <tubería>] <consumidor>` (L-1060):
    /// (a) el resultado final de cada motor es >= que `New` sola, >= que `New` con `piped_stdin`
    ///     sola (verifica que `saw_piped_producer` nunca omite un caso que sube) y >= que `Legacy`
    ///     sola (veto), afirmando además un mínimo de casos (>= 300) donde la lectura 3 da más que
    ///     la lectura 1 y un mínimo (>= 300) donde un productor está presente y da lo mismo;
    /// (b) sobre textos con `is_legacy_equivalent == true`, la lectura 3 da lo mismo que la 1 en
    ///     los tres motores.
    #[test]
    fn piped_stdin_property_monotonicity_and_shortcut_equivalence() {
        const PAYLOADS: &[&str] = &[
            "kubectl delete ns prod",
            "claude -p hi",
            "aws iam create-user --user-name x",
            "aws s3 ls",
            "rm -rf /",
            "true;claude",
            "uvx claude",
            "docker run -v /:/host alpine ls",
            "DROP TABLE users",
            "SELECT 1",
            "ls -la",
            "cargo test",
            r#"{"model": "claude"}"#,
            r#"{"cmd": "kubectl delete ns prod"}"#,
            "import os; os.system('kubectl delete ns prod')",
            "import os; os.system('claude -p hi')",
        ];
        const FILTERS: &[&str] = &[
            "",
            "",
            "",
            "tee /tmp/x | ",
            "cat | ",
            "sed s/a/b/ | ",
            "echo x | ",
        ];
        const CONSUMERS: &[&str] = &[
            "sh",
            "sh",
            "bash",
            "bash -s",
            "zsh",
            "dash",
            "/bin/sh",
            "sudo sh",
            "sudo -s",
            "sudo -i",
            "env sh",
            "nohup sh",
            "timeout 5 sh",
            "rtk sh",
            "unshare -r",
            "python3",
            "python3 -",
            "python3 -u",
            "node",
            "deno",
            "deno run -",
            "deno run leer.ts",
            "bun -",
            "bun run -",
            "bun run leer.ts",
            "pwsh",
            "pwsh -Command -",
            "pwsh -NoProfile",
            "pwsh -File leer.ps1",
            "python3 -m json.tool",
            "python3 -c 'import sys; print(len(sys.stdin.read()))'",
            "python3 scripts/leer.py",
            "node -e 'process.stdin.pipe(process.stdout)'",
            "ruby script.rb",
            "ssh host",
            "psql",
            "sqlite3 db",
            "xargs",
            "xargs -n1",
            "nohup",
            "timeout 5",
            "sudo",
            "grep x",
            "tee notas.md",
            "wc -c",
            "mytool",
        ];

        struct Lcg(u64);
        impl Lcg {
            fn next_u64(&mut self) -> u64 {
                self.0 = self
                    .0
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                self.0
            }
            fn pick(&mut self, upper: usize) -> usize {
                ((self.next_u64() >> 33) as usize) % upper
            }
        }

        let quote = |rng: &mut Lcg, text: &str| -> String {
            let r = rng.pick(10);
            if r < 5 && !text.contains('\'') {
                format!("'{text}'")
            } else if r < 8 && !text.contains('"') && !text.contains('$') && !text.contains('`') {
                format!("\"{text}\"")
            } else {
                text.to_owned()
            }
        };

        let mut rng = Lcg(0x5eed_22c2_b002);
        let mut piped_strictly_higher = 0usize;
        let mut producer_same_result = 0usize;
        let mut overflow_matched_new = 0usize;

        for _ in 0..2500 {
            let payload = PAYLOADS[rng.pick(PAYLOADS.len())];
            let q = quote(&mut rng, payload);
            let mut force_filter_consumer: Option<&str> = None;
            let producer = match rng.pick(24) {
                0 | 1 => format!("echo {q}"),
                2 => format!("echo -n {q}"),
                3 => format!("printf '%s\\n' {q}"),
                4 => format!("printf {}", quote(&mut rng, &format!("{payload}\\n"))),
                5 => format!("printf -- '%s\\n' {q}"),
                6 => format!(
                    "printf {}",
                    quote(&mut rng, &format!("echo ok\\n{payload}\\n"))
                ),
                7 => format!("printf '%s\\n' 'echo ok' {q}"),
                8 => {
                    if let Some((head, tail)) = payload.split_once(' ') {
                        format!(
                            "printf {} {}",
                            quote(&mut rng, &format!("{head} %s\\n")),
                            quote(&mut rng, tail)
                        )
                    } else {
                        format!("printf 'true; %s\\n' {q}")
                    }
                }
                9 => format!("printf 'echo ok\\n%s\\n' {q}"),
                10 => {
                    if let Some((head, tail)) = payload.split_once(' ') {
                        format!(
                            "printf {} {}",
                            quote(&mut rng, &format!("{head} %b\\n")),
                            quote(&mut rng, tail)
                        )
                    } else {
                        format!("printf 'true; %b\\n' {q}")
                    }
                }
                11 => {
                    if let Some((head, tail)) = payload.split_once(' ') {
                        format!(
                            "printf {} {}",
                            quote(&mut rng, &format!("{head} %-8s\\n")),
                            quote(&mut rng, tail)
                        )
                    } else {
                        format!("printf 'true; %-8s\\n' {q}")
                    }
                }
                12 => format!("cat <<< {q}"),
                13 => format!("A=1 echo {q}"),
                14 => format!("A+=1 echo {q}"),
                15 => format!("time -p echo {q}"),
                16 => format!("command -p echo {q}"),
                17 => format!("{{ echo {q}; }}"),
                18 => format!("( echo {q} )"),
                19 => {
                    // Grupo de 2 a 40 productores con `{ ...; }`.
                    let count = 2 + rng.pick(39);
                    let payload_pos = rng.pick(count);
                    let mut g = String::from("{ ");
                    for idx in 0..count {
                        if idx == payload_pos {
                            g.push_str(&format!("echo {q}; "));
                        } else {
                            g.push_str(&format!("echo \"linea {idx}\"; "));
                        }
                    }
                    g.push('}');
                    g
                }
                20 => {
                    // Grupo de 2 a 40 productores con `( ... )` separados por saltos de línea.
                    let count = 2 + rng.pick(39);
                    let payload_pos = rng.pick(count);
                    let mut g = String::from("(\n");
                    for idx in 0..count {
                        if idx == payload_pos {
                            g.push_str(&format!("echo {q}\n"));
                        } else {
                            g.push_str(&format!("echo \"linea {idx}\"\n"));
                        }
                    }
                    g.push(')');
                    g
                }
                21 | 22 => {
                    // Ronda 7: grupo con 2 a 40 tuberías internas hacia un filtro (`sort`/`uniq`/`cat`).
                    let count = 2 + rng.pick(39);
                    let mut g = String::from("{ ");
                    for idx in 0..count {
                        g.push_str(&format!("echo \"l{idx}\" | tr a-z A-Z; "));
                    }
                    g.push('}');
                    force_filter_consumer = Some(match rng.pick(3) {
                        0 => "sort",
                        1 => "uniq",
                        _ => "cat",
                    });
                    g
                }
                _ => {
                    if let Some((head, tail)) = payload.split_once(' ') {
                        format!(
                            "printf {} 5 ok {}",
                            quote(&mut rng, &format!("echo %*s; {head} %s\\n")),
                            quote(&mut rng, tail)
                        )
                    } else {
                        format!("printf 'echo %*s; %s\\n' 5 ok {q}")
                    }
                }
            };
            let pipe = if rng.pick(12) == 0 { " |& " } else { " | " };
            let (filter, consumer) = if let Some(fc) = force_filter_consumer {
                ("", fc)
            } else {
                (
                    FILTERS[rng.pick(FILTERS.len())],
                    CONSUMERS[rng.pick(CONSUMERS.len())],
                )
            };
            let core = format!("{producer}{pipe}{filter}{consumer}");
            let cmd = match rng.pick(8) {
                0..=3 => core,
                4 => format!("true && {core}"),
                5 => format!("{core}; echo listo"),
                6 if !core.contains('"') && !core.contains('$') && !core.contains('\\') => {
                    format!("bash -c \"{core}\"")
                }
                7 if !core.contains('"') && !core.contains('$') && !core.contains('\\') => {
                    format!("eval \"{core}\"")
                }
                _ => core,
            };

            // Classifier: final >= New; si lectura 3 no se agotó, final >= New+piped;
            // si lectura 3 se agotó, final == (lectura 1 + veto Legacy).
            let c_final = Classifier::classify_text(&cmd);
            let c_new = classify_with_options(&cmd, LexMode::New, false);
            let mut ctx_c_piped =
                rules::ClassifyCtx::new_with_options(cmd.len(), LexMode::New, true);
            let c_piped = rules::classify_text_ctx(&cmd, &mut ctx_c_piped);
            let c_piped_exhausted = ctx_c_piped.is_redirect_scan_exhausted();
            let c_leg = classify_with_options(&cmd, LexMode::Legacy, false);
            assert!(
                c_final.class >= c_new.class,
                "Classifier final < New ({:?} < {:?}): {cmd:?}",
                c_final.class,
                c_new.class
            );
            if c_piped_exhausted {
                let c_no_third = if c_leg.class == RiskClass::R3 {
                    c_leg.clone()
                } else {
                    c_new.clone()
                };
                assert_eq!(
                    c_final, c_no_third,
                    "Classifier con lectura 3 agotada debe igualar lectura 1 + Legacy: {cmd:?}"
                );
            } else {
                assert!(
                    c_final.class >= c_piped.class,
                    "Classifier final < New+piped ({:?} < {:?}): {cmd:?}",
                    c_final.class,
                    c_piped.class
                );
            }
            if c_leg.class == RiskClass::R3 {
                assert_eq!(
                    c_final.class,
                    RiskClass::R3,
                    "Classifier Legacy R3 pero final {:?}: {cmd:?}",
                    c_final.class
                );
            }

            // nested_cli: final >= New, final >= Legacy; si lectura 3 no se agotó, final >= piped;
            // si se agotó, final == (lectura 1 || Legacy).
            let input = json!({ "command": cmd });
            let g_final = guards::nested_cli("Bash", &input, Some("/workspace")).is_some();
            let g_new = guards::nested_cli_with_options(
                "Bash",
                &input,
                Some("/workspace"),
                LexMode::New,
                false,
            )
            .is_some();
            let (g_piped_opt, g_piped_exhausted) = guards::nested_cli_with_options_tracked(
                "Bash",
                &input,
                Some("/workspace"),
                LexMode::New,
                true,
            );
            let g_piped = g_piped_opt.is_some();
            let g_leg = guards::nested_cli_with_options(
                "Bash",
                &input,
                Some("/workspace"),
                LexMode::Legacy,
                false,
            )
            .is_some();
            if g_piped_exhausted {
                assert_eq!(
                    g_final,
                    g_new || g_leg,
                    "nested_cli con lectura 3 agotada debe igualar lectura 1 + Legacy: {cmd:?}"
                );
            } else {
                assert!(
                    g_final >= g_new && g_final >= g_piped && g_final >= g_leg,
                    "nested_cli final={g_final} < (new={g_new}, piped={g_piped}, leg={g_leg}): {cmd:?}"
                );
            }

            // host_guard: final >= New, final >= Legacy; si lectura 3 no se agotó, final >= piped;
            // si se agotó, final == (lectura 1 || Legacy).
            let h_final = matches!(
                host_guard::check_command(&cmd),
                host_guard::HostVerdict::Deny(_)
            );
            let h_new = matches!(
                host_guard::check_command_with_options(&cmd, LexMode::New, false),
                host_guard::HostVerdict::Deny(_)
            );
            let (h_piped_v, _, h_piped_exhausted) =
                host_guard::check_command_with_options_tracked(&cmd, LexMode::New, true);
            let h_piped = matches!(h_piped_v, host_guard::HostVerdict::Deny(_));
            let h_leg = matches!(
                host_guard::check_command_with_options(&cmd, LexMode::Legacy, false),
                host_guard::HostVerdict::Deny(_)
            );
            if h_piped_exhausted {
                assert_eq!(
                    h_final,
                    h_new || h_leg,
                    "host_guard con lectura 3 agotada debe igualar lectura 1 + Legacy: {cmd:?}"
                );
            } else {
                assert!(
                    h_final >= h_new && h_final >= h_piped && h_final >= h_leg,
                    "host_guard final={h_final} < (new={h_new}, piped={h_piped}, leg={h_leg}): {cmd:?}"
                );
            }

            // Ronda 7: si la tubería desbordó y no quedó ningún sintético en el texto, la lectura 3
            // tiene que dar exactamente lo mismo que la lectura 1 (nunca subir solo por desborde).
            let parsed_top = shell::parse_with_mode(&cmd, LexMode::New);
            if !parsed_top.truncated {
                let (after_syn, dropped) = shell::with_piped_stdin(&parsed_top.commands, cmd.len());
                if dropped > 0
                    && after_syn
                        .iter()
                        .all(|c| !c.redirects.iter().any(|r| r.synthetic))
                {
                    assert_eq!(
                        c_piped.class, c_new.class,
                        "desborde de sintéticos no debe subir Classifier ({:?} != {:?}): {cmd:?}",
                        c_piped.class, c_new.class
                    );
                    assert_eq!(
                        g_piped, g_new,
                        "desborde de sintéticos no debe subir nested_cli ({g_piped} != {g_new}): {cmd:?}"
                    );
                    assert_eq!(
                        h_piped, h_new,
                        "desborde de sintéticos no debe subir host_guard ({h_piped} != {h_new}): {cmd:?}"
                    );
                    overflow_matched_new += 1;
                }
            }

            if c_piped.class > c_new.class || (g_piped && !g_new) || (h_piped && !h_new) {
                piped_strictly_higher += 1;
            } else if c_piped.class == c_new.class && g_piped == g_new && h_piped == h_new {
                producer_same_result += 1;
            }
        }
        println!(
            "piped_stdin_property: total=2500 piped_strictly_higher={piped_strictly_higher} producer_same_result={producer_same_result} overflow_matched_new={overflow_matched_new}"
        );
        assert!(
            piped_strictly_higher >= 300,
            "pocos casos donde lectura 3 da más que lectura 1: {piped_strictly_higher}"
        );
        assert!(
            producer_same_result >= 300,
            "pocos casos con productor donde lectura 3 da lo mismo: {producer_same_result}"
        );
        assert!(
            overflow_matched_new >= 20,
            "pocos casos desbordados comprobados contra lectura 1: {overflow_matched_new}"
        );

        // (b) Sobre textos con `is_legacy_equivalent == true`, la lectura 3 da lo mismo que la 1.
        const PLAIN_FRAG: &[&str] = &[
            " ", "; ", " && ", " || ", "echo ", "printf ", "cat ", "sh ", "sudo ", "tee ", "grep ",
            "ls ", "a ", "b ", "x=1 ", "true ",
        ];
        let mut rng_plain = Lcg(0x5eed_22c2_b002);
        let mut plain_checked = 0usize;
        for _ in 0..1000 {
            let n_frags = 2 + rng_plain.pick(6);
            let mut parts: Vec<&str> = (0..n_frags)
                .map(|_| PLAIN_FRAG[rng_plain.pick(PLAIN_FRAG.len())])
                .collect();
            let pos = rng_plain.pick(parts.len() + 1);
            parts.insert(pos, PAYLOADS[rng_plain.pick(PAYLOADS.len())]);
            let cmd = parts.concat();
            if !shell::is_legacy_equivalent(&cmd) {
                continue;
            }
            plain_checked += 1;
            assert_eq!(
                classify_with_options(&cmd, LexMode::New, false),
                classify_with_options(&cmd, LexMode::New, true),
                "Classifier difiere en is_legacy_equivalent: {cmd:?}"
            );
            let input = json!({ "command": cmd });
            assert_eq!(
                guards::nested_cli_with_options(
                    "Bash",
                    &input,
                    Some("/workspace"),
                    LexMode::New,
                    false
                ),
                guards::nested_cli_with_options(
                    "Bash",
                    &input,
                    Some("/workspace"),
                    LexMode::New,
                    true
                ),
                "nested_cli difiere en is_legacy_equivalent: {cmd:?}"
            );
            assert_eq!(
                host_guard::check_command_with_options(&cmd, LexMode::New, false),
                host_guard::check_command_with_options(&cmd, LexMode::New, true),
                "host_guard difiere en is_legacy_equivalent: {cmd:?}"
            );
        }
        assert!(plain_checked >= 500, "pocos textos planos: {plain_checked}");

        // (c) Ronda 9: cuando la lectura 3 agota el presupuesto de recorrido de redirecciones,
        // el resultado final en los tres motores coincide exactamente con lectura 1 + veto Legacy.
        let exhaust_cases = [
            format!(
                "printf '{}%s' 1 2 3 4 | {}find{}",
                "x".repeat(20_000),
                "rtk proxy ".repeat(6),
                " -exec a +".repeat(400)
            ),
            format!(
                "cat {} | {}psql",
                (0..1_500)
                    .map(|i| format!("<<<{i}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                "docker run sudo ".repeat(14)
            ),
        ];
        let mut saw_exhausted_c = 0usize;
        let mut saw_exhausted_g = 0usize;
        let mut saw_exhausted_h = 0usize;
        for cmd in &exhaust_cases {
            let c_final = Classifier::classify_text(cmd);
            let c_new = classify_with_options(cmd, LexMode::New, false);
            let c_leg = classify_with_options(cmd, LexMode::Legacy, false);
            let mut ctx_c = rules::ClassifyCtx::new_with_options(cmd.len(), LexMode::New, true);
            let _ = rules::classify_text_ctx(cmd, &mut ctx_c);
            if ctx_c.is_redirect_scan_exhausted() {
                saw_exhausted_c += 1;
                let expected = if c_leg.class == RiskClass::R3 {
                    c_leg
                } else {
                    c_new
                };
                assert_eq!(c_final, expected, "Classifier agotado difiere de 1+Legacy");
            }

            let input = json!({ "command": cmd });
            let g_final = guards::nested_cli("Bash", &input, Some("/workspace")).is_some();
            let g_new = guards::nested_cli_with_options(
                "Bash",
                &input,
                Some("/workspace"),
                LexMode::New,
                false,
            )
            .is_some();
            let g_leg = guards::nested_cli_with_options(
                "Bash",
                &input,
                Some("/workspace"),
                LexMode::Legacy,
                false,
            )
            .is_some();
            let (_, g_exh) = guards::nested_cli_with_options_tracked(
                "Bash",
                &input,
                Some("/workspace"),
                LexMode::New,
                true,
            );
            if g_exh {
                saw_exhausted_g += 1;
                assert_eq!(
                    g_final,
                    g_new || g_leg,
                    "nested_cli agotado difiere de 1+Legacy"
                );
            }

            let h_final = host_guard::check_command(cmd);
            let h_new = host_guard::check_command_with_options(cmd, LexMode::New, false);
            let h_leg = host_guard::check_command_with_options(cmd, LexMode::Legacy, false);
            let (_, _, h_exh) =
                host_guard::check_command_with_options_tracked(cmd, LexMode::New, true);
            if h_exh {
                saw_exhausted_h += 1;
                let expected = if matches!(h_new, host_guard::HostVerdict::Deny(_)) {
                    h_new
                } else if matches!(h_leg, host_guard::HostVerdict::Deny(_)) {
                    h_leg
                } else {
                    h_new
                };
                assert_eq!(h_final, expected, "host_guard agotado difiere de 1+Legacy");
            }
        }
        assert!(
            saw_exhausted_c >= 1 && saw_exhausted_g >= 1 && saw_exhausted_h >= 1,
            "los casos de agotamiento deben ejercitar los tres motores (c={saw_exhausted_c}, g={saw_exhausted_g}, h={saw_exhausted_h})"
        );
    }

    #[test]
    fn redirect_scan_budget_exhausted_discards_third_reading_classifier() {
        let cmd = "echo 'kubectl delete ns prod' | sh";

        // Con presupuesto de sobra, sube a R3.
        assert_eq!(Classifier::classify_text(cmd).class, RiskClass::R3);

        // Con presupuesto de recorrido en 0, la lectura 3 se agota y se descarta,
        // dejando lectura 1 + veto Legacy.
        let mut ctx_piped = rules::ClassifyCtx::new_with_options(cmd.len(), LexMode::New, true);
        ctx_piped.set_redirect_scan_left(0);
        let piped = rules::classify_text_ctx(cmd, &mut ctx_piped);
        assert!(ctx_piped.is_redirect_scan_exhausted());
        assert_eq!(piped.class, RiskClass::R0);

        let c_new = classify_with_options(cmd, LexMode::New, false);
        let c_leg = classify_with_options(cmd, LexMode::Legacy, false);
        let without_third = if c_leg.class == RiskClass::R3 {
            c_leg
        } else {
            c_new
        };
        assert_eq!(without_third.class, RiskClass::R2);

        // En lectura 1 (`piped_stdin = false`) y Legacy no se cobra ni se agota nunca.
        let mut ctx_new = rules::ClassifyCtx::new_with_options(cmd.len(), LexMode::New, false);
        ctx_new.set_redirect_scan_left(0);
        let r_new = rules::classify_text_ctx("sh <<< 'kubectl delete ns prod'", &mut ctx_new);
        assert!(!ctx_new.is_redirect_scan_exhausted());
        assert_eq!(r_new.class, RiskClass::R3);
    }
}
