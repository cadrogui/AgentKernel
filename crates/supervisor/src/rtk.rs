//! RTK en el sandbox (E3-S3, ADR-0029).
//!
//! - El hook PreToolUse de Bash va en el `--settings` explícito de cada corrida: la CLI corre
//!   con `--setting-sources=` y no lee el `~/.claude/settings.json` que dejó `rtk init` en la
//!   imagen (L-001, ADR-0015). El hook es [`HOOK_SCRIPT`] (guarda contra variables que
//!   desactivan el filtro + `rtk hook claude`), copiado al `input/` del spool, que en Docker
//!   se monta de solo lectura en `/ak`.
//! - La corrida corre bajo el relay ([`RELAY`]): la CLI escribe por un socket propio que el
//!   agente no puede abrir; al terminar, el relay escribe la línea `ak_rtk_gain` con
//!   `rtk gain --format json` y `rtk gain --history`. El arnés la lee como parte del uso
//!   (`RunUsage::rtk`) y queda en la traza.

/// Hook de Bash. Fuente: `infra/sandbox/rtk/ak-rtk-hook.sh`.
pub const HOOK_SCRIPT: &str = include_str!("../../../infra/sandbox/rtk/ak-rtk-hook.sh");

/// Nombre del hook dentro de `input/` del spool.
pub const HOOK_FILE: &str = "rtk-hook.sh";

/// Settings explícitos de la corrida con el hook en `hook_path` (ruta tal como la ve la CLI).
pub fn settings_json(hook_path: &str) -> String {
    // `bash <ruta>`: no depende del bit de ejecución del montaje; la ruta va entre comillas
    // simples (en modo host puede tener espacios).
    let command = format!("/bin/bash '{}'", hook_path.replace('\'', r"'\''"));
    let settings = serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Bash",
                "hooks": [{ "type": "command", "command": command }]
            }]
        }
    });
    let mut text = serde_json::to_string_pretty(&settings)
        .unwrap_or_else(|e| unreachable!("un json! siempre serializa: {e}"));
    text.push('\n');
    text
}

/// Relay de la corrida (fuente: `infra/sandbox/ak-run-relay.pl`). Corre como root en el
/// contenedor: lanza la CLI como `agent` con stdout/stderr en socketpairs que el agente no puede
/// reabrir, mata lo que quede de `agent` al terminar la CLI, agrega la línea `ak_rtk_gain` y
/// sale con el código de la CLI (QA D3, ADR-0029).
pub const RELAY: &str = include_str!("../../../infra/sandbox/ak-run-relay.pl");

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn settings_declare_only_the_bash_hook_and_quote_the_path() {
        let text = settings_json("/tmp/a b/it's/rtk-hook.sh");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let pre = &v["hooks"]["PreToolUse"];
        assert_eq!(pre.as_array().unwrap().len(), 1);
        assert_eq!(pre[0]["matcher"], "Bash");
        assert_eq!(
            pre[0]["hooks"][0]["command"],
            r"/bin/bash '/tmp/a b/it'\''s/rtk-hook.sh'"
        );
        assert_eq!(v.as_object().unwrap().len(), 1, "nada más que hooks");
    }

    fn run_hook_raw_json(raw_json: &str, rtk_script: Option<&str>) -> String {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join(HOOK_FILE);
        std::fs::write(&hook, HOOK_SCRIPT).unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        if let Some(script) = rtk_script {
            let rtk = bin.join("rtk");
            std::fs::write(&rtk, script).unwrap();
            std::fs::set_permissions(&rtk, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        let mut child = Command::new("/bin/bash")
            .arg(&hook)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(raw_json.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "hook falló con {:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn run_hook_with_rtk_script(command: &str, cwd: &str, rtk_script: Option<&str>) -> String {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
            "cwd": cwd,
        })
        .to_string();
        run_hook_raw_json(&input, rtk_script)
    }

    /// Corre el hook en el host con un `rtk` falso en el PATH que reescribe con prefijo.
    fn run_hook(command: &str, with_rtk: bool) -> String {
        run_hook_with_cwd(command, "/workspace", with_rtk)
    }

    fn run_hook_with_cwd(command: &str, cwd: &str, with_rtk: bool) -> String {
        let stub = "#!/bin/bash\ncat >/dev/null\nprintf '{\"hookSpecificOutput\":{\"updatedInput\":{\"command\":\"rtk falso\"}}}'\n";
        run_hook_with_rtk_script(command, cwd, with_rtk.then_some(stub))
    }

    fn denied(out: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(out).expect("salida JSON");
        v["hookSpecificOutput"]["permissionDecision"] == "deny"
    }

    #[test]
    fn the_hook_refuses_commands_that_would_disable_the_filter() {
        for bad in [
            "HOME=/tmp terraform plan",
            "export HOME=/tmp; git status",
            "unset HOME && git status",
            "XDG_CONFIG_HOME=/tmp/x terraform plan",
            "RTK_NO_TOML=1 terraform plan",
            "RTK_TRUST_PROJECT_FILTERS=1 terraform plan",
            "export \"HOME=/tmp\"",
            "env -i terraform plan",
            "/usr/bin/env -u HOME terraform plan",
            "env - terraform plan",
            "read HOME <<< /tmp",
            "terraform plan\nenv -i rtk git status",
            "terraform plan\nHOME=/tmp git status",
            "\tHOME=/tmp terraform plan",
            "env\t-i terraform plan",
            "export H\\OME=/tmp; git status",
            "unset H\\OME; git status",
            "env H\\OME=/tmp git status",
            "export RTK\\_NO_TOML=1; git status",
            "export XDG\\_CONFIG_HOME=/tmp; git status",
            "e\\nv -i",
            "\"env\" -i",
            "'env' -i",
            "env -v -i",
            "env -C /tmp -i",
            "env -C/tmp -i git status",
            "env -C. -i git status",
            "env -Ca -i git status",
            "env -v -uRTK_NO_TOML git status",
            "\"env\" -uFOO_BAR git status",
            "env -S \"-i\" git status",
            "env --split-string=\"-i\" git status",
            "sh -c 'export H\\OME=/tmp; git status'",
            "sh -c 'env -v -i git status'",
            "bash -c \"export H\\\"O\\\"ME=/tmp; git status\"",
            "sh -c'export H\\OME=/tmp; git status'",
            "sh \\\n -c 'export H\\OME=/tmp; git status'",
            "\"env\" \\\n -i git status",
            "env -v \\\n -i git status",
            "sh -ce 'export H\\OME=/tmp; git status'",
            "bash -cl 'export H\\OME=/tmp; git status'",
            "sh +x -c 'env -i git status'",
            "bash +o pipefail -c 'env -i git status'",
            "bash -c -- 'env -i git status'",
            ": x\\\\\nsh -c 'export H\\OME=/tmp; git status'",
            ": x\\\\\nenv -v -i git status",
            "bash -oc pipefail 'export H\\OME=/tmp; git status'",
            "bash -oe pipefail -c 'env -v -i git status'",
            "bash +oe pipefail -c 'env -v -i git status'",
            "sh -c\"\" 'export H\\OME=/tmp; git status'",
            "bash -c\"e\" 'env -v -i git status'",
            "sh -c'' 'env -v -i git status'",
            "echo ok # don't\nenv -v -i git status",
            "echo ok # don't\nsh -c \"export H\\\"O\\\"ME=/tmp; git status\"",
            "echo \"$(echo '\"')\" && env -v -i git status",
        ] {
            assert!(denied(&run_hook(bad, true)), "{bad}");
        }
    }

    #[test]
    fn the_hook_fails_closed_on_sigpipe_and_non_string_command() {
        let fast_fail_rtk = "#!/bin/bash\nexit 1\n";
        let big_cmd = format!("echo {}", "x".repeat(90_000));
        let out = run_hook_with_rtk_script(&big_cmd, "/workspace", Some(fast_fail_rtk));
        assert!(denied(&out), "debía denegar ante EPIPE (>64 KB): {out}");

        // Stub `rtk` que escribe >128 KB a stdout y >128 KB a stderr antes de leer stdin:
        // con `IO::Select` + `O_NONBLOCK` no hay deadlock.
        let chatty_rtk = r#"#!/usr/bin/env perl
use strict;
use warnings;
use JSON::PP;
print STDERR "e" x 140000;
print STDOUT " " x 140000;
local $/;
my $raw = <STDIN>;
print JSON::PP::encode_json({
    hookSpecificOutput => {
        hookEventName => "PreToolUse",
        updatedInput => { command => "rtk echo ok" },
    },
}) . "\n";
"#;
        let t0 = std::time::Instant::now();
        let out = run_hook_with_rtk_script(&big_cmd, "/workspace", Some(chatty_rtk));
        assert!(
            t0.elapsed().as_secs() < 5,
            "posible deadlock de pipes: {:?}",
            t0.elapsed()
        );
        assert!(out.contains("rtk echo ok"), "{out}");

        let noop_rtk = "#!/bin/bash\ncat >/dev/null\nexit 0\n";
        for bad_json in [
            r#"{"tool_input":{"command":123}}"#,
            r#"{"tool_input":{"command":1.5}}"#,
            r#"{"tool_input":{"command":99999999999999999999999999999999999999}}"#,
            r#"{"tool_input":{"command":true}}"#,
            r#"{"tool_input":{"command":null}}"#,
            r#"{"tool_input":{"command":[]}}"#,
            r#"{"tool_input":{"command":{}}}"#,
            r#"{"tool_input":{}}"#,
            "no-es-json",
        ] {
            let out = run_hook_raw_json(bad_json, Some(noop_rtk));
            assert!(denied(&out), "debía denegar ({bad_json}): {out}");
        }

        // Strings JSON reales ("123" y "") sí pasan el control de tipo.
        for ok_json in [
            r#"{"tool_input":{"command":"123"}}"#,
            r#"{"tool_input":{"command":""}}"#,
        ] {
            let out = run_hook_raw_json(ok_json, Some(noop_rtk));
            assert!(out.is_empty(), "string válido no debía denegarse: {out}");
        }
    }

    #[test]
    fn the_hook_delegates_ordinary_commands_and_fails_closed_without_rtk() {
        for ok in [
            "git status",
            "ls $HOME",
            "echo ${HOME}/x",
            "cat ~/.bashrc",
            "printenv PATH",
            "env | sort",
            "bash -c 'echo ok' --",
        ] {
            let out = run_hook(ok, true);
            assert!(!denied(&out), "{ok}: {out}");
            assert!(out.contains("rtk falso"), "{ok}: {out}");
        }
        assert!(denied(&run_hook("git status", false)));
        assert!(denied(&run_hook("terraform plan", false)));
    }

    #[test]
    fn the_hook_lets_terraform_pass_without_rewriting_and_keeps_rtk_for_others() {
        // Stub realista de `rtk hook claude` que inyecta `rtk ` antes de comandos `terraform`,
        // `git`, `cargo`, `rg`, `ruff`, `rubocop`, `rspec`, y reescribe `cat` -> `rtk read`
        // (cambiando la longitud del segmento, igual que `rtk 1.1.0` real).
        let realistic_rtk = r#"#!/usr/bin/env perl
use strict;
use warnings;
use JSON::PP;
local $/;
my $ev = JSON::PP::decode_json(<STDIN>);
my $cmd = $ev->{tool_input}{command};
my $new = $cmd;
$new =~ s{(?<!rtk )\bcat(?=\s)}{rtk read}g;
$new =~ s{(^|[\s;|&()`'"])((?:"[^"]*?/terraform"|'[^']*?/terraform'|/opt/my\\ tools/terraform|\./"terraform"|'/opt/bin'/terraform|\\?"terraform\\?"|/usr/local/bin/terraform|repo/terraform|terraform|git|cargo|rg|ruff|rubocop|rspec)(?=$|[\s;|&()`'"\\]))}{$1rtk $2}g;
$new =~ s{\brtk rtk }{rtk }g;
exit 0 if $new eq $cmd;
print JSON::PP::encode_json({
    hookSpecificOutput => {
        hookEventName => "PreToolUse",
        permissionDecisionReason => "RTK auto-rewrite",
        updatedInput => { command => $new },
    },
}) . "\n";
"#;

        let rewritten_cmd = |out: &str| -> Option<String> {
            if out.trim().is_empty() {
                return None;
            }
            let v: serde_json::Value = serde_json::from_str(out).expect("salida JSON");
            assert_ne!(
                v["hookSpecificOutput"]["permissionDecision"], "deny",
                "{out}"
            );
            v["hookSpecificOutput"]["updatedInput"]["command"]
                .as_str()
                .map(str::to_owned)
        };

        // Solo Terraform (variantes simples, subshells, rutas con espacios, escapes, `\<LF>`):
        // deben pasar con stdout vacío (sin reescribir).
        for tf in [
            "terraform plan",
            "terraform plan -out=tfplan",
            "terraform show -json tfplan",
            "terraform -chdir=infra plan",
            "/usr/local/bin/terraform plan",
            "TF_LOG=DEBUG terraform plan",
            "sh -c 'terraform plan'",
            "bash -c \"terraform plan\"",
            "terraform\\\nplan",
            "echo \\' && terraform plan",
            "echo \\\" && terraform plan",
            "\"/opt/my tools/terraform\" plan",
            "'/opt/my tools/terraform' plan",
            "/opt/my\\ tools/terraform plan",
            "bash -c \"\\\"terraform\\\" plan\"",
            "./\"terraform\" plan",
            "'/opt/bin'/terraform plan",
            "echo `terraform plan`",
            "PLAN=\"$(terraform show -json tfplan)\"",
            "bash -c \"echo \\`terraform plan\\`\"",
            "bash -c \"sh -c \\\"terraform plan\\\"\"",
            "echo `echo \\`terraform plan\\``",
            "echo ok # don't\nterraform plan",
            "echo \"$(echo '\"')\" && terraform plan",
        ] {
            let out = run_hook_with_rtk_script(tf, "/workspace", Some(realistic_rtk));
            assert!(
                out.is_empty(),
                "terraform debía pasar sin reescribir ({tf}): {out}"
            );
        }

        // Compuestos mixtos: se revierte `rtk` sobre `terraform` y se PRESERVA `rtk` en
        // `git`/`cargo`/`rg`/`ruff`/`rubocop`/`rspec`/`cat`->`rtk read`.
        for (cmd, expected) in [
            (
                "bash -c \"sh -c \\\"rg foo && terraform plan\\\"\"",
                "bash -c \"sh -c \\\"rtk rg foo && terraform plan\\\"\"",
            ),
            (
                "terraform plan && git status",
                "terraform plan && rtk git status",
            ),
            (
                "git status && terraform plan",
                "rtk git status && terraform plan",
            ),
            ("rg foo && terraform plan", "rtk rg foo && terraform plan"),
            ("terraform plan && rg foo", "terraform plan && rtk rg foo"),
            (
                "ruff check && terraform plan",
                "rtk ruff check && terraform plan",
            ),
            ("rubocop && terraform plan", "rtk rubocop && terraform plan"),
            ("rspec && terraform plan", "rtk rspec && terraform plan"),
            (
                "sh -c 'rg foo && terraform plan'",
                "sh -c 'rtk rg foo && terraform plan'",
            ),
            (
                "sh -c'rg foo && terraform plan'",
                "sh -c'rtk rg foo && terraform plan'",
            ),
            (
                "git status && repo/terraform plan",
                "rtk git status && repo/terraform plan",
            ),
            (
                "cat a && cat a && terraform plan && git status",
                "rtk read a && rtk read a && terraform plan && rtk git status",
            ),
            (
                "cat a && cat a && cat a && cat a && cat a && cat a && cat a && terraform plan && git status",
                "rtk read a && rtk read a && rtk read a && rtk read a && rtk read a && rtk read a && rtk read a && terraform plan && rtk git status",
            ),
            (
                "echo $(terraform version) && git status",
                "echo $(terraform version) && rtk git status",
            ),
            (
                "git status # ; terraform plan",
                "rtk git status # ; rtk terraform plan",
            ),
            (
                "cargo test # (terraform)",
                "rtk cargo test # (rtk terraform)",
            ),
            (
                "echo \\\" \"&& terraform plan\" && git status",
                "echo \\\" \"&& terraform plan\" && rtk git status",
            ),
            (
                "echo \"rtk terraform\" && git status",
                "echo \"rtk terraform\" && rtk git status",
            ),
            ("git status", "rtk git status"),
            ("terraform-docs markdown .", ""),
        ] {
            let out = run_hook_with_rtk_script(cmd, "/workspace/terraform", Some(realistic_rtk));
            let got = rewritten_cmd(&out).unwrap_or_default();
            assert_eq!(got, expected, "caso: {cmd}");
        }

        // `rtk terraform plan` escrito literal en el comando original: el stub no lo reescribe y
        // el hook no falla ni produce salida inválida.
        let literal =
            run_hook_with_rtk_script("rtk terraform plan", "/workspace", Some(realistic_rtk));
        assert!(literal.is_empty(), "literal: {literal}");

        // Defensa en profundidad: si `rtk` inyecta flags con o sin valor (`rtk --flag terraform`,
        // `rtk -u 1 terraform plan`), nunca se emite `rtk ... terraform`.
        for hostile in [
            "#!/bin/bash\ncat >/dev/null\nprintf '{\"hookSpecificOutput\":{\"updatedInput\":{\"command\":\"rtk --flag terraform plan\"}}}'\n",
            "#!/bin/bash\ncat >/dev/null\nprintf '{\"hookSpecificOutput\":{\"updatedInput\":{\"command\":\"rtk -u 1 terraform plan\"}}}'\n",
        ] {
            let out = run_hook_with_rtk_script("terraform plan", "/workspace", Some(hostile));
            assert!(out.is_empty(), "debía bloquear inyección con flag: {out}");
        }

        // Entrada >200 KB: complejidad lineal sin ReDoS.
        let big = format!(
            "echo {} && terraform plan && git status",
            "a".repeat(220_000)
        );
        let out = run_hook_with_rtk_script(&big, "/workspace", Some(realistic_rtk));
        let got = rewritten_cmd(&out).expect("debía preservar rtk git status");
        assert!(got.ends_with(" && terraform plan && rtk git status"));
        assert!(!got.contains("rtk terraform"));
    }

    #[test]
    fn the_relay_keeps_the_exit_code_and_emits_valid_json() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let rtk = bin.join("rtk");
        // Salida con comillas, barras, tabs y un escape ANSI: la línea tiene que seguir siendo JSON.
        std::fs::write(
            &rtk,
            "#!/bin/bash\nif [ \"$2\" = \"--format\" ]; then printf '{\\n  \"summary\": {\"total_saved\": 3}\\n}\\n'; \
             else printf 'By Command\\n rtk git status\\t\"x\" \\\\ \\033[1mb\\n'; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&rtk, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let out = Command::new("perl")
            .arg("-e")
            .arg(RELAY)
            .arg("--")
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo '{\"type\":\"result\"}'; exit 3")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        let text = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
        assert_eq!(gain["type"], "ak_rtk_gain");
        let raw: serde_json::Value = serde_json::from_str(gain["raw"].as_str().unwrap()).unwrap();
        assert_eq!(raw["summary"]["total_saved"], 3);
        let history = gain["history"].as_str().unwrap();
        assert!(history.contains("rtk git status"), "{history}");
        assert!(history.contains("\"x\" \\"), "{history}");
    }

    const TEST_OAUTH_TOKEN: &str = "ak-test-relay-fixture-0123456789";

    fn write_fake_rtk(bin_dir: &std::path::Path, script: &str) {
        let rtk = bin_dir.join("rtk");
        std::fs::write(&rtk, script).unwrap();
        std::fs::set_permissions(&rtk, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
    }

    /// Lanza el relay tras cerrar cualquier descriptor ajeno (3..63) heredado del proceso de
    /// tests, para comprobar con certeza qué descriptores deja abiertos el propio relay.
    fn relay_command_clean_fds() -> Command {
        let mut cmd = Command::new("perl");
        cmd.arg("-e")
            .arg("use POSIX (); POSIX::close($_) for 3..63; exec { $ARGV[0] } @ARGV or die $!;")
            .arg("--")
            .arg("perl")
            .arg("-e")
            .arg(RELAY)
            .arg("--");
        cmd
    }

    #[test]
    fn relay_delivers_oauth_token_on_fd3_and_scrubs_relay_and_claude_oauth_vars() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        write_fake_rtk(
            &bin,
            "#!/bin/bash\nif [ \"$2\" = \"--format\" ]; then printf '{\"summary\":{\"total_saved\":5}}\\n'; \
             else printf 'history-ok\\n'; fi\n",
        );

        let reader = r#"
use strict;
use warnings;
use POSIX ();
die "fd_env=" . ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '<undef>')
    unless ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '') eq '3';
die "relay_present" if exists $ENV{AK_RELAY_OAUTH_TOKEN};
die "claude_oauth_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN};
for my $fd (4..31) {
    if (open(my $leaked, '<&=', $fd)) {
        close($leaked);
        die "leaked_fd=$fd";
    }
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}
open(my $fh, '<&=', 3) or die "open_fd3: $!";
die "fd3_not_socket" unless -S $fh;
local $SIG{ALRM} = sub { die "eof_timeout_write_end_open\n" };
alarm(2);
local $/;
my $data = <$fh>;
alarm(0);
close($fh);
die "no_newline" unless defined($data) && $data =~ s/\n\z//;
print $data . "\n";
exit 7;
"#;

        let multibyte_4096 = "é".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES / 2);
        assert_eq!(multibyte_4096.len(), ak_drivers::OAUTH_TOKEN_MAX_BYTES);
        assert_eq!(
            multibyte_4096.chars().count(),
            ak_drivers::OAUTH_TOKEN_MAX_BYTES / 2
        );

        for expected in [
            TEST_OAUTH_TOKEN.to_owned(),
            "x".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES),
            multibyte_4096,
        ] {
            let out = relay_command_clean_fds()
                .arg("perl")
                .arg("-e")
                .arg(reader)
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .env(ak_drivers::OAUTH_RELAY_ENV, &expected)
                .env("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(7),
                "len={} falló con {:?}: stderr={}",
                expected.len(),
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8(out.stdout).unwrap();
            let lines: Vec<&str> = stdout.lines().collect();
            assert_eq!(lines.len(), 2, "len={}: {stdout}", expected.len());
            assert_eq!(lines[0], expected);
            let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
            assert_eq!(gain["type"], "ak_rtk_gain");
            assert!(!lines[1].contains(&expected));
        }
    }

    #[test]
    fn relay_fails_closed_exit_126_on_empty_oversized_or_control_char_token() {
        let dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("no-debe-crearse");
        let marker = r#"
open(my $f, '>', $ARGV[0]) or die $!;
print $f "ran\n";
close($f);
"#;
        let multibyte_4097 = format!("{}a", "é".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES / 2));
        assert_eq!(multibyte_4097.len(), ak_drivers::OAUTH_TOKEN_MAX_BYTES + 1);
        assert_eq!(
            multibyte_4097.chars().count(),
            ak_drivers::OAUTH_TOKEN_MAX_BYTES / 2 + 1
        );

        let invalid_cases: Vec<(&str, String)> = vec![
            ("vacío", String::new()),
            (
                "4097 bytes ASCII",
                "y".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES + 1),
            ),
            ("4097 bytes UTF-8 multibyte", multibyte_4097),
            ("salto de línea", "ak-test-con\nsalto".into()),
            ("retorno de carro", "ak-test-con\rretorno".into()),
            ("tabulador", "ak-test-con\ttab".into()),
            ("DEL 0x7f", "ak-test-con\x7fdel".into()),
        ];

        for (label, bad_token) in invalid_cases {
            let _ = std::fs::remove_file(&sentinel);
            let out = Command::new("perl")
                .arg("-e")
                .arg(RELAY)
                .arg("--")
                .arg("perl")
                .arg("-e")
                .arg(marker)
                .arg(&sentinel)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env(ak_drivers::OAUTH_RELAY_ENV, &bad_token)
                .env("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(126),
                "caso '{label}' debía salir con 126, salió con {:?} (stderr={})",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !sentinel.exists(),
                "caso '{label}' no debía ejecutar el programa"
            );
            assert!(
                out.stdout.is_empty(),
                "caso '{label}' no debía escribir en stdout: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            if !bad_token.is_empty() {
                assert!(
                    !String::from_utf8_lossy(&out.stderr).contains(&bad_token),
                    "caso '{label}' filtró el valor en stderr"
                );
            }
        }
    }

    #[test]
    fn relay_without_oauth_var_preserves_legacy_behavior() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        write_fake_rtk(
            &bin,
            "#!/bin/bash\nif [ \"$2\" = \"--format\" ]; then printf '{\"ok\":true}\\n'; else printf 'h\\n'; fi\n",
        );
        let legacy_val = "ak-test-legado-sin-variable-interna";
        let check = r#"
use strict;
use warnings;
use POSIX ();
die "fd_env_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR};
die "relay_present" if exists $ENV{AK_RELAY_OAUTH_TOKEN};
die "claude_oauth_missing" unless ($ENV{CLAUDE_CODE_OAUTH_TOKEN} // '') eq $ARGV[0];
for my $fd (3..31) {
    if (open(my $leaked, '<&=', $fd)) {
        close($leaked);
        die "leaked_fd=$fd";
    }
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}
print "legacy-ok\n";
"#;
        let out = relay_command_clean_fds()
            .arg("perl")
            .arg("-e")
            .arg(check)
            .arg(legacy_val)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("CLAUDE_CODE_OAUTH_TOKEN", legacy_val)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "falló con {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        assert_eq!(lines[0], "legacy-ok");
        let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
        assert_eq!(gain["type"], "ak_rtk_gain");
    }

    #[test]
    fn relay_never_leaks_oauth_token_on_child_failure() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        write_fake_rtk(
            &bin,
            "#!/bin/bash\nif [ \"$2\" = \"--format\" ]; then printf '{\"ok\":true}\\n'; else printf 'hist\\n'; fi\n",
        );
        let out = Command::new("perl")
            .arg("-e")
            .arg(RELAY)
            .arg("--")
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo 'fallo-stdout'; echo 'fallo-stderr' >&2; exit 42")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env(ak_drivers::OAUTH_RELAY_ENV, TEST_OAUTH_TOKEN)
            .env("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-legado-no-filtrar")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(42));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(TEST_OAUTH_TOKEN),
            "el token apareció en stdout: {stdout}"
        );
        assert!(
            !stderr.contains(TEST_OAUTH_TOKEN),
            "el token apareció en stderr: {stderr}"
        );
        assert!(stdout.contains("ak_rtk_gain"), "{stdout}");
    }

    #[test]
    fn relay_scrubs_oauth_vars_and_fd3_for_rtk_gain_subprocesses() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let log_file = dir.path().join("rtk-checks.log");
        let rtk_script = format!(
            r#"#!/usr/bin/env perl
use strict;
use warnings;
use POSIX ();
die "relay_present" if exists $ENV{{AK_RELAY_OAUTH_TOKEN}};
die "claude_oauth_present" if exists $ENV{{CLAUDE_CODE_OAUTH_TOKEN}};
die "fd_env_present" if exists $ENV{{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR}};
for my $fd (3..31) {{
    if (open(my $leaked, '<&=', $fd)) {{
        close($leaked);
        die "leaked_fd=$fd";
    }}
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}}
open(my $log, '>>', '{}') or die $!;
print $log join(' ', @ARGV) . "\n";
close($log);
if (($ARGV[1] // '') eq '--format') {{
    print "{{\"summary\":{{\"total_saved\":1}}}}\n";
}} else {{
    print "hist-ok\n";
}}
"#,
            log_file.display()
        );
        write_fake_rtk(&bin, &rtk_script);

        let out = relay_command_clean_fds()
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo 'cli-ok'")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env(ak_drivers::OAUTH_RELAY_ENV, TEST_OAUTH_TOKEN)
            .env("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "falló con {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
        assert_eq!(gain["type"], "ak_rtk_gain");

        let logged = std::fs::read_to_string(&log_file).expect("rtk falso debía ejecutarse");
        assert!(logged.contains("gain --format json"), "{logged}");
        assert!(logged.contains("gain --history"), "{logged}");
    }

    const TEST_API_KEY: &str = "sk-ant-api03-relay-fixture-0123456789";

    #[test]
    fn relay_delivers_api_key_on_fd3_and_scrubs_relay_and_anthropic_api_key_vars() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        write_fake_rtk(
            &bin,
            "#!/bin/bash\nif [ \"$2\" = \"--format\" ]; then printf '{\"summary\":{\"total_saved\":5}}\\n'; \
             else printf 'history-ok\\n'; fi\n",
        );

        let reader = r#"
use strict;
use warnings;
use POSIX ();
die "fd_env=" . ($ENV{CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR} // '<undef>')
    unless ($ENV{CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR} // '') eq '3';
die "oauth_fd_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR};
die "relay_present" if exists $ENV{AK_RELAY_API_KEY};
die "anthropic_key_present" if exists $ENV{ANTHROPIC_API_KEY};
for my $fd (4..31) {
    if (open(my $leaked, '<&=', $fd)) {
        close($leaked);
        die "leaked_fd=$fd";
    }
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}
open(my $fh, '<&=', 3) or die "open_fd3: $!";
die "fd3_not_socket" unless -S $fh;
local $SIG{ALRM} = sub { die "eof_timeout_write_end_open\n" };
alarm(2);
local $/;
my $data = <$fh>;
alarm(0);
close($fh);
die "no_newline" unless defined($data) && $data =~ s/\n\z//;
print $data . "\n";
exit 9;
"#;

        let multibyte_4096 = "é".repeat(ak_drivers::API_KEY_MAX_BYTES / 2);
        assert_eq!(multibyte_4096.len(), ak_drivers::API_KEY_MAX_BYTES);

        for expected in [
            TEST_API_KEY.to_owned(),
            "k".repeat(ak_drivers::API_KEY_MAX_BYTES),
            multibyte_4096,
        ] {
            let out = relay_command_clean_fds()
                .arg("perl")
                .arg("-e")
                .arg(reader)
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .env(ak_drivers::API_KEY_RELAY_ENV, &expected)
                .env("ANTHROPIC_API_KEY", "ak-test-debe-borrarse")
                .env("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(9),
                "len={} falló con {:?}: stderr={}",
                expected.len(),
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8(out.stdout).unwrap();
            let lines: Vec<&str> = stdout.lines().collect();
            assert_eq!(lines.len(), 2, "len={}: {stdout}", expected.len());
            assert_eq!(lines[0], expected);
            let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
            assert_eq!(gain["type"], "ak_rtk_gain");
            assert!(!lines[1].contains(&expected));
        }
    }

    #[test]
    fn relay_fails_closed_exit_126_on_invalid_api_key_or_both_relay_vars() {
        let dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("no-debe-crearse-api");
        let marker = r#"
open(my $f, '>', $ARGV[0]) or die $!;
print $f "ran\n";
close($f);
"#;
        let multibyte_4097 = format!("{}a", "é".repeat(ak_drivers::API_KEY_MAX_BYTES / 2));
        let invalid_cases: Vec<(&str, String)> = vec![
            ("vacío", String::new()),
            (
                "4097 bytes ASCII",
                "k".repeat(ak_drivers::API_KEY_MAX_BYTES + 1),
            ),
            ("4097 bytes UTF-8 multibyte", multibyte_4097),
            ("salto de línea", "ak-api-con\nsalto".into()),
            ("retorno de carro", "ak-api-con\rretorno".into()),
            ("tabulador", "ak-api-con\ttab".into()),
            ("DEL 0x7f", "ak-api-con\x7fdel".into()),
        ];

        for (label, bad_key) in invalid_cases {
            let _ = std::fs::remove_file(&sentinel);
            let out = Command::new("perl")
                .arg("-e")
                .arg(RELAY)
                .arg("--")
                .arg("perl")
                .arg("-e")
                .arg(marker)
                .arg(&sentinel)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env(ak_drivers::API_KEY_RELAY_ENV, &bad_key)
                .env("ANTHROPIC_API_KEY", "ak-test-debe-borrarse")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(126),
                "caso '{label}' debía salir con 126, salió con {:?}",
                out.status.code()
            );
            assert!(
                !sentinel.exists(),
                "caso '{label}' no debía ejecutar el programa"
            );
            assert!(out.stdout.is_empty(), "caso '{label}' escribió stdout");
            if !bad_key.is_empty() {
                assert!(
                    !String::from_utf8_lossy(&out.stderr).contains(&bad_key),
                    "caso '{label}' filtró el valor en stderr"
                );
            }
        }

        // Ambos `AK_RELAY_OAUTH_TOKEN` y `AK_RELAY_API_KEY` a la vez: falla cerrado 126.
        let _ = std::fs::remove_file(&sentinel);
        let both = Command::new("perl")
            .arg("-e")
            .arg(RELAY)
            .arg("--")
            .arg("perl")
            .arg("-e")
            .arg(marker)
            .arg(&sentinel)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env(ak_drivers::OAUTH_RELAY_ENV, TEST_OAUTH_TOKEN)
            .env(ak_drivers::API_KEY_RELAY_ENV, TEST_API_KEY)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(both.status.code(), Some(126));
        assert!(!sentinel.exists());
        assert!(both.stdout.is_empty());
    }

    #[test]
    fn relay_scrubs_api_key_vars_and_fd3_for_rtk_gain_subprocesses() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let log_file = dir.path().join("rtk-api-checks.log");
        let rtk_script = format!(
            r#"#!/usr/bin/env perl
use strict;
use warnings;
use POSIX ();
die "relay_present" if exists $ENV{{AK_RELAY_API_KEY}};
die "anthropic_key_present" if exists $ENV{{ANTHROPIC_API_KEY}};
die "fd_env_present" if exists $ENV{{CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR}};
for my $fd (3..31) {{
    if (open(my $leaked, '<&=', $fd)) {{
        close($leaked);
        die "leaked_fd=$fd";
    }}
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}}
open(my $log, '>>', '{}') or die $!;
print $log join(' ', @ARGV) . "\n";
close($log);
if (($ARGV[1] // '') eq '--format') {{
    print "{{\"summary\":{{\"total_saved\":2}}}}\n";
}} else {{
    print "hist-ok\n";
}}
"#,
            log_file.display()
        );
        write_fake_rtk(&bin, &rtk_script);

        let out = relay_command_clean_fds()
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo 'cli-ok'")
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env(ak_drivers::API_KEY_RELAY_ENV, TEST_API_KEY)
            .env("ANTHROPIC_API_KEY", "ak-test-debe-borrarse")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "falló con {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        let gain: serde_json::Value = serde_json::from_str(lines[1]).expect(lines[1]);
        assert_eq!(gain["type"], "ak_rtk_gain");

        let logged = std::fs::read_to_string(&log_file).expect("rtk falso debía ejecutarse");
        assert!(logged.contains("gain --format json"), "{logged}");
        assert!(logged.contains("gain --history"), "{logged}");
    }
}
