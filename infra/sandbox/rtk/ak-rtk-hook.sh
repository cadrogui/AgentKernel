#!/bin/bash
# Hook PreToolUse de Bash del arnés (E3-S3, ADR-0029, RH-29 / D1). El worker lo copia a `input/`
# del spool de cada corrida (en Docker, /ak, solo lectura) y lo declara en el `--settings` explícito.
#
# 1. Rechaza los comandos que podrían desactivar el filtro de RTK desde el propio comando:
#    menciones de variables RTK_*, XDG_* o HOME que no sean expansiones ($HOME, ${HOME}),
#    y `env -i`/`env -u`/`env -`. Es una lista negra: reduce el riesgo, no lo elimina (p. ej.
#    `export "HO""ME=x"`). La seguridad R3 no depende de RTK (ADR-0029).
# 2. Falla cerrado si `rtk` no está disponible en el sandbox (invariante 8).
# 3. Deja pasar `terraform` sin reescribirlo (D1, RH-29): el filtro de RTK puede ocultar líneas
#    de destrucción; el agente usa `terraform show -json` y la política clasifica ese JSON.
# 4. Delega el resto en `rtk hook claude`, que reescribe el comando (`git status` → `rtk git status`),
#    fallando cerrado si `rtk hook` falla (invariante 8).
#
# Compatible con bash 3.2 (L-009): los tests lo corren también en macOS.
set -u

input="$(cat)"

deny() {
    # El motivo es texto fijo (sin comillas): el JSON queda válido sin escapar nada.
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
    exit 0
}

# Sobre el JSON crudo del evento: también cubre la descripción, pero un falso positivo solo
# obliga al agente a reformular.
if printf '%s' "$input" | grep -Eq '(^|[^$A-Za-z0-9_{])(RTK_[A-Za-z0-9_]*|XDG_[A-Za-z0-9_]+|HOME)([^A-Za-z0-9_]|$)'; then
    deny "AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo."
fi
if printf '%s' "$input" | grep -Eq '(^|[^A-Za-z0-9_.-])env[[:space:]]+(-[A-Za-z]*[iu]|--ignore-environment|--unset|-([[:space:]]|$))'; then
    deny "AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox."
fi

if ! command -v rtk >/dev/null 2>&1; then
    deny "AgentKernel: RTK no esta disponible en el sandbox; bash queda bloqueado (invariante 8)."
fi

# D1 / RH-29: Terraform corre fuera de RTK (pasa sin reescribir).
# Camino rápido: si el evento no menciona `terraform`, no abre perl.
if printf '%s' "$input" | grep -q 'terraform'; then
    if printf '%s' "$input" | perl -MJSON::PP -e '
        local $/;
        my $j = eval { JSON::PP::decode_json(<STDIN>) };
        exit 1 unless ref($j) eq "HASH" && ref($j->{tool_input}) eq "HASH";
        my $cmd = $j->{tool_input}{command};
        exit 1 unless defined $cmd && !ref($cmd);

        # Enmascara literales entre comillas (salvo el propio binario `terraform` citado)
        # para que argumentos como `git commit -m "a && terraform plan"` no salteen RTK.
        my $masked = "";
        my ($i, $len) = (0, length($cmd));
        while ($i < $len) {
            my $c = substr($cmd, $i, 1);
            if ($c eq "\x27") {
                my $end = index($cmd, "\x27", $i + 1);
                $end = $len - 1 if $end < 0;
                my $tok = substr($cmd, $i, $end - $i + 1);
                $masked .= ($tok =~ /^\x27(?:[^\s\/]*\/)*terraform\x27$/) ? $tok : "Q";
                $i = $end + 1;
            } elsif ($c eq "\"") {
                my $k = $i + 1;
                while ($k < $len) {
                    my $ch = substr($cmd, $k, 1);
                    if ($ch eq "\\") { $k += 2; next; }
                    last if $ch eq "\"";
                    $k++;
                }
                my $tok = substr($cmd, $i, $k - $i + 1);
                $masked .= ($tok =~ /^"(?:[^\s\/]*\/)*terraform"$/) ? $tok : "Q";
                $i = $k + 1;
            } else {
                $masked .= $c;
                $i++;
            }
        }

        my $tf     = qr/(?:[\x27"]?\\?(?:[^\s;|&()`\x27"]*\/)?terraform[\x27"]?)/;
        my $tf_end = qr/(?=$|[\s;|&()`}])/;
        my $arg    = qr/(?!$tf$tf_end)\S+/;
        my $assign = qr/[A-Za-z_][A-Za-z0-9_]*=\S*/;
        my $wrap   = qr/(?:(?:\/\S*\/)?(?:env|command|exec|time|nice|nohup|stdbuf|sudo)(?:\s+(?:--[A-Za-z0-9-]+(?:=\S+)?|-[A-Za-z0-9-]+(?:\s+$arg)?))*|(?:\/\S*\/)?timeout(?:\s+(?:--[A-Za-z0-9-]+(?:=\S+)?|-[A-Za-z0-9-]+(?:\s+$arg)?))*\s+[0-9][0-9.a-zA-Z]*)/;
        my $kw     = qr/(?:then|do|else|elif|!)/;
        my $prefix = qr/(?:(?:$assign|$wrap|$kw)\s+)*/;

        exit 0 if $masked =~ /(?:^|[;&|()`\n{])\s*$prefix$tf$tf_end/m;
        exit 1;
    ' 2>/dev/null; then
        exit 0
    fi
fi

if ! out="$(printf '%s' "$input" | rtk hook claude)"; then
    deny "AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8)."
fi
printf '%s' "$out"
