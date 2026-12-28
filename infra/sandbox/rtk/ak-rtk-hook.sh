#!/bin/bash
# Hook PreToolUse de Bash del arnés (E3-S3, ADR-0029, RH-29 / D1). El worker lo copia a `input/`
# del spool de cada corrida (en Docker, /ak, solo lectura) y lo declara en el `--settings` explícito.
#
# 1. Falla cerrado si `rtk` o `perl` no están disponibles en el sandbox (invariante 8).
# 2. Decodifica el JSON de stdin (`JSON::PP`) y evalúa sobre `tool_input.command` decodificado
#    (también tras plegar continuaciones `\<LF>`) las guardas contra desactivar RTK:
#    - menciones de RTK_*, XDG_* o HOME que no sean expansiones ($HOME, ${HOME});
#    - `env -i`, `env -u` y `env -` (incluyendo rutas como `/usr/bin/env` y espacios `\t`/`\n`).
#    La seguridad R3 no depende de RTK (ADR-0029).
# 3. Invoca `rtk hook claude` con el evento original (falla cerrado si devuelve código != 0).
# 4. Post-filtra `hookSpecificOutput.updatedInput.command` (D1, RH-29): revierte de forma
#    quirúrgica cualquier `rtk ` inyectado antes de `terraform` (incluyendo rutas con espacios,
#    comillas, escapes, `sh -c '...'`, `bash -c "..."`, continuaciones `\<LF>` y comandos
#    compuestos), preservando la reescritura de RTK en los demás segmentos (`git`, `cargo`, etc.).
#    Si tras revertir `rtk` sobre `terraform` no queda ninguna otra reescritura, emite stdout
#    vacío (passthrough limpio). Defensa en profundidad: nunca emite un `rtk ... terraform`
#    adicional respecto del comando original.
#
# Compatible con bash 3.2 (L-009): los tests lo corren también en macOS.
set -u

deny() {
    # El motivo es texto fijo (sin comillas): el JSON queda válido sin escapar nada.
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
    exit 0
}

if ! command -v rtk >/dev/null 2>&1; then
    deny "AgentKernel: RTK no esta disponible en el sandbox; bash queda bloqueado (invariante 8)."
fi
if ! command -v perl >/dev/null 2>&1; then
    deny "AgentKernel: perl no esta disponible en el sandbox; bash queda bloqueado (invariante 8)."
fi

exec perl -MJSON::PP -e '
use strict;
use warnings;

sub deny {
    my ($reason) = @_;
    print JSON::PP::encode_json({
        hookSpecificOutput => {
            hookEventName            => "PreToolUse",
            permissionDecision       => "deny",
            permissionDecisionReason => $reason,
        },
    }) . "\n";
    exit 0;
}

local $/;
my $raw = <STDIN>;
$raw = "" unless defined $raw;

my $ev = eval { JSON::PP::decode_json($raw) };
if (!defined($ev) || ref($ev) ne "HASH") {
    deny("AgentKernel: entrada JSON invalida en el hook de RTK (invariante 8).");
}
my $ti = $ev->{tool_input};
if (!defined($ti) || ref($ti) ne "HASH") {
    deny("AgentKernel: falta tool_input en el evento del hook de RTK (invariante 8).");
}
my $orig = $ti->{command};
if (!defined($orig) || ref($orig)) {
    deny("AgentKernel: tool_input.command invalido en el hook de RTK (invariante 8).");
}

# Evalúa las guardas sobre el comando decodificado (y también tras plegar `\<LF>`).
my $folded = $orig;
$folded =~ s/\\\n//g;
for my $cand ($orig, $folded) {
    if ($cand =~ /(?:^|[^\$A-Za-z0-9_{])(?:RTK_[A-Za-z0-9_]*|XDG_[A-Za-z0-9_]+|HOME)(?:[^A-Za-z0-9_]|$)/) {
        deny("AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo.");
    }
    if ($cand =~ /(?:^|[^A-Za-z0-9_.-])env[\t \n\r]+(?:-[A-Za-z]*[iu]|--ignore-environment|--unset|-(?:[\t \n\r]|$))/) {
        deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
    }
}

# Invoca `rtk hook claude` pasando el JSON original por stdin y capturando solo stdout
# (preserva stderr del hijo).
pipe(my $in_r,  my $in_w)  or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
pipe(my $out_r, my $out_w) or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
my $pid = fork();
if (!defined $pid) {
    deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
}
if ($pid == 0) {
    close $in_w;
    close $out_r;
    open(STDIN,  "<&", $in_r)  or exit 127;
    open(STDOUT, ">&", $out_w) or exit 127;
    close $in_r;
    close $out_w;
    exec("rtk", "hook", "claude") or exit 127;
}
close $in_r;
close $out_w;
my $off = 0;
my $raw_len = length($raw);
while ($off < $raw_len) {
    my $n = syswrite($in_w, $raw, $raw_len - $off, $off);
    last if !defined($n) || $n <= 0;
    $off += $n;
}
close $in_w;
my $rtk_out = do { local $/; <$out_r> };
$rtk_out = "" unless defined $rtk_out;
close $out_r;
waitpid($pid, 0);
if ($? != 0) {
    deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
}

if ($rtk_out =~ /\A\s*\z/) {
    exit 0;
}

my $resp = eval { JSON::PP::decode_json($rtk_out) };
if (!defined($resp) || ref($resp) ne "HASH"
    || ref($resp->{hookSpecificOutput}) ne "HASH"
    || ref($resp->{hookSpecificOutput}{updatedInput}) ne "HASH"
    || !defined($resp->{hookSpecificOutput}{updatedInput}{command})
    || ref($resp->{hookSpecificOutput}{updatedInput}{command}))
{
    print $rtk_out;
    exit 0;
}

my $new = $resp->{hookSpecificOutput}{updatedInput}{command};

# Devuelve 1 si en $s a partir de $pos hay un token de comando cuyo basename es `terraform`
# (soporta comillas simples/dobles, espacios escapados `\ `, `\terraform` y `\<LF>`).
# Complejidad O(longitud del token), sin backtracking.
sub is_tf_token {
    my ($s, $pos) = @_;
    my $len = length($s);
    return 0 if $pos >= $len;
    my $c = substr($s, $pos, 1);
    my $tok = "";
    if ($c eq "\x27") {
        my $end = index($s, "\x27", $pos + 1);
        return 0 if $end < 0;
        $tok = substr($s, $pos + 1, $end - $pos - 1);
    } elsif ($c eq "\"") {
        my $k = $pos + 1;
        while ($k < $len) {
            my $ch = substr($s, $k, 1);
            if ($ch eq "\\") {
                last if $k + 1 >= $len;
                my $nx = substr($s, $k + 1, 1);
                if ($nx eq "\n") {
                    $k += 2;
                    next;
                }
                $tok .= $nx;
                $k += 2;
                next;
            }
            last if $ch eq "\"";
            $tok .= $ch;
            $k++;
        }
        return 0 if $k >= $len || substr($s, $k, 1) ne "\"";
    } else {
        my $k = $pos;
        while ($k < $len) {
            my $ch = substr($s, $k, 1);
            if ($ch eq "\\") {
                last if $k + 1 >= $len;
                my $nx = substr($s, $k + 1, 1);
                last if $nx eq "\n";
                $tok .= $nx;
                $k += 2;
                next;
            }
            last if $ch =~ /[\s;|&()`<>\x27"{}]/;
            $tok .= $ch;
            $k++;
        }
    }
    return ($tok =~ m{\A(?:.*/)?terraform\z}) ? 1 : 0;
}

sub is_boundary_before {
    my ($s, $pos) = @_;
    return 1 if $pos <= 0;
    my $prev = substr($s, $pos - 1, 1);
    return ($prev =~ /[\s;|&()`\x27"{\n\r]/) ? 1 : 0;
}

# Cuenta ocurrencias de `rtk` (con eventuales flags cortos/largos) seguido de un token `terraform`.
# Complejidad lineal O(length($s)).
sub count_rtk_tf {
    my ($s) = @_;
    my $count = 0;
    my $pos = 0;
    my $len = length($s);
    while (1) {
        my $hit = index($s, "rtk", $pos);
        last if $hit < 0;
        $pos = $hit + 3;
        next unless is_boundary_before($s, $hit);
        my $k = $hit + 3;
        next unless $k < $len && substr($s, $k, 1) =~ /[ \t]/;
        while ($k < $len && substr($s, $k, 1) =~ /[ \t]/) { $k++; }
        # Salta posibles flags intermedios (p. ej. `rtk --flag terraform`) sin backtracking.
        while ($k < $len && substr($s, $k, 1) eq "-") {
            while ($k < $len && substr($s, $k, 1) !~ /[\s;|&()`\x27"]/) { $k++; }
            while ($k < $len && substr($s, $k, 1) =~ /[ \t]/) { $k++; }
        }
        if (is_tf_token($s, $k)) {
            $count++;
        }
    }
    return $count;
}

# Alineación lineal O(|$orig| + |$new|): elimina solo los prefijos `rtk ` inyectados
# por `rtk hook claude` inmediatamente antes de un token `terraform`, preservando
# los `rtk ` inyectados antes de otros comandos (`git`, `cargo`, etc.) y dejando intacto
# cualquier texto literal ya presente en `$orig` (como `echo "rtk terraform"`).
my ($i, $j) = (0, 0);
my ($n, $m) = (length($orig), length($new));
my $out = "";
my $dropped_tf_rtk = 0;
my $kept_other_rtk = 0;

while ($j < $m) {
    if ($i < $n && substr($orig, $i, 1) eq substr($new, $j, 1)) {
        $out .= substr($new, $j, 1);
        $i++;
        $j++;
        next;
    }

    # `rtk ` inyectado en $new en límite de token.
    if (is_boundary_before($new, $j) && substr($new, $j, 3) eq "rtk") {
        my $k = $j + 3;
        if ($k < $m && substr($new, $k, 1) =~ /[ \t]/) {
            while ($k < $m && substr($new, $k, 1) =~ /[ \t]/) { $k++; }
            if (is_tf_token($new, $k)) {
                $dropped_tf_rtk++;
                $j = $k;
                next;
            } else {
                $kept_other_rtk++;
                $out .= substr($new, $j, $k - $j);
                $j = $k;
                next;
            }
        }
    }

    # Continuación de línea `\<LF>` en $orig plegada por RTK (p. ej. `terraform\<LF>plan`).
    if ($i + 1 < $n && substr($orig, $i, 2) eq "\\\n") {
        $i += 2;
        if (substr($new, $j, 1) =~ /[ \t]/) {
            $out .= substr($new, $j, 1);
            $j++;
        }
        next;
    }

    # Espacio suprimido por RTK (p. ej. `# ;` -> `#;`).
    if ($i < $n && substr($orig, $i, 1) =~ /[ \t]/) {
        $i++;
        next;
    }

    # Espacio agregado por RTK.
    if (substr($new, $j, 1) =~ /[ \t]/) {
        $out .= substr($new, $j, 1);
        $j++;
        next;
    }

    # Cualquier otra diferencia (p. ej. stub que sustituye el comando entero): avanza ambos.
    $out .= substr($new, $j, 1);
    $j++;
    $i++ if $i < $n;
}

# Defensa en profundidad: nunca emitir una ocurrencia adicional de `rtk ... terraform`.
if (count_rtk_tf($out) > count_rtk_tf($orig)) {
    exit 0;
}

# Passthrough limpio si no hubo cambios o si RTK solo había intentado reescribir `terraform`.
if ($out eq $orig || ($dropped_tf_rtk > 0 && $kept_other_rtk == 0)) {
    exit 0;
}

$resp->{hookSpecificOutput}{updatedInput}{command} = $out;
print JSON::PP::encode_json($resp) . "\n";
exit 0;
'
