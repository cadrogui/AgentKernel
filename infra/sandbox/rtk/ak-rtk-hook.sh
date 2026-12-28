#!/bin/bash
# Hook PreToolUse de Bash del arnés (E3-S3, ADR-0029, RH-29 / D1). El worker lo copia a `input/`
# del spool de cada corrida (en Docker, /ak, solo lectura) y lo declara en el `--settings` explícito.
#
# 1. Falla cerrado si `rtk` o `perl` no están disponibles en el sandbox (invariante 8).
# 2. Decodifica el JSON de stdin (`JSON::PP`), valida que `tool_input.command` sea un string
#    JSON real (no número/bool/null/array/objeto) y evalúa las guardas contra desactivar RTK
#    sobre el comando decodificado, tras plegar `\<LF>` y sobre cada palabra des-comillada y
#    des-escapada (incluyendo `H\OME=`, `RTK\_*`, `XDG\_*`, `e\nv`, `"env"`, `'env'` y flags
#    múltiples de `env` como `-v -i` o `-C /tmp -i`). La seguridad R3 no depende de RTK (ADR-0029).
# 3. Invoca `rtk hook claude` con `$SIG{PIPE} = 'IGNORE'` (falla cerrado si hay EPIPE o exit != 0,
#    sin morir por SIGPIPE/141 en entradas >64 KB).
# 4. Post-filtra `hookSpecificOutput.updatedInput.command` por tokens (D1, RH-29): compara cada
#    ocurrencia de comando `terraform` en `$orig` vs `$new` (incluyendo subshells `sh/bash -c`,
#    rutas con espacios, comillas parciales o escapadas, `\<LF>` y flags de `rtk` como `-u 1`)
#    y borra por offset exacto solo los prefijos `rtk` inyectados antes de `terraform`,
#    preservando RTK en el resto (`rg`, `ruff`, `rubocop`, `rspec`, `cat`->`rtk read`, `git`, etc.).
#    Defensa en profundidad: nunca emite más ocurrencias de `rtk ... terraform` que `$orig`.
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

exec perl -MB -MJSON::PP -e '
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
if (!defined($ti) || ref($ti) ne "HASH" || !exists($ti->{command})) {
    deny("AgentKernel: falta tool_input en el evento del hook de RTK (invariante 8).");
}
my $orig = $ti->{command};
{
    my $sv = B::svref_2object(\$orig);
    my $is_str = defined($orig) && !ref($orig)
        && ($sv->FLAGS & B::SVp_POK)
        && !($sv->FLAGS & (B::SVp_IOK | B::SVp_NOK));
    if (!$is_str) {
        deny("AgentKernel: tool_input.command invalido en el hook de RTK (invariante 8).");
    }
}

# Una pasada de des-comillado y des-escapado shell sobre una palabra.
sub unquote_word_once {
    my ($s) = @_;
    return $s if $s !~ /[\x27"\\]/;
    my $out = "";
    my ($k, $len) = (0, length($s));
    while ($k < $len) {
        my $c = substr($s, $k, 1);
        if ($c eq "\x27") {
            my $end = index($s, "\x27", $k + 1);
            if ($end < 0) {
                $out .= substr($s, $k + 1);
                last;
            }
            $out .= substr($s, $k + 1, $end - $k - 1);
            $k = $end + 1;
        } elsif ($c eq "\"") {
            $k++;
            while ($k < $len) {
                my $ch = substr($s, $k, 1);
                if ($ch eq "\\") {
                    if ($k + 1 < $len) {
                        my $nx = substr($s, $k + 1, 1);
                        if ($nx eq "\n") {
                            $k += 2;
                            next;
                        }
                        if ($nx eq "\"" || $nx eq "\\" || $nx eq "\$" || $nx eq "`") {
                            $out .= $nx;
                            $k += 2;
                            next;
                        }
                    }
                    $out .= $ch;
                    $k++;
                    next;
                }
                if ($ch eq "\"") {
                    $k++;
                    last;
                }
                $out .= $ch;
                $k++;
            }
        } elsif ($c eq "\\") {
            if ($k + 1 < $len) {
                my $nx = substr($s, $k + 1, 1);
                if ($nx eq "\n") {
                    $k += 2;
                    next;
                }
                $out .= $nx;
                $k += 2;
                next;
            }
            $out .= $c;
            $k++;
        } else {
            $out .= $c;
            $k++;
        }
    }
    return $out;
}

# Tokenizador lineal O(|$s|) de palabras y operadores shell, con offsets exactos en `$s`.
# Si `$split_linecont` es verdadero, `\<LF>` fuera de comillas corta el token actual (para
# capturar `terraform\<LF>plan`).
sub tokenize_shell {
    my ($s, $base_off, $split_linecont) = @_;
    $base_off ||= 0;
    my @toks;
    my ($k, $len) = (0, length($s));
    while ($k < $len) {
        my $c = substr($s, $k, 1);
        if ($c eq " " || $c eq "\t" || $c eq "\r") {
            $k++;
            next;
        }
        if ($c eq "\n") {
            push @toks, { op => 1, raw => "\n", unq => "\n", start => $base_off + $k, end => $base_off + $k + 1 };
            $k++;
            next;
        }
        if ($c eq ";" || $c eq "(" || $c eq ")") {
            push @toks, { op => 1, raw => $c, unq => $c, start => $base_off + $k, end => $base_off + $k + 1 };
            $k++;
            next;
        }
        if ($c eq "&" || $c eq "|") {
            my $step = ($k + 1 < $len && substr($s, $k + 1, 1) eq $c) ? 2 : 1;
            my $op = substr($s, $k, $step);
            push @toks, { op => 1, raw => $op, unq => $op, start => $base_off + $k, end => $base_off + $k + $step };
            $k += $step;
            next;
        }
        if ($split_linecont && $c eq "\\" && $k + 1 < $len && substr($s, $k + 1, 1) eq "\n") {
            $k += 2;
            next;
        }
        my $start = $k;
        while ($k < $len) {
            my $ch = substr($s, $k, 1);
            if ($ch eq "\x27") {
                my $end = index($s, "\x27", $k + 1);
                $k = ($end < 0) ? $len : ($end + 1);
            } elsif ($ch eq "\"") {
                $k++;
                while ($k < $len) {
                    pos($s) = $k;
                    if ($s =~ /\G[^"\\]+/gc) { $k = pos($s); next; }
                    my $dc = substr($s, $k, 1);
                    if ($dc eq "\\") { $k += 2; next; }
                    if ($dc eq "\"") { $k++; last; }
                    $k++;
                }
            } elsif ($ch eq "\\") {
                if ($split_linecont && $k + 1 < $len && substr($s, $k + 1, 1) eq "\n") {
                    last;
                }
                $k += ($k + 1 < $len) ? 2 : 1;
            } elsif ($ch =~ /[\s;|&()\n\r]/) {
                last;
            } else {
                pos($s) = $k;
                if ($s =~ /\G[^\s;|&()\n\r\x27"\\]+/gc) {
                    $k = pos($s);
                } else {
                    $k++;
                }
            }
        }
        my $raw_tok = substr($s, $start, $k - $start);
        push @toks, {
            op    => 0,
            raw   => $raw_tok,
            unq   => unquote_word_once($raw_tok),
            start => $base_off + $start,
            end   => $base_off + $k,
        };
    }
    return \@toks;
}

# --- Guardas B3 (sobre comando decodificado, plegado y por tokens des-comillados/des-escapados) ---
my $env_var_re = qr/(?:^|[^\$A-Za-z0-9_{])(?:RTK_[A-Za-z0-9_]*|XDG_[A-Za-z0-9_]+|HOME)(?:[^A-Za-z0-9_]|$)/;
my $env_cmd_re = qr/(?:^|[^A-Za-z0-9_.-])env[\t \n\r]+(?:-[A-Za-z]*[iu]|--ignore-environment|--unset|-(?:[\t \n\r]|$))/;

my $folded = $orig;
$folded =~ s/\\\n//g;
for my $cand ($orig, $folded) {
    if ($cand =~ $env_var_re) {
        deny("AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo.");
    }
    if ($cand =~ $env_cmd_re) {
        deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
    }
}

my $orig_toks = tokenize_shell($orig, 0, 0);
my $ntoks = scalar(@$orig_toks);
for (my $ti_idx = 0; $ti_idx < $ntoks; $ti_idx++) {
    my $t = $orig_toks->[$ti_idx];
    next if $t->{op};
    my $u = $t->{unq};
    if ($u =~ $env_var_re) {
        deny("AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo.");
    }
    # Inspección de flags múltiples de `env` (p. ej. `e\nv -i`, `"env" -i`, `env -v -i`, `env -C /tmp -i`).
    if ($u =~ m{\A(?:.*/)?env\z}) {
        my $j = $ti_idx + 1;
        while ($j < $ntoks && !$orig_toks->[$j]{op}) {
            my $arg = $orig_toks->[$j]{unq};
            if ($arg eq "-") {
                deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
            }
            if ($arg eq "--") {
                last;
            }
            if ($arg =~ /\A--/) {
                if ($arg eq "--ignore-environment" || $arg eq "--unset" || $arg =~ /\A--unset=/) {
                    deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
                }
                if ($arg eq "--chdir" || $arg eq "--split-string" || $arg eq "--argv0"
                    || $arg eq "--block-signal" || $arg eq "--default-signal" || $arg eq "--ignore-signal")
                {
                    $j += 2;
                    next;
                }
                $j++;
                next;
            }
            if ($arg =~ /\A-([A-Za-z0-9]+)\z/) {
                my $flags = $1;
                if ($flags =~ /[iu]/) {
                    deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
                }
                if ($flags =~ /[CSPa]\z/) {
                    $j += 2;
                    next;
                }
                $j++;
                next;
            }
            if ($arg =~ /\A([A-Za-z_][A-Za-z0-9_]*)=/) {
                my $lhs = $1;
                if ($lhs eq "HOME" || $lhs =~ /\A(?:XDG|RTK)_/) {
                    deny("AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo.");
                }
                $j++;
                next;
            }
            last;
        }
    }
}

# --- Invocación de `rtk hook claude` (inmune a SIGPIPE en entradas >64 KB) ---
$SIG{PIPE} = "IGNORE";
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
my $write_err = 0;
while ($off < $raw_len) {
    my $n = syswrite($in_w, $raw, $raw_len - $off, $off);
    if (!defined($n)) {
        next if $!{EINTR};
        $write_err = 1;
        last;
    }
    if ($n <= 0) {
        $write_err = 1;
        last;
    }
    $off += $n;
}
close $in_w;
my $rtk_out = do { local $/; <$out_r> };
$rtk_out = "" unless defined $rtk_out;
close $out_r;
waitpid($pid, 0);
if ($? != 0 || $write_err) {
    deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
}

if ($rtk_out =~ /\A\s*\z/) {
    exit 0;
}

my $resp = eval { JSON::PP::decode_json($rtk_out) };
if (!defined($resp) || ref($resp) ne "HASH"
    || ref($resp->{hookSpecificOutput}) ne "HASH"
    || ref($resp->{hookSpecificOutput}{updatedInput}) ne "HASH"
    || !exists($resp->{hookSpecificOutput}{updatedInput}{command}))
{
    print $rtk_out;
    exit 0;
}
my $new = $resp->{hookSpecificOutput}{updatedInput}{command};
{
    my $sv = B::svref_2object(\$new);
    my $is_str = defined($new) && !ref($new)
        && ($sv->FLAGS & B::SVp_POK)
        && !($sv->FLAGS & (B::SVp_IOK | B::SVp_NOK));
    if (!$is_str) {
        print $rtk_out;
        exit 0;
    }
}

# --- Post-filtro por tokens para Terraform (B1 y B2) ---
# Des-comilla/des-escapa iterativamente (hasta 3 capas: comillas parciales, rutas con espacios,
# `\"terraform\"` dentro de `bash -c "..."`, `\terraform`).
sub is_tf_token {
    my ($raw_tok) = @_;
    return 0 if index($raw_tok, "terraform") < 0;
    my $cur = $raw_tok;
    for (1 .. 3) {
        my $next = unquote_word_once($cur);
        last if $next eq $cur;
        $cur = $next;
    }
    return ($cur =~ m{\A(?:.*/)?terraform\z}) ? 1 : 0;
}

# Escanea tokens en `$s` (incluyendo recursión dentro de cadenas citadas o `$(...)` que contengan
# `terraform`) y devuelve cada ocurrencia de comando `terraform` con su eventual prefijo `rtk`
# (y flags intermedios de `rtk`, como `-u 1`) más sus offsets exactos en `$s`.
sub scan_tf_hits {
    my ($s, $base_off, $depth) = @_;
    $base_off ||= 0;
    $depth    ||= 0;
    return [] if $depth > 4 || index($s, "terraform") < 0;

    my $toks = tokenize_shell($s, $base_off, 1);
    my @hits;
    my $n = scalar(@$toks);
    my $idx = 0;

    while ($idx < $n) {
        my $t = $toks->[$idx];
        if ($t->{op}) {
            $idx++;
            next;
        }

        # Caso 1: `rtk` seguido de eventuales flags (con o sin valor) y un token `terraform`.
        if ($t->{unq} eq "rtk") {
            my $k = $idx + 1;
            while ($k < $n && !$toks->[$k]{op} && $toks->[$k]{unq} =~ /\A-/) {
                my $fl = $toks->[$k]{unq};
                $k++;
                # Si el flag no lleva `=` y el siguiente token existe en el mismo segmento,
                # no es un flag ni un token `terraform`, se asume valor del flag (p. ej. `-u 1`).
                if ($fl !~ /=/ && $k < $n && !$toks->[$k]{op}
                    && $toks->[$k]{unq} !~ /\A-/ && !is_tf_token($toks->[$k]{raw}))
                {
                    $k++;
                }
            }
            if ($k < $n && !$toks->[$k]{op} && is_tf_token($toks->[$k]{raw})) {
                push @hits, {
                    has_rtk   => 1,
                    rtk_start => $t->{start},
                    tf_start  => $toks->[$k]{start},
                };
                $idx = $k + 1;
                next;
            }
        }

        # Caso 2: token `terraform` directo (sin `rtk` delante).
        if (is_tf_token($t->{raw})) {
            push @hits, {
                has_rtk   => 0,
                rtk_start => -1,
                tf_start  => $t->{start},
            };
            $idx++;
            next;
        }

        # Caso 3: cadena citada o subshell `$(...)` / `` `...` `` que contiene `terraform`
        # (p. ej. `sh -c '\''rg foo && terraform plan'\''`, `bash -c "rtk \"terraform\" plan"`,
        # `echo $(terraform version)`).
        my $raw_tok = $t->{raw};
        if (index($raw_tok, "terraform") >= 0) {
            if (length($raw_tok) >= 2 && substr($raw_tok, 0, 1) eq "\x27" && substr($raw_tok, -1, 1) eq "\x27") {
                my $inner = substr($raw_tok, 1, length($raw_tok) - 2);
                push @hits, @{ scan_tf_hits($inner, $t->{start} + 1, $depth + 1) };
            } elsif (length($raw_tok) >= 2 && substr($raw_tok, 0, 1) eq "\"" && substr($raw_tok, -1, 1) eq "\"") {
                my $inner = substr($raw_tok, 1, length($raw_tok) - 2);
                push @hits, @{ scan_tf_hits($inner, $t->{start} + 1, $depth + 1) };
            } elsif ($raw_tok =~ /\A\$\((.*)\)\z/s) {
                my $inner = $1;
                push @hits, @{ scan_tf_hits($inner, $t->{start} + 2, $depth + 1) };
            } elsif (length($raw_tok) >= 2 && substr($raw_tok, 0, 1) eq "`" && substr($raw_tok, -1, 1) eq "`") {
                my $inner = substr($raw_tok, 1, length($raw_tok) - 2);
                push @hits, @{ scan_tf_hits($inner, $t->{start} + 1, $depth + 1) };
            }
        }
        $idx++;
    }
    return \@hits;
}

my $orig_hits = scan_tf_hits($orig, 0, 0);
my $new_hits  = scan_tf_hits($new,  0, 0);

my @cuts;
if (scalar(@$orig_hits) == scalar(@$new_hits)) {
    for (my $k = 0; $k < scalar(@$new_hits); $k++) {
        if ($new_hits->[$k]{has_rtk} && !$orig_hits->[$k]{has_rtk}) {
            push @cuts, [$new_hits->[$k]{rtk_start}, $new_hits->[$k]{tf_start}];
        }
    }
} else {
    my $orig_rtk_count = grep { $_->{has_rtk} } @$orig_hits;
    my $new_rtk_count  = grep { $_->{has_rtk} } @$new_hits;
    if ($new_rtk_count > $orig_rtk_count) {
        my $to_drop = $new_rtk_count - $orig_rtk_count;
        for my $h (reverse @$new_hits) {
            last if $to_drop <= 0;
            if ($h->{has_rtk}) {
                push @cuts, [$h->{rtk_start}, $h->{tf_start}];
                $to_drop--;
            }
        }
    }
}

my $out = $new;
for my $c (sort { $b->[0] <=> $a->[0] } @cuts) {
    my ($s_off, $e_off) = @$c;
    substr($out, $s_off, $e_off - $s_off, "") if $s_off >= 0 && $e_off > $s_off;
}

# Defensa en profundidad: nunca emitir más ocurrencias de `rtk ... terraform` que `$orig`.
my $orig_rtk_tf = grep { $_->{has_rtk} } @$orig_hits;
my $out_rtk_tf  = grep { $_->{has_rtk} } @{ scan_tf_hits($out, 0, 0) };
if ($out_rtk_tf > $orig_rtk_tf) {
    exit 0;
}

# Passthrough limpio si el resultado coincide con el comando original (o su versión con `\<LF>` plegado).
my $orig_norm = $orig;
$orig_norm =~ s/\\\n/ /g;
if ($out eq $orig || $out eq $orig_norm) {
    exit 0;
}

$resp->{hookSpecificOutput}{updatedInput}{command} = $out;
print JSON::PP::encode_json($resp) . "\n";
exit 0;
'
