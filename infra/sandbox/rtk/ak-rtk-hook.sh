#!/bin/bash
# Hook PreToolUse de Bash del arnés (E3-S3, ADR-0029, RH-29 / D1). El worker lo copia a `input/`
# del spool de cada corrida (en Docker, /ak, solo lectura) y lo declara en el `--settings` explícito.
#
# 1. Falla cerrado si `rtk` o `perl` no están disponibles en el sandbox (invariante 8).
# 2. Decodifica el JSON de stdin (`JSON::PP` con `allow_bignum(1)`), valida que
#    `tool_input.command` sea un string JSON real (no número —incluso >64 bits—, bool, null,
#    array ni objeto) y evalúa las guardas B3 de forma recursiva (incluyendo `sh`/`bash` `-c`,
#    `env -S`/`--split-string`, flags cortos pegados como `-C/tmp`, `-Ca`, `-uFOO`, y palabras
#    des-comilladas/des-escapadas). La seguridad R3 no depende de RTK (ADR-0029).
# 3. Invoca `rtk hook claude` con `$SIG{PIPE} = 'IGNORE'`, pipes no bloqueantes (`O_NONBLOCK`),
#    multiplexado `IO::Select` (sin deadlock aunque `rtk` escriba >64 KB en stdout/stderr antes
#    de drenar stdin), tope de buffer (8 MiB) y timeout (10 s); falla cerrado ante cualquier error.
# 4. Post-filtra `hookSpecificOutput.updatedInput.command` por tokens (D1, RH-29): compara cada
#    ocurrencia de comando `terraform` en `$orig` vs `$new` (incluyendo subshells `sh/bash -c`,
#    comillas embebidas como `sh -c'...'`, backticks `` `...` ``, `$(...)`, rutas con espacios,
#    comillas parciales/escapadas, `\<LF>` y flags de `rtk` como `-u 1`) y borra por offset exacto
#    solo los prefijos `rtk` inyectados antes de `terraform`, preservando RTK en el resto.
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

exec perl -MB -MErrno -MFcntl -MIO::Select -MJSON::PP -MTime::HiRes=time -e '
use strict;
use warnings;
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK);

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

sub is_json_string {
    my ($val) = @_;
    return 0 if !defined($val) || ref($val);
    my $sv = B::svref_2object(\$val);
    return (($sv->FLAGS & B::SVp_POK) && !($sv->FLAGS & (B::SVp_IOK | B::SVp_NOK))) ? 1 : 0;
}

local $/;
my $raw = <STDIN>;
$raw = "" unless defined $raw;

# `allow_bignum(1)` convierte enteros >64 bits en Math::BigInt (ref verdadero -> deny).
my $json = JSON::PP->new->allow_bignum(1);
my $ev = eval { $json->decode($raw) };
if (!defined($ev) || ref($ev) ne "HASH") {
    deny("AgentKernel: entrada JSON invalida en el hook de RTK (invariante 8).");
}
my $ti = $ev->{tool_input};
if (!defined($ti) || ref($ti) ne "HASH" || !exists($ti->{command})) {
    deny("AgentKernel: falta tool_input en el evento del hook de RTK (invariante 8).");
}
my $orig = $ti->{command};
if (!is_json_string($orig)) {
    deny("AgentKernel: tool_input.command invalido en el hook de RTK (invariante 8).");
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

# Pliega `\<LF>` solo cuando la cantidad de `\` consecutivos es impar y fuera de `'\''...'\''` y `#...`.
sub fold_line_continuations {
    my ($s) = @_;
    return $s if index($s, "\\\n") < 0;
    my $out = "";
    my ($k, $len) = (0, length($s));
    my $in_sq = 0;
    my $in_dq = 0;
    my $word_start = 1;
    while ($k < $len) {
        my $c = substr($s, $k, 1);
        if ($in_sq) {
            my $end = index($s, "\x27", $k);
            if ($end < 0) {
                $out .= substr($s, $k);
                last;
            }
            $out .= substr($s, $k, $end - $k + 1);
            $k = $end + 1;
            $in_sq = 0;
            $word_start = 0;
            next;
        }
        if (!$in_dq && $word_start && $c eq "#") {
            my $nl = index($s, "\n", $k);
            if ($nl < 0) {
                $out .= substr($s, $k);
                last;
            }
            $out .= substr($s, $k, $nl - $k + 1);
            $k = $nl + 1;
            $word_start = 1;
            next;
        }
        if ($c eq "\\") {
            my $run = $k;
            while ($run < $len && substr($s, $run, 1) eq "\\") { $run++; }
            my $bs_count = $run - $k;
            if ($run < $len && substr($s, $run, 1) eq "\n" && ($bs_count % 2) == 1) {
                $out .= "\\" x ($bs_count - 1) if $bs_count > 1;
                $k = $run + 1;
                next;
            }
            $out .= "\\" x $bs_count;
            $k = $run;
            if ($k < $len && ($bs_count % 2) == 1) {
                $out .= substr($s, $k, 1);
                $k++;
            }
            $word_start = 0;
            next;
        }
        if ($c eq "\x27" && !$in_dq) {
            $in_sq = 1;
            $out .= $c;
            $k++;
            $word_start = 0;
            next;
        }
        if ($c eq "\"") {
            $in_dq = !$in_dq;
            $out .= $c;
            $k++;
            $word_start = 0;
            next;
        }
        $out .= $c;
        $k++;
        $word_start = (!$in_dq && $c =~ /[\s;|&()\n\r]/) ? 1 : 0;
    }
    return $out;
}

# Avanza `$k` desde la comilla doble de apertura hasta después de su cierre, respetando
# escapes `\` y sustituciones `$(...)` anidadas (p. ej. `echo "$(echo '\''"'\'')" && ...`).
sub scan_dquote_end {
    my ($s, $k, $len, $depth) = @_;
    $depth ||= 0;
    return $len if $depth > 16;
    $k++;
    while ($k < $len) {
        pos($s) = $k;
        if ($s =~ /\G[^"\\\$]+/gc) { $k = pos($s); next; }
        my $dc = substr($s, $k, 1);
        if ($dc eq "\\") { $k += ($k + 1 < $len) ? 2 : 1; next; }
        if ($dc eq "\$" && $k + 1 < $len && substr($s, $k + 1, 1) eq "(") {
            $k = scan_cmdsubst_end($s, $k + 2, $len, $depth + 1);
            next;
        }
        if ($dc eq "\"") { return $k + 1; }
        $k++;
    }
    return $len;
}

sub scan_cmdsubst_end {
    my ($s, $k, $len, $depth) = @_;
    return $len if $depth > 16;
    my $parens = 1;
    while ($k < $len && $parens > 0) {
        my $c = substr($s, $k, 1);
        if ($c eq "\x27") {
            my $end = index($s, "\x27", $k + 1);
            $k = ($end < 0) ? $len : ($end + 1);
        } elsif ($c eq "\"") {
            $k = scan_dquote_end($s, $k, $len, $depth + 1);
        } elsif ($c eq "`") {
            $k++;
            while ($k < $len) {
                pos($s) = $k;
                if ($s =~ /\G[^`\\]+/gc) { $k = pos($s); next; }
                my $bc = substr($s, $k, 1);
                if ($bc eq "\\") { $k += ($k + 1 < $len) ? 2 : 1; next; }
                if ($bc eq "`") { $k++; last; }
                $k++;
            }
        } elsif ($c eq "\\") {
            $k += ($k + 1 < $len) ? 2 : 1;
        } elsif ($c eq "(") {
            $parens++;
            $k++;
        } elsif ($c eq ")") {
            $parens--;
            $k++;
        } else {
            pos($s) = $k;
            if ($s =~ /\G[^\x27"`\\()]+/gc) {
                $k = pos($s);
            } else {
                $k++;
            }
        }
    }
    return $k;
}

# Tokenizador lineal O(|$s|) de palabras y operadores shell, con offsets exactos en `$s`.
# Respeta comentarios `#` al inicio de palabra hasta `\n`, comillas simples, dobles (con
# `$(...)` anidado) y backticks `` `...` ``.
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
        if ($c eq "#") {
            my $nl = index($s, "\n", $k);
            $k = ($nl < 0) ? $len : $nl;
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
                $k = scan_dquote_end($s, $k, $len, 0);
            } elsif ($ch eq "`") {
                $k++;
                while ($k < $len) {
                    pos($s) = $k;
                    if ($s =~ /\G[^`\\]+/gc) { $k = pos($s); next; }
                    my $bc = substr($s, $k, 1);
                    if ($bc eq "\\") { $k += 2; next; }
                    if ($bc eq "`") { $k++; last; }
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
                if ($s =~ /\G[^\s;|&()\n\r\x27"\\`]+/gc) {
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

# --- Guardas B3 recursivas (comando decodificado, palabras des-comilladas/des-escapadas,
#     parser char-a-char de flags de `env` incluyendo `-S`/`--split-string`, y `sh/bash -c`) ---
my $env_var_re = qr/(?:^|[^\$A-Za-z0-9_{])(?:RTK_[A-Za-z0-9_]*|XDG_[A-Za-z0-9_]+|HOME)(?:[^A-Za-z0-9_]|$)/;
my $env_cmd_re = qr/(?:^|[^A-Za-z0-9_.-])env[\t \n\r]+(?:-[A-Za-z]*[iu]|--ignore-environment|--unset|-(?:[\t \n\r]|$))/;

sub check_b3 {
    my ($cmd, $depth) = @_;
    $depth ||= 0;
    if ($depth > 6) {
        deny("AgentKernel: profundidad de subshell excedida en el hook de RTK (invariante 8).");
    }

    my $folded = fold_line_continuations($cmd);
    my @variants = ($folded eq $cmd) ? ($cmd) : ($cmd, $folded);
    for my $cand (@variants) {
        if ($cand =~ $env_var_re) {
            deny("AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo.");
        }
        if ($cand =~ $env_cmd_re) {
            deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
        }
    }

    for my $cand (@variants) {
        my $toks = tokenize_shell($cand, 0, 1);
        my $ntoks = scalar(@$toks);
        for (my $idx = 0; $idx < $ntoks; $idx++) {
            my $t = $toks->[$idx];
            next if $t->{op} || $t->{unq} eq "";
            my $u = $t->{unq};
            if ($u =~ $env_var_re) {
                deny("AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo.");
            }

            # Parser char-a-char de flags de `env` (cubre `-C/tmp`, `-C.`, `-Ca`, `-uFOO`, `-S`, `--split-string`).
            if ($u =~ m{\A(?:.*/)?env\z}) {
                my $j = $idx + 1;
                while ($j < $ntoks && !$toks->[$j]{op}) {
                    my $arg = $toks->[$j]{unq};
                    if ($arg eq "") {
                        $j++;
                        next;
                    }
                    if ($arg eq "-") {
                        deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
                    }
                    if ($arg eq "--") {
                        last;
                    }
                    if (substr($arg, 0, 2) eq "--") {
                        if ($arg eq "--ignore-environment" || $arg eq "--unset" || $arg =~ /\A--unset=/) {
                            deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
                        }
                        if ($arg =~ /\A--split-string=(.*)\z/s) {
                            check_b3("env " . $1, $depth + 1);
                            $j++;
                            next;
                        }
                        if ($arg eq "--split-string") {
                            if ($j + 1 < $ntoks && !$toks->[$j + 1]{op}) {
                                check_b3("env " . $toks->[$j + 1]{unq}, $depth + 1);
                                $j += 2;
                            } else {
                                $j++;
                            }
                            next;
                        }
                        if ($arg eq "--chdir" || $arg eq "--argv0"
                            || $arg eq "--block-signal" || $arg eq "--default-signal" || $arg eq "--ignore-signal")
                        {
                            $j += 2;
                            next;
                        }
                        $j++;
                        next;
                    }
                    if (substr($arg, 0, 1) eq "-") {
                        my $alen = length($arg);
                        my $step = 1;
                        for (my $ci = 1; $ci < $alen; $ci++) {
                            my $ch = substr($arg, $ci, 1);
                            if ($ch eq "i" || $ch eq "u") {
                                deny("AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox.");
                            }
                            if ($ch eq "C" || $ch eq "P" || $ch eq "a") {
                                $step = ($ci + 1 < $alen) ? 1 : 2;
                                last;
                            }
                            if ($ch eq "S") {
                                if ($ci + 1 < $alen) {
                                    check_b3("env " . substr($arg, $ci + 1), $depth + 1);
                                    $step = 1;
                                } elsif ($j + 1 < $ntoks && !$toks->[$j + 1]{op}) {
                                    check_b3("env " . $toks->[$j + 1]{unq}, $depth + 1);
                                    $step = 2;
                                } else {
                                    $step = 1;
                                }
                                last;
                            }
                        }
                        $j += $step;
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

            # Subshells `sh`/`bash`/`dash`/`zsh`/`ash`/`ksh`: parser POSIX/Bash de opciones
            # (`-c`, `-ce`, `-cl`, `-oc`, `-oe`, `+oe`, `+x -c`, `-c""`, `-c"e"`, `-c --`, `-c'\''...'\''`).
            if ($u =~ m{\A(?:.*/)?(?:sh|bash|dash|zsh|ash|ksh)\z}) {
                my $j = $idx + 1;
                my $has_c = 0;
                while ($j < $ntoks && !$toks->[$j]{op}) {
                    my $arg = $toks->[$j]{unq};
                    if ($arg eq "") {
                        $j++;
                        next;
                    }
                    if ($arg eq "--" || $arg eq "-") {
                        $j++;
                        last;
                    }
                    if (substr($arg, 0, 2) eq "--") {
                        if ($arg eq "--rcfile" || $arg eq "--init-file") {
                            $j += 2;
                        } else {
                            $j++;
                        }
                        next;
                    }
                    my $first = substr($arg, 0, 1);
                    if (($first eq "-" || $first eq "+") && length($arg) > 1) {
                        if ($arg =~ /\A[-+][A-Za-z]+\z/) {
                            my $o_count = ($arg =~ tr/oO//);
                            $has_c = 1 if $first eq "-" && $arg =~ /c/;
                            $j += 1 + $o_count;
                            next;
                        }
                        if ($first eq "-" && $arg =~ /\A-[A-Za-z]*c(.*)\z/s) {
                            check_b3($1, $depth + 1) if length($1) > 0;
                            $has_c = 0;
                            last;
                        }
                        $j++;
                        next;
                    }
                    last;
                }
                if ($has_c && $j < $ntoks && !$toks->[$j]{op}) {
                    check_b3($toks->[$j]{unq}, $depth + 1);
                }
            }
        }
    }
}

check_b3($orig, 0);

# --- Invocación no bloqueante de `rtk hook claude` con `IO::Select` + `O_NONBLOCK` ---
sub set_nonblock {
    my ($fh) = @_;
    my $fl = fcntl($fh, F_GETFL, 0);
    return 0 unless defined $fl;
    return fcntl($fh, F_SETFL, $fl | O_NONBLOCK);
}

$SIG{PIPE} = "IGNORE";
pipe(my $in_r,  my $in_w)  or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
pipe(my $out_r, my $out_w) or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
pipe(my $err_r, my $err_w) or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
my $pid = fork();
if (!defined $pid) {
    deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
}
if ($pid == 0) {
    close $in_w;
    close $out_r;
    close $err_r;
    open(STDIN,  "<&", $in_r)  or exit 127;
    open(STDOUT, ">&", $out_w) or exit 127;
    open(STDERR, ">&", $err_w) or exit 127;
    close $in_r;
    close $out_w;
    close $err_w;
    exec("rtk", "hook", "claude") or exit 127;
}
close $in_r;
close $out_w;
close $err_w;

set_nonblock($in_w)  or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
set_nonblock($out_r) or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
set_nonblock($err_r) or deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");

my $sel_r = IO::Select->new($out_r, $err_r);
my $sel_w = IO::Select->new();
my $off = 0;
my $raw_len = length($raw);
if ($raw_len > 0) {
    $sel_w->add($in_w);
} else {
    close $in_w;
    undef $in_w;
}

my $rtk_out = "";
my $rtk_err = "";
my $write_err = 0;
my $max_buf = 8 * 1024 * 1024;
my $deadline = time() + 10.0;

while ($sel_r->count > 0 || $sel_w->count > 0) {
    my $rem = $deadline - time();
    if ($rem <= 0) {
        close $in_w if defined $in_w;
        kill "TERM", $pid;
        waitpid($pid, 0);
        deny("AgentKernel: rtk hook excedio el tiempo limite (invariante 8).");
    }
    my ($r_ready, $w_ready) = IO::Select::select($sel_r, $sel_w, undef, $rem);
    for my $fh (@{ $r_ready || [] }) {
        my $buf = "";
        my $n = sysread($fh, $buf, 65536);
        if (!defined($n)) {
            next if $!{EAGAIN} || $!{EWOULDBLOCK} || $!{EINTR};
            $sel_r->remove($fh);
            close $fh;
            next;
        }
        if ($n == 0) {
            $sel_r->remove($fh);
            close $fh;
            next;
        }
        if ($fh == $out_r) {
            $rtk_out .= $buf;
        } else {
            $rtk_err .= $buf;
        }
        if (length($rtk_out) + length($rtk_err) > $max_buf) {
            close $in_w if defined $in_w;
            kill "TERM", $pid;
            waitpid($pid, 0);
            deny("AgentKernel: salida de rtk hook excedio el limite (invariante 8).");
        }
    }
    for my $fh (@{ $w_ready || [] }) {
        my $chunk = $raw_len - $off;
        $chunk = 16384 if $chunk > 16384;
        my $n = syswrite($in_w, $raw, $chunk, $off);
        if (!defined($n)) {
            next if $!{EAGAIN} || $!{EWOULDBLOCK} || $!{EINTR};
            $write_err = 1;
            $sel_w->remove($in_w);
            close $in_w;
            undef $in_w;
            next;
        }
        if ($n == 0) {
            $write_err = 1;
            $sel_w->remove($in_w);
            close $in_w;
            undef $in_w;
            next;
        }
        $off += $n;
        if ($off >= $raw_len) {
            $sel_w->remove($in_w);
            close $in_w;
            undef $in_w;
        }
    }
}
waitpid($pid, 0);
print STDERR $rtk_err if length($rtk_err) > 0;
if ($? != 0 || $write_err) {
    deny("AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8).");
}

if ($rtk_out =~ /\A\s*\z/) {
    exit 0;
}

my $resp = eval { $json->decode($rtk_out) };
if (!defined($resp) || ref($resp) ne "HASH"
    || ref($resp->{hookSpecificOutput}) ne "HASH"
    || ref($resp->{hookSpecificOutput}{updatedInput}) ne "HASH"
    || !exists($resp->{hookSpecificOutput}{updatedInput}{command}))
{
    print $rtk_out;
    exit 0;
}
my $new = $resp->{hookSpecificOutput}{updatedInput}{command};
if (!is_json_string($new)) {
    print $rtk_out;
    exit 0;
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

sub map_off {
    my ($pos_map, $off) = @_;
    return defined($pos_map) ? $pos_map->[$off] : $off;
}

# Escanea tokens en `$s` (incluyendo recursión dentro de comillas embebidas, backticks `` `...` ``
# y `$(...)` que contengan `terraform`, des-escapando `\"`/`\` `/`\\`/`\$` dentro de `"..."` con
# mapa exacto de offsets `@pos_map`) y devuelve cada ocurrencia de comando `terraform` con su
# eventual prefijo `rtk` (y flags intermedios de `rtk`, como `-u 1`) más sus offsets exactos.
sub scan_tf_hits {
    my ($s, $pos_map, $depth) = @_;
    $depth ||= 0;
    return [] if $depth > 5 || index($s, "terraform") < 0;

    my $toks = tokenize_shell($s, 0, 1);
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
                if ($fl !~ /=/ && $k < $n && !$toks->[$k]{op}
                    && $toks->[$k]{unq} !~ /\A-/ && !is_tf_token($toks->[$k]{raw}))
                {
                    $k++;
                }
            }
            if ($k < $n && !$toks->[$k]{op} && is_tf_token($toks->[$k]{raw})) {
                push @hits, {
                    has_rtk   => 1,
                    rtk_start => map_off($pos_map, $t->{start}),
                    tf_start  => map_off($pos_map, $toks->[$k]{start}),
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
                tf_start  => map_off($pos_map, $t->{start}),
            };
            $idx++;
            next;
        }

        # Caso 3: subcadenas citadas embebidas (`'\''...'\''`, `"..."`) y backticks `` `...` ``
        # dentro de un token (p. ej. `sh -c'\''rg foo && terraform plan'\''`,
        # `PLAN="$(terraform show -json tfplan)"`, ``echo `terraform plan` ``,
        # `bash -c "sh -c \"terraform plan\""`, `bash -c "echo \`terraform plan\`"`).
        my $raw_tok = $t->{raw};
        if (index($raw_tok, "terraform") >= 0) {
            my ($p, $rlen) = (0, length($raw_tok));
            while ($p < $rlen) {
                my $ch = substr($raw_tok, $p, 1);
                if ($ch eq "\x27") {
                    my $end = index($raw_tok, "\x27", $p + 1);
                    last if $end < 0;
                    my $inner = substr($raw_tok, $p + 1, $end - $p - 1);
                    if (index($inner, "terraform") >= 0) {
                        my $base = $t->{start} + $p + 1;
                        my @sub_map = map { map_off($pos_map, $base + $_) } (0 .. length($inner) - 1);
                        push @hits, @{ scan_tf_hits($inner, \@sub_map, $depth + 1) };
                    }
                    $p = $end + 1;
                } elsif ($ch eq "\"") {
                    my $end_after = scan_dquote_end($raw_tok, $p, $rlen, 0);
                    my $end = $end_after - 1;
                    last if $end <= $p || substr($raw_tok, $end, 1) ne "\"";
                    my $inner = substr($raw_tok, $p + 1, $end - $p - 1);
                    if (index($inner, "terraform") >= 0) {
                        my $base = $t->{start} + $p + 1;
                        my $unesc = "";
                        my @sub_map;
                        my ($q, $ilen) = (0, length($inner));
                        while ($q < $ilen) {
                            my $ic = substr($inner, $q, 1);
                            if ($ic eq "\\" && $q + 1 < $ilen) {
                                my $nx = substr($inner, $q + 1, 1);
                                if ($nx eq "\n") {
                                    $q += 2;
                                    next;
                                }
                                if ($nx eq "\"" || $nx eq "`" || $nx eq "\\" || $nx eq "\$") {
                                    $unesc .= $nx;
                                    push @sub_map, map_off($pos_map, $base + $q);
                                    $q += 2;
                                    next;
                                }
                            }
                            $unesc .= $ic;
                            push @sub_map, map_off($pos_map, $base + $q);
                            $q++;
                        }
                        push @hits, @{ scan_tf_hits($unesc, \@sub_map, $depth + 1) };
                    }
                    $p = $end + 1;
                } elsif ($ch eq "`") {
                    my $end = $p + 1;
                    while ($end < $rlen) {
                        my $bc = substr($raw_tok, $end, 1);
                        if ($bc eq "\\") { $end += 2; next; }
                        last if $bc eq "`";
                        $end++;
                    }
                    last if $end >= $rlen;
                    my $inner = substr($raw_tok, $p + 1, $end - $p - 1);
                    if (index($inner, "terraform") >= 0) {
                        my $base = $t->{start} + $p + 1;
                        my $unesc = "";
                        my @sub_map;
                        my ($q, $ilen) = (0, length($inner));
                        while ($q < $ilen) {
                            my $ic = substr($inner, $q, 1);
                            if ($ic eq "\\" && $q + 1 < $ilen) {
                                my $nx = substr($inner, $q + 1, 1);
                                if ($nx eq "\n") {
                                    $q += 2;
                                    next;
                                }
                                if ($nx eq "`" || $nx eq "\\" || $nx eq "\$") {
                                    $unesc .= $nx;
                                    push @sub_map, map_off($pos_map, $base + $q);
                                    $q += 2;
                                    next;
                                }
                            }
                            $unesc .= $ic;
                            push @sub_map, map_off($pos_map, $base + $q);
                            $q++;
                        }
                        push @hits, @{ scan_tf_hits($unesc, \@sub_map, $depth + 1) };
                    }
                    $p = $end + 1;
                } elsif ($ch eq "\\") {
                    $p += 2;
                } else {
                    $p++;
                }
            }
        }
        $idx++;
    }
    return \@hits;
}

my $orig_hits = scan_tf_hits($orig, undef, 0);
my $new_hits  = scan_tf_hits($new,  undef, 0);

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

# Defensa en profundidad: revalida guardas B3 sobre `$out` y verifica que no queden
# ocurrencias adicionales de `rtk ... terraform`.
check_b3($out, 0);
my $orig_rtk_tf = grep { $_->{has_rtk} } @$orig_hits;
my $out_rtk_tf  = grep { $_->{has_rtk} } @{ scan_tf_hits($out, undef, 0) };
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
