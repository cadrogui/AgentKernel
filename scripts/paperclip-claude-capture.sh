#!/usr/bin/env bash
# Envoltorio transparente de la CLI de Claude Code para capturar salidas `stream-json`
# durante la semana del baseline de Paperclip (E0-S5, RH-15, ADR-0063).
#
# Deja pasar stdin, stdout (byte a byte), stderr, señales (INT/TERM/HUP) y código de salida
# sin cambios, y guarda aparte la salida `stream-json` + un `.meta.json` mínimo (sin texto,
# prompts, rutas ni credenciales) en `$AK_BASELINE_CAPTURE_DIR` (fuera del repositorio).
# Escribe `.meta.json` **al empezar** y lo completa atómicamente al terminar: si Paperclip mata
# el grupo con `SIGKILL` por timeout (`adapter-utils/src/server-utils.ts:147`), la captura sigue
# teniendo metadatos y el importador la marca como `truncated`.
# Crea el directorio con permisos `0700` y los archivos con `0600` sin tocar el `umask` del hijo.
# Si no puede escribir la captura, avisa por stderr y la corrida continúa normalmente.
#
# Variables:
#   AK_BASELINE_REAL_CLAUDE   Ruta absoluta al binario real de `claude` (obligatoria).
#   AK_BASELINE_CAPTURE_DIR   Directorio fuera del repo donde guardar `<id>.jsonl` y `<id>.meta.json`.
#   AK_BASELINE_ROLE          Opcional: etiqueta de rol a anotar en `.meta.json`.
#
# Compatible con bash 3.2 (macOS) y Linux.
set -uo pipefail

real_claude="${AK_BASELINE_REAL_CLAUDE:-}"
if [ -z "$real_claude" ] || [ "${real_claude#/}" = "$real_claude" ]; then
  echo "paperclip-claude-capture: error: AK_BASELINE_REAL_CLAUDE debe ser una ruta absoluta" >&2
  exit 127
fi
if [ ! -x "$real_claude" ]; then
  echo "paperclip-claude-capture: error: no es ejecutable: $real_claude" >&2
  exit 127
fi

# Solo capturamos invocaciones con `--output-format stream-json` (o `--output-format=stream-json`).
# Sondas como `--version`, `--help` o `login` pasan directo sin crear archivos.
is_stream_json=0
prev=""
for arg in "$@"; do
  if [ "$prev" = "--output-format" ] && [ "$arg" = "stream-json" ]; then
    is_stream_json=1
    break
  fi
  if [ "$arg" = "--output-format=stream-json" ]; then
    is_stream_json=1
    break
  fi
  prev="$arg"
done

if [ "$is_stream_json" -eq 0 ]; then
  exec "$real_claude" "$@"
fi

capture_dir="${AK_BASELINE_CAPTURE_DIR:-}"
if [ -z "$capture_dir" ]; then
  echo "paperclip-claude-capture: aviso: AK_BASELINE_CAPTURE_DIR no definido; corriendo sin captura" >&2
  exec "$real_claude" "$@"
fi

if ! mkdir -p "$capture_dir" 2>/dev/null; then
  echo "paperclip-claude-capture: aviso: no se pudo crear $capture_dir; corriendo sin captura" >&2
  exec "$real_claude" "$@"
fi
chmod 0700 "$capture_dir" 2>/dev/null || true

exec perl -e '
use strict;
use warnings;
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK O_WRONLY O_CREAT O_TRUNC);
use POSIX qw(strftime :sys_wait_h);
use Errno qw(EINTR EAGAIN EWOULDBLOCK);

my ($capture_dir, $real_claude, @cmd_args) = @ARGV;

sub utc_now {
  my @t = gmtime(time());
  return strftime("%Y-%m-%dT%H:%M:%SZ", @t);
}

sub json_escape {
  my ($s) = @_;
  $s =~ s/\\/\\\\/g;
  $s =~ s/"/\\"/g;
  $s =~ s/\n/\\n/g;
  $s =~ s/\r/\\r/g;
  $s =~ s/\t/\\t/g;
  $s =~ s/([\x00-\x1f])/sprintf("\\u%04x", ord($1))/ge;
  return $s;
}

sub write_meta {
  my ($meta_path, $started_at, $finished_at, $exit_code) = @_;
  my @fields = ("\"started_at\":\"" . json_escape($started_at) . "\"");
  if (defined $finished_at) {
    push @fields, "\"finished_at\":\"" . json_escape($finished_at) . "\"";
  }
  if (defined $exit_code) {
    push @fields, "\"exit_code\":$exit_code";
  }
  for my $pair (
    ["paperclip_run_id", "PAPERCLIP_RUN_ID"],
    ["paperclip_task_id", "PAPERCLIP_TASK_ID"],
    ["paperclip_wake_reason", "PAPERCLIP_WAKE_REASON"],
    ["role", "AK_BASELINE_ROLE"],
  ) {
    my ($json_k, $env_k) = @$pair;
    if (defined $ENV{$env_k} && $ENV{$env_k} ne "") {
      push @fields, "\"$json_k\":\"" . json_escape($ENV{$env_k}) . "\"";
    }
  }
  my $tmp_path = "$meta_path.tmp.$$";
  if (sysopen(my $mfh, $tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) {
    chmod(0600, $tmp_path);
    binmode($mfh);
    my $payload = "{" . join(",", @fields) . "}\n";
    my $ok = print($mfh $payload) && close($mfh);
    if (!$ok || !rename($tmp_path, $meta_path)) {
      print STDERR "paperclip-claude-capture: aviso: no se pudo escribir $meta_path ($!)\n";
      unlink($tmp_path);
    }
  } else {
    print STDERR "paperclip-claude-capture: aviso: no se pudo abrir $tmp_path ($!)\n";
  }
}

chmod(0700, $capture_dir);

my $started_at = utc_now();
my $stamp = strftime("%Y%m%dT%H%M%SZ", gmtime(time()));
my $run_tag = $ENV{PAPERCLIP_RUN_ID} // "";
$run_tag =~ s/[^A-Za-z0-9._-]//g;
my $base = $run_tag ne "" ? "${stamp}-${run_tag}-$$" : "${stamp}-$$";
my $stream_path = "$capture_dir/$base.jsonl";
my $meta_path   = "$capture_dir/$base.meta.json";

my $cap_fh;
my $cap_ok = 1;
if (!sysopen($cap_fh, $stream_path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) {
  print STDERR "paperclip-claude-capture: aviso: no se pudo abrir $stream_path ($!); la corrida sigue sin captura\n";
  $cap_ok = 0;
} else {
  chmod(0600, $stream_path);
  binmode($cap_fh);
  # Escribimos metadatos iniciales antes de lanzar el hijo: ante SIGKILL la captura sobrevive como truncada.
  write_meta($meta_path, $started_at, undef, undef);
}

sub set_nonblock {
  my ($fh) = @_;
  my $flags = fcntl($fh, F_GETFL, 0);
  return unless defined $flags;
  fcntl($fh, F_SETFL, $flags | O_NONBLOCK);
}

sub descendants_of {
  my ($root_pid) = @_;
  my $ps_bin = -x "/bin/ps" ? "/bin/ps" : "ps";
  open(my $ps, "-|", $ps_bin, "-eo", "pid=,ppid=") or return ();
  my %children;
  while (my $line = <$ps>) {
    if ($line =~ /^\s*(\d+)\s+(\d+)\s*$/) {
      push @{ $children{$2} }, $1;
    }
  }
  close($ps);
  my @queue = ($root_pid);
  my @desc;
  my %seen = ($root_pid => 1);
  while (@queue) {
    my $cur = shift @queue;
    for my $c (@{ $children{$cur} // [] }) {
      next if $seen{$c}++;
      push @desc, $c;
      push @queue, $c;
    }
  }
  return @desc;
}

pipe(my $rd, my $wr) or do {
  print STDERR "paperclip-claude-capture: aviso: pipe falló ($!); ejecutando directo\n";
  close($cap_fh) if $cap_ok;
  exec($real_claude, @cmd_args) or exit 127;
};

pipe(my $sig_rd, my $sig_wr) or do {
  print STDERR "paperclip-claude-capture: aviso: pipe de señales falló ($!); ejecutando directo\n";
  close($rd);
  close($wr);
  close($cap_fh) if $cap_ok;
  exec($real_claude, @cmd_args) or exit 127;
};
set_nonblock($sig_rd);
set_nonblock($sig_wr);

my @pending_sigs;
my $pid;

$SIG{CHLD} = sub {
  syswrite($sig_wr, "C", 1);
};
for my $sig (qw(INT TERM HUP)) {
  $SIG{$sig} = sub {
    push @pending_sigs, $sig;
    syswrite($sig_wr, "S", 1);
  };
}

$pid = fork();
if (!defined $pid) {
  print STDERR "paperclip-claude-capture: aviso: fork falló ($!); ejecutando directo\n";
  $SIG{$_} = "DEFAULT" for qw(INT TERM HUP CHLD);
  close($rd);
  close($wr);
  close($sig_rd);
  close($sig_wr);
  close($cap_fh) if $cap_ok;
  exec($real_claude, @cmd_args) or exit 127;
}

if ($pid == 0) {
  $SIG{$_} = "DEFAULT" for qw(INT TERM HUP CHLD);
  close($rd);
  close($sig_rd);
  close($sig_wr);
  close($cap_fh) if $cap_ok;
  open(STDOUT, ">&", $wr) or exit 127;
  close($wr);
  { exec($real_claude, @cmd_args); }
  print STDERR "paperclip-claude-capture: error al ejecutar $real_claude: $!\n";
  exit 127;
}

close($wr);
binmode(STDOUT);
set_nonblock($rd);

sub forward_chunk {
  my ($buf_ref, $n) = @_;
  my $off = 0;
  while ($off < $n) {
    my $w = syswrite(STDOUT, $$buf_ref, $n - $off, $off);
    if (!defined $w) {
      next if $!{EINTR};
      last;
    }
    $off += $w;
  }

  if ($cap_ok) {
    my $coff = 0;
    while ($coff < $n) {
      my $cw = syswrite($cap_fh, $$buf_ref, $n - $coff, $coff);
      if (!defined $cw) {
        next if $!{EINTR};
        print STDERR "paperclip-claude-capture: aviso: error al escribir captura ($!); la corrida sigue\n";
        close($cap_fh);
        $cap_ok = 0;
        last;
      }
      $coff += $cw;
    }
  }
}

sub forward_pending_signals {
  while (@pending_sigs) {
    my $sig = shift @pending_sigs;
    my @desc = descendants_of($pid);
    kill($sig, @desc, $pid);
  }
}

my $buf = "";
my $child_done = 0;
my $status = 0;
my $rd_eof = 0;

while (!$child_done && !$rd_eof) {
  forward_pending_signals();

  my $w = waitpid($pid, WNOHANG);
  if ($w == $pid || $w == -1) {
    $status = ($w == $pid) ? $? : 0;
    $child_done = 1;
    last;
  }

  my $rin = "";
  vec($rin, fileno($rd), 1) = 1;
  vec($rin, fileno($sig_rd), 1) = 1;
  my $nfound = select(my $rout = $rin, undef, undef, undef);
  if ($nfound < 0) {
    next if $!{EINTR};
    last;
  }

  if (vec($rout, fileno($sig_rd), 1)) {
    my $junk = "";
    while (1) {
      my $sn = sysread($sig_rd, $junk, 64);
      last if !defined($sn) || $sn == 0;
    }
  }

  if (vec($rout, fileno($rd), 1)) {
    while (1) {
      my $n = sysread($rd, $buf, 8192);
      if (!defined $n) {
        next if $!{EINTR};
        last if $!{EAGAIN} || $!{EWOULDBLOCK};
        $rd_eof = 1;
        last;
      }
      if ($n == 0) {
        $rd_eof = 1;
        last;
      }
      forward_chunk(\$buf, $n);
    }
  }
}

# Drenar cualquier byte ya encolado en el pipe tras la salida del hijo (sin bloquear si un nieto retiene stdout).
if (!$rd_eof) {
  while (1) {
    my $n = sysread($rd, $buf, 8192);
    if (!defined $n) {
      next if $!{EINTR};
      last if $!{EAGAIN} || $!{EWOULDBLOCK};
      last;
    }
    last if $n == 0;
    forward_chunk(\$buf, $n);
  }
}

# Si el hijo cerró stdout antes de terminar, seguimos esperando su salida y propagando señales.
while (!$child_done) {
  forward_pending_signals();

  my $w = waitpid($pid, WNOHANG);
  if ($w == $pid || $w == -1) {
    $status = ($w == $pid) ? $? : 0;
    $child_done = 1;
    last;
  }

  my $rin = "";
  vec($rin, fileno($sig_rd), 1) = 1;
  my $nfound = select(my $rout = $rin, undef, undef, undef);
  if ($nfound < 0) {
    next if $!{EINTR};
    last;
  }

  if (vec($rout, fileno($sig_rd), 1)) {
    my $junk = "";
    while (1) {
      my $sn = sysread($sig_rd, $junk, 64);
      last if !defined($sn) || $sn == 0;
    }
  }
}

close($rd);
close($sig_rd);
close($sig_wr);
if ($cap_ok) {
  if (!close($cap_fh)) {
    print STDERR "paperclip-claude-capture: aviso: error al cerrar captura ($!)\n";
  }
}

my $finished_at = utc_now();
my $exit_code = ($status & 127) ? (128 + ($status & 127)) : ($status >> 8);
write_meta($meta_path, $started_at, $finished_at, $exit_code);

if ($status & 127) {
  my $sig = $status & 127;
  $SIG{$_} = "DEFAULT" for qw(INT TERM HUP CHLD);
  kill($sig, $$);
  exit(128 + $sig);
}
exit($exit_code);
' "$capture_dir" "$real_claude" "$@"
