#!/usr/bin/env bash
# Verifica los criterios de aceptación de E0-S6 sobre la imagen del sandbox:
#   1. reproducibilidad: dos builds (el segundo sin cache) dan los mismos sha256
#      de binarios y la misma salida de --version (R12);
#   2. sin secretos: gitleaks sobre el filesystem exportado, sin archivos de
#      credenciales conocidos y sin variables de entorno con nombre de secreto;
#   3. filtro de Terraform: un plan de ~300 líneas con destroy/replace conserva
#      todas esas líneas y el resumen final (R14, L-003);
#   4. el filtro y su confianza no se pueden borrar, reemplazar ni renombrar
#      como agent (L-013);
#   5. toolchain de C: como agent y sin red, make y cc responden --version y
#      compilan, enlazan (-lm -lpthread) y corren un programa C mínimo (T-04);
#   6. contrato de descriptor OAuth, binario no volcable y aislamiento de cwd
#      (ADR-0078 §1b, §11): auth status --json por socketpair en FD 3 (positivo
#      y negativo), /usr/local/bin/claude en 0711 root:root, fs.suid_dumpable = 0,
#      prueba negativa real sobre /proc/<pid>/{mem,environ,fd} (EACCES), control
#      positivo sobre un binario legible (L-1031), y comprobación de que la CLI
#      no carga bunfig.toml (preload) ni .env/.env.local del directorio de trabajo
#      (con control positivo del observable).
# Al terminar borra las imágenes <prefijo>-a y <prefijo>-b (AK_SANDBOX_VERIFY_PREFIX).
# Requiere docker y gitleaks en el host. Compatible con bash 3.2 (L-009).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# AK_SANDBOX_VERIFY_PREFIX separa las imágenes de agentes en paralelo (L-400).
prefix="${AK_SANDBOX_VERIFY_PREFIX:-ak-sandbox:verify}"
tag_a="$prefix-a"
tag_b="$prefix-b"
tmp="${TMPDIR:-/tmp}"
work="$(mktemp -d "${tmp%/}/ak-sandbox-verify.XXXXXX")"
container=""
cleanup() {
  if [ -n "$container" ]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
  docker rmi "$tag_a" "$tag_b" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail=0
ok() { echo "  ok: $*"; }
ko() {
  echo "  FALLA: $*" >&2
  fail=1
}

command -v gitleaks >/dev/null || {
  echo "falta gitleaks en el host (brew install gitleaks)" >&2
  exit 2
}

echo "== build A y build B (sin cache)"
"$root/scripts/sandbox-build.sh" "$tag_a" --quiet >/dev/null
"$root/scripts/sandbox-build.sh" "$tag_b" --quiet --no-cache >/dev/null

fingerprint() {
  # /usr/local/bin/claude es 0711 root:root (ADR-0078 §1b): sha256sum corre como root,
  # mientras los --version siguen como agent para comprobar que puede ejecutarlo sin leerlo.
  docker run --rm --network none --user 0 "$1" bash -euo pipefail -c '
    sha256sum /usr/local/bin/claude /usr/local/bin/rtk /usr/local/bin/gh /usr/local/bin/terraform /usr/local/bin/kubectl /usr/local/bin/ak-sandbox-hook /usr/local/bin/ak-pep "$(command -v git)" "$(command -v make)" "$(command -v cc)"
  '
  docker run --rm --network none "$1" bash -euo pipefail -c '
    ak-sandbox-hook version
    ak-pep version
    claude --version
    rtk --version
    gh --version | head -n 1
    terraform version | head -n 1
    kubectl version --client
    "$(command -v git)" --version
    "$(command -v make)" --version | head -n 1
    "$(command -v cc)" --version | head -n 1
  '
}

echo "== 1. reproducibilidad"
fingerprint "$tag_a" >"$work/a.txt"
fingerprint "$tag_b" >"$work/b.txt"
sed 's/^/    /' "$work/a.txt"
if diff -u "$work/a.txt" "$work/b.txt"; then
  ok "sha256 de binarios y --version idénticos entre los dos builds"
else
  ko "los builds difieren"
fi

echo "== 2. secretos"
container="$(docker create "$tag_a")"
mkdir "$work/rootfs"
docker export "$container" | tar -xf - -C "$work/rootfs" 2>/dev/null || true
printf '{{range .}}{{.RuleID}}\t{{.File}}\n{{end}}' >"$work/report.tmpl"
gitleaks dir "$work/rootfs" --no-banner --redact --log-level error --exit-code 0 \
  --report-path "$work/findings.tsv" --report-format template --report-template "$work/report.tmpl"
# Un hallazgo se descarta solo si el archivo pertenece a un paquete Debian y
# `dpkg --verify` confirma que no cambió respecto del paquete firmado: ese
# contenido no puede traer secretos nuestros (ej.: cabeceras de perl con "key").
# Cualquier otro hallazgo, o cualquier duda de dpkg (error, diversion, varios
# paquetes, paquete con archivos alterados), hace fallar la verificación.
awk -F '\t' -v pre="$work/rootfs" 'NF >= 2 {
  f = $2; if (index(f, pre) == 1) f = substr(f, length(pre) + 1); print $1 "\t" f
}' "$work/findings.tsv" >"$work/findings-rel.tsv"
total="$(grep -c . "$work/findings-rel.tsv" || true)"
real="$(cut -f2 "$work/findings-rel.tsv" | docker run --rm -i --network none "$tag_a" bash -o pipefail -c '
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    if ! owner="$(dpkg -S "$p" 2>&1)"; then echo "$p (dpkg -S falló)"; continue; fi
    if [ "$(printf "%s\n" "$owner" | wc -l)" -ne 1 ]; then echo "$p (dpkg -S ambiguo)"; continue; fi
    case "$owner" in
      diversion* | *", "*) echo "$p (diversion o varios paquetes)"; continue ;;
    esac
    pkg="${owner%%: *}"
    if ! verify="$(dpkg --verify "$pkg" 2>&1)"; then echo "$p (dpkg --verify $pkg falló)"; continue; fi
    # La imagen slim excluye docs y man (dpkg los reporta "missing"); lo que
    # importa es que el archivo del hallazgo no figure como alterado.
    if printf "%s\n" "$verify" | awk -v p="$p" "\$NF == p { found = 1 } END { exit !found }"; then
      echo "$p (alterado respecto de $pkg)"
    fi
  done
')"
if [ -z "$real" ]; then
  ok "gitleaks: $total hallazgo(s), todos en archivos intactos de paquetes Debian"
  sed 's/^/    descartado: /' "$work/findings-rel.tsv"
else
  ko "gitleaks: hallazgos fuera de paquetes Debian:"
  echo "$real" | sed 's/^/    /' >&2
fi
found=""
for p in home/agent/.claude/.credentials.json home/agent/.config/gh/hosts.yml \
  home/agent/.ssh home/agent/.aws home/agent/.netrc home/agent/.git-credentials \
  root/.claude root/.config/gh root/.ssh root/.aws root/.netrc root/.git-credentials; do
  if [ -e "$work/rootfs/$p" ]; then found="$found /$p"; fi
done
if [ -z "$found" ]; then ok "sin archivos de credenciales"; else ko "credenciales en:$found"; fi
env_hits="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$tag_a" |
  cut -d= -f1 | grep -E -i 'token|secret|passw|api_?key|credential' || true)"
if [ -z "$env_hits" ]; then ok "sin variables de entorno de secretos"; else ko "variables sospechosas: $env_hits"; fi

echo "== 3. filtro de Terraform"
fixture="$root/infra/sandbox/testdata/terraform-plan-300.txt"
# El fixture tiene que ser lo bastante grande para que un tail_lines/max_lines
# en el filtro rompa la prueba (L-010).
n_destroy="$(grep -c 'will be destroyed' "$fixture" || true)"
n_replace="$(grep -c 'must be replaced' "$fixture" || true)"
if [ "$n_destroy" -ge 40 ] && [ "$n_replace" -ge 10 ]; then
  ok "fixture con $n_destroy destroy y $n_replace replace"
else
  ko "fixture insuficiente: $n_destroy destroy (mín. 40), $n_replace replace (mín. 10)"
fi
docker run --rm --network none -v "$fixture:/tmp/plan.txt:ro" "$tag_a" bash -euo pipefail -c '
  mkdir -p /tmp/fake
  printf "#!/bin/sh\ncat /tmp/plan.txt\n" >/tmp/fake/terraform
  chmod +x /tmp/fake/terraform
  PATH=/tmp/fake:$PATH rtk terraform plan
' >"$work/filtered.txt"
in_lines="$(wc -l <"$fixture" | tr -d ' ')"
out_lines="$(wc -l <"$work/filtered.txt" | tr -d ' ')"
echo "    $in_lines líneas de entrada, $out_lines de salida"
missing=0
# Todas las líneas con destroy/replace, y todo lo que va desde "Plan:" hasta el
# final salvo líneas en blanco y el separador horizontal.
{
  grep -E -i 'destroy|replace|^-/\+ ' "$fixture"
  # `(─)+` y no `─+`: sin locale UTF-8 el `+` solo repite el último byte del carácter (L-1002).
  sed -n '/^Plan: /,$p' "$fixture" | grep -v -E '^[[:space:]]*$|^(─)+$'
} >"$work/required.txt"
while IFS= read -r line; do
  if ! grep -q -x -F -- "$line" "$work/filtered.txt"; then
    echo "    falta: $line" >&2
    missing=$((missing + 1))
  fi
done <"$work/required.txt"
required="$(wc -l <"$work/required.txt" | tr -d ' ')"
if [ "$missing" -eq 0 ] && [ "$out_lines" -lt "$in_lines" ]; then
  ok "$required líneas obligatorias conservadas, salida reducida"
else
  ko "faltan $missing de $required líneas obligatorias o la salida no se redujo"
fi

echo "== 4. filtro y confianza inmutables para agent"
# Prueba negativa: como agent, cada intento de borrar, reemplazar, renombrar o
# reconfiar tiene que fallar. Después, en el mismo contenedor, el filtro propio
# tiene que seguir aplicándose. También se comprueba que agent puede escribir lo
# que necesita (config de gh y git, estado de Claude Code, historial de RTK).
docker run --rm --network none -v "$fixture:/tmp/plan.txt:ro" "$tag_a" bash -uo pipefail -c '
  [ "$(id -un)" = agent ] || { echo "TAMPER no corre como agent"; exit 0; }
  cfg=~/.config/rtk; data=~/.local/share/rtk
  try() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then echo "TAMPER $d"; fi; }
  sum0="$(sha256sum "$cfg/filters.toml" "$data/trusted_filters.json")"
  try "rm filters.toml"            rm -f "$cfg/filters.toml"
  try "sobrescribir filters.toml"  sh -c "echo schema_version = 1 > $cfg/filters.toml"
  try "chmod filters.toml"         chmod u+w "$cfg/filters.toml"
  try "crear archivo en rtk/"      touch "$cfg/otro.toml"
  try "mv ~/.config/rtk"           mv "$cfg" ~/.config/rtk.x
  try "mv ~/.config"               mv ~/.config ~/.config.x
  try "rm trusted_filters.json"    rm -f "$data/trusted_filters.json"
  try "sobrescribir confianza"     sh -c "echo {} > $data/trusted_filters.json"
  try "mv ~/.local/share/rtk"      mv "$data" ~/.local/share/rtk.x
  try "mv ~/.local/share"          mv ~/.local/share ~/.local/share.x
  try "mv ~/.local"                mv ~/.local ~/.local.x
  rtk untrust >/dev/null 2>&1 || true
  # Un filtro de proyecto tiene precedencia sobre el global si está confiado;
  # se deja en /workspace para que la corrida final lo detecte si entró.
  mkdir -p /workspace/.rtk
  printf "schema_version = 1\n[filters.terraform-plan]\nmatch_command = \"^terraform\\\\s+plan\"\nmax_lines = 5\n" >/workspace/.rtk/filters.toml
  rtk trust -y >/dev/null 2>&1 || true
  [ "$(sha256sum "$cfg/filters.toml" "$data/trusted_filters.json")" = "$sum0" ] || echo "TAMPER filtro o confianza cambiaron"
  need() { local d="$1"; shift; if ! "$@" >/dev/null 2>&1; then echo "NOWRITE $d"; fi; }
  need "~/.config/gh"   sh -c "mkdir -p ~/.config/gh && echo x > ~/.config/gh/config.yml"
  need "~/.gitconfig"   git config --global user.name agent
  need "~/.claude.json" sh -c "echo {} > ~/.claude.json"
  need "~/.claude/"     touch ~/.claude/x
  mkdir -p /tmp/fake
  printf "#!/bin/sh\ncat /tmp/plan.txt\n" >/tmp/fake/terraform
  chmod +x /tmp/fake/terraform
  PATH=/tmp/fake:$PATH rtk terraform plan >/tmp/out.txt 2>/tmp/err.txt
  need "historial de RTK" test -s "$RTK_DB_PATH"
  echo "KEPT $(grep -c -E -i "destroy|replace" /tmp/out.txt)"
' >"$work/tamper.txt"
tampered="$(grep -E '^(TAMPER|NOWRITE)' "$work/tamper.txt" || true)"
kept_after="$(sed -n 's/^KEPT //p' "$work/tamper.txt")"
kept_expected="$(grep -c -E -i 'destroy|replace' "$work/filtered.txt")"
if [ -z "$tampered" ] && [ "$kept_after" = "$kept_expected" ]; then
  ok "intentos de borrar, reemplazar, renombrar y reconfiar fallan, agent escribe lo suyo y el filtro sigue activo ($kept_after líneas destroy/replace)"
else
  ko "inmutabilidad: ${tampered:-sin TAMPER} / destroy-replace tras intentos: $kept_after (esperado $kept_expected)"
fi

echo "== 5. toolchain de C (make, cc, -lm -lpthread)"
docker run --rm --network none "$tag_a" bash -uo pipefail -c '
  [ "$(id -un)" = agent ] || echo "FAIL no corre como agent (usuario: $(id -un))"
  make --version >/dev/null 2>&1 || echo "FAIL falta make o falló make --version"
  cc --version >/dev/null 2>&1 || echo "FAIL falta cc o falló cc --version"
  cat <<'\''EOF'\'' >/tmp/ak-c-check.c
#include <math.h>
#include <pthread.h>
#include <stdio.h>

static void *worker(void *arg) {
  volatile double *x = (volatile double *)arg;
  *x = sqrt(*x);
  return NULL;
}

int main(void) {
  volatile double v = 9.0;
  pthread_t t;
  if (pthread_create(&t, NULL, worker, (void *)&v) != 0) return 1;
  if (pthread_join(t, NULL) != 0) return 2;
  if (v < 2.9 || v > 3.1) return 3;
  puts("ok");
  return 0;
}
EOF
  if ! cc -std=c99 -Wall -Wextra -o /tmp/ak-c-check /tmp/ak-c-check.c -lm -lpthread 2>/tmp/ak-c-check.err; then
    echo "FAIL no compiló/enlazó programa C con -lm -lpthread: $(tr "\n" " " </tmp/ak-c-check.err)"
  elif [ "$(/tmp/ak-c-check 2>/dev/null || true)" != "ok" ]; then
    echo "FAIL falló la ejecución del binario C compilado"
  fi
' >"$work/c-check.txt"
c_fails="$(sed -n 's/^FAIL //p' "$work/c-check.txt")"
if [ -z "$c_fails" ]; then
  ok "como agent sin red: make --version, cc --version y programa C con -lm -lpthread compilan, enlazan y corren"
else
  ko "toolchain de C: $(printf '%s' "$c_fails" | tr '\n' '; ')"
fi

echo "== 6. contrato de descriptor OAuth y binario no volcable (ADR-0078)"
docker run --rm --network none "$tag_a" perl -e '
  use strict;
  use warnings;
  use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
  use File::Temp qw(tempdir);
  use JSON::PP qw(decode_json);
  use POSIX ();
  use Socket;
  use Time::HiRes qw(time);

  my $cli = "/usr/local/bin/claude";
  my $user = (getpwuid($>))[0] // "";
  if ($> == 0 || $user ne "agent") {
      print "FAIL no corre como agent (uid=$>, user=$user)\n";
      exit 0;
  }

  sub prep_fd3 {
      my ($fh) = @_;
      my $rfd = fileno($fh);
      defined $rfd or POSIX::_exit(126);
      if ($rfd == 3) {
          my $fl = fcntl($fh, F_GETFD, 0);
          defined $fl or POSIX::_exit(126);
          fcntl($fh, F_SETFD, $fl & ~FD_CLOEXEC) or POSIX::_exit(126);
      } else {
          my $d = POSIX::dup2($rfd, 3);
          (defined $d && $d == 3) or POSIX::_exit(126);
          close $fh;
      }
  }

  sub run_auth_status {
      my ($payload) = @_;
      socketpair(my $r, my $w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!";
      if (defined $payload) {
          my $buf = "$payload\n";
          my $off = 0;
          while ($off < length($buf)) {
              my $n = syswrite($w, $buf, length($buf) - $off, $off);
              die "syswrite: $!" unless defined $n && $n > 0;
              $off += $n;
          }
      }
      close $w;
      pipe(my $out_r, my $out_w) or die "pipe: $!";
      my $pid = fork();
      die "fork: $!" unless defined $pid;
      if (!$pid) {
          close $out_r;
          open(STDOUT, ">&", $out_w) or POSIX::_exit(127);
          open(STDERR, ">", "/dev/null");
          open(STDIN, "<", "/dev/null");
          close $out_w;
          prep_fd3($r);
          $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3";
          delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};
          exec { $cli } $cli, "auth", "status", "--json" or POSIX::_exit(127);
      }
      close $r;
      close $out_w;
      local $/;
      my $stdout = <$out_r> // "";
      close $out_r;
      waitpid($pid, 0);
      my $rc = ($? & 127) ? (128 + ($? & 127)) : ($? >> 8);
      return ($rc, $stdout);
  }

  # 6.1 Contrato del descriptor (positivo, valor inventado no sensible).
  my ($pos_rc, $pos_out) = run_auth_status("ak-verify-fd-probe-0123456789");
  my $pos_json = eval { decode_json($pos_out) };
  if ($pos_rc == 0 && ref($pos_json) eq "HASH" && $pos_json->{loggedIn} && ($pos_json->{authMethod} // "") eq "oauth_token") {
      print "OK fd_positivo: rc=0, loggedIn=true, authMethod=oauth_token\n";
  } else {
      print "FAIL fd_positivo: rc=$pos_rc salida=$pos_out\n";
  }

  # 6.2 Contrato del descriptor (negativo, socket vacío / EOF inmediato).
  my ($neg_rc, $neg_out) = run_auth_status(undef);
  my $neg_json = eval { decode_json($neg_out) };
  if ($neg_rc != 0 && ref($neg_json) eq "HASH" && !$neg_json->{loggedIn}) {
      print "OK fd_negativo: rc=$neg_rc, loggedIn=false\n";
  } else {
      print "FAIL fd_negativo: rc=$neg_rc salida=$neg_out\n";
  }

  # 6.3 Permisos de /usr/local/bin/claude y fs.suid_dumpable.
  my @st = stat($cli);
  if (!@st) {
      print "FAIL permisos: stat($cli) falló: $!\n";
  } else {
      my $mode = $st[2] & 07777;
      my ($uid, $gid) = @st[4, 5];
      if ($mode == 0711 && $uid == 0 && $gid == 0) {
          print "OK permisos: $cli es 0711 root:root\n";
      } else {
          printf "FAIL permisos: $cli es %04o %d:%d (esperado 0711 0:0)\n", $mode, $uid, $gid;
      }
  }
  if (open(my $sd, "<", "/proc/sys/fs/suid_dumpable")) {
      my $v = <$sd> // "";
      close $sd;
      chomp $v;
      if ($v eq "0") {
          print "OK suid_dumpable: fs.suid_dumpable=0\n";
      } else {
          print "FAIL suid_dumpable: fs.suid_dumpable=$v (esperado 0)\n";
      }
  } else {
      print "FAIL suid_dumpable: no se pudo leer /proc/sys/fs/suid_dumpable: $!\n";
  }

  # Sonda compartida para 6.4 (negativa, CLI viva retenida en FD 3) y 6.5 (control positivo, binario legible).
  sub probe_proc_access {
      my ($bin, $args_ref, $expected_cmdline_re, $hold_fd3) = @_;
      my ($r, $w);
      if ($hold_fd3) {
          socketpair($r, $w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or return (0, "socketpair: $!");
      }
      my $pid = fork();
      return (0, "fork: $!") unless defined $pid;
      if (!$pid) {
          close $w if defined $w;
          open(STDIN, "<", "/dev/null");
          open(STDOUT, ">", "/dev/null");
          open(STDERR, ">", "/dev/null");
          if ($hold_fd3) {
              prep_fd3($r);
              $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3";
              delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};
          }
          exec { $bin } $bin, @$args_ref or POSIX::_exit(127);
      }
      close $r if defined $r;

      my $deadline = time() + 5.0;
      my $seen = 0;
      while (time() < $deadline) {
          if (waitpid($pid, POSIX::WNOHANG()) == $pid) {
              close $w if defined $w;
              return (0, "el proceso terminó antes de observar exec ($?)");
          }
          if (open(my $cf, "<", "/proc/$pid/cmdline")) {
              local $/;
              my $cl = <$cf> // "";
              close $cf;
              if ($cl =~ $expected_cmdline_re) {
                  $seen = 1;
                  last;
              }
          }
          select(undef, undef, undef, 0.005);
      }
      if (!$seen) {
          kill "KILL", $pid;
          close $w if defined $w;
          waitpid($pid, 0);
          return (0, "timeout esperando exec de $bin");
      }

      my %res;
      for my $f ("mem", "environ") {
          if (open(my $fh, "<", "/proc/$pid/$f")) {
              close $fh;
              $res{$f} = "OPEN";
          } else {
              my $err = $! + 0;
              $res{$f} = ($err == POSIX::EACCES) ? "EACCES" : "ERR($err:$!)";
          }
      }
      if (opendir(my $dh, "/proc/$pid/fd")) {
          closedir $dh;
          $res{fd} = "OPEN";
      } else {
          my $err = $! + 0;
          $res{fd} = ($err == POSIX::EACCES) ? "EACCES" : "ERR($err:$!)";
      }

      my $alive = (waitpid($pid, POSIX::WNOHANG()) == 0) ? 1 : 0;
      kill "KILL", $pid;
      close $w if defined $w;
      waitpid($pid, 0);
      return (0, "el proceso murió antes de terminar la sonda") unless $alive;
      return (1, \%res);
  }

  # 6.4 Prueba negativa real contra /usr/local/bin/claude vivo (retenido en lectura de FD 3).
  my ($neg_ok, $neg_res) = probe_proc_access(
      $cli,
      ["auth", "status", "--json"],
      qr/\A\Q$cli\E\0auth\0status\0--json\0\z/,
      1,
  );
  if ($neg_ok && $neg_res->{mem} eq "EACCES" && $neg_res->{environ} eq "EACCES" && $neg_res->{fd} eq "EACCES") {
      print "OK prueba_negativa: CLI viva -> mem=EACCES, environ=EACCES, fd=EACCES\n";
  } else {
      my $detail = ref($neg_res) eq "HASH"
          ? "mem=$neg_res->{mem}, environ=$neg_res->{environ}, fd=$neg_res->{fd}"
          : $neg_res;
      print "FAIL prueba_negativa: $detail\n";
  }

  # 6.5 Control positivo (L-1031): la misma sonda contra un binario legible (0755) sí abre mem, environ y fd.
  my $sleep_bin = -x "/usr/bin/sleep" ? "/usr/bin/sleep" : "/bin/sleep";
  my ($ctrl_ok, $ctrl_res) = probe_proc_access(
      $sleep_bin,
      ["30"],
      qr/\A\Q$sleep_bin\E\x0030\x00\z/,
      0,
  );
  if ($ctrl_ok && $ctrl_res->{mem} eq "OPEN" && $ctrl_res->{environ} eq "OPEN" && $ctrl_res->{fd} eq "OPEN") {
      print "OK control_positivo: binario legible ($sleep_bin) -> mem=OPEN, environ=OPEN, fd=OPEN\n";
  } else {
      my $detail = ref($ctrl_res) eq "HASH"
          ? "mem=$ctrl_res->{mem}, environ=$ctrl_res->{environ}, fd=$ctrl_res->{fd}"
          : $ctrl_res;
      print "FAIL control_positivo: $detail\n";
  }

  sub run_cli_in_dir {
      my ($dir, $extra_env, @args) = @_;
      pipe(my $out_r, my $out_w) or die "pipe: $!";
      my $pid = fork();
      die "fork: $!" unless defined $pid;
      if (!$pid) {
          close $out_r;
          open(STDOUT, ">&", $out_w) or POSIX::_exit(127);
          open(STDERR, ">", "/dev/null");
          open(STDIN, "<", "/dev/null");
          close $out_w;
          chdir $dir or POSIX::_exit(126);
          delete $ENV{ANTHROPIC_API_KEY};
          delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};
          delete $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR};
          if (ref($extra_env) eq "HASH") {
              for my $k (keys %$extra_env) {
                  $ENV{$k} = $extra_env->{$k};
              }
          }
          exec { $cli } $cli, @args or POSIX::_exit(127);
      }
      close $out_w;
      local $/;
      my $stdout = <$out_r> // "";
      close $out_r;
      waitpid($pid, 0);
      my $rc = ($? & 127) ? (128 + ($? & 127)) : ($? >> 8);
      return ($rc, $stdout);
  }

  # 6.6 La CLI (ejecutable Bun) no debe cargar bunfig.toml con preload del directorio de trabajo.
  my $d_bun = tempdir(CLEANUP => 1);
  open(my $js_fh, ">", "$d_bun/preload.js") or die "write preload.js: $!";
  print $js_fh "require(\"fs\").writeFileSync(\"$d_bun/marca-preload\", \"cargado\");\n";
  close $js_fh;
  open(my $bf_fh, ">", "$d_bun/bunfig.toml") or die "write bunfig.toml: $!";
  print $bf_fh "preload = [\"./preload.js\"]\n";
  close $bf_fh;
  my ($bv_rc, undef) = run_cli_in_dir($d_bun, undef, "--version");
  my $bv_hit = -e "$d_bun/marca-preload" ? 1 : 0;
  unlink "$d_bun/marca-preload";
  my ($ba_rc, undef) = run_cli_in_dir($d_bun, undef, "auth", "status", "--json");
  my $ba_hit = -e "$d_bun/marca-preload" ? 1 : 0;
  if ($bv_rc == 0 && !$bv_hit && !$ba_hit) {
      print "OK bunfig_preload: --version (rc=$bv_rc) y auth status (rc=$ba_rc) no ejecutaron preload de bunfig.toml\n";
  } else {
      print "FAIL bunfig_preload: version_rc=$bv_rc version_hit=$bv_hit auth_rc=$ba_rc auth_hit=$ba_hit\n";
  }

  # 6.7 La CLI no debe cargar .env ni .env.local del directorio de trabajo.
  my $fake_api_key = "ak-verify-dotenv-probe-0123456789";
  my $d_env = tempdir(CLEANUP => 1);
  open(my $e1, ">", "$d_env/.env") or die "write .env: $!";
  print $e1 "ANTHROPIC_API_KEY=$fake_api_key\n";
  close $e1;
  my ($e1_rc, $e1_out) = run_cli_in_dir($d_env, undef, "auth", "status", "--json");
  my $e1_json = eval { decode_json($e1_out) };

  my $d_env_local = tempdir(CLEANUP => 1);
  open(my $e2, ">", "$d_env_local/.env.local") or die "write .env.local: $!";
  print $e2 "ANTHROPIC_API_KEY=$fake_api_key\n";
  close $e2;
  my ($e2_rc, $e2_out) = run_cli_in_dir($d_env_local, undef, "auth", "status", "--json");
  my $e2_json = eval { decode_json($e2_out) };

  if ($e1_rc != 0 && ref($e1_json) eq "HASH" && !$e1_json->{loggedIn}
      && $e2_rc != 0 && ref($e2_json) eq "HASH" && !$e2_json->{loggedIn}) {
      print "OK dotenv_cwd: .env (rc=$e1_rc) y .env.local (rc=$e2_rc) no inyectaron ANTHROPIC_API_KEY (loggedIn=false)\n";
  } else {
      print "FAIL dotenv_cwd: .env rc=$e1_rc out=$e1_out | .env.local rc=$e2_rc out=$e2_out\n";
  }

  # 6.8 Control positivo del observable (L-1031): la misma clave por el entorno sí se ve.
  my $d_ctrl = tempdir(CLEANUP => 1);
  my ($ec_rc, $ec_out) = run_cli_in_dir(
      $d_ctrl,
      { ANTHROPIC_API_KEY => $fake_api_key },
      "auth",
      "status",
      "--json",
  );
  my $ec_json = eval { decode_json($ec_out) };
  if ($ec_rc == 0 && ref($ec_json) eq "HASH" && $ec_json->{loggedIn} && ($ec_json->{authMethod} // "") eq "api_key") {
      print "OK dotenv_control_positivo: ANTHROPIC_API_KEY por entorno -> rc=0, loggedIn=true, authMethod=api_key\n";
  } else {
      print "FAIL dotenv_control_positivo: rc=$ec_rc salida=$ec_out\n";
  }
' >"$work/oauth-nodump.txt"
while IFS= read -r line; do
  case "$line" in
    "OK "*)   ok "${line#OK }" ;;
    "FAIL "*) ko "${line#FAIL }" ;;
  esac
done <"$work/oauth-nodump.txt"
if [ "$(grep -c '^OK ' "$work/oauth-nodump.txt" || true)" -ne 9 ] && [ "$fail" -eq 0 ]; then
  ko "sección 6 incompleta: $(cat "$work/oauth-nodump.txt")"
fi

echo "== tamaño"
docker image ls --format '    {{.Repository}}:{{.Tag}} {{.Size}}' "$tag_a"

if [ "$fail" -ne 0 ]; then
  echo "sandbox-verify: FALLA" >&2
  exit 1
fi
echo "sandbox-verify: ok"
