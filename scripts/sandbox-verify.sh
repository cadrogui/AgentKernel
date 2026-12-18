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
#      compilan, enlazan (-lm -lpthread) y corren un programa C mínimo (T-04).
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
  docker run --rm --network none "$1" bash -euo pipefail -c '
    sha256sum /usr/local/bin/claude /usr/local/bin/rtk /usr/local/bin/gh /usr/local/bin/terraform /usr/local/bin/kubectl /usr/local/bin/ak-sandbox-hook /usr/local/bin/ak-pep "$(command -v git)" "$(command -v make)" "$(command -v cc)"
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

echo "== tamaño"
docker image ls --format '    {{.Repository}}:{{.Tag}} {{.Size}}' "$tag_a"

if [ "$fail" -ne 0 ]; then
  echo "sandbox-verify: FALLA" >&2
  exit 1
fi
echo "sandbox-verify: ok"
