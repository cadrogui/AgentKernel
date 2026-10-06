#!/usr/bin/env bash
# Verifica los criterios de aceptación de E0-S6 sobre la imagen del sandbox:
#   1. reproducibilidad: dos builds (el segundo sin cache) dan los mismos sha256
#      de binarios y la misma salida de --version (R12);
#   2. sin secretos: gitleaks sobre el filesystem exportado, sin archivos de
#      credenciales conocidos y sin variables de entorno con nombre de secreto;
#   3. filtro de Terraform: un plan de ~300 líneas con destroy/replace conserva
#      todas esas líneas y el resumen final (R14, L-003).
# Requiere docker y gitleaks en el host. Compatible con bash 3.2 (L-009).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tag_a="ak-sandbox:verify-a"
tag_b="ak-sandbox:verify-b"
tmp="${TMPDIR:-/tmp}"
work="$(mktemp -d "${tmp%/}/ak-sandbox-verify.XXXXXX")"
container=""
cleanup() {
  if [ -n "$container" ]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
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
    sha256sum /usr/local/bin/claude /usr/local/bin/rtk /usr/local/bin/gh /usr/local/bin/terraform "$(command -v git)"
    claude --version
    rtk --version
    gh --version | head -n 1
    terraform version | head -n 1
    "$(command -v git)" --version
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
# Cualquier otro hallazgo hace fallar la verificación.
awk -F '\t' -v pre="$work/rootfs" 'NF >= 2 {
  f = $2; if (index(f, pre) == 1) f = substr(f, length(pre) + 1); print $1 "\t" f
}' "$work/findings.tsv" >"$work/findings-rel.tsv"
total="$(grep -c . "$work/findings-rel.tsv" || true)"
real="$(cut -f2 "$work/findings-rel.tsv" | docker run --rm -i --network none "$tag_a" bash -c '
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    pkg="$(dpkg -S "$p" 2>/dev/null | head -n 1 | cut -d: -f1)"
    if [ -z "$pkg" ] || dpkg --verify "$pkg" | grep -q -F " $p"; then echo "$p"; fi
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
  sed -n '/^Plan: /,$p' "$fixture" | grep -v -E '^[[:space:]]*$|^─+$'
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

echo "== tamaño"
docker image ls --format '    {{.Repository}}:{{.Tag}} {{.Size}}' "$tag_a"

if [ "$fail" -ne 0 ]; then
  echo "sandbox-verify: FALLA" >&2
  exit 1
fi
echo "sandbox-verify: ok"
