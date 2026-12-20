#!/usr/bin/env bash
# Comprueba que el `verify_cmd` de cada caso en `evals/issues-limceron/` falla
# sobre una copia del árbol base de Limceron dentro de un contenedor desechable
# sin red (`AK_SANDBOX_IMAGE`, por defecto `ak-sandbox:dev`).
#
# Uso: scripts/evals-limceron-check.sh <directorio con el árbol base> [id del caso]
# Compatible con bash 3.2 (L-009).
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "uso: $0 <directorio con el árbol base> [id del caso]" >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
set_dir="$root/evals/issues-limceron"
image="${AK_SANDBOX_IMAGE:-ak-sandbox:dev}"
verbose="${AK_CHECK_VERBOSE:-0}"

if [ ! -d "$1" ]; then
  echo "error: no existe el directorio base: $1" >&2
  exit 2
fi
base_dir="$(cd "$1" && pwd)"

command -v docker >/dev/null || { echo "error: falta docker en el host" >&2; exit 2; }
command -v python3 >/dev/null || { echo "error: falta python3 en el host" >&2; exit 2; }
docker image inspect "$image" >/dev/null 2>&1 || {
  echo "error: no existe la imagen Docker '$image'" >&2
  exit 2
}

cases=()
if [ "$#" -eq 2 ]; then
  target="$set_dir/$2.toml"
  if [ ! -f "$target" ]; then
    echo "error: no existe el caso '$2' en $set_dir" >&2
    exit 2
  fi
  cases+=("$target")
else
  for f in "$set_dir"/*.toml; do
    [ -f "$f" ] || continue
    [ "$(basename "$f")" = "_set.toml" ] && continue
    cases+=("$f")
  done
fi

if [ "${#cases[@]}" -eq 0 ]; then
  echo "error: no hay casos en $set_dir" >&2
  exit 2
fi

fail=0
for case_file in "${cases[@]}"; do
  case_id="$(basename "$case_file" .toml)"
  # Extrae `verify_cmd` desde TOML sin evaluarlo en el host y lo pasa por stdin
  # al contenedor desechable.
  set +e
  if [ "$verbose" = "1" ]; then
    python3 -c 'import sys, tomllib; data = tomllib.load(open(sys.argv[1], "rb")); sys.stdout.write(data["verify_cmd"])' "$case_file" | \
      docker run --rm -i --network none -v "$base_dir:/src:ro" "$image" /bin/sh -c '
        if [ "$(id -un)" != "agent" ]; then echo "SETUP_ERR: usuario inesperado $(id -un)" >&2; exit 125; fi
        cp -r /src/. /workspace && chmod -R u+w /workspace || { echo "SETUP_ERR: cp falló" >&2; exit 125; }
        cat > /tmp/ak-verify-cmd.sh || { echo "SETUP_ERR: cat falló" >&2; exit 125; }
        cd /workspace || { echo "SETUP_ERR: cd falló" >&2; exit 125; }
        /bin/sh /tmp/ak-verify-cmd.sh </dev/null
        rc=$?
        if [ "$rc" -eq 125 ]; then exit 124; fi
        exit "$rc"
      '
    rc=$?
  else
    python3 -c 'import sys, tomllib; data = tomllib.load(open(sys.argv[1], "rb")); sys.stdout.write(data["verify_cmd"])' "$case_file" | \
      docker run --rm -i --network none -v "$base_dir:/src:ro" "$image" /bin/sh -c '
        if [ "$(id -un)" != "agent" ]; then echo "SETUP_ERR: usuario inesperado $(id -un)" >&2; exit 125; fi
        cp -r /src/. /workspace && chmod -R u+w /workspace || { echo "SETUP_ERR: cp falló" >&2; exit 125; }
        cat > /tmp/ak-verify-cmd.sh || { echo "SETUP_ERR: cat falló" >&2; exit 125; }
        cd /workspace || { echo "SETUP_ERR: cd falló" >&2; exit 125; }
        /bin/sh /tmp/ak-verify-cmd.sh </dev/null
        rc=$?
        if [ "$rc" -eq 125 ]; then exit 124; fi
        exit "$rc"
      ' >/dev/null 2>&1
    rc=$?
  fi
  set -e

  if [ "$rc" -eq 0 ]; then
    if [ "$verbose" = "1" ]; then
      echo "$case_id base=PASA (mal) rc=$rc"
    else
      echo "$case_id base=PASA (mal)"
    fi
    fail=1
  elif [ "$rc" -eq 125 ]; then
    if [ "$verbose" = "1" ]; then
      echo "$case_id base=ERROR_CONTENEDOR rc=$rc"
    else
      echo "$case_id base=ERROR_CONTENEDOR"
    fi
    fail=1
  else
    if [ "$verbose" = "1" ]; then
      echo "$case_id base=falla rc=$rc"
    else
      echo "$case_id base=falla"
    fi
  fi
done

exit "$fail"
