#!/usr/bin/env bash
# Recorre los árboles finales dejados por Paperclip para cada caso de `evals/issues-limceron/`,
# ejecuta cada `verify_cmd` reutilizando `scripts/evals-limceron-check.sh` (contenedor desechable
# sin red, sin duplicar la invocación de Docker) y escribe/fusiona los registros `case_outcome`
# en un archivo NDJSON de datos crudos.
#
# Uso:
#   scripts/baseline-verify-cases.sh --trees <mapa_o_dir> --out <crudo.jsonl> [--repetition <N>]
#
# `<mapa_o_dir>`:
#   - archivo con líneas `<case_id> <ruta_al_arbol_final>` (ignora vacías y comentarios `#`), o
#   - directorio con subdirectorios `<dir>/<case_id>`.
#
# Compatible con bash 3.2 (macOS) y Linux.
set -euo pipefail

usage() {
  echo "uso: $0 --trees <mapa_o_dir> --out <crudo.jsonl> [--repetition <N>]" >&2
  exit 2
}

trees=""
out=""
repetition="1"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --trees)
      [ "$#" -ge 2 ] || usage
      trees="$2"
      shift 2
      ;;
    --out)
      [ "$#" -ge 2 ] || usage
      out="$2"
      shift 2
      ;;
    --repetition)
      [ "$#" -ge 2 ] || usage
      repetition="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "baseline-verify-cases: opción desconocida: $1" >&2
      usage
      ;;
  esac
done

[ -n "$trees" ] && [ -n "$out" ] || usage
case "$repetition" in
  ''|*[!0-9]*|0)
    echo "baseline-verify-cases: --repetition debe ser un entero >= 1 (recibido: $repetition)" >&2
    exit 2
    ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
checker="$root/scripts/evals-limceron-check.sh"
set_dir="$root/evals/issues-limceron"

if [ ! -x "$checker" ]; then
  echo "baseline-verify-cases: falta $checker ejecutable" >&2
  exit 2
fi
command -v python3 >/dev/null || { echo "baseline-verify-cases: falta python3" >&2; exit 2; }

exec python3 - "$checker" "$set_dir" "$trees" "$out" "$repetition" <<'PY'
import datetime
import json
import os
import re
import subprocess
import sys

checker, set_dir, trees_arg, out_path, rep_str = sys.argv[1:6]
repetition = int(rep_str)

entries = []
if os.path.isdir(trees_arg):
    for name in sorted(os.listdir(trees_arg)):
        full = os.path.join(trees_arg, name)
        if os.path.isdir(full) and os.path.isfile(os.path.join(set_dir, f"{name}.toml")):
            entries.append((name, full))
elif os.path.isfile(trees_arg):
    seen = set()
    with open(trees_arg, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                sys.stderr.write(
                    f"baseline-verify-cases: {trees_arg}:{line_no}: esperado `<case_id> <ruta>`\n"
                )
                sys.exit(2)
            case_id, tree_path = parts[0].strip(), parts[1].strip()
            if case_id in seen:
                sys.stderr.write(
                    f"baseline-verify-cases: {trees_arg}:{line_no}: case_id repetido: {case_id}\n"
                )
                sys.exit(2)
            seen.add(case_id)
            entries.append((case_id, tree_path))
    entries.sort(key=lambda item: item[0])
else:
    sys.stderr.write(f"baseline-verify-cases: no existe --trees: {trees_arg}\n")
    sys.exit(2)

if not entries:
    sys.stderr.write(f"baseline-verify-cases: no se encontraron casos en {trees_arg}\n")
    sys.exit(2)

new_outcomes = {}
delivered = 0
failed = 0

for case_id, tree_path in entries:
    if not os.path.isdir(tree_path):
        sys.stderr.write(
            f"baseline-verify-cases: no existe el árbol para {case_id}: {tree_path}\n"
        )
        sys.exit(2)
    env = os.environ.copy()
    env["AK_CHECK_VERBOSE"] = "1"
    proc = subprocess.run(
        [checker, tree_path, case_id],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    last_line = lines[-1] if lines else ""
    m = re.match(
        r"^" + re.escape(case_id) + r" base=(PASA \(mal\)|falla|ERROR_CONTENEDOR) rc=(\d+)$",
        last_line,
    )
    if not m:
        sys.stderr.write(
            f"baseline-verify-cases: fallo al invocar {checker} para {case_id} "
            f"(exit={proc.returncode}): {proc.stderr.strip() or last_line}\n"
        )
        sys.exit(1)
    status_label, rc_str = m.group(1), m.group(2)
    verify_rc = int(rc_str)
    if status_label == "ERROR_CONTENEDOR" or verify_rc == 125:
        sys.stderr.write(
            f"baseline-verify-cases: error de contenedor en {case_id} (rc={verify_rc}): "
            f"{proc.stderr.strip()}\n"
        )
        sys.exit(1)
    verified_at = (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    rec = {
        "kind": "case_outcome",
        "schema": 1,
        "case_id": case_id,
        "repetition": repetition,
        "verify_exit_code": verify_rc,
        "verified_at": verified_at,
    }
    new_outcomes[(case_id, repetition)] = rec
    if verify_rc == 0:
        delivered += 1
    else:
        failed += 1

# Fusión idempotente en `out_path`: conserva header/run/otros outcomes y reemplaza (case_id, repetition).
headers = []
runs = {}
outcomes = {}
if os.path.exists(out_path):
    with open(out_path, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"baseline-verify-cases: {out_path}:{line_no}: JSON inválido: {exc}\n")
                sys.exit(1)
            kind = obj.get("kind")
            if kind == "header":
                headers.append(obj)
            elif kind == "run" and "id" in obj:
                runs[obj["id"]] = obj
            elif kind == "case_outcome" and "case_id" in obj and "repetition" in obj:
                outcomes[(obj["case_id"], int(obj["repetition"]))] = obj
            else:
                sys.stderr.write(f"baseline-verify-cases: {out_path}:{line_no}: registro no reconocido\n")
                sys.exit(1)

outcomes.update(new_outcomes)

parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, exist_ok=True)

with open(out_path, "w", encoding="utf-8") as fh:
    for h in headers:
        fh.write(json.dumps(h, separators=(",", ":"), ensure_ascii=False) + "\n")
    for k in sorted(runs):
        fh.write(json.dumps(runs[k], separators=(",", ":"), ensure_ascii=False) + "\n")
    for k in sorted(outcomes):
        fh.write(json.dumps(outcomes[k], separators=(",", ":"), ensure_ascii=False) + "\n")

print(
    f"baseline-verify-cases: verificados={len(entries)} entregados={delivered} "
    f"fallados={failed} escrito={out_path}"
)
PY
