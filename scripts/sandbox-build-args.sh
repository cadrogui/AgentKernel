#!/usr/bin/env bash
# Genera los --build-arg de infra/sandbox/Dockerfile desde infra/versions.toml,
# para que ningún número de versión ni sha256 se duplique a mano.
# Uso: scripts/sandbox-build-args.sh <amd64|arm64>
#      scripts/sandbox-build-args.sh --rust-image   (solo la imagen de Rust, para test.Dockerfile)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
if [ "${1:-}" = "--rust-image" ]; then
  awk '
    /^\[/ { section = $0; gsub(/[][[:space:]]/, "", section); next }
    section == "sandbox" && /^[[:space:]]*rust-builder-image[[:space:]]*=/ {
      val = $0; sub(/^[^=]*=[[:space:]]*"/, "", val); sub(/".*$/, "", val); print val; found = 1
    }
    END { if (!found) { print "falta [sandbox] rust-builder-image en infra/versions.toml" > "/dev/stderr"; exit 1 } }
  ' "$root/infra/versions.toml"
  exit 0
fi

arch="${1:?uso: $0 <amd64|arm64>}"
case "$arch" in
  amd64 | arm64) ;;
  *)
    echo "arquitectura no soportada: $arch" >&2
    exit 2
    ;;
esac

toml="$root/infra/versions.toml"

# Parser mínimo: secciones [a.b] y pares clave = "valor" de una línea.
# Suficiente para versions.toml; no es un parser TOML general.
awk -v arch="linux-$arch" '
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  /^\[/ { section = $0; gsub(/[][[:space:]]/, "", section); next }
  /=/ {
    key = $0; sub(/[[:space:]]*=.*/, "", key); gsub(/[[:space:]]/, "", key)
    val = $0; sub(/^[^=]*=[[:space:]]*"/, "", val); sub(/".*$/, "", val)
    name = toupper(key); gsub(/-/, "_", name)
    if (section == "tools") print "--build-arg " name "_VERSION=" val
    else if (section == "sha256." arch) print "--build-arg " name "_SHA256=" val
    else if (section == "sandbox" && key == "base-image") print "--build-arg BASE_IMAGE=" val
    else if (section == "sandbox" && key == "rust-builder-image") print "--build-arg RUST_IMAGE=" val
  }
' "$toml"
