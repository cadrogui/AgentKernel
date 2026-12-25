#!/usr/bin/env bash
# Construye la imagen del proxy de egress (ADR-0076 §5) con las imágenes fijadas en
# infra/versions.toml.
# Uso: scripts/egress-build.sh [tag] [flags extra de docker build]
# Etiqueta por defecto: ak-egress:dev.
# La arquitectura es la del daemon; AK_EGRESS_ARCH=amd64|arm64 la fuerza.
# Contexto: la raíz del repo filtrada por infra/egress/Dockerfile.dockerignore.
set -euo pipefail

tag="${1:-ak-egress:dev}"
if [ "$#" -gt 0 ]; then
    shift
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
toml="$root/infra/versions.toml"
arch="${AK_EGRESS_ARCH:-$(docker version --format '{{.Server.Arch}}')}"

read_sandbox_key() {
    local key="$1"
    awk -v k="$key" '
        /^\[/ { section = $0; gsub(/[][[:space:]]/, "", section); next }
        section == "sandbox" && $0 ~ "^[[:space:]]*" k "[[:space:]]*=" {
            val = $0; sub(/^[^=]*=[[:space:]]*"/, "", val); sub(/".*$/, "", val); print val; found = 1
        }
        END { if (!found) exit 1 }
    ' "$toml"
}

base_image="$(read_sandbox_key "base-image")" || {
    echo "falta [sandbox] base-image en infra/versions.toml" >&2
    exit 1
}
rust_image="$(read_sandbox_key "rust-builder-image")" || {
    echo "falta [sandbox] rust-builder-image en infra/versions.toml" >&2
    exit 1
}

docker build \
    --platform "linux/$arch" \
    --build-arg "BASE_IMAGE=${base_image}" \
    --build-arg "RUST_IMAGE=${rust_image}" \
    --file "$root/infra/egress/Dockerfile" \
    --tag "$tag" \
    "$@" \
    "$root"
