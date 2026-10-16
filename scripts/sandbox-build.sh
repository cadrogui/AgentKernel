#!/usr/bin/env bash
# Construye la imagen del sandbox (E0-S6) con las versiones de infra/versions.toml.
# Uso: scripts/sandbox-build.sh <tag> [flags extra de docker build]
# La arquitectura es la del daemon; AK_SANDBOX_ARCH=amd64|arm64 la fuerza.
# Contexto: la raíz del repo filtrada por infra/sandbox/Dockerfile.dockerignore (E6-S5).
set -euo pipefail

tag="${1:?uso: $0 <tag> [flags de docker build]}"
shift

root="$(cd "$(dirname "$0")/.." && pwd)"
arch="${AK_SANDBOX_ARCH:-$(docker version --format '{{.Server.Arch}}')}"

# Los valores no llevan espacios: el word splitting de $(...) es intencional.
# shellcheck disable=SC2046
docker build \
  --platform "linux/$arch" \
  $("$root/scripts/sandbox-build-args.sh" "$arch") \
  --file "$root/infra/sandbox/Dockerfile" \
  --tag "$tag" \
  "$@" \
  "$root"
