# ADR-0015 · Imagen del sandbox: binarios verificados por sha256 sobre Debian fijado por digest

Estado: aceptada (provisional) · Fecha: 2026-10-05

## Contexto
E0-S6 pide una imagen reproducible con Claude Code CLI, RTK, git, gh, kubectl y Terraform. El riesgo R15 (`docs/status/sprint-0.md`) dejó abiertos el método de instalación de Claude Code, el escáner de secretos y Terraform vs OpenTofu. R12 pide que la reproducibilidad se pruebe con sha256 de binarios y no solo con `--version`.

## Decisión
- Base `debian:trixie-slim` fijada por digest del índice multi-arch en `infra/versions.toml` (`[sandbox]`). apt apunta al snapshot de `snapshot.debian.org` que la propia imagen declara, así que el digest fija también git y sus dependencias.
- Claude Code se instala como binario nativo desde el bucket oficial de releases (el mismo que usa el instalador), sin Node. RTK, gh y Terraform, desde sus releases oficiales. Cada artefacto se verifica contra el sha256 por plataforma de `infra/versions.toml` (`[sha256.linux-amd64]`, `[sha256.linux-arm64]`); si no coincide, el build falla.
- Las versiones y los sha256 llegan al Dockerfile como build args generados por `scripts/sandbox-build-args.sh`. No hay números en el Dockerfile.
- Usuario `agent` (uid 10001) sin sudo, sin credenciales; `DISABLE_AUTOUPDATER`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `RTK_TELEMETRY_DISABLED` y `CHECKPOINT_DISABLE` activos.
- `rtk init -g --hook-only --auto-patch --trust-filters`: cumple el "`rtk init` aplicado al usuario del contenedor" del backlog sin escribir `RTK.md` ni tocar `CLAUDE.md` (L-001). El hook queda en `~/.claude/settings.json`, que el arnés ignora con `--setting-sources ""`; E3-S3 lo pasa por `--settings` explícito. `--trust-filters` es necesario porque RTK no aplica filtros globales no confiados.
- Escáner de secretos: gitleaks en el host sobre el filesystem exportado (`just sandbox-verify`). Un hallazgo solo se descarta si el archivo pertenece a un paquete Debian y `dpkg --verify` confirma que no cambió.
- Terraform 1.5.7 (MPL). Terraform vs OpenTofu sigue abierto (R15); cambiarlo es cambiar una entrada de `versions.toml` y una URL.

## Consecuencias
- Subir una versión exige actualizar versión y sha256 de ambas arquitecturas en `versions.toml` (PR humano, invariante 7) y correr `just sandbox-verify`.
- kubectl queda fuera hasta que tenga versión aprobada (TODO en el Dockerfile y en `versions.toml`).
- La imagen pesa ~780 MB, casi todo Claude Code (~240 MB) y Terraform/gh. Imágenes por rol, fuera de alcance.
