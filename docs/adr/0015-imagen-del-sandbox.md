# ADR-0015 · Imagen del sandbox: binarios verificados por sha256 sobre Debian fijado por digest

Estado: aceptada (provisional) · Fecha: 2026-10-05

## Contexto
E0-S6 pide una imagen reproducible con Claude Code CLI, RTK, git, gh, kubectl y Terraform. El riesgo R15 (`docs/status/sprint-0.md`) dejó abiertos el método de instalación de Claude Code, el escáner de secretos y Terraform vs OpenTofu. R12 pide que la reproducibilidad se pruebe con sha256 de binarios y no solo con `--version`.

## Decisión
- Base `debian:trixie-slim` fijada por digest del índice multi-arch en `infra/versions.toml` (`[sandbox]`). apt apunta al snapshot de `snapshot.debian.org` que la propia imagen declara, así que el digest fija también `git`, `make`, `gcc` y `libc6-dev` (`cc` para compilar y probar proyectos en C, empezando por la auditoría de Limceron, T-04) y sus dependencias.
- Claude Code se instala como binario nativo desde el bucket oficial de releases (el mismo que usa el instalador), sin Node. RTK, gh y Terraform, desde sus releases oficiales. Cada artefacto se verifica contra el sha256 por plataforma de `infra/versions.toml` (`[sha256.linux-amd64]`, `[sha256.linux-arm64]`); si no coincide, el build falla.
- Las versiones y los sha256 llegan al Dockerfile como build args generados por `scripts/sandbox-build-args.sh`. No hay números en el Dockerfile.
- Usuario `agent` (uid 10001) sin sudo, sin credenciales; `DISABLE_AUTOUPDATER`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `RTK_TELEMETRY_DISABLED` y `CHECKPOINT_DISABLE` activos.
- `rtk init -g --hook-only --auto-patch --trust-filters`: cumple el "`rtk init` aplicado al usuario del contenedor" del backlog sin escribir `RTK.md` ni tocar `CLAUDE.md` (L-001). El hook queda en `~/.claude/settings.json`, que el arnés ignora con `--setting-sources ""`; E3-S3 lo pasa por `--settings` explícito. `--trust-filters` es necesario porque RTK no aplica filtros globales no confiados.
- El filtro (`~/.config/rtk/filters.toml`) y su confianza (`~/.local/share/rtk/trusted_filters.json`) son de root, con modo 0444 y en directorios de root. `$HOME`, `~/.config`, `~/.local` y `~/.local/share` son `root:agent` con modo 1775 (sticky): `agent` crea entradas nuevas pero no puede borrar ni renombrar las de root. Si `agent` pudiera borrar el filtro o la confianza, RTK volvería en silencio al filtro incluido, que corta el plan (QA: 0 de 61 líneas destroy/replace). Lo que RTK escribe en ejecución va a `~/.cache/rtk` (`RTK_DB_PATH`, `RTK_TEE_DIR`). `sandbox-verify` lo prueba con intentos de manipulación como `agent`.
- Escáner de secretos: gitleaks en el host sobre el filesystem exportado (`just sandbox-verify`). Un hallazgo solo se descarta si el archivo pertenece a un único paquete Debian sin diversion y `dpkg --verify` no lo marca como alterado. Cualquier error de dpkg cuenta como hallazgo.
- Reproducibilidad: el criterio exige el digest de las herramientas (sha256 de los binarios y `--version`), no la imagen idéntica byte a byte. No lo es: la capa de `rtk init` lleva `trusted_at` con la hora del build.
- El frontend `# syntax=docker/dockerfile:1` también va fijado por digest.
- Terraform 1.5.7 (MPL). Terraform vs OpenTofu sigue abierto (R15); cambiarlo es cambiar una entrada de `versions.toml` y una URL.

## Consecuencias
- Subir una versión exige actualizar versión y sha256 de ambas arquitecturas en `versions.toml` (PR humano, invariante 7) y correr `just sandbox-verify`.
- kubectl queda fuera hasta que tenga versión aprobada (TODO en el Dockerfile y en `versions.toml`).
- La imagen pesa ~780 MB, casi todo Claude Code (~240 MB) y Terraform/gh. Imágenes por rol, fuera de alcance.
