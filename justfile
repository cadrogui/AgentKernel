# Fuente de verdad de los comandos del proyecto: `just --list`.

set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Levanta Postgres, server y worker (pendiente: E0-S2)
dev:
    @echo "just dev: pendiente; lo completa E0-S2 (Postgres, migraciones y entorno de desarrollo)" >&2
    @exit 1

# Compila y corre todos los tests del workspace
test:
    cargo test --workspace --all-targets

# clippy con -D warnings y formato verificado
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings

# Invariante 1: sin LLM en el plano de control
lint-arch:
    scripts/lint-arch.sh

# Prueba negativa de lint-arch sobre una copia temporal del workspace
lint-arch-selftest:
    scripts/lint-arch-selftest.sh

# Aplica migraciones versionadas (pendiente: E0-S2)
migrate:
    @echo "just migrate: pendiente; lo completa E0-S2 (sqlx + migrations/)" >&2
    @exit 1

# Corre el harness de evals con un perfil (pendiente: E13-S1)
evals profile:
    @echo "just evals {{profile}}: pendiente; lo completa E13-S1 (harness de evals)" >&2
    @exit 1

# Construye la imagen del sandbox con las versiones de infra/versions.toml (E0-S6)
sandbox-build tag="ak-sandbox:dev":
    scripts/sandbox-build.sh {{tag}}

# Verifica la imagen del sandbox: reproducibilidad, secretos y filtro de Terraform (E0-S6)
sandbox-verify:
    scripts/sandbox-verify.sh

# Activa los hooks de git versionados en .githooks/
install-hooks:
    git config core.hooksPath .githooks
    @echo "hooks activos desde .githooks/"
