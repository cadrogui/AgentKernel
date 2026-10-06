# Fuente de verdad de los comandos del proyecto: `just --list`.

set shell := ["bash", "-euo", "pipefail", "-c"]

compose := "docker compose -f infra/docker-compose.yml"

# Postgres de infra/docker-compose.yml salvo que el entorno defina otra base.
# DATABASE_URL es el dueño (migraciones y `#[sqlx::test]`, que crea una base por test);
# AK_APP_DATABASE_URL es el usuario de la aplicación (server, worker y pools de los tests).
export DATABASE_URL := env_var_or_default("DATABASE_URL", "postgres://agentkernel:agentkernel@127.0.0.1:5433/agentkernel")
export AK_APP_DATABASE_URL := env_var_or_default("AK_APP_DATABASE_URL", "postgres://agentkernel_app:agentkernel_app@127.0.0.1:5433/agentkernel")

default:
    @just --list

# Levanta Postgres, migra y corre server (AK_HTTP_ADDR, por defecto 127.0.0.1:8080) y worker; Ctrl-C los apaga
dev: migrate
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --quiet -p ak-server -p ak-worker
    bin="${CARGO_TARGET_DIR:-target}/debug"
    "$bin/ak-server" serve & server=$!
    "$bin/ak-worker" & worker=$!
    trap 'kill "$server" "$worker" 2>/dev/null || true' INT TERM EXIT
    # bash 3.2 (macOS) no tiene `wait -n`: se sondea hasta que caiga cualquiera de los dos.
    while kill -0 "$server" 2>/dev/null && kill -0 "$worker" 2>/dev/null; do sleep 1; done
    echo "just dev: ak-server o ak-worker terminó; apagando el otro" >&2
    exit 1

# Levanta el Postgres 16 de desarrollo, espera a que esté sano y crea el usuario de la aplicación
db-up:
    {{compose}} up -d --wait postgres
    scripts/db-app-user.sh

# Apaga los contenedores de desarrollo (los datos quedan en el volumen)
db-down:
    {{compose}} down

# Compila y corre todos los tests del workspace (los de integración usan el Postgres de db-up)
test: db-up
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

# Aplica las migraciones pendientes de migrations/ (idempotente)
migrate: db-up
    cargo run --quiet -p ak-server -- migrate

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
