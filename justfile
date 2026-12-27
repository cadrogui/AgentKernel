# Fuente de verdad de los comandos del proyecto: `just --list`.

set shell := ["bash", "-euo", "pipefail", "-c"]

compose := "docker compose -f infra/docker-compose.yml"

# Postgres de infra/docker-compose.yml salvo que el entorno defina otra base.
# DATABASE_URL es el dueño (migraciones y `#[sqlx::test]`, que crea una base por test);
# AK_APP_DATABASE_URL es el usuario de la aplicación (server, worker y pools de los tests).
# En un worktree de agente (`.claude/worktrees/`) las tres URLs son obligatorias: el default es el
# Postgres compartido (5433) y un agente que se olvida de exportarlas lo contamina (L-251).
in_worktree := if justfile_directory() =~ '/\.claude/worktrees/' { "true" } else { "false" }
export DATABASE_URL := if env_var_or_default("DATABASE_URL", "") != "" { env_var("DATABASE_URL") } else if in_worktree == "true" { error("DATABASE_URL es obligatoria en un worktree de agente (L-251): exporta la URL de tu Postgres propio") } else { "postgres://agentkernel:agentkernel@127.0.0.1:5433/agentkernel" }
export AK_APP_DATABASE_URL := if env_var_or_default("AK_APP_DATABASE_URL", "") != "" { env_var("AK_APP_DATABASE_URL") } else if in_worktree == "true" { error("AK_APP_DATABASE_URL es obligatoria en un worktree de agente (L-251): exporta la URL de tu Postgres propio") } else { "postgres://agentkernel_app:agentkernel_app@127.0.0.1:5433/agentkernel" }
# Rol administrativo (ADR-0024): solo `akctl key ...`, `db-up` y los tests. NO se exporta a
# todas las recetas: ak-server y ak-worker nunca deben recibirlo (y abortan si lo ven).
admin_url := if env_var_or_default("AK_ADMIN_DATABASE_URL", "") != "" { env_var("AK_ADMIN_DATABASE_URL") } else if in_worktree == "true" { error("AK_ADMIN_DATABASE_URL es obligatoria en un worktree de agente (L-251): exporta la URL de tu Postgres propio") } else { "postgres://agentkernel_admin:agentkernel_admin@127.0.0.1:5433/agentkernel" }
# Rol de operador (ADR-0022, ADR-0060, ADR-0075): presupuestos, breaker, pausas manuales,
# objetivos y parada de emergencia. NO se exporta a todas las recetas: ak-worker nunca debe
# recibirlo (y aborta si lo ve).
operator_url := if env_var_or_default("AK_OPERATOR_DATABASE_URL", "") != "" { env_var("AK_OPERATOR_DATABASE_URL") } else if in_worktree == "true" { error("AK_OPERATOR_DATABASE_URL es obligatoria en un worktree de agente (L-251): exporta la URL de tu Postgres propio") } else { "postgres://agentkernel_op:agentkernel_op@127.0.0.1:5433/agentkernel" }

# Imagen de TEST del sandbox (claude FALSO). Por worktree, para que agentes en paralelo no se
# pisen la imagen (QA D8); los tests la leen de AK_SANDBOX_TEST_IMAGE.
export AK_SANDBOX_TEST_IMAGE := env_var_or_default("AK_SANDBOX_TEST_IMAGE", "ak-sandbox-test:" + replace_regex(lowercase(file_name(justfile_directory())), "[^a-z0-9_.-]", "-") + "-" + replace_regex(sha256(justfile_directory()), "^(.{12}).*$", "$1"))
# Base de la imagen de test (la del sandbox). Un agente en paralelo que toca infra/sandbox usa la suya.
export AK_SANDBOX_BASE_IMAGE := env_var_or_default("AK_SANDBOX_BASE_IMAGE", "ak-sandbox:dev")

default:
    @just --list

# Levanta Postgres, migra y corre server (AK_HTTP_ADDR, por defecto 127.0.0.1:8080) y worker; Ctrl-C los apaga
dev: migrate
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --quiet -p ak-server -p ak-worker
    bin="${CARGO_TARGET_DIR:-target}/debug"
    # El worker no arranca sin AK_CLAUDE_BIN explícito (ADR-0018): sin él, solo el server.
    if [[ -z "${AK_CLAUDE_BIN:-}" ]]; then
        echo "just dev: AK_CLAUDE_BIN no definido; corre solo ak-server (ver README, 'Correr el worker')" >&2
        env -u AK_ADMIN_DATABASE_URL AK_OPERATOR_DATABASE_URL="{{operator_url}}" "$bin/ak-server" serve
        exit $?
    fi
    env -u AK_ADMIN_DATABASE_URL AK_OPERATOR_DATABASE_URL="{{operator_url}}" "$bin/ak-server" serve & server=$!
    env -u AK_ADMIN_DATABASE_URL -u AK_OPERATOR_DATABASE_URL "$bin/ak-worker" & worker=$!
    trap 'kill "$server" "$worker" 2>/dev/null || true' INT TERM EXIT
    # bash 3.2 (macOS) no tiene `wait -n`: se sondea hasta que caiga cualquiera de los dos.
    while kill -0 "$server" 2>/dev/null && kill -0 "$worker" 2>/dev/null; do sleep 1; done
    echo "just dev: ak-server o ak-worker terminó; apagando el otro" >&2
    exit 1

# Esqueleto de punta a punta con el `claude` FALSO: crea un issue, lo corre el worker hasta terminar y muestra el estado
demo: migrate (_demo "host")

# Como `demo`, pero cada corrida en su contenedor (AK_SANDBOX=docker) con la imagen de TEST (claude FALSO)
demo-docker: migrate sandbox-test-image (_demo "docker")

[private]
_demo sandbox:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --quiet -p ak-server -p ak-worker -p ak-cli
    bin="${CARGO_TARGET_DIR:-target}/debug"
    workspaces="$(mktemp -d "${TMPDIR:-/tmp}/ak-demo.XXXXXX")"
    # Tabla de ruteo de producción (E2-S1, D4) para el router del server y del worker.
    export AK_ROUTING_FILE="${AK_ROUTING_FILE:-$PWD/policies/routing.toml}"
    # La demo no sale a la red: sin el chequeo de retiro de modelos contra la fuente oficial (D11).
    export AK_RETIREMENT_CHECK="${AK_RETIREMENT_CHECK:-off}"
    # akctl opera por la API (ADR-0024): server propio en un puerto libre (8080 suele estar
    # tomado) y una key de la demo creada con el rol administrativo, revocada al salir.
    port="${AK_DEMO_PORT:-$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
    api_url="http://127.0.0.1:$port"
    key="$(AK_ADMIN_DATABASE_URL="{{admin_url}}" "$bin/akctl" key create --owner demo \
        --scopes read,operate --label "just demo")"
    prefix="${key:3:16}"
    # Server y worker comparten el object store de trazas (E3-S5).
    export AK_TRACES_DIR="$workspaces/.traces"
    env -u AK_ADMIN_DATABASE_URL AK_OPERATOR_DATABASE_URL="{{operator_url}}" \
        AK_HTTP_ADDR="127.0.0.1:$port" RUST_LOG="${RUST_LOG:-warn}" \
        "$bin/ak-server" serve & server=$!
    cleanup() {
        kill -INT "$server" 2>/dev/null && wait "$server" 2>/dev/null || true
        AK_ADMIN_DATABASE_URL="{{admin_url}}" "$bin/akctl" key revoke "$prefix" --by demo \
            >/dev/null || true
        rm -rf "$workspaces"
    }
    trap cleanup EXIT
    for _ in $(seq 1 100); do
        curl -fsS "$api_url/health" >/dev/null 2>&1 && break
        kill -0 "$server" 2>/dev/null || { echo "just demo: ak-server no arrancó" >&2; exit 1; }
        sleep 0.1
    done
    AK_API_URL="$api_url" AK_API_KEY="$key" "$bin/akctl" issue create --role dev \
        --title "Demo ({{sandbox}}): actualizar el título del README" \
        --body "Cambiar '# Proyecto' por '# Proyecto X' en README.md." \
        --verify-cmd "test -d ."
    # Nunca la CLI real: el binario es el falso de los tests (en docker, dentro de la imagen de
    # test y sin red) y el escenario va por AK_AGENT_ENV.
    # En docker, el falso corre un bash por el hook de RTK de --settings (E3-S3).
    if [[ "{{sandbox}}" == docker ]]; then
        export AK_SANDBOX=docker AK_SANDBOX_IMAGE="$AK_SANDBOX_TEST_IMAGE" AK_SANDBOX_NETWORK=none
        # En docker el id del worker es obligatorio (H25): uno fijo de la demo.
        export AK_WORKER_ID="${AK_WORKER_ID:-ak-demo-docker}"
        export AK_CLAUDE_BIN=/opt/fake-claude/fake-claude
        scenario=rtk_bash
    else
        export AK_SANDBOX=host
        export AK_CLAUDE_BIN="$PWD/crates/drivers/tests/fixtures/fake-claude"
        scenario=success
    fi
    AK_ROLES_DIR="$PWD/crates/ak-worker/tests/fixtures/roles" \
    AK_WORKSPACES_DIR="$workspaces" \
    AK_PRICES_FILE="$PWD/policies/prices.toml" \
    AK_PRICE_VERSION="$(git log -1 --format=%h -- policies/prices.toml 2>/dev/null || echo sin-git)" \
    AK_MAX_RUNS_PER_DAY="${AK_DEMO_MAX_RUNS:-20}" \
    AK_ENV="${AK_ENV:-dev}" \
    AK_AGENT_ENV=FAKE_CLAUDE_SCENARIO \
    FAKE_CLAUDE_SCENARIO="$scenario" \
    RUST_LOG="${RUST_LOG:-warn}" \
        env -u AK_ADMIN_DATABASE_URL -u AK_OPERATOR_DATABASE_URL "$bin/ak-worker" --until-idle
    AK_API_URL="$api_url" AK_API_KEY="$key" "$bin/akctl" status
    # Traza y ahorro de RTK de la última corrida, por la API (E3-S5, E3-S3).
    auth="Authorization: Bearer $key"
    read -r run issue < <(curl -fsS -H "$auth" "$api_url/v1/runs?limit=1" \
        | python3 -c 'import json, sys; r = json.load(sys.stdin)["items"][0]; print(r["id"], r["issue_id"])')
    state="$(curl -fsS -H "$auth" "$api_url/v1/issues/$issue" \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)["state"])')"
    lines="$(curl -fsS -H "$auth" "$api_url/v1/runs/$run/trace" | wc -l | tr -d ' ')"
    saved="$(curl -fsS -H "$auth" "$api_url/v1/ledger?run_id=$run" \
        | python3 -c 'import json, sys; print(sum(e["rtk_bytes_saved"] or 0 for e in json.load(sys.stdin)["items"]))')"
    echo "traza de la corrida $run: $lines líneas (GET /v1/runs/$run/trace); RTK ahorró ~$saved bytes"
    if [[ "$state" != done ]]; then
        echo "just demo: el issue $issue quedó en '$state', no en 'done'" >&2
        exit 1
    fi

# Levanta el Postgres 16 de desarrollo, espera a que esté sano y crea el usuario de la aplicación
db-up:
    {{compose}} up -d --wait postgres
    @AK_ADMIN_DATABASE_URL="{{admin_url}}" AK_OPERATOR_DATABASE_URL="{{operator_url}}" scripts/db-app-user.sh

# Apaga los contenedores de desarrollo (los datos quedan en el volumen)
db-down:
    {{compose}} down

# Compila y corre todos los tests del workspace (los de integración usan el Postgres de db-up)
test: db-up
    @AK_ADMIN_DATABASE_URL="{{admin_url}}" AK_OPERATOR_DATABASE_URL="{{operator_url}}" cargo test --workspace --all-targets
    # E4-S3 (ADR-0030): `compile_fail` de la medición obligatoria y prueba de mutación del e2e
    cargo test --doc -p ak-drivers
    cargo test -p ak-worker --features mutation-testing --test mutation

# clippy con -D warnings y formato verificado
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p ak-worker --features mutation-testing --all-targets -- -D warnings

# Invariante 1: sin LLM en el plano de control
lint-arch:
    scripts/lint-arch.sh

# Prueba negativa de lint-arch sobre una copia temporal del workspace
lint-arch-selftest:
    scripts/lint-arch-selftest.sh

# Aplica las migraciones pendientes de migrations/ (idempotente)
migrate: db-up
    cargo run --quiet -p ak-server -- migrate

# Regenera docs/openapi.json desde las anotaciones de crates/api (un test falla si quedó desactualizado)
openapi:
    cargo run --quiet -p ak-server -- openapi > docs/openapi.json

# Harness de evals (E13-S1, ADR-0063): corre evals/profiles/<perfil>.toml sobre evals/issues/ en una base propia y deja docs/evals/reports/<perfil>.{json,md}
evals profile *args: db-up
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --quiet -p ak-evals
    if [[ "{{profile}}" == fake-docker ]]; then just sandbox-test-image; fi
    # Nunca con la URL administrativa; el `claude` real solo con claude = "cli" en el perfil y
    # AK_EVALS_ALLOW_REAL_MODEL=1 (lo decide el usuario).
    env -u AK_ADMIN_DATABASE_URL -u AK_OPERATOR_DATABASE_URL RUST_LOG="${RUST_LOG:-error}" \
        "${CARGO_TARGET_DIR:-target}/debug/ak-evals" "{{profile}}" {{args}}

# Informe del gate del MVP (T-29, E9-S3): compara dogfooding contra baseline y escribe docs/evals/mvp-gate.md (sin Postgres)
gate *args:
    cargo run --quiet -p ak-evals -- gate {{args}}

# Regenera el golden de L0 del rol fixture (crates/context/tests/golden/); revisar el diff antes de commitear
context-golden:
    AK_UPDATE_GOLDEN=1 cargo test --quiet -p ak-context --test golden

# Construye la imagen del sandbox con las versiones de infra/versions.toml (E0-S6)
sandbox-build tag="ak-sandbox:dev":
    scripts/sandbox-build.sh {{tag}}

# Verifica la imagen del sandbox: reproducibilidad, secretos y filtro de Terraform (E0-S6)
sandbox-verify:
    scripts/sandbox-verify.sh

# Imagen de TEST del sandbox: la base ($AK_SANDBOX_BASE_IMAGE, con ak-pep y ak-sandbox-hook) + el `claude` FALSO en /opt/fake-claude (E3-S1)
sandbox-test-image:
    docker image inspect "$AK_SANDBOX_BASE_IMAGE" >/dev/null 2>&1 || scripts/sandbox-build.sh "$AK_SANDBOX_BASE_IMAGE"
    docker build -q -f infra/sandbox/test.Dockerfile --build-arg BASE_IMAGE="$AK_SANDBOX_BASE_IMAGE" --build-context kubectl=crates/verifiers/tests/fixtures -t "$AK_SANDBOX_TEST_IMAGE" crates/drivers/tests/fixtures

# Imagen del proxy de egress propio con lista blanca exacta (infra/egress, ADR-0076 §5)
egress-build tag="ak-egress:dev":
    scripts/egress-build.sh {{tag}} -q

# Red interna del sandbox + proxy de egress (up|down); el worker la usa con AK_SANDBOX_NETWORK y AK_SANDBOX_PROXY
sandbox-net action="up" name="ak-sandbox": egress-build
    scripts/sandbox-net.sh {{action}} {{name}}

# Verifica herméticamente el proxy de egress sin salir a Internet (infra/egress)
egress-verify *args:
    scripts/egress-verify.sh {{args}}

# Prueba hermética opt-in del proxy con el binario real de la CLI (requiere AK_EGRESS_VERIFY_CLI=1 y visto bueno humano)
egress-verify-cli *args:
    scripts/egress-verify-cli.sh {{args}}

# Comprueba los requisitos previos para la primera corrida con la CLI real en Docker (sin leer el token)
preflight-real-run:
    scripts/preflight-real-run.sh

# Tests con Docker real (contenedor por corrida, OOM, timeout, red, reconciliador); nunca un modelo real
test-sandbox: db-up sandbox-test-image egress-build
    @AK_ADMIN_DATABASE_URL="{{admin_url}}" cargo test -p ak-supervisor -p ak-worker -p ak-evals -- --ignored

# Compila la guarda del host (H0): el hook de .claude/settings.host-guard.example.json la busca en target/release
host-guard-build:
    cargo build --release -p ak-policy --bin ak-host-guard

# Activa los hooks de git versionados en .githooks/
install-hooks:
    git config core.hooksPath .githooks
    @echo "hooks activos desde .githooks/"
