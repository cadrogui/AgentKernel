#!/usr/bin/env bash
# Prueba negativa de lint-arch: sobre una copia temporal del workspace inyecta
# cada tipo de violación y exige que el check falle con crate y línea.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fresh_copy() {
    rm -rf "$TMP/ws"
    mkdir -p "$TMP/ws"
    cp "$REPO/Cargo.toml" "$REPO/Cargo.lock" "$TMP/ws/"
    cp -R "$REPO/crates" "$TMP/ws/"
}

expect_fail() {
    local name="$1" pattern="$2" out
    if out=$("$REPO/scripts/lint-arch.sh" "$TMP/ws" 2>&1); then
        echo "selftest FALLÓ [$name]: lint-arch pasó y debía fallar" >&2
        exit 1
    fi
    if ! grep -qE "$pattern" <<< "$out"; then
        echo "selftest FALLÓ [$name]: falta '$pattern' en la salida:" >&2
        echo "$out" >&2
        exit 1
    fi
    echo "selftest ok [$name]: $(grep -E "$pattern" <<< "$out" | head -1)"
}

fresh_copy
"$REPO/scripts/lint-arch.sh" "$TMP/ws" > /dev/null

fresh_copy
# Archivo nuevo para que la línea esperada no dependa del tamaño de lib.rs.
printf '// relleno\npub const URL: &str = "https://api.anthropic.com/v1/messages";\n' > "$TMP/ws/crates/domain/src/injected.rs"
expect_fail "string en fuente" "domain:crates/domain/src/injected\\.rs:2: contiene 'api\\.anthropic\\.com'"

# Las inyecciones usan tablas con punto (`[dependencies.x]`): válidas aunque el crate ya
# tenga una sección `[dependencies]`.
fresh_copy
printf '\n[dependencies.ak-drivers]\npath = "../drivers"\n' >> "$TMP/ws/crates/broker/Cargo.toml"
expect_fail "dependencia directa" "broker:crates/broker/Cargo.toml:[0-9]+: depende de 'ak-drivers'"

# ak-drivers depende de ak-ledger: la dependencia inversa es un ciclo que cargo no
# resuelve, y la guarda tiene que fallar igual (L-014).
fresh_copy
printf '\n[dependencies.ak-drivers]\npath = "../drivers"\n' >> "$TMP/ws/crates/ledger/Cargo.toml"
expect_fail "dependencia en ciclo" "ledger: cargo tree falló"

fresh_copy
printf '\n[dependencies.ak-gateway]\npath = "../gateway"\n' >> "$TMP/ws/crates/worldmodel/Cargo.toml"
printf '\n[dependencies.ak-worldmodel]\npath = "../worldmodel"\n' >> "$TMP/ws/crates/scheduler/Cargo.toml"
expect_fail "dependencia transitiva" "scheduler:crates/scheduler/Cargo.toml: depende transitivamente de 'ak-gateway'"

# El compilador de contexto arma prompts pero no llama modelos (ADR-0025).
fresh_copy
printf '\n[dependencies.ak-drivers]\npath = "../drivers"\n' >> "$TMP/ws/crates/context/Cargo.toml"
expect_fail "context depende de drivers" "context:crates/context/Cargo.toml:[0-9]+: depende de 'ak-drivers'"

# Ni reloj, ni pid, ni entorno en el armado de prompts (invariante 4).
for needle in 'std::time::SystemTime::now()' 'chrono::Utc::now()' 'std::process::id()' 'std::env::var("X")'; do
    fresh_copy
    printf '// relleno\npub fn f() { let _ = %s; }\n' "$needle" > "$TMP/ws/crates/context/src/injected.rs"
    expect_fail "no determinista: $needle" "context:crates/context/src/injected\\.rs:2: fuente no determinista"
done

fresh_copy
mkdir -p "$TMP/ws/crates/fake-openai/src"
printf '[package]\nname = "async-openai"\nversion = "0.0.0"\nedition = "2024"\n' > "$TMP/ws/crates/fake-openai/Cargo.toml"
touch "$TMP/ws/crates/fake-openai/src/lib.rs"
printf '\n[dependencies.llm]\npackage = "async-openai"\npath = "../fake-openai"\n' >> "$TMP/ws/crates/policy/Cargo.toml"
expect_fail "crate externo de LLM renombrado" "policy:crates/policy/Cargo.toml:[0-9]+: depende de 'async-openai'"

# Hooks salientes (E12-S4) también es plano de control.
fresh_copy
printf '\n[dependencies.ak-drivers]\npath = "../drivers"\n' >> "$TMP/ws/crates/hooks/Cargo.toml"
expect_fail "hooks salientes" "hooks:crates/hooks/Cargo.toml:[0-9]+: depende de 'ak-drivers'"

# El adaptador de Slack (ADR-0027) también es plano de control: un driver ahí es una violación.
fresh_copy
printf '\n[dependencies.ak-drivers]\npath = "../drivers"\n' >> "$TMP/ws/crates/channels-slack/Cargo.toml"
expect_fail "canal de slack con driver" "channels-slack:crates/channels-slack/Cargo.toml:[0-9]+: depende de 'ak-drivers'"

echo "lint-arch selftest: OK"
