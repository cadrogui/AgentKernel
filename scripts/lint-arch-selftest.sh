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

fresh_copy
# Tablas con punto (`[dependencies.<crate>]`): válidas aunque el crate ya tenga `[dependencies]`.
printf '\n[dependencies.ak-drivers]\npath = "../drivers"\n' >> "$TMP/ws/crates/ledger/Cargo.toml"
expect_fail "dependencia directa" "ledger:crates/ledger/Cargo.toml:[0-9]+: depende de 'ak-drivers'"

fresh_copy
printf '\n[dependencies.ak-gateway]\npath = "../gateway"\n' >> "$TMP/ws/crates/worldmodel/Cargo.toml"
printf '\n[dependencies.ak-worldmodel]\npath = "../worldmodel"\n' >> "$TMP/ws/crates/scheduler/Cargo.toml"
expect_fail "dependencia transitiva" "scheduler:crates/scheduler/Cargo.toml: depende transitivamente de 'ak-gateway'"

fresh_copy
mkdir -p "$TMP/ws/crates/fake-openai/src"
printf '[package]\nname = "async-openai"\nversion = "0.0.0"\nedition = "2024"\n' > "$TMP/ws/crates/fake-openai/Cargo.toml"
touch "$TMP/ws/crates/fake-openai/src/lib.rs"
printf '\n[dependencies.llm]\npackage = "async-openai"\npath = "../fake-openai"\n' >> "$TMP/ws/crates/policy/Cargo.toml"
expect_fail "crate externo de LLM renombrado" "policy:crates/policy/Cargo.toml:[0-9]+: depende de 'async-openai'"

echo "lint-arch selftest: OK"
