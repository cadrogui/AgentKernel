#!/usr/bin/env bash
# Guarda del invariante 1 de CLAUDE.md: ningún crate del plano de control
# conoce endpoints de LLM ni depende (directa o transitivamente) de un crate de LLM.
# Uso: scripts/lint-arch.sh [raíz-del-workspace]
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT"

# `api` (E9-S1, ADR-0021) es el puerto primario del plano de control: también sin LLM.
# `channels-slack` (E7-S1, ADR-0027) es un proceso del plano de control: tarjetas, digest y
# comandos salen de plantillas, nunca de un modelo. `hooks` (E12-S4, ADR-0032) es su salida
# hacia webhooks externos. `notify` (E7-S5, ADR-0033) es el notificador común de los canales:
# ruteo, digest y plantillas, sin red ni LLM. `channels-telegram` (E7-S6, ADR-0033 §3) manda
# esos mismos avisos por la Bot API, solo con una key `read`. `worldmodel` (E12-S5, ADR-0067)
# es una proyección del log: sin LLM por diseño. `enricher` (E12-S2, ADR-0070) arma el paquete
# de incidente en código: Prometheus, Loki, el log y el modelo del mundo, nunca un modelo.
CONTROL_PLANE=(domain store ingress rules scheduler policy broker ledger api channels-slack channels-telegram hooks notify worldmodel enricher)
# `context` (E10-S1, ADR-0025) es del plano de ejecución, pero arma prompts sin llamar modelos:
# la misma guarda le prohíbe endpoints, `ak-drivers`, `ak-gateway` y clientes de LLM.
PROMPT_ONLY=(context)
FORBIDDEN_STRINGS=(api.anthropic.com api.openai.com bedrock-runtime /v1/messages)
# Crates internos que hablan con modelos más un patrón para clientes externos de LLM.
FORBIDDEN_INTERNAL_CRATES=(ak-drivers ak-gateway)
FORBIDDEN_EXTERNAL_RE='anthropic|openai|bedrock|genai|ollama|langchain|mistral|^llm($|-)|^rig-core$'

# L0 tiene que ser idéntica byte a byte por rol (invariante 4): el código de `PROMPT_ONLY` no lee
# reloj, pid, host ni variables de entorno.
NONDETERMINISTIC_RE='SystemTime|Utc::now|Local::now|Instant::now|process::id|env::var|hostname'

failures=0

report() {
    echo "lint-arch: $1" >&2
    failures=$((failures + 1))
}

for crate in "${CONTROL_PLANE[@]}" "${PROMPT_ONLY[@]}"; do
    dir="crates/$crate"
    if [[ ! -d "$dir" ]]; then
        report "$crate: falta el directorio $dir"
        continue
    fi

    for needle in "${FORBIDDEN_STRINGS[@]}"; do
        while IFS= read -r hit; do
            file="${hit%%:*}"
            rest="${hit#*:}"
            line="${rest%%:*}"
            report "$crate:$file:$line: contiene '$needle'"
        done < <(grep -rniF --exclude-dir=target -e "$needle" "$dir" || true)
    done

    if [[ " ${PROMPT_ONLY[*]} " == *" $crate "* && -d "$dir/src" ]]; then
        while IFS= read -r hit; do
            file="${hit%%:*}"
            rest="${hit#*:}"
            line="${rest%%:*}"
            report "$crate:$file:$line: fuente no determinista en el armado de prompts (${NONDETERMINISTIC_RE})"
        done < <(grep -rnE --exclude-dir=target -e "$NONDETERMINISTIC_RE" "$dir/src" || true)
    fi

    # cargo tree resuelve el grafo real, incluidas dependencias heredadas del
    # workspace, renombradas (`package = ...`) y transitivas.
    # Si cargo tree falla, la guarda falla: un grafo que no resuelve no se puede dar por limpio.
    if ! tree=$(cargo tree --quiet -p "ak-$crate" -e normal,build,dev --prefix none --format '{p}'); then
        report "$crate: cargo tree falló; no se puede verificar el grafo de dependencias"
        continue
    fi
    deps=$(awk '{print $1}' <<< "$tree" | sort -u | grep -vx "ak-$crate" || true)

    while IFS= read -r dep; do
        [[ -z "$dep" ]] && continue
        forbidden=false
        for internal in "${FORBIDDEN_INTERNAL_CRATES[@]}"; do
            [[ "$dep" == "$internal" ]] && forbidden=true
        done
        [[ "$dep" =~ $FORBIDDEN_EXTERNAL_RE ]] && forbidden=true
        $forbidden || continue

        manifest="$dir/Cargo.toml"
        line=$(grep -nE "(^|[^A-Za-z0-9_-])${dep}([^A-Za-z0-9_-]|$)" "$manifest" | head -1 | cut -d: -f1 || true)
        if [[ -n "$line" ]]; then
            report "$crate:$manifest:$line: depende de '$dep'"
        else
            report "$crate:$manifest: depende transitivamente de '$dep' (ver cargo tree -p ak-$crate -i $dep)"
        fi
    done <<< "$deps"
done

if ((failures > 0)); then
    echo "lint-arch: $failures violación(es) del invariante 1 (sin LLM en el plano de control)" >&2
    exit 1
fi
echo "lint-arch: OK (${#CONTROL_PLANE[@]} crates del plano de control y ${#PROMPT_ONLY[@]} de armado de prompts revisados)"
