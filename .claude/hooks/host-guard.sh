#!/bin/bash
# Hook PreToolUse de Bash y Monitor para los agentes que programan en el host (H0, L-078). Decide
# `ak-host-guard` (bin de ak-policy, `ak_policy::host_guard`): bloquea lo que el clasificador
# marca R3, aws/gcloud/az/kubectl, descargar y ejecutar (curl … | sh) y here-docs con esos
# comandos; deja pasar `docker run --rm --network none …` sin montar ~.
#
# Falla cerrado: sin el binario compilado, todo Bash queda bloqueado con un mensaje que dice
# cómo compilarlo (`just host-guard-build`). Se registra con `|| exit 2` (L-320, L-330): ver
# `.claude/settings.host-guard.example.json`.
#
# El binario: $AK_HOST_GUARD_BIN o <proyecto>/target/release/ak-host-guard. Este script nunca
# interpreta el evento: lo pasa tal cual por stdin. Compatible con bash 3.2.
set -u

root="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
bin="${AK_HOST_GUARD_BIN:-$root/target/release/ak-host-guard}"

if [ ! -x "$bin" ]; then
    cat >/dev/null
    echo "AgentKernel host-guard: falta el clasificador ($bin), así que Bash queda bloqueado en el host. Un humano lo compila con 'just host-guard-build' (cargo build --release -p ak-policy --bin ak-host-guard) o fija AK_HOST_GUARD_BIN." >&2
    exit 2
fi

"$bin" || exit 2
