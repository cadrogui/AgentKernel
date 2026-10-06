#!/bin/bash
# Hook PreToolUse de Bash del arnés (E3-S3, ADR-0029). El worker lo copia a `input/` del spool
# de cada corrida (en Docker, /ak, solo lectura) y lo declara en el `--settings` explícito.
#
# 1. Rechaza los comandos que podrían desactivar el filtro de RTK desde el propio comando:
#    menciones de variables RTK_*, XDG_* o HOME que no sean expansiones ($HOME, ${HOME}),
#    y `env -i`/`env -u`/`env -`. Con `HOME=` o `XDG_*=` RTK no encuentra su filtro ni su
#    confianza y vuelve en silencio al filtro de serie (riesgo de E3-S3 en sprint-0).
#    Es una lista negra: reduce el riesgo, no lo elimina (p. ej. `export "HO""ME=x"`). La
#    seguridad R3 no depende de RTK (ADR-0029).
# 2. Delega en `rtk hook claude`, que reescribe el comando (`git status` → `rtk git status`).
# 3. Falla cerrado: sin `rtk`, o si `rtk hook` falla, el comando se rechaza (invariante 8).
#
# Compatible con bash 3.2 (L-009): los tests lo corren también en macOS.
set -u

input="$(cat)"

deny() {
    # El motivo es texto fijo (sin comillas): el JSON queda válido sin escapar nada.
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
    exit 0
}

# Sobre el JSON crudo del evento: también cubre la descripción, pero un falso positivo solo
# obliga al agente a reformular.
if printf '%s' "$input" | grep -Eq '(^|[^$A-Za-z0-9_{])(RTK_[A-Za-z0-9_]*|XDG_[A-Za-z0-9_]+|HOME)([^A-Za-z0-9_]|$)'; then
    deny "AgentKernel: el comando no puede tocar HOME, XDG_* ni RTK_* (desactivarian el filtro de RTK). Usa \$HOME para leerlo."
fi
if printf '%s' "$input" | grep -Eq '(^|[^A-Za-z0-9_.-])env[[:space:]]+(-[A-Za-z]*[iu]|--ignore-environment|--unset|-([[:space:]]|$))'; then
    deny "AgentKernel: env -i, env -u y env - estan bloqueados en el sandbox."
fi

if ! command -v rtk >/dev/null 2>&1; then
    deny "AgentKernel: RTK no esta disponible en el sandbox; bash queda bloqueado (invariante 8)."
fi
if ! out="$(printf '%s' "$input" | rtk hook claude)"; then
    deny "AgentKernel: rtk hook fallo; el comando se rechaza (invariante 8)."
fi
printf '%s' "$out"
