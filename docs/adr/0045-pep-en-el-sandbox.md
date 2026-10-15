# ADR-0045 · PEP en el sandbox: hook PreToolUse que falla cerrado

Estado: propuesta · Fecha: 2026-10-15 · Historia: E6-S5

## Contexto
E6-S2 (ADR-0038) dejó el PDP local (`akctl policy check`) y avisó que el PEP en línea no debía habilitarse mientras un `approval_id` inventado por el agente pudiera pasar. ADR-0029 D4 mostró que un hook de la CLI falla abierto si sale con un código distinto de 2, se cuelga o no existe. La saga de aprobación (E6-S3) todavía no existe.

## Decisión
- **Binario `ak-pep`** (bin de `ak-policy`, sin red, solo dependencias del PDP). Usa el mismo `PolicyEngine::classify_tool` + `decide` que `akctl policy check`; la lógica pura está en `ak_policy::pep::decide_hook`. Se eligió un binario propio y no `akctl` dentro de la imagen porque `akctl` arrastra sqlx, reqwest y la API; `ak-pep` compila en un minuto y no tiene nada que no use.
- **Dentro del contenedor**: la imagen lo trae en `/usr/local/bin/ak-pep` (root, 0755). Las rutas de las tools de archivo se resuelven con `realpath` en el contenedor (cierra el residuo de ADR-0038). El cwd del agente para la clasificación es fijo (`/workspace`), no el del evento.
- **Settings explícitos**: un segundo `PreToolUse` con matcher `*` después del de RTK: `/usr/local/bin/ak-pep hook --config '/ak/pep.json' || exit 2`, `timeout: 30`. El worker escribe en `input/` (montado de solo lectura en `/ak`) `pep.json` (rol, entorno de `AK_ENV`, tenant, cwd, ruta del log) y `policies/` (schema, `risk.toml`, `*.cedar`), que valida antes: si no cargan, la corrida no arranca.
- **Respuestas**: allow = código 0 sin salida; deny = código 2 con el motivo en stderr (bloquea aunque la CLI no lea JSON); `approval_required` = código 0 con `permissionDecision: deny` y `continue: false` + `stopReason` (la corrida termina, L-004).
- **Falla cerrado**: evento ilegible, `tool_input` que no es objeto, políticas que no cargan, error de clasificación o de Cedar, log que no se puede escribir, pánico (hook de pánico → `exit(2)`), stdin que no llega en 2 s o plazo total de 5 s → código 2. `|| exit 2` convierte un binario ausente, una señal o cualquier otro código en 2. El plazo interno (5 s) queda muy debajo del `timeout` del hook (30 s), que es lo único que falla abierto en la CLI.
- **Sin `approval_id`**: el PEP nunca lo pasa. Hasta E6-S3 todo R3 es `approval_required`; el agente no tiene cómo inventarse una aprobación.
- **`policy.decided`**: `ak-pep` agrega cada decisión a `/ak-pep/decisions.jsonl` (directorio `pep/` del spool, montado de lectura y escritura). Al terminar la corrida, el worker lee hasta 1000 líneas o 4 MiB y registra cada una con `ak_store::policies::record_decision` (`source: sandbox_pep`, `run_id`, `issue_id`, rol, entorno, riesgo, comando normalizado en `subject`, políticas, `policy_digest`, `elapsed_us`). Un `approval_required` lleva `approval_request {tool, command, risk_reason, artifact_hash, status: pending_saga}`; `artifact_hash` es SHA-256 de la tool y su entrada en JSON canónico.
- **Pruebas**: escenario `pep` del `claude` falso: pasa una llamada (`FAKE_TOOL_NAME`, `FAKE_TOOL_INPUT`) por todos los hooks que coinciden, emulando la CLI (2 bloquea, deny/`continue:false` en JSON, otros códigos no bloquean) y, con `FAKE_TOOL_DRY=1`, nunca ejecuta (los casos R3 son texto, L-078). La imagen de test compila `ak-pep` en una etapa con `rust:1.92-slim-trixie` fijada por digest.

## Consecuencias
- Criterio 3 de E6-S5 (aprobación vigente con el hash correcto → allow con `approval_id`) queda para E6-S3: el PEP tendrá que verificar la aprobación contra algo que el agente no pueda escribir (por ejemplo, un archivo de `/ak` que escribe el worker al despertar con la decisión humana).
- `deny` deja seguir la corrida (el agente busca alternativa); `approval_required` la termina.
- Sin el binario en la imagen, toda herramienta queda bloqueada (falla cerrado). Con `AK_SANDBOX=host` no hay PEP, igual que no hay RTK.
- El loop propio (E11-S1) todavía no existe; su interceptor reutilizará `ak_policy::pep`.

## Riesgos residuales
- **El log lo escribe el uid del agente**: puede borrar o forjar líneas después de que el hook decidió. El control (el bloqueo) no depende del log; el registro sí. Mitigación futura: cruzar cada línea con los `tool_use` del stream, que el agente no puede forjar (ADR-0029 D3), o recalcular en el host las decisiones de Bash.
- **El comando que se evalúa es el original**: RTK solo antepone `rtk`; si un hook futuro reescribe más, el PEP tendría que evaluar el resultado.
- **Qué no se prueba sin la CLI real**: que respete `continue: false` y el código 2 del hook con matcher `*` junto al de RTK, el `timeout` y la combinación de decisiones de varios hooks. La primera corrida real tiene que probarlo (como en ADR-0029).

## Pendiente de revisión humana
- La imagen real (`infra/sandbox/Dockerfile`) todavía no trae `ak-pep`: hace falta fijar la imagen de Rust (`rust-builder-image`, versión y digest) en `infra/versions.toml` y agregar la etapa. Hasta entonces, `AK_SANDBOX=docker` con la imagen real bloquea toda herramienta.
- `policies/` no cambió.
