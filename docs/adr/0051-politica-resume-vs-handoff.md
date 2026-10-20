# ADR-0051 · Política resume vs handoff

Estado: aceptada · Fecha: 2026-10-17 · Historia: E4-S4 · Extiende ADR-0030 y ADR-0041

## Contexto
ADR-0005 y `ARCHITECTURE.md §9.2` fijan que un wake reanuda la sesión de la CLI (`--resume`) solo si vuelve a la misma tarea con el cache caliente; si no, empieza una sesión nueva con una nota de traspaso (`Handoff`, §8.4) en L2. Hasta E4-S3 el handoff solo lo escribían las capas que cortan la corrida (presupuesto, reintento) y el worker nunca pedía `--resume`.

Dos hechos de la CLI condicionan el diseño (`docs/reference/claude-code-headless.md`):
- La CLI guarda la conversación en `$HOME/.claude/projects/<cwd saneado>/<session_id>.jsonl` y `--resume <id>` solo la encuentra con el mismo `HOME` y el mismo `cwd`. Cada corrida nacía con un `cwd` nuevo y un `.home` vacío: un `--resume` así fallaría siempre con la CLI real (el falso lo aceptaba igual).
- `--system-prompt-snapshot` (por defecto) congela el system prompt de la sesión: un resume no puede cambiar L0/L1.

## Decisión

**Decisión en código puro** (`ak_domain::decide_session`, invariante 1). Entradas: la corrida inmediata anterior del issue (`runs::previous_for_issue`), la hora del scheduler (`Scheduler::current_time`, nunca el reloj del host), el perfil y el `l0_hash` de esta corrida, el TTL del rol (`role_cache_ttl_secs`, ADR-0041), el motivo del wake (`jobs.requeue_reason`), el tope de contexto y si hay dónde guardar la sesión. Resume solo si se cumple todo; si no, `fresh` con el primer motivo en este orden:

| Motivo | Cuándo |
|---|---|
| `disabled` | `AK_RESUME_MAX_CONTEXT_TOKENS = 0` |
| `no_session_store` | `AK_SANDBOX=docker` (ver abajo) |
| `first_run` | no hay corrida anterior del issue |
| `reset` | el wake es un reset humano del breaker |
| `previous_failed` | la anterior no terminó `completed`, `max_turns` ni `needs_human` (incluye un resume que falló: no hay tormenta de reintentos) |
| `no_session` | la anterior no dejó un id de sesión válido |
| `profile_changed` | otro perfil (p. ej. el `fallback_profile` de un reintento): el cache no viaja |
| `l0_changed` | el L0 fijado cambió (el snapshot de la CLI vería el viejo) |
| `workspace_missing` | el directorio de trabajo de la sesión ya no está |
| `cache_cold` | pasó el TTL efectivo desde el fin de la anterior |
| `context_too_large` | el último turno de la anterior (entrada + cache leído y escrito + salida) superó `AK_RESUME_MAX_CONTEXT_TOKENS` (60000) o no se midió |

`warm_same_task` es el único motivo de `resume`. **TTL efectivo** = mínimo entre el del rol y el que escribió la sesión: 1 h solo si la anterior asentó escritura de cache `1h` en el ledger; si no, 5 min. Misma tarea = mismo issue; el L1 del issue no cambia (sale del evento de origen).

**Registro.** La decisión queda en la corrida: `runs.wake_mode` (`resume`/`fresh`), `runs.wake_reason` (CHECK con la lista de `SessionReason`) y, en resume, `runs.workspace_run_id`. Al cerrar: `runs.session_ref` (id de la CLI, solo `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`: va como argumento de `--resume` y nunca puede empezar con `-`) y `runs.context_tokens`. Todo es de escritura única (trigger `runs_session_write_once`), y `workspace_run_id` solo puede apuntar a la dueña original del directorio, del mismo issue y tenant. Métrica `session_decisions_total{role,mode,reason}`. No hay kind de evento nuevo: la decisión es un atributo de la corrida, no un hecho del mundo.

**Reanudar = mismo directorio.** En resume, `RunPaths::resuming` usa el `cwd` y el `.home` de la dueña del directorio (la corrida que abrió la sesión) y un spool propio. El agente encuentra sus archivos y la CLI su sesión. La recuperación, la traza y el asiento siguen por spool, sin cambios.

**Bases del `diff` (ADR-0042).** Se guardan en `runs.base_pins` al crear el directorio. Una corrida que reanuda usa las de la dueña: resolverlas de nuevo sobre un repo que ya tocó el agente escondería sus cambios (L-360). Si no están, el `diff` falla cerrado.

**Docker.** El `HOME` de la corrida es el de la imagen y muere con el contenedor: hoy siempre `no_session_store`. Montar el directorio de sesiones de la CLI requiere verificar con la CLI real qué más escribe en `~/.claude`; queda pendiente (revisión humana).

**Handoff en toda corrida (Memento).** Extracción determinista del transcript, sin otra llamada al modelo:
- el arnés (`StreamParser`) junta las rutas de `Edit`, `Write`, `MultiEdit` y `NotebookEdit` (también de subagentes; sin repetir, ≤ 50), la última lista de `TodoWrite` del loop principal (completadas → `done`, el resto → `pending`) y el texto final del agente (`result`, sin las líneas `AK-NEEDS-HUMAN`, que solo vuelven a L2 en el wake que las contesta, L-370). Todo se redacta antes de recortarlo;
- `HandoffDecorator`, nuevo en la pila entre reintento y redacción (`medición → telemetría → presupuesto → reintento → handoff → redacción → perfil`): garantiza que haya handoff, suma el motivo de una falla (salvo `cancelled`, que lo pone quien corta), un `next_step` por resultado y `budget_used`;
- presupuesto y reintento **suman** su corte al handoff del transcript (`Handoff::interrupted(existing, ...)`), ya no lo reemplazan;
- el worker lo acota con `Handoff::fit` a 2.000 tokens del `HeuristicEstimator` sobre su JSON compacto (recorta archivos, hechos, decisiones, pendientes y motivos extra, en ese orden) antes de guardarlo; la base rechaza más de 64 KiB.

El schema es el struct (`#[serde(deny_unknown_fields)]`). `decisions` queda vacío: no hay fuente determinista. La variante "por el modelo con un prompt mínimo" del backlog se difiere: cuesta una llamada por corrida, necesita su propio asiento y no se puede probar con el falso; el L0 ya pide un resumen final.

**L2.** En `fresh`, el handoff de la corrida inmediata anterior (sin los ids) entra cercado como `dato:handoff`. En `resume` no entra: la sesión ya lo tiene. Tampoco entra en el wake de un reset humano del breaker (H20, 2026-10-20): se empieza de cero, sin la nota de la corrida en bucle; lo decide la causa del wake (`WakeCause::carries_handoff`), no el motivo de la sesión, que con la reanudación apagada es `disabled`. L2 sigue yendo por stdin en ambos casos.

## Consecuencias
- `--resume` con la CLI real no está verificado (nunca se ejecuta `claude -p`). El falso emula la persistencia (`success`, `max_turns`, `ask_human`) y falla como la CLI si la sesión no está. Verificar en la primera corrida real: que la CLI acepte `--system-prompt-file` junto con `--resume` y que el primer turno lea del cache.
- Invariante 5: una sesión reanudada vuelve a mandar al modelo lo que el agente vio en la corrida anterior, incluida una credencial efímera de esa corrida (ya revocada), y el redactor de la corrida nueva solo conoce las credenciales nuevas. Se acepta porque la credencial vencida no sirve y el agente ya la había visto; si no se acepta, la política puede decidir `fresh` para roles con `credentials` (H20).
- El handoff de una corrida reanudada solo ve sus turnos nuevos: tras `fresh → resume → resume → fresh`, el último wake recibe los archivos y lo hecho de la última corrida, no de toda la sesión (la lista de `TodoWrite` lo mitiga si el agente la mantiene). Sumar los `files_touched` de la dueña es un seguimiento chico.
- `TodoWrite` puede no ser la herramienta de tareas de la CLI fijada (el binario también trae `TaskCreate`/`TaskUpdate`); sin ella, `done`/`pending` salen vacíos.
- Los directorios de trabajo crecen con la sesión; no hay limpieza todavía (tampoco antes).
- Un tope de reanudaciones encadenadas no hace falta: el tope de contexto lo acota.
- Tests: `crates/domain/src/session.rs` (tabla de motivos), `crates/drivers` (extracción, merge, `fit`) y `crates/ak-worker/tests/session.rs` (criterios con reloj manual vía `Worker::set_clock`, guardas de la base y el resume fallido).
