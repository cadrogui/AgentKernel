# ADR-0029 · RTK en el arnés: hook por `--settings`, guarda de entorno y `rtk gain` al ledger

Estado: aceptada (provisional hasta la primera corrida real) · Fecha: 2026-10-06

## Contexto
E3-S3 (sin la parte de Terraform, diferida por el usuario, D1) pide que toda salida de bash llegue comprimida por RTK (invariante 8) y que el ahorro llegue al ledger. La imagen ya tiene RTK y el hook de `rtk init` en `~/.claude/settings.json` (ADR-0015), pero el arnés corre con `--setting-sources=` y no lo lee (L-001). QA de E0-S6 mostró que `HOME=`, `XDG_*=`, `RTK_NO_TOML` o `RTK_TRUST_PROJECT_FILTERS` dentro del comando hacen que RTK vuelva a su filtro de serie (`docs/status/sprint-0.md`). Verificado en la imagen: `rtk hook check "HOME=/tmp git status"` devuelve `HOME=/tmp rtk git status`.

## Decisión

**Hook por settings explícitos.** En modo docker el worker escribe en `input/` del spool (montado de solo lectura en `/ak`) el hook `rtk-hook.sh` (fuente: `infra/sandbox/rtk/ak-rtk-hook.sh`, embebido en `ak_supervisor::rtk::HOOK_SCRIPT`) y un `settings.json` con un único hook `PreToolUse` para `Bash`: `/bin/bash '/ak/rtk-hook.sh'`. El agente no puede cambiar ninguno de los dos. En modo host los settings quedan `{}` y el arranque lo avisa: sin sandbox no hay RTK garantizado (ADR-0018).

**Guarda en el hook.** Antes de delegar en `rtk hook claude`, el hook rechaza (`permissionDecision: deny`) el evento si menciona `RTK_*`, `XDG_*` o `HOME` como palabra que no sea una expansión (`$HOME` y `${HOME}` pasan; `HOME=`, `export HOME`, `unset HOME`, `read HOME` no), o `env -i`/`env -u`/`env -`. Mira el JSON crudo del evento (no hay `jq` en la imagen): un falso positivo en la descripción solo obliga a reformular. Falla cerrado: sin `rtk` o si `rtk hook` falla, también deniega. Es una lista negra y no es completa (`export "HO""ME=x"`, `eval`); por eso **la seguridad R3 no depende de RTK**: la política tiene que leer `terraform show -json` (E6), no la salida filtrada.

**`rtk gain` sin `docker exec`.** La CLI es el proceso del contenedor; al terminar, el contenedor se detiene y ya no se puede ejecutar nada adentro. Por eso `DockerLauncher` envuelve las corridas (no las sondas) en un epílogo (`ak_supervisor::rtk::EPILOGUE`, `bash -c`): corre la CLI, después escribe en stdout `{"type":"ak_rtk_gain","raw":"<rtk gain --format json>","history":"<rtk gain --history>"}` (textos escapados como strings JSON, así la línea es válida aunque RTK cambie su formato) y sale con el código de la CLI. El historial de RTK es por corrida porque el contenedor es nuevo. El parser del stream lee la última línea `ak_rtk_gain` en `RunUsage::rtk`; si no la entiende la ignora (es una métrica, no corrompe la corrida). La línea queda además en la traza: ahí se ve el comando reescrito (`rtk git status`).

**Ledger.** Migración `20261007190000`: `ledger_entries.rtk_bytes_saved bigint NULL CHECK (>= 0)`, solo en el **primer** asiento de la corrida (sumar por `run_id` da el total sin duplicar). RTK no guarda bytes: estima tokens como `ceil(caracteres / 4)`; `rtk_bytes_saved = total_saved × 4` es aproximado (L-006: no es la factura). La recuperación desde el spool lo toma de la línea del stream, o de `usage.json`. La API lo expone en `LedgerEntry.rtk_bytes_saved`.

**Pruebas sin modelo.** El `claude` falso tiene el escenario `rtk_bash`: lee el hook de su `--settings`, le pasa un evento `PreToolUse` de `Bash` por stdin, aplica `deny` o `updatedInput.command`, ejecuta el comando con bash y emite `tool_use`/`tool_result`. En `just test-sandbox` corre con el RTK real de la imagen: `git status` se reescribe, `ls -la /usr/bin` llega con menos bytes que la salida cruda, `rtk gain` llega a la traza y al ledger, y `HOME=`/`RTK_NO_TOML=` se deniegan con el bash y el grep de la imagen.

## Qué no se prueba sin la CLI real (primera corrida real)
- Que la CLI 2.1.285 ejecute el hook de `--settings` con `--setting-sources=` y respete `updatedInput` y `deny` como el falso (orden y combinación de varios hooks, timeouts, el `cwd` y el shell con que corre el comando del hook).
- Que el `tool_use` del stream muestre el comando original o el reescrito (el falso emite el original; la reescritura se ve en `history` de `ak_rtk_gain`).
- El tamaño real de lo que la CLI recorta por su cuenta antes de RTK.

## Consecuencias
- Con `AK_SANDBOX=host` no hay RTK: la invariante 8 solo vale en docker.
- El agente puede escribir el historial de RTK (`~/.cache/rtk`): `rtk_bytes_saved` es una métrica que el agente puede inflar, no un control.
- Subir RTK exige revisar el formato de `rtk gain --format json` (`summary.total_*`) y el de `rtk hook claude`.
- Read, Grep y Glob siguen fuera de RTK (ADR-0009).
