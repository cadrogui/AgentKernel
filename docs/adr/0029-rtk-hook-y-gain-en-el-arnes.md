# ADR-0029 · RTK en el arnés: hook por `--settings`, guarda de entorno y `rtk gain` al ledger

Estado: aceptada (provisional hasta la primera corrida real) · Fecha: 2026-10-06

## Contexto
E3-S3 (sin la parte de Terraform, diferida por el usuario, D1) pide que toda salida de bash llegue comprimida por RTK (invariante 8) y que el ahorro llegue al ledger. La imagen ya tiene RTK y el hook de `rtk init` en `~/.claude/settings.json` (ADR-0015), pero el arnés corre con `--setting-sources=` y no lo lee (L-001). QA de E0-S6 mostró que `HOME=`, `XDG_*=`, `RTK_NO_TOML` o `RTK_TRUST_PROJECT_FILTERS` dentro del comando hacen que RTK vuelva a su filtro de serie (`docs/status/sprint-0.md`). Verificado en la imagen: `rtk hook check "HOME=/tmp git status"` devuelve `HOME=/tmp rtk git status`.

## Decisión

**Hook por settings explícitos.** En modo docker el worker escribe en `input/` del spool (montado de solo lectura en `/ak`) el hook `rtk-hook.sh` (fuente: `infra/sandbox/rtk/ak-rtk-hook.sh`, embebido en `ak_supervisor::rtk::HOOK_SCRIPT`) y un `settings.json` con un único hook `PreToolUse` para `Bash`: `/bin/bash '/ak/rtk-hook.sh'`. El agente no puede cambiar ninguno de los dos. En modo host los settings quedan `{}` y el arranque lo avisa: sin sandbox no hay RTK garantizado (ADR-0018).

**Guarda en el hook.** Antes de delegar en `rtk hook claude`, el hook rechaza (`permissionDecision: deny`) el evento si menciona `RTK_*`, `XDG_*` o `HOME` como palabra que no sea una expansión (`$HOME` y `${HOME}` pasan; `HOME=`, `export HOME`, `unset HOME`, `read HOME` no), o `env -i`/`env -u`/`env -`. Mira el JSON crudo del evento (no hay `jq` en la imagen): un falso positivo en la descripción solo obliga a reformular. Falla cerrado: sin `rtk` o si `rtk hook` falla, también deniega. Es una lista negra y no es completa (`export "HO""ME=x"`, `eval`); por eso **la seguridad R3 no depende de RTK**: la política tiene que leer `terraform show -json` (E6), no la salida filtrada.

**`rtk gain` sin `docker exec`, y un canal que el agente no puede abrir (QA D3).** La CLI es el proceso del contenedor; al terminar, el contenedor se detiene y ya no se puede ejecutar nada adentro. QA mostró además que, con todo el contenedor como `agent`, una herramienta del agente abría `/proc/1/fd/1` (el stdout del contenedor) o el de la CLI e inyectaba líneas `assistant`/`result`/`ak_rtk_gain` falsas. Por eso las corridas (no las sondas) arrancan el contenedor como **root** con solo `SETUID`/`SETGID` (`--cap-drop ALL --cap-add SETUID --cap-add SETGID`, `no-new-privileges`) bajo un relay en perl (`infra/sandbox/ak-run-relay.pl`, `ak_supervisor::rtk::RELAY`; perl-base viene en Debian):
- lanza la CLI como `agent` (setgroups, setgid, setuid; sin capacidades) con stdout y stderr en **socketpairs**: un socket no se puede reabrir por `/proc/<pid>/fd/N` (ENXIO), y el stdout real del contenedor solo lo tienen tini y el relay, de root, cuyos `/proc/<pid>/fd` `agent` no puede abrir;
- reenvía los sockets al stdout/stderr del contenedor; cuando la CLI termina, un hijo como `agent` hace `kill -KILL -1` (procesos en segundo plano que retendrían el socket o escribirían después del `result`);
- corre `rtk gain --format json` y `rtk gain --history` como `agent` y escribe `{"type":"ak_rtk_gain","raw":...,"history":...}` (textos escapados como strings JSON) y sale con el código de la CLI.
Es lo más simple que funciona igual en Docker Desktop y Linux (sin perfiles de seccomp ni `hidepid`, que no ayuda contra el mismo uid). `test-sandbox` lo prueba: el escenario `inject` intenta escribir en el stdout/stderr de todos los procesos, `/proc/1/fd/1` incluido; ninguno se abre, `CapEff` del agente es 0 y el ledger y la traza quedan con el uso real. Tope adicional: las líneas con uso también tienen un tope en la traza (reserva de un octavo del total). El historial de RTK es por corrida porque el contenedor es nuevo. El parser del stream lee la última línea `ak_rtk_gain` en `RunUsage::rtk`; si no la entiende la ignora (es una métrica, no corrompe la corrida). La línea queda además en la traza: ahí se ve el comando reescrito (`rtk git status`).

**Ledger.** Migración `20261007190000`: `ledger_entries.rtk_bytes_saved bigint NULL CHECK (>= 0)`, solo en el **primer** asiento de la corrida (sumar por `run_id` da el total sin duplicar). RTK no guarda bytes: estima tokens como `ceil(caracteres / 4)`; `rtk_bytes_saved = total_saved × 4` es aproximado (L-006: no es la factura). La recuperación desde el spool lo toma de la línea del stream, o de `usage.json`. La API lo expone en `LedgerEntry.rtk_bytes_saved`.

**Pruebas sin modelo.** El `claude` falso tiene el escenario `rtk_bash`: lee el hook de su `--settings`, le pasa un evento `PreToolUse` de `Bash` por stdin, aplica `deny` o `updatedInput.command`, ejecuta el comando con bash y emite `tool_use`/`tool_result`. En `just test-sandbox` corre con el RTK real de la imagen: `git status` se reescribe, `ls -la /usr/bin` llega con menos bytes que la salida cruda, `rtk gain` llega a la traza y al ledger, y `HOME=`/`RTK_NO_TOML=` se deniegan con el bash y el grep de la imagen.

## Qué no se prueba sin la CLI real (primera corrida real)
- Que la CLI 2.1.285 ejecute el hook de `--settings` con `--setting-sources=` y respete `updatedInput` y `deny` como el falso (orden y combinación de varios hooks, timeouts, el `cwd` y el shell con que corre el comando del hook).
- Que el `tool_use` del stream muestre el comando original o el reescrito (el falso emite el original; la reescritura se ve en `history` de `ak_rtk_gain`).
- El tamaño real de lo que la CLI recorta por su cuenta antes de RTK.

## Seccomp del sandbox (E3-S7)
Todo contenedor del sandbox (corridas y sondas) corre con `--security-opt seccomp=<perfil>`: `infra/sandbox/seccomp.json` es el `default.json` de Docker 29.4.2 (`moby/moby`, tag `docker-v29.4.2`, `vendor/github.com/moby/profiles/seccomp/default.json`) sin `ptrace`, `process_vm_readv`, `process_vm_writev` ni `pidfd_getfd` en ninguna regla de permiso, más una regla final que los responde con EPERM. `DockerLauncher` lo embebe (`SECCOMP_PROFILE`) y lo escribe una vez por proceso en `$TMPDIR/ak-seccomp-<uid>/` (0700, verificado del uid del worker). Para subir de versión de Docker: bajar el `default.json` del tag nuevo y repetir el filtrado. Pendiente: el test negativo en `test-sandbox` (un proceso de `agent` intentando esas llamadas sobre la CLI); hoy solo se prueba que el perfil se aplica y que CLI y RTK siguen funcionando.

## Riesgo residual de D3 (antes de E3-S7)
- El kernel de Docker Desktop no trae Yama: un proceso del agente con el mismo uid que la CLI puede hacer `ptrace` o `pidfd_getfd` sobre la CLI (perl-base permite `syscall`) y escribir en su socket. Cerrarlo pide un perfil de seccomp propio que niegue `ptrace`, `pidfd_getfd`, `process_vm_writev` y `pidfd_open` a los procesos del agente (el perfil por defecto de Docker más esas reglas, versionado en `infra/sandbox/`), o que las herramientas corran con otro uid que la CLI (sandbox de bash de la propia CLI con bubblewrap). Propuesta: historia nueva "E3-S7 · Seccomp del sandbox".

## Deuda (QA D4–D6)
- **D4 · el hook falla abierto en algunos casos:** si la CLI no ejecuta el hook (versión, timeout, error del hook distinto de exit 2), el comando corre sin RTK ni guarda. Solo se verifica con el falso; la primera corrida real tiene que probar `deny` y `updatedInput`.
- **D5 · comandos que esquivan RTK:** lo que `rtk hook` no reescribe (`command git ...`, `/usr/bin/git`, scripts, `eval`, comillas que arman `HOME=`) corre con su salida cruda. La invariante 8 es "mejor esfuerzo" para Bash; Read/Grep/Glob tampoco pasan por RTK. Mitigación futura: que el PEP (E6) reescriba o rechace.

## Consecuencias
- Con `AK_SANDBOX=host` no hay RTK ni relay: la invariante 8 y la protección del stream solo valen en docker.
- `rtk_bytes_saved` se descarta si es incoherente (ahorro mayor que la entrada) o pasa 1 TiB por corrida; un campo opcional fuera de rango nunca impide el asiento (QA D1, invariante 3). La métrica `rtk_bytes_saved_total` usa el mismo valor acotado y no desborda (D2).
- El agente puede escribir el historial de RTK (`~/.cache/rtk`): `rtk_bytes_saved` es una métrica que el agente puede inflar, no un control.
- Subir RTK exige revisar el formato de `rtk gain --format json` (`summary.total_*`) y el de `rtk hook claude`.
- Read, Grep y Glob siguen fuera de RTK (ADR-0009).
