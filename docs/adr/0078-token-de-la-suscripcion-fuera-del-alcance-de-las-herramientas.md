# ADR-0078 · El token de la suscripción fuera del alcance de las herramientas

Estado: aceptada (2026-12-22) · Fecha: 2026-12-22 · Plan: T-21a (`docs/status/plan-2026-12-17.md`, Etapa 3 · RH-08 (c), H15) · Extiende ADR-0018, ADR-0019, ADR-0029, ADR-0045, ADR-0046, ADR-0048 y ADR-0051

## Contexto

Hoy la CLI de Claude Code (`claude-code = "2.1.292"`, fijada en `infra/versions.toml`) recibe el token de la suscripción (`claude setup-token`) por la variable de entorno `CLAUDE_CODE_OAUTH_TOKEN`, declarada en `AK_AGENT_ENV` (`crates/ak-worker/src/config.rs:76-78,451-480`, ADR-0018). En modo Docker, `DockerLauncher` pasa cada variable del agente con `-e NOMBRE` (`crates/supervisor/src/docker.rs:542-553`), y el relay `infra/sandbox/ak-run-relay.pl` baja de `root` a `agent` y hace `exec` de la CLI heredando todo `%ENV` (`infra/sandbox/ak-run-relay.pl:79-80`).

Consecuencia (H15 en `docs/status/revision-humana.md:387-393`): aunque en la versión 2.1.292 el filtro interno de subprocesos de la CLI (`ss()`, §4) ya excluye `CLAUDE_CODE_OAUTH_TOKEN` al lanzar `Bash`, ese filtro **no es un contrato estable** (puede cambiar o regresar en una versión futura, o quedar omitido por un `spawn` que no pase por `ss()`). Además, mientras el token entre por variable de entorno, permanece en claro en `/proc/<pid de la CLI>/environ` —protegido hoy únicamente por la heurística de texto `ak_policy::guards::proc_environ` (`crates/policy/src/guards.rs:1-131`, ADR-0045), evadible con intérpretes u ofuscación— y en el heap del proceso de la CLI, legible por cualquier herramienta del mismo usuario (`agent`) mediante `/proc/<pid de la CLI>/mem` porque `seccomp.json` no bloquea `openat`/`read` y el kernel de Docker de la máquina de desarrollo no tiene LSM Yama (§3, §12). Un agente afectado por prompt injection podría exfiltrar el token al modelo, a un archivo del repositorio o —en cuanto se abra el proxy de egress a registros de paquetes (T-26, ADR-0076) o a GitHub— hacia un destino permitido. Hoy se acepta de forma temporal porque la única salida de red es `api.anthropic.com` y la traza se redacta; **antes de abrir el egress hay que cerrarlo**.

### Evidencia recopilada sobre la CLI 2.1.292 y el kernel del contenedor (sin ejecutar el modelo ni usar tokens reales)

Toda afirmación sobre la CLI o el kernel en este documento indica su fuente: **(a) búsqueda de texto en el binario `/usr/local/bin/claude`** dentro de `docker run --rm --network none ak-sandbox:dev`, **(b) sonda en contenedores desechables `--network none`** con `claude --version`, `claude --help` y `claude auth status --json` usando valores inventados que no se parecen a un token real (incluyendo `--user 0` únicamente para cambiar permisos de una copia en `/tmp`), **(c) código del repositorio**, o **(d) sin comprobar hasta la primera corrida real**.

Hallazgos clave (detallados en `docs/reference/claude-code-headless.md`):

1. **Soporte de descriptor heredado (búsqueda en el binario: `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `wellKnownPath:dRe,label:"OAuth token"`, `q8t=`):** al arrancar fuera del modo remoto (`!CLAUDE_CODE_REMOTE`), la función `L0()` llama a `D({envVar:"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", wellKnownPath:dRe, label:"OAuth token", getCached:JG, setCached:TW, skipInReviewOrigin:!0})`: lee el token una vez (hasta el tope interno `uRe = q8t = 65536` bytes) y lo guarda en memoria (`TW` / `JG`).
2. **Precedencia (búsqueda en el binario: `cmr`):** `ANTHROPIC_AUTH_TOKEN` → `CLAUDE_CODE_OAUTH_TOKEN` → `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` → `apiKeyHelper` → perfil → `claude.ai`. Si `CLAUDE_CODE_OAUTH_TOKEN` está definida en el entorno, **gana** sobre el descriptor; por eso debe estar ausente del entorno de la CLI.
3. **Diferencia decisiva entre socket (`socketpair`) y tubería (`pipe`/FIFO) (búsqueda en el binario: `function D(`, `function lbr(`, `readInheritedFdSync`, `khr(`, `sdo(`):**
   - `lbr(fd)` comprueba `fstatSync(fd).isSocket()`.
   - **Si el descriptor es un socket (`lbr(fd) === true`)** y `!CLAUDE_CODE_REMOTE && typeof process.send !== "function"`: tanto el lector síncrono (`L0()` → `D`) como el asíncrono (`khr` → `sdo` → `y`) leen directamente del descriptor hasta `\n` o EOF (`Uhs` → `he` → `ie(..., {untilNewline:!0})`), **cierran el descriptor en el `finally`** (`finally { F(e) }`), y **borran la variable del entorno** (`delete process.env[e], eUn(e)`).
   - **Si el descriptor es una tubería (`pipe`/FIFO) o archivo regular (`lbr(fd) === false`):** la CLI cae en la rama que abre `/proc/self/fd/${fd}` (`I4e`), lo cual **deja el descriptor original abierto**, **no borra** `process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` y además falla con `ENOENT` en macOS (donde no existe `/proc/self/fd/`).
4. **Sin persistencia en disco fuera del modo remoto (búsqueda en el binario: `function k(`, `function h(`):** ambas empiezan con `if (!a.CLAUDE_CODE_REMOTE) return;` y no escriben `/home/claude/.claude/remote/.oauth_token`.
5. **Confirmación experimental con token inventado (`claude auth status --json`, `--network none`):**
   - Con `socketpair` (`AF_UNIX`, `SOCK_STREAM`) en FD 3 y `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` (sin `CLAUDE_CODE_OAUTH_TOKEN`): responde `{"loggedIn":true,"authMethod":"oauth_token","apiProvider":"firstParty",...}` con código de salida `0`, y `grep` sobre el `$HOME` temporal no encuentra el valor inventado en ningún archivo.
   - Con `socketpair` vacío (EOF inmediato), descriptor cerrado (`99`) o valor no numérico (`notanumber`): responde `{"loggedIn":false,"authMethod":"none",...}` con código de salida `1`.
   - Mismo experimento con `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR=3` sobre `socketpair`: responde `{"loggedIn":true,"authMethod":"api_key","apiKeySource":"ANTHROPIC_API_KEY",...}` con salida `0` y sin rastros en `$HOME`.
6. **Lectura de `/proc/<pid>/mem` y binario no legible (`0711 root:root`) (sondas en `ak-sandbox:dev` sin red, con control positivo y negativo):**
   - En el kernel de Docker de la máquina de desarrollo: `/proc/sys/kernel/yama/ptrace_scope` no existe (`ENOENT`), `fs.suid_dumpable = 0`, `core_pattern = core` y `ulimit -c = 0`.
   - **Control positivo (situación actual, binario `0755`):** otro proceso del mismo usuario `agent` (uid 10001) ve `uid_de_mem=10001`, abre `/proc/<pid>/mem` (`abre`) y lee `/proc/<pid>/environ` (`legible`).
   - **Contramedida (copia de `/usr/local/bin/claude` en `/tmp/claude-x` con modo `0711` y dueño `root:root`, ejecutable pero no legible por `agent`):** al ejecutarla como `agent`, el kernel marca el proceso como no volcable (`PR_SET_DUMPABLE = 0`), `/proc/<pid>/mem` pasa a ser de `root` (`uid_de_mem=0`), y para un hermano o hijo del mismo usuario `agent`, `open` sobre `/proc/<pid>/mem`, `/proc/<pid>/environ`, `/proc/<pid>/fd` y `/proc/<pid>/maps` devuelve **`Permission denied`**. Con esa copia `0711`, `claude --version` (`2.1.292 (Claude Code)`, `rc=0`), `claude --help` (`rc=0`, 311 líneas), `claude auth status --help` (`rc=0`, 8 líneas) y `claude auth status --json` con valor inventado por `socketpair` en FD 3 (`loggedIn: true`, `authMethod: "oauth_token"`, `rc=0`, 0 rastros en `HOME`) funcionan normalmente.

---

## Decisión

La protección combina **dos barreras complementarias**:

1. **Entrega por descriptor (`socketpair` en FD 3):** entregar `CLAUDE_CODE_OAUTH_TOKEN` a la CLI de Claude Code exclusivamente a través de un par de sockets Unix (`socketpair(AF_UNIX, SOCK_STREAM)`) heredado en el descriptor 3, anunciándolo con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` y eliminando `CLAUDE_CODE_OAUTH_TOKEN` del entorno del proceso lanzado.
2. **Proceso de la CLI no volcable en Docker (`0711 root:root` + `--ulimit core=0`):** instalar `/usr/local/bin/claude` en `infra/sandbox/Dockerfile` con modo `0711` y dueño `root:root` (ejecutable pero no legible por `agent`) y añadir `--ulimit core=0` en `DockerLauncher::run_args`. Con `fs.suid_dumpable = 0`, el kernel marca el proceso de la CLI como no volcable y niega `/proc/<pid>/{mem,environ,fd,maps}` a cualquier otro proceso del usuario `agent` (incluidas las herramientas `Bash` y los hooks).

### 1. Mecanismo: `socketpair` en FD 3 (no archivo regular ni tubería)

- **Tipo de descriptor:** par de sockets Unix anónimos (`AF_UNIX`, `SOCK_STREAM`, `PF_UNSPEC`), creado por el proceso lanzador inmediato (`ak-run-relay.pl` en Docker; trampolín Perl mínimo en sondas y modo host).
- **Por qué `socketpair` y no archivo regular:** las herramientas corren con el **mismo usuario** (`agent`, uid 10001) que la CLI. Un archivo regular abierto en la CLI (aunque estuviera desenlazado) puede releerse por `/proc/<pid de la CLI>/fd/<n>` si el proceso fuera volcable, y viola la regla de ADR-0048 de no escribir secretos en disco. Un socket Unix no puede reabrirse por `/proc/<pid>/fd/<n>` en Linux (`open` devuelve `ENXIO`, misma propiedad que ADR-0029 D3) y su búfer de recepción se vacía al leerse.
- **Por qué `socketpair` y no `pipe` (FIFO):** según la lectura del binario 2.1.292 (`function D`, `khr`/`sdo` y `lbr`), únicamente cuando `fstatSync(fd).isSocket()` es verdadero la CLI cierra el descriptor al terminar de leerlo (`finally { F(e) }`) y ejecuta `delete process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`. Además, con un `pipe`, la CLI intenta abrir `/proc/self/fd/3`, lo que en macOS (`HostLauncher`) fallaría con `ENOENT`.
- **Número de descriptor:** **FD 3**, fijo y determinista (`0` stdin para L2, `1` stdout para `stream-json`, `2` stderr, `3` lectura del token).
- **Tope de tamaño y escritura no bloqueante (evitar deadlock en macOS):**
  - El tope máximo aceptado del token es **`4096` bytes** (`1 <= length($tok) <= 4096`, que con `\n` ocupa `<= 4097` bytes; un token real `sk-ant-oat01-...` mide ~108 bytes). El tope interno de lectura de la CLI es `uRe = q8t = 65536` bytes (búsqueda en binario), pero en macOS (máquina de desarrollo donde corren `HostLauncher` y `just test`) el búfer de envío de `AF_UNIX` `SOCK_STREAM` es de **`8192` bytes** (`net.local.stream.sendspace = 8192`, comprobado en la máquina de desarrollo): un tope de 32768 bytes con escritura bloqueante antes de `exec` (sin lector todavía) colgaría el lanzador indefinidamente.
  - Tanto en el relay como en el trampolín se fija **`O_NONBLOCK`** en el extremo de escritura `$tok_w` (`fcntl($tok_w, F_SETFL, O_NONBLOCK)`) antes de escribir. Como `$tok_w` y `$tok_r` son dos descripciones de archivo distintas en `socketpair`, `$tok_r` permanece bloqueante para el `readSync` de la CLI, mientras que si algún kernel ofreciera menos búfer del esperado, `syswrite` falla de inmediato (`EAGAIN`) y el lanzador sale con código `126` en lugar de bloquearse.
- **Validación estricta de caracteres:** el lanzador rechaza cualquier valor vacío, mayor a `4096` bytes o que contenga **cualquier carácter de control ASCII** (`[\x00-\x1f\x7f]`, no solo `\r`, `\n` y `\0`), saliendo con código `126` (falla cerrada). Además, en el worker/adaptador se valida `ak_drivers::redactable` (§6.6).
- **Ciclo de vida exacto:**
  1. Antes de `fork`/`exec`, el lanzador valida `length($tok) >= 1 && length($tok) <= 4096 && $tok !~ /[\x00-\x1f\x7f]/`. Si falla, aborta con código `126`.
  2. Crea el `socketpair($tok_r, $tok_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC)` y activa `O_NONBLOCK` en `$tok_w` (`fcntl($tok_w, F_SETFL, O_NONBLOCK)`).
  3. Escribe `"$token\n"` completo en `$tok_w` (`write_all`, comprobando escritura total; ante `EAGAIN` o cualquier error, código `126`) y **cierra `$tok_w` de inmediato**. Los bytes quedan en el búfer del kernel seguidos de EOF, sin bloquear y sin hilo escritor.
  4. Borra la variable portadora (`AK_RELAY_OAUTH_TOKEN`) y defensivamente `CLAUDE_CODE_OAUTH_TOKEN` de `%ENV`.
  5. En el proceso que va a ejecutar `claude`: mueve `$tok_r` al FD 3 y limpia `FD_CLOEXEC` (si `fileno($tok_r) == 3`, `fcntl($tok_r, F_SETFD, $flags & ~FD_CLOEXEC)`; si es distinto, `POSIX::dup2(fileno($tok_r), 3)` —que limpia `FD_CLOEXEC` en el destino— y cierra `$tok_r`), manteniendo el handle léxico vivo hasta `exec` (L-1030). Fija `$ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3"`.
  6. En Docker, el proceso padre del relay cierra su copia de `$tok_r` apenas retorna `fork()`. El padre permanece como `root` (uid 0) y ningún hijo que hace `execve` (`claude`, `rtk gain`) hereda la variable. (Nota: vaciar el escalar `$oauth_tok` en Perl no borra los bytes de la pila inicial `mm->env_start..env_end` del padre; tampoco afecta al hijo de barrido `ak-run-relay.pl:103-114`, que hace `fork()` + `drop()` sin `exec`, porque con `fs.suid_dumpable = 0` su `/proc/<pid>/environ` sigue siendo de `root:root`.)
  7. Al arrancar, la CLI lee FD 3 una vez hasta `\n`, guarda el valor en memoria, cierra FD 3 y borra `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` de `process.env`.

### 1b. Binario no legible de la CLI en Docker (protección de `/proc/<pid>/mem`, `environ` y `fd`)

- **Por qué hace falta:** `infra/sandbox/seccomp.json` niega `ptrace`, `process_vm_readv`, `process_vm_writev` y `pidfd_getfd`, pero **no** bloquea leer `/proc/<pid de la CLI>/mem`, que usa `openat` + `lseek` + `read`/`pread64` (todas permitidas). Lo que bloquearía esa lectura entre procesos del mismo usuario es LSM Yama (`kernel.yama.ptrace_scope >= 1`), que **no existe** en el kernel de Docker de la máquina de desarrollo (comprobado: `/proc/sys/kernel/yama/ptrace_scope` devuelve `ENOENT`). Sin una contramedida en el contenedor, el token saldría del entorno pero seguiría siendo legible desde el heap de `claude` por cualquier herramienta `Bash`.
- **Cambio exacto en `infra/sandbox/Dockerfile` (archivo protegido `infra/`):**
  - En la etapa `fetch` (`infra/sandbox/Dockerfile:50,55`): instalar `claude` aparte o no incluirlo en `chmod 0755 out/*`, y en la etapa final (`infra/sandbox/Dockerfile:97`) copiar `/usr/local/bin/claude` explícitamente con dueño `root:root` y modo **`0711`** (`COPY --from=fetch --chown=root:root --chmod=0711 /dl/out/claude /usr/local/bin/claude`, mientras el resto de los binarios de `/dl/out/` siguen `0755`).
  - Sumar **`--ulimit core=0`** en `DockerLauncher::run_args` (`crates/supervisor/src/docker.rs:486-495`) para impedir volcados de memoria incluso si el daemon de Docker o el host heredaran `RLIMIT_CORE > 0`.
- **Efecto en el kernel:** al ejecutar un binario no legible por `agent` (`0711 root:root`) bajo un kernel con `fs.suid_dumpable = 0`, Linux marca el proceso `claude` como no volcable (`PR_SET_DUMPABLE = 0`) y asigna dueño `root:root` a `/proc/<pid>/{mem,environ,fd,maps}`. Cualquier otro proceso de `agent` (`CapEff = 0`) recibe `EACCES` (`Permission denied`) del kernel. Esto además convierte en **barrera del kernel** lo que hasta hoy era solo una guarda de texto (`ak_policy::guards::proc_environ`) sobre `/proc/<pid de la CLI>/environ`.
- **De qué depende y qué puede romperse (investigación con sondas permitidas):**
  - **Precondiciones del kernel y la imagen:** `fs.suid_dumpable = 0` en el host/VM (comprobado `0` en la máquina de desarrollo), `/usr/local/bin/claude` en modo `0711` y dueño `root:root`, y `agent` sin `CAP_DAC_READ_SEARCH`/`CAP_SYS_PTRACE` (`--cap-drop ALL`).
  - **Compatibilidad de la CLI comprobada sin sesión (sondas con copia `0711`):** `claude --version`, `claude --help`, `claude auth status --help` y `claude auth status --json` con valor inventado por `socketpair` en FD 3 funcionan con salida `0` y sin rastros en `HOME`.
  - **Comportamiento de `/proc/self/*` y subprocesos (sonda con copia `0711` de `perl` como `agent`):** el proceso no volcable puede abrir `/proc/self/fd`, `/proc/self/status`, `/proc/self/maps` y ejecutar `readlink("/proc/self/exe")`, pero recibe `Permission denied` en `/proc/self/mem`, `/proc/self/environ` y `open("/proc/self/exe")`. Cuando lanza un hijo que ejecuta un binario legible (`0755`, análogo a `Bash`, `ak-sandbox-hook`, `ak-pep`, `rtk`), el hijo vuelve a ser un proceso normal (`uid_de_mem=10001`), y desde ese hijo `open` sobre `/proc/$PPID/{mem,environ,fd,maps}` del padre no volcable devuelve `Permission denied`.
  - **Búsqueda de auto-lectura / re-exec en el binario `/usr/local/bin/claude` (`process.execPath`, `/proc/self/`, `readFileSync.*execPath`):** no aparecen llamadas `readFileSync` sobre `process.execPath`; los usos de `process.execPath` en `claude -p` son de metadatos (`dirname`, `stat`, `realpath`, `Module.createRequire`), que funcionan sobre `0711`. Los re-exec de `process.execPath` corresponden a autoupdater/self-heal (desactivado por `DISABLE_AUTOUPDATER=1`), `self-hosted-runner`, `tmux` interactivo, macOS TCC y runner interno de evals — ninguno alcanzable en `claude -p`.
  - **Impacto concreto detectado en `scripts/sandbox-verify.sh`:** `fingerprint()` (`scripts/sandbox-verify.sh:48-62`) corre `sha256sum /usr/local/bin/claude ...` como `agent` (usuario por defecto de la imagen), lo cual falla con `Permission denied` cuando `claude` es `0711` (comprobado en sonda). En T-21e, `fingerprint()` debe correr `sha256sum` con `--user 0` y mantener los `--version` como `agent`.
  - **Sin comprobar hasta una corrida real (§14):** que una sesión completa `claude -p` (con herramientas y hooks) no invoque ningún camino nativo de Bun o JS que abra `/proc/self/exe` ni `/proc/self/environ`.
- **Comprobación y política ante incumplimiento:**
  - **`scripts/sandbox-verify.sh` (sección 6, en cada build de imagen):** comprueba (a) modo `0711` y dueño `root:root` de `/usr/local/bin/claude`, (b) `fs.suid_dumpable = 0`, y (c) **prueba negativa real**: mientras `claude auth status --json` corre como `agent` con valor inventado por FD 3, un proceso hermano `agent` intenta abrir `/proc/<pid>/mem`, `/proc/<pid>/environ` y `/proc/<pid>/fd` y debe recibir `Permission denied` en los tres.
  - **`DockerLauncher::check` (`crates/supervisor/src/docker.rs:364-371`, al arrancar el worker):** además de `check_image`, red y `check_hook`, corre una sonda `--rm --network none` sobre la imagen configurada que verifica `0711 root:root` en `/usr/local/bin/claude`, `fs.suid_dumpable = 0` y la prueba negativa real contra el proceso de la CLI.
  - **Regla cuando no se cumple:**
    - Con `AK_ENV=prod` o `AK_ENV=staging`: **falla cerrada — el worker no arranca** (`DockerError::Failed` indicando qué condición falló: permisos del binario, `fs.suid_dumpable != 0` o prueba negativa abierta). Justificación: con egress abierto en entornos reales, una memoria legible anula el aislamiento del token OAuth (misma política de falla cerrada que ADR-0048 aplica a `StaticProvider` con `AK_ENV=prod`).
    - Con `AK_ENV=dev`: **emite un aviso único al arrancar (`tracing::warn!`) y permite continuar**. Justificación: en desarrollo local permite usar `fake-claude` (que es un script `bash` legible) o imágenes de test sin bloquear `just test-sandbox` ni la demo, dejando visible en el log que la barrera de `/proc/<pid>/mem` no está activa.

### 2. Los dos modos: Docker y host

#### Modo Docker (frontera real de producción)

- **Recorrido del token entre `docker run` y la CLI:**
  1. `ClaudeCodeCli::run` (`crates/drivers/src/claude_cli/mod.rs:482-517`): primero construye `let redactor = request.redactor();` (con `request.env` completo), luego **antes de `provider.prepare_env(&mut env)`** extrae `let oauth_token = (provider.kind() == ProviderKind::Subscription).then(|| env.remove("CLAUDE_CODE_OAUTH_TOKEN")).flatten();` y recién después llama a `provider.prepare_env(&mut env)`. El token se entrega en un campo dedicado `Invocation::oauth_token` (tipo opaco cuyo `Debug` imprime `"<redacted>"`). `invocation.env` **nunca** contiene `CLAUDE_CODE_OAUTH_TOKEN`.
  2. `SubscriptionAdapter::prepare_env` (`crates/drivers/src/subscription.rs:38-44,97-99`): amplía `BLOCKED_NAMES` para bloquear siempre `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR`, `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR` y `AK_RELAY_OAUTH_TOKEN`. Así, ni `prepare_env` ni `admits_credential` ni futuros proveedores de `own_loop` pueden dejar pasar esas variables a `Invocation::env`.
  3. `DockerLauncher::run_args` (`crates/supervisor/src/docker.rs:452-565`) agrega `--ulimit core=0` y pasa el token al contenedor mediante `-e AK_RELAY_OAUTH_TOKEN` (solo el nombre en `argv`; el valor únicamente en el entorno del proceso cliente `docker`, nunca en `argv` ni en archivos). Usar un nombre interno (`AK_RELAY_OAUTH_TOKEN`) y no `CLAUDE_CODE_OAUTH_TOKEN` garantiza falla cerrada por construcción (§8): si algo omitiera el relay, la CLI jamás caería en la variable.
  4. **Quién puede leerlo en el tramo `docker run` → relay:**
     - `docker inspect` (`Config.Env`) muestra `AK_RELAY_OAUTH_TOKEN` mientras el contenedor existe, únicamente para quien tenga acceso al socket de Docker (equivalente a root en el host, misma frontera aceptada en ADR-0019 y ADR-0048; `DockerLauncher::finish` elimina el contenedor al terminar).
     - Dentro del contenedor, PID 1 (`tini`, `--init`) y el relay (`perl`, `ak-run-relay.pl`) corren como **`root` (uid 0)** con `--cap-drop ALL --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges`. Sus archivos `/proc/1/environ` y `/proc/<pid del relay>/environ` son `0400 root:root`.
     - La CLI y todas sus herramientas corren como **`agent` (uid 10001)** con `CapEff = 0`: cualquier lectura de `/proc/1/environ` o `/proc/<pid del relay>/environ` recibe `EACCES` del kernel.
- **Cambio exacto en `infra/sandbox/ak-run-relay.pl` (archivo protegido `infra/`):**
  - Agregar `use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC F_SETFL O_NONBLOCK);`.
  - Antes del `fork()` de la CLI (`ak-run-relay.pl:68-70`):
    - Si `exists $ENV{AK_RELAY_OAUTH_TOKEN}`: leer y borrar `my $oauth_tok = delete $ENV{AK_RELAY_OAUTH_TOKEN};` y ejecutar `delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};` (si `AK_RELAY_OAUTH_TOKEN` no existe en `%ENV`, no altera el flujo previo — retrocompatibilidad limpia entre T-21c y T-21d).
    - Validar `defined $oauth_tok && length($oauth_tok) >= 1 && length($oauth_tok) <= 4096 && $oauth_tok !~ /[\x00-\x1f\x7f]/` (si falla, `POSIX::_exit(126)`).
    - Crear `socketpair($tok_r, $tok_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC)` (o `POSIX::_exit(126)`), fijar `fcntl($tok_w, F_SETFL, O_NONBLOCK)` (o `POSIX::_exit(126)`), escribir `"$oauth_tok\n"` con `write_all` (verificando retorno `1`, o `POSIX::_exit(126)`) y cerrar `$tok_w`.
  - En el hijo de la CLI (`if (!$cli)`, `ak-run-relay.pl:72-81`), después de redirigir `STDOUT`/`STDERR` a `$out_w`/`$err_w` y cerrar `$out_r`/`$err_r`/`$out_w`/`$err_w` (de modo que el FD 3 esté libre) y antes de `drop()` y `exec`:
    - Si `defined $tok_r`: mover `$tok_r` al FD 3 limpiando `FD_CLOEXEC` (manteniendo `$tok_r` en el alcance hasta `exec`, L-1030) y fijar `$ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3"`.
  - En el padre, tras `fork()` (`ak-run-relay.pl:82-83`): `close $tok_r if defined $tok_r;`.
- **Sondas en Docker (`claude auth status --json`, `run_id: None`):** hoy las sondas corren en un contenedor `--rm` sin montajes ni modelo, donde PID 1 (`tini`) y la sonda corren como `agent` (`crates/supervisor/src/docker.rs:456-457,470-471,509`). Cuando `invocation.oauth_token.is_some()` en una sonda, `DockerLauncher` la envuelve con el trampolín Perl mínimo (`perl -e <FD_TRAMPOLINE> -- <claude> auth status --json`, como `agent`) pasando `-e AK_RELAY_OAUTH_TOKEN`. En ese contenedor efímero PID 1 es `agent` (por lo que `/proc/1/environ` es de `agent`), pero no hay entrada no confiable, ni prompt, ni herramientas ni workspace: el trampolín ahí cumple función de **verificación del contrato de FD 3 al arrancar** (§11), no de frontera de privilegios intra-contenedor.

#### Modo host (desarrollo y tests)

- `ak-drivers` declara `#![forbid(unsafe_code)]` (`crates/drivers/src/lib.rs:1`), por lo que `HostLauncher` no puede usar `CommandExt::pre_exec`, y `stdin` ya transporta L2.
- **Decisión sin `unsafe`:** cuando `invocation.oauth_token` es `Some(token)`, `HostLauncher::command` (`crates/drivers/src/launcher.rs:79-94`):
  1. Primero comprueba que `invocation.program` exista si es una ruta (`std::fs::metadata(invocation.program)` cuando contiene un separador o es absoluta, como exige `AK_CLAUDE_BIN`) para devolver `io::Result::Err` → `FailureKind::Spawn` (`JobOutcome::InfraFailure`) y conservar exactamente la clasificación actual cuando falta el binario (en lugar de que `perl` arranque y salga `127` como `MissingResult` → `Failed`).
  2. Invoca `/usr/bin/perl -e <HOST_FD_TRAMPOLINE> -- <program> <args...>` (el mismo `DEFAULT_PERL` que ya exige `own_loop` en macOS y Linux, `crates/drivers/src/own_loop/mod.rs:51`), pasando `AK_RELAY_OAUTH_TOKEN` en el entorno del proceso hijo. El trampolín aplica las mismas reglas que el relay: borra `AK_RELAY_OAUTH_TOKEN` y `CLAUDE_CODE_OAUTH_TOKEN`, valida `1..=4096` bytes y sin `[\x00-\x1f\x7f]`, crea el `socketpair`, fija `O_NONBLOCK` en `$tok_w`, escribe `"$token\n"`, cierra `$tok_w`, mueve `$tok_r` a FD 3 sin `FD_CLOEXEC`, fija `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` y ejecuta `exec { $ARGV[0] } @ARGV` (reemplazando el proceso Perl en el mismo PID/PGID, sin cambios en `kill_group`, `SandboxHandle::ProcessGroup` ni `stdin`). Cuando `invocation.oauth_token` es `None`, `HostLauncher` lanza `invocation.program` directamente.
- **Frontera honesta:** el modo host sigue sin ser una frontera de seguridad (corre con el mismo usuario del sistema que `ak-worker`, ADR-0018 y H5); el valor del trampolín en host es mantener paridad de contrato con Docker y permitir que `cargo test --workspace` pruebe de punta a punta con `fake-claude` que `env`, `printenv`, `set` y `export -p` no devuelven el token sin requerir Docker ni `unsafe`.

### 3. Qué ve una herramienta después del cambio

| Vía de acceso | Estado tras el cambio | Por qué | Evidencia |
|---|---|---|---|
| `env`, `printenv`, `set`, `export -p`, `declare -x` | **Cerrada** | `CLAUDE_CODE_OAUTH_TOKEN` nunca entra al entorno de la CLI; `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` se borra tras leer el socket (`delete process.env[e]`). | Búsqueda en binario (`function D`, `khr`/`sdo`, `ss`, `phr`); tests con `fake-claude` en subproceso hijo (T-21d) y **confirmar en corrida real** (§14). |
| `/proc/self/environ` | **Cerrada** | El subproceso hereda un entorno sin el token. | Mismo fundamento; **confirmar en corrida real** (§14). |
| `/proc/<pid de la CLI>/environ` | **Cerrada por el kernel** (y bloqueada por guarda) | (1) Al hacer `exec`, el bloque `environ` inicial de la CLI nunca contiene el valor del token; (2) en Docker con `/usr/local/bin/claude` en `0711 root:root` y `fs.suid_dumpable = 0`, el kernel devuelve `EACCES` a cualquier proceso `agent`; (3) `ak_policy::guards::proc_environ` sigue bloqueando la ruta por texto. | Sonda `0711` en `ak-sandbox:dev` (`environ=Permission denied`), código del relay y `crates/policy/src/guards.rs:15-131`; **confirmar en corrida real** (§14). |
| `/proc/1/environ` y `/proc/<pid del relay>/environ` | **Cerrada** (en Docker) | `tini` y `ak-run-relay.pl` corren como `root` (uid 0); `agent` (uid 10001, `CapEff=0`) recibe `EACCES` del kernel. El hijo de barrido del relay hereda `suid_dumpable = 0` (`environ` sigue de `root`). | Código de `docker.rs:470-481`, `ak-run-relay.pl:24-33,103-114`; test en Docker (T-21d). |
| `/proc/<pid de la CLI>/fd/*` | **Cerrada por el kernel** (y por socket + cierre) | (1) En Docker con binario `0711 root:root`, `opendir("/proc/<pid>/fd")` devuelve `EACCES` a `agent`; (2) FD 3 es un socket Unix (`open` → `ENXIO`), `$tok_w` se cierra antes de `exec`, y la CLI cierra FD 3 en `finally { F(e) }`. | Sonda `0711` (`fd=Permission denied`), búsqueda en binario (`Uhs`, `he`, `lbr`); test en Docker (T-21d/e) y **confirmar FD 3 cerrado desde el host** (§14). |
| `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd` | **Bloqueada por `seccomp.json`** (verificada en T-23 / RH-10) | `infra/sandbox/seccomp.json` niega estas syscalls con `EPERM` (ADR-0029). | Código en `crates/supervisor/src/docker.rs` (`SECCOMP_PROFILE`, `run_args`, `cli_non_dumpable_command`) e `infra/sandbox/seccomp.json`; tests en `crates/supervisor/src/docker.rs` (`all_launch_modes_apply_custom_seccomp_profile_and_never_unconfined`) y `crates/supervisor/tests/docker.rs` (`docker_seccomp_profile_denies_ptrace_vm_io_and_pidfd_getfd_across_launch_modes` y `docker_seccomp_positive_control_allows_syscalls_without_custom_profile` con `crates/supervisor/tests/fixtures/seccomp_probe.c`). |
| `/proc/<pid de la CLI>/mem` (y `/proc/<pid>/maps`) | **Cerrada por el kernel en Docker** (antes: **abierta** sin Yama) | `seccomp.json` **no** niega `openat`/`lseek`/`read`, y el kernel de Docker de desarrollo no tiene Yama (`ptrace_scope` inexistente). Con `/usr/local/bin/claude` en `0711 root:root` y `fs.suid_dumpable = 0`, el proceso es no volcable y `/proc/<pid>/{mem,maps}` pertenecen a `root:root` (`Permission denied` para `agent`). | Sonda `0711` con control positivo (`abre`) y negativo (`Permission denied`, `uid_de_mem=0`) en `ak-sandbox:dev`; verificación en `sandbox-verify` y `DockerLauncher::check` (T-21e) y **confirmar en corrida real** (§14). |
| Archivos en `$HOME` (`~/.claude.json`, sesiones) | **Cerrada en `auth status`**; sesión completa **sin comprobar** | `k()` y `h()` solo escriben `/home/claude/.claude/remote/.oauth_token` si `CLAUDE_CODE_REMOTE` es verdadero. En `auth status --json` con token inventado por FD 3 (incluso con binario `0711`) no apareció el valor en `$HOME`. | Búsqueda en binario (`function k`, `function h`) + experimento con token inventado; **comprobar en vivo con `docker exec` durante `claude -p` real** (§14). |
| Hooks `PreToolUse` (RTK, guarda de `Read`, PEP) | **Cerrada** | Son subprocesos de la CLI; al no existir `CLAUDE_CODE_OAUTH_TOKEN` en `process.env` ni FD 3 abierto al correr herramientas, tampoco lo heredan. Además son binarios legibles (`0755`), por lo que corren como procesos normales de `agent` sin acceso a `/proc/$PPID/{mem,environ,fd}`. | Búsqueda en binario (`function D`, `ss`) + sonda de hijo `0755` desde padre `0711`; **confirmar en corrida real** (§14). |

### 4. ¿La CLI le vuelve a pasar el token a sus subprocesos?

**Evidencia en el binario 2.1.292 (búsqueda de `function D(`, `function ss()`, `function phr(`, `process\.env\.CLAUDE_CODE_OAUTH_TOKEN[^_]`):**

1. Al leer el token por descriptor (`D()` / `y()`), la CLI lo guarda en memoria (`setCached: TW` / `getCached: JG`) y **no** asigna `process.env.CLAUDE_CODE_OAUTH_TOKEN`. Para un socket (`lbr(f) === true`), además ejecuta `delete process.env["CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR"]`.
2. Al armar el entorno de subprocesos (`function ss()`, usado por `Bash`, shell snapshots, hooks `PreToolUse` y servidores MCP), la CLI parte de `process.env` (más `settingsEnvForChildren`) y **elimina** el conjunto `Je`, que incluye `phr()` → `CXt` (donde figuran `CLAUDE_CODE_OAUTH_TOKEN` y todos los `*_FILE_DESCRIPTOR` de `RXt`). Nada en `ss()` lee `JG()` ni reinyecta el token cacheado.
3. Existen **cuatro** asignaciones a `process.env.CLAUDE_CODE_OAUTH_TOKEN` en el binario (`gUe`, `cli_worker_auth_refresh_adopted`, `MK` con callback del SDK o lectura de disco, y `selfHostedRunnerMain` BYOC); **ninguna es alcanzable en `claude -p`** cuando la variable arranca indefinida y `$HOME` no tiene credenciales en disco.

**Conclusión:** según la lectura del binario, la CLI **no** reexporta el token a sus herramientas ni a sus hooks cuando lo leyó por descriptor. Dado que el binario es un ejecutable Bun con JS minificado y código nativo, queda como verificación explícita de la primera corrida real (§14).

### 5. Defensa en profundidad en el PEP: NO negar `env`, `printenv`, `set` ni `export -p`

- **Decisión:** **no** se agregan denegaciones fijas en el PEP (`crates/policy/src/guards.rs`) para `env`, `printenv`, `set`, `export -p` ni `declare -x`.
- **Balance costo / beneficio:**
  - **Costo alto:** `env VAR=x comando` (shebangs `#!/usr/bin/env`, invocaciones en `Makefile`, compilaciones), `set -euo pipefail`, `set -x` y `printenv PATH` son comandos de rutina al compilar y depurar. Bloquearlos introduce falsos positivos frecuentes y es trivialmente evadible (`compgen -v`, `python3 -c 'import os; ...'`, `perl -e '...'`).
  - **Beneficio marginal nulo para el token de suscripción:** una vez que `CLAUDE_CODE_OAUTH_TOKEN` deja de estar en el entorno de la CLI y de sus subprocesos, ninguno de esos comandos tiene qué devolver.
  - **Credenciales del broker (ADR-0048):** para un rol que reciba una credencial efímera en una variable (p. ej. `GH_TOKEN`), el agente ya puede usarla por diseño; la barrera real es el scope y el TTL del broker (y la credencial de publicación nunca entra al sandbox, ADR-0074).
- **Lo que sí se conserva:** la guarda fija `ak_policy::guards::proc_environ` (`crates/policy/src/guards.rs:15-131`) se mantiene tal cual como defensa en profundidad de costo cero para builds normales. Las denegaciones fijas de **T-22** (CLI anidada y variable en posición de servicio, H17) quedan fuera de este ADR sin cambios.

### 6. Redacción (invariante 5) y orden de extracción

El token debe seguir entrando al redactor de toda la corrida (traza `stream.jsonl`, `stderr_tail`, `RunOutcome`, `handoff`, decisiones del PEP `policy.decided`, evidencia de verificadores, título de PR, rechazos de memoria y escaneo previo a publicar de T-14) sin viajar por ningún lugar nuevo registrable.

- **Cómo se logra sin perder el token ni duplicar el valor:**
  1. `WorkerConfig::agent_env` (`crates/ak-worker/src/config.rs:207,471-480`) conserva `CLAUDE_CODE_OAUTH_TOKEN` (proveniente de `AK_AGENT_ENV`, sin cambio de configuración para el operador).
  2. En `ak-worker` (`crates/ak-worker/src/lib.rs:2354-2363`), tanto `redactor` como `secret_values` (donde `memory::is_secret_name` ya reconoce `*_TOKEN`) y la recuperación desde el spool (`lib.rs:1537,1549`) siguen recibiendo el token desde `self.config.agent_env` automáticamente.
  3. **Orden en `ClaudeCodeCli::run` (`crates/drivers/src/claude_cli/mod.rs:482-517`):**
     - `let redactor = request.redactor();` (sobre `request.env` completo + `request.credentials`).
     - **Antes** de `provider.prepare_env(&mut env)`: extraer `let oauth_token = (provider.kind() == ProviderKind::Subscription).then(|| env.remove("CLAUDE_CODE_OAUTH_TOKEN")).flatten();`.
     - Recién después ejecutar `provider.prepare_env(&mut env)`, donde `BLOCKED_NAMES` en `SubscriptionAdapter` (`crates/drivers/src/subscription.rs:38-44`) ahora bloquea siempre `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, todos los `*_FILE_DESCRIPTOR` y `AK_RELAY_OAUTH_TOKEN`. Extraer después de `prepare_env` perdería silenciosamente el token (tanto por `DEFAULT_ALLOWED_ENV` como por `BLOCKED_NAMES`).
  4. `Invocation::oauth_token` se envuelve en un tipo opaco (o `Debug` manual de `Invocation`) que imprime `"<redacted>"` y nunca el valor.
  5. **Orden en `SubscriptionAdapter::health_check` y `ClaudeCodeCli::auth_status` (`crates/drivers/src/subscription.rs:148-157`, `crates/drivers/src/claude_cli/mod.rs:122-161`):**
     - `health_check` extrae `let oauth_token = env.remove("CLAUDE_CODE_OAUTH_TOKEN");` **antes** de `self.prepare_env(&mut env)`.
     - Pasa a `auth_status` / `probe` el `env` ya filtrado, el `oauth_token` extraído y `&self.probe_env` **completo sin filtrar** como redactor de los errores de la sonda.
  6. **Verificación de `ak_drivers::redactable` (`crates/drivers/src/env.rs:12-17`):** un token con menos de 8 bytes, comillas `"`, barra invertida `\` o caracteres de control ASCII no es redactable de forma literal en JSON (`stream.jsonl`). **Decisión:** si `CLAUDE_CODE_OAUTH_TOKEN` está presente y no cumple `ak_drivers::redactable`, **el worker no arranca** (falla de configuración en `WorkerConfig` / `SubscriptionAdapter`, sin imprimir el valor del token en el mensaje de error), porque una credencial que el redactor no puede tapar nunca debe usarse.

### 7. Lo que no cambia y por qué

- **Verificadores (`ak-verify-*`, ADR-0042) y herramientas largas (`ak-tool-*`, ADR-0057):** `Worker::verifier_exec` (`crates/ak-worker/src/lib.rs:4532-4628`) en Docker pasa `SandboxEnv::new()` y en host solo `PATH` y `HOME`; las herramientas largas (`crates/ak-worker/src/tools.rs:556-606`) en Docker solo reciben `RTK_RECALL_DB`. Ya corren sin el token de suscripción y sin credenciales del broker.
- **Loop propio (`own_loop`, ADR-0069):** hoy solo usa `anthropic_api` y envía la clave en el header HTTP `x-api-key` desde el proceso del worker en el host; la clave jamás entra al sandbox (`ak-own-tool-server.pl`), y `AnthropicApiAdapter::prepare_env` ya filtra `CLAUDE_CODE_OAUTH_TOKEN`. Al ampliar `BLOCKED_NAMES` (§2), cualquier proveedor futuro que comparta esa lista tampoco filtrará el token OAuth al servidor de herramientas.
- **Failover crítico a la API (`claude_cli` + `anthropic_api`, ADR-0059):**
  - **¿Le aplica el mismo problema? Sí — y hoy está más expuesta que el token OAuth.** En el binario 2.1.292 (`ss()` / `phr()` / `uhr()`), `ss()` **no** elimina `ANTHROPIC_API_KEY` del entorno de las herramientas `Bash` (a diferencia de `CLAUDE_CODE_OAUTH_TOKEN`). Además, hacer el binario de la CLI no legible (`0711`, §1b) protege `ANTHROPIC_API_KEY` frente a `/proc/<pid>/{mem,environ}`, **no** frente a `env`/`printenv` en `Bash`.
  - **¿La CLI soporta lo mismo para API key? Sí:** en el binario 2.1.292 `Fne()` llama a la misma función `D({envVar:"CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR", ...})`, y en el experimento con valor inventado por FD 3 (`socketpair`), `claude auth status --json` respondió `loggedIn: true`, `authMethod: "api_key"`, `apiKeySource: "ANTHROPIC_API_KEY"`.
  - **Alcance en este ADR:** **queda fuera de T-21**, porque hoy `critical_to_api` está apagado por defecto, `ANTHROPIC_API_KEY` la emite el broker con TTL corto y revocación por corrida, y mantener T-21 acotada al token de suscripción evita mezclar el flujo del broker en esta entrega. Nota: `RH-25` en `docs/status/revision-humana.md:188` solo cubre un test del scheduler (`a_rejected_probe_does_not_reopen_the_cap`) y **no** rastrea esto.
  - **Requisito propio para anotar en `docs/status/revision-humana.md` al mergear (lo registra el coordinador):**
    > *"Antes de habilitar `critical_to_api = true` en producción: entregar `ANTHROPIC_API_KEY` al arnés `claude_cli` por `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR` sobre el `socketpair` de FD 3 (extensión de ADR-0078), porque `ss()` en la CLI 2.1.292 no elimina `ANTHROPIC_API_KEY` del entorno de `Bash` y el modo `0711` del binario solo protege `/proc/<pid>/{mem,environ}`, no `env`."*

### 8. Falla cerrada (nunca caer en la variable de entorno)

Si la entrega por descriptor falla en cualquier eslabón, **jamás** se reintenta ni se cae en `CLAUDE_CODE_OAUTH_TOKEN` por entorno:

| Punto de falla | Señal observable | Clase de error del arnés | Estado del issue / worker |
|---|---|---|---|
| `CLAUDE_CODE_OAUTH_TOKEN` no es `redactable` (`< 8` bytes, `"`, `\` o control) | Error de configuración al cargar el worker (sin imprimir el valor). | `ConfigError` / error de arranque. | **El worker no arranca.** |
| `AK_CLAUDE_BIN` inexistente en modo host | `HostLauncher::command` detecta falta de binario antes de invocar `perl`. | `RunOutcome::Failed(FailureKind::Spawn { .. })`. | Corrida `failed` (`spawn_failed`); `JobOutcome::InfraFailure` (conserva clasificación actual). |
| `ak-run-relay.pl` o trampolín host falla al validar el token (`0` o `> 4096` bytes, control ASCII `[\x00-\x1f\x7f]`) o al crear/escribir (`O_NONBLOCK`)/duplicar el `socketpair` | Sale con código `126` antes de `exec` de `claude` (sin `stream-json`). | `RunOutcome::Failed(FailureKind::MissingResult { exit_code: Some(126), .. })` (o `FailureKind::Spawn` si `perl` no pudo lanzarse). | Corrida `failed` (`missing_result` o `spawn_failed`); en el worker, `Failed` (pasa por verificación y cuenta intento hasta `blocked`) o `InfraFailure` (`Spawn`). |
| La CLI arranca pero no puede leer FD 3 (o una versión futura dejó de soportar la variable) durante `health_check` al iniciar el worker | `claude auth status --json` responde `{"loggedIn":false,"authMethod":"none",...}` con salida `1` (o trampolín sale `126`). | `HealthError::NotLoggedIn` (`crates/drivers/src/subscription.rs:158-177`). | **El worker no arranca** (falla cerrada antes de tomar ningún issue). |
| La CLI arranca pero no puede leer FD 3 durante `claude -p` | La CLI informa error de autenticación / `"Not logged in"` sin credenciales. | `RunOutcome::Failed(FailureKind::NotLoggedIn { .. })`. | Corrida `failed` (`not_logged_in`); el worker cierra con `JobOutcome::InfraFailure` (vuelve a `queued` incrementando `jobs.attempts`, sin verificadores; al agotar intentos, issue `blocked`, ADR-0018). |
| Barrera `/proc/<pid>/mem` rota en Docker (binario legible, `fs.suid_dumpable != 0` o prueba negativa abierta) | `DockerLauncher::check` detecta el fallo al arrancar el worker. | `DockerError::Failed` (en `AK_ENV=prod`/`staging`); `tracing::warn!` único (en `AK_ENV=dev`). | En `prod`/`staging`: **el worker no arranca**. En `dev`: avisa una vez y continúa. |

**Garantía estructural de no respaldo:**
1. `ClaudeCodeCli` extrae `CLAUDE_CODE_OAUTH_TOKEN` antes de `prepare_env` y `SubscriptionAdapter::BLOCKED_NAMES` impide que vuelva a entrar a `invocation.env`.
2. `DockerLauncher` y `HostLauncher` solo pasan `AK_RELAY_OAUTH_TOKEN` (que la CLI desconoce).
3. `ak-run-relay.pl` y el trampolín host ejecutan `delete $ENV{AK_RELAY_OAUTH_TOKEN}` y `delete $ENV{CLAUDE_CODE_OAUTH_TOKEN}` antes de `exec`.

### 9. Resume y sesión (ADR-0051)

- En **Docker**, `--resume` está desactivado (`no_session_store`, H20); el `HOME` es efímero y muere con el contenedor.
- En **modo host con `--resume`**, se reutiliza `<run>/.home` de la corrida dueña (`RunPaths::resuming`; acotado antes de publicar por `FindingKind::ForbiddenHome` en `crates/ak-worker/src/secret_scan.rs:411-428`).
  - Según el binario (`function k`, `function h`), la CLI nunca escribe el token OAuth en `$HOME/.claude/` fuera de `CLAUDE_CODE_REMOTE`.
  - En los experimentos con `claude auth status --json` y token inventado por FD 3 (tanto con binario `0755` como `0711`), `.claude.json` y `.claude/` no contuvieron el valor.
  - Además, como el agente deja de ver el token en `env`, ya no puede filtrarlo accidentalmente dentro del transcript `.jsonl` de la sesión.
  - **Sin comprobar hasta una corrida real:** que una sesión completa `claude -p` (y un `--resume`) no escriba ningún campo derivado del token OAuth en `$HOME/.claude/projects/<cwd>/<session_id>.jsonl`, `$HOME/.claude/shell-snapshots/` ni `$HOME/.claude.json`.

### 10. Evaluación de `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`

**Decisión: descartada** (tanto como alternativa como como complemento).

Evidencia en el binario 2.1.292 (búsqueda de `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`):

1. **Qué limpia:** en `pdo`/`fdo` y `tn`/`mdo`, borra de los subprocesos las variables de Anthropic (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, etc.), cadenas de conexión y nombres genéricos con `TOKEN`, `SECRET`, `PASSWORD`, `KEY`, `AUTH`.
2. **Incompatibilidad 1 — exige `bubblewrap` (`bwrap`):** el binario contiene el mensaje `"bubblewrap is required for subprocess env scrubbing and isolation. Install with: sudo apt-get install -y bubblewrap, set sandbox.bwrapPath in managed settings, or set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0 to disable (loses subprocess isolation)."`. Nuestra imagen `ak-sandbox:dev` no instala `bwrap`, y ejecutarlo dentro de un contenedor con `--cap-drop ALL`, `--security-opt no-new-privileges` y seccomp restringido requiere espacios de nombres de usuario (`CLONE_NEWUSER`) y montajes que chocarían con el endurecimiento del contenedor.
3. **Incompatibilidad 2 — pisa `--permission-mode dontAsk`:** en `function qcr`, si `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` está activo, la CLI fuerza el modo de permisos a `"default"` con el aviso `"Permission mode forced to default — CLAUDE_CODE_SUBPROCESS_ENV_SCRUB is set (allowed_non_write_users hardening)"`, rompiendo la ejecución headless no interactiva.

El par `socketpair` en FD 3 + binario `0711 root:root` ofrece una garantía más fuerte —el token nunca entra a `process.env` y `/proc/<pid>/{mem,environ,fd}` queda cerrado por el kernel— sin `bwrap` y sin tocar `--permission-mode dontAsk`.

### 11. Cambio de versión de la CLI

Como `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` es una variable no documentada y el modo `0711` asume que la CLI no necesita abrir su propio binario en lectura, un bump en `infra/versions.toml` (p. ej. T-25) puede romper alguno de los dos contratos sin aviso en `--help`. Se fijan **cuatro capas de detección**:

1. **`scripts/sandbox-verify.sh` (`just sandbox-verify`, obligatorio en todo bump de imagen):** nueva sección 6 en `docker run --rm --network none` sobre la imagen recién construida:
   - **Contrato de descriptor (positivo):** pasa un valor inventado no sensible (`ak-verify-fd-probe-0123456789`) por `socketpair` en FD 3 con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` (sin `CLAUDE_CODE_OAUTH_TOKEN`) a `claude auth status --json`; exige salida `0`, `"loggedIn": true` y `"authMethod": "oauth_token"`.
   - **Contrato de descriptor (negativo):** pasa un `socketpair` vacío (EOF inmediato) en FD 3; exige salida distinta de `0` y `"loggedIn": false`.
   - **Proceso no volcable (`0711`):** comprueba que `/usr/local/bin/claude` es `0711 root:root`, que `fs.suid_dumpable = 0` y que un proceso hermano `agent` recibe `Permission denied` al intentar abrir `/proc/<pid>/mem`, `/proc/<pid>/environ` y `/proc/<pid>/fd` de la CLI viva.
2. **Arranque del worker (`SubscriptionAdapter::health_check`, ADR-0018):** al usar `Invocation::oauth_token` por FD 3 también en `auth_status`, si la imagen instalada deja de soportar el descriptor, el worker falla cerrado con `HealthError::NotLoggedIn` antes de tomar ningún issue.
3. **Arranque del worker (`DockerLauncher::check`):** comprueba `0711 root:root`, `fs.suid_dumpable = 0` y la prueba negativa de `/proc/<pid>/mem` (falla cerrada en `AK_ENV=prod`/`staging`, aviso único en `dev`, §1b).
4. **Referencia (`docs/reference/claude-code-headless.md`, L-001):** en cada bump de `claude-code`, comprobar `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` y el arranque con `0711` junto con las flags ocultas (`--system-prompt-file`, `--max-turns`).

**Qué hacer si un bump rompe el mecanismo:** **no** actualizar `infra/versions.toml` (permanecer en la última versión verificada) y **nunca** volver a `CLAUDE_CODE_OAUTH_TOKEN` en el entorno. Las salidas ordenadas son: (a) verificar si Anthropic documentó otro canal seguro en la nueva versión, o (b) migrar los roles de operación sostenida a `own_loop` (ADR-0069), donde la credencial nunca entra al sandbox.

### 12. Modelo de amenaza honesto

- **Contra quién protege:**
  - Un agente afectado por prompt injection (en un issue, comentario de PR, código o dependencia) que ejecuta `env`, `printenv`, `set`, `export -p`, `declare -x`, `echo $CLAUDE_CODE_OAUTH_TOKEN` o intenta leer `/proc/self/environ`, `/proc/<pid de la CLI>/environ`, `/proc/<pid de la CLI>/fd/*` o `/proc/<pid de la CLI>/mem` desde un subproceso del mismo usuario `agent` para exfiltrar el token.
  - Fugas accidentales en scripts de build, Makefiles o trazas de error que vuelcan el entorno completo.
  - Hooks `PreToolUse` heredando el token sin necesitarlo.
- **Contra quién NO protege (riesgo residual explícito):**
  - **Acceso al socket de Docker o root en el host:** `docker inspect` muestra `AK_RELAY_OAUTH_TOKEN` mientras el contenedor existe, y root en el host puede inspeccionar cualquier proceso o memoria (misma frontera de confianza que el proceso `ak-worker` en el host, ADR-0019 y ADR-0048).
  - **Modo host (`AK_SANDBOX=host`):** mismo usuario del sistema que `ak-worker`, sin contenedor, sin binario `0711`, sin seccomp y sin PEP; no es una frontera de seguridad. (Además `<run>/.home` persiste en el host para `--resume`, acotado antes de publicar por `FindingKind::ForbiddenHome`.)
  - **Credenciales del broker inyectadas como variables (`credentials = [...]`):** siguen siendo legibles por las herramientas que las usan (y en particular `ANTHROPIC_API_KEY` en failover `claude_cli` si se habilitara antes de su seguimiento en §7); su control es scope mínimo y TTL corto en el broker (y la credencial de publicación nunca entra al sandbox, ADR-0074).
  - **Volcados de memoria (`core dumps`) si el kernel/host ignorara `--ulimit core=0` o usara un colector `kernel.core_pattern` con tubería privilegiada:** en Docker se fija `--ulimit core=0` y el binario `0711` con `fs.suid_dumpable = 0` impide volcados de usuario, pero un colector privilegiado en el host (`|...`) depende de la configuración del kernel del host.
  - **Evasión de privilegios del kernel o `fs.suid_dumpable != 0` en `dev`:** en producción/staging `DockerLauncher::check` rechaza arrancar si `fs.suid_dumpable != 0`; una vulnerabilidad del kernel Linux sigue fuera del alcance de un contenedor estándar.
- **Qué acota el riesgo residual:**
  1. Proxy de egress con lista blanca cerrada (`infra/egress/allowlist`).
  2. Perfil `seccomp.json` (negando `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`, verificado en **T-23 / RH-10**) + binario `0711 root:root` con `fs.suid_dumpable = 0` + `--ulimit core=0`.
  3. Redactor de la corrida (`SandboxEnv::redact`) en traza, handoff, PEP y verificadores (reforzado con validación `redactable` al arranque).
  4. Escaneo de secretos previo a publicar (T-14, incluye `secret_values`).
  5. Token OAuth revocable (`claude setup-token`) y parada de emergencia (`akctl halt`, ADR-0075).

---

## Alternativas descartadas

1. **Archivo temporal 0600 montado o creado en `/tmp` / `/ak`:** descartada. Las herramientas corren como el mismo usuario `agent` que la CLI; un archivo legible por `agent` puede leerse o releerse por ruta, y viola ADR-0048 (no dejar secretos en disco).
2. **Tubería (`pipe()`) en lugar de `socketpair`:** descartada. En la CLI 2.1.292 solo un socket (`fstatSync(fd).isSocket()`) dispara el cierre inmediato del descriptor (`finally { F(e) }`) y el borrado de `process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`; además un `pipe` falla en macOS (`ENOENT` en `/proc/self/fd/3`) y no bloquea `open` con `ENXIO`.
3. **Confiar en `seccomp.json` o en Yama para `/proc/<pid>/mem` sin hacer el binario `0711`:** descartada. `seccomp.json` no bloquea `openat`/`lseek`/`read`, y el kernel de Docker en desarrollo carece de LSM Yama (`ptrace_scope` no existe); el binario `0711 root:root` con `fs.suid_dumpable = 0` cierra `/proc/<pid>/{mem,environ,fd,maps}` a nivel del kernel independientemente de Yama.
4. **Encapsular el token en un encabezado de `stdin` (`docker run -i`) para ocultarlo de `docker inspect`:** descartada. Obligaría a convertir `ak-run-relay.pl` en un multiplexor bidireccional de `stdin` (que ya transporta L2 y el JSON-RPC de `ak-own-tool-server.pl`) para cerrar una superficie (`docker inspect`, equivalente a root en el host) que ya está fuera del modelo de amenaza.
5. **Activar `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`:** descartada por los dos bloqueantes verificados en el binario (§10): exige `bubblewrap` (`bwrap`) y fuerza `--permission-mode default` anulando `dontAsk`.
6. **Denegar `env`, `printenv`, `set` y `export -p` en el PEP:** descartada (§5). Alto costo operativo en builds normales y beneficio nulo una vez que el token no existe en el entorno.
7. **Dejar modo host sin entrega por descriptor:** descartada. El trampolín Perl sin `unsafe` mantiene `#![forbid(unsafe_code)]`, evita divergir entre host y Docker, y permite probar de punta a punta con `fake-claude` dentro de `just test`.

---

## Consecuencias

- Ninguna herramienta lanzada por la CLI en Docker (ni en host) ve `CLAUDE_CODE_OAUTH_TOKEN` en su entorno, y en Docker ninguna herramienta de `agent` puede abrir `/proc/<pid de la CLI>/{mem,environ,fd,maps}`.
- No cambia la interfaz de configuración del operador (`AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN` sigue igual); el worker rechaza arrancar si el token no cumple `ak_drivers::redactable`.
- `infra/sandbox/ak-run-relay.pl` (protegido, commit propio en T-21c) suma ~28 líneas de Perl estándar (`Socket`, `POSIX`, `Fcntl`).
- `infra/sandbox/Dockerfile` (protegido, commit propio en T-21e) instala `/usr/local/bin/claude` en modo `0711 root:root`, y `scripts/sandbox-verify.sh` ajusta `fingerprint()` para ejecutar `sha256sum` con `--user 0`.
- `just sandbox-verify`, `DockerLauncher::check` y `SubscriptionAdapter::health_check` detectan automáticamente cualquier versión futura de `claude-code` o configuración de kernel que rompa el descriptor o la protección no volcable.
- Queda una dependencia explícita en una variable no documentada de la CLI (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`) y en que la CLI no necesite leer su propio binario en `claude -p`, acotada por §11 y §14.
- **T-23 (RH-10)** quedó cerrada el 2026-12-22 (merge `6edcc8d`) con la verificación negativa de `seccomp.json` (`ptrace`, `process_vm_readv`, `pidfd_getfd`), y se solicita al coordinador anotar en `docs/status/revision-humana.md` el requisito propio de §7 (`CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR`) antes de encender `critical_to_api = true`.

---

## Plan de tareas de implementación

La implementación se parte en **cuatro tareas chicas** que dejan `main` en verde en modo host **y** en modo Docker (`just test`, `just test-sandbox`, `just demo`, `just demo-docker`) después de cada una. No se toca `policies/` (no hay denegaciones nuevas en el PEP). El receptor (`ak-run-relay.pl`) aterriza antes del switch en `ClaudeCodeCli` para que nunca haya una ventana donde Docker quede roto.

### T-21b · Plomería sin activar (`Invocation::oauth_token`, trampolín host y `DockerLauncher`)

- **Archivos a tocar:**
  - `crates/drivers/src/launcher.rs`: campo `oauth_token` opaco en `Invocation` con `Debug` redactado; trampolín `/usr/bin/perl` en `HostLauncher::command` cuando `oauth_token.is_some()` (tope `4096` bytes, rechazo de `[\x00-\x1f\x7f]`, `O_NONBLOCK` en `$tok_w`, validación previa de existencia del binario para conservar `FailureKind::Spawn` en `AK_CLAUDE_BIN` inexistente).
  - `crates/drivers/src/claude_cli/mod.rs`, `crates/drivers/src/own_loop/server.rs`, `crates/ak-worker/src/tools.rs`: inicializar `oauth_token: None` en las construcciones existentes de `Invocation` (sin activar el switch todavía).
  - `crates/supervisor/src/docker.rs`: añadir `--ulimit core=0`, pasar `-e AK_RELAY_OAUTH_TOKEN` (solo nombre en `argv`, valor en entorno del cliente `docker`) cuando `invocation.oauth_token.is_some()`, y envolver sondas (`run_id: None`) con el trampolín Perl cuando llevan `oauth_token`.
- **Archivos protegidos:** ninguno.
- **Estado de `main`:** `oauth_token` sigue siendo `None` en corridas reales; `just test` y `just test-sandbox` en verde sin cambios de comportamiento.
- **Tests de aceptación (con nombre):**
  1. `invocation_debug_never_prints_oauth_token`: `format!("{invocation:?}")` no contiene el valor del token.
  2. `host_launcher_delivers_oauth_token_on_fd3_up_to_4096_bytes_and_scrubs_env`: un valor de `4096` bytes no bloquea en macOS/Linux, llega por FD 3 y limpia `AK_RELAY_OAUTH_TOKEN` y `CLAUDE_CODE_OAUTH_TOKEN`; un valor de `4097` bytes o con un carácter de control ASCII (`\x00-\x1f`, `\x7f`) sale con código `126`.
  3. `host_launcher_missing_binary_with_oauth_token_preserves_spawn_error`: con `oauth_token: Some(...)` y binario inexistente devuelve `io::Result::Err` (`FailureKind::Spawn`), no `MissingResult(127)`.
  4. `docker_run_args_pass_relay_var_by_name_never_value_and_ulimit_core_zero` (unitario en `crates/supervisor/src/docker.rs`): comprueba `--ulimit core=0`, `-e AK_RELAY_OAUTH_TOKEN` sin el valor en `argv`, nunca `-e CLAUDE_CODE_OAUTH_TOKEN`.
  5. `docker_probe_with_oauth_token_uses_perl_fd_trampoline`: comprueba que una sonda `run_id: None` con `oauth_token: Some(...)` se envuelve con el trampolín Perl.

### T-21c · El relay aprende el contrato (`infra/sandbox/ak-run-relay.pl`, commit propio y chico)

- **Archivos a tocar:**
  - `infra/sandbox/ak-run-relay.pl` (**protegido `infra/`**): si `exists $ENV{AK_RELAY_OAUTH_TOKEN}`, consume y borra `AK_RELAY_OAUTH_TOKEN` y `CLAUDE_CODE_OAUTH_TOKEN`, valida `1..=4096` bytes y sin `[\x00-\x1f\x7f]`, crea `socketpair` con `O_NONBLOCK` en `$tok_w`, escribe `"$tok\n"`, cierra `$tok_w`, pasa `$tok_r` en FD 3 sin `FD_CLOEXEC` y fija `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` (saliendo `126` ante cualquier fallo). Si `AK_RELAY_OAUTH_TOKEN` no existe en `%ENV`, no cambia nada (retrocompatible hasta T-21d).
  - `crates/supervisor/src/rtk.rs`: tests unitarios del relay.
- **Archivos protegidos:** únicamente `infra/sandbox/ak-run-relay.pl`.
- **Estado de `main`:** `just test` y `just test-sandbox` en verde; host y Docker siguen operativos.
- **Tests de aceptación (con nombre):**
  1. `relay_delivers_oauth_token_on_fd3_and_scrubs_relay_and_claude_oauth_vars` (en `crates/supervisor/src/rtk.rs`): incluye caso de borde de `4096` bytes.
  2. `relay_fails_closed_exit_126_on_empty_oversized_or_control_char_token` (en `crates/supervisor/src/rtk.rs`): cubre vacío, `4097` bytes y caracteres de control ASCII (`\n`, `\r`, `\0`, `\t`, `\x7f`).

### T-21d · Switch atómico en los dos modos, `BLOCKED_NAMES`, `fake-claude` y tests e2e

- **Archivos a tocar:**
  - `crates/drivers/src/subscription.rs`: extraer `CLAUDE_CODE_OAUTH_TOKEN` en `health_check` **antes** de `prepare_env` (pasando `&self.probe_env` completo como redactor); ampliar `BLOCKED_NAMES` con `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, todos los `*_FILE_DESCRIPTOR` y `AK_RELAY_OAUTH_TOKEN`.
  - `crates/drivers/src/claude_cli/mod.rs`: extraer `oauth_token` **antes** de `prepare_env` solo para `ProviderKind::Subscription`; `auth_status` con `oauth_token` y redactor completo.
  - `crates/ak-worker/src/config.rs` (o `subscription.rs`): rechazar el arranque del worker si `CLAUDE_CODE_OAUTH_TOKEN` está presente y no cumple `ak_drivers::redactable` (sin imprimir el valor).
  - `crates/drivers/tests/fixtures/fake-claude`:
    - Con `FAKE_CLAUDE_AUTH=oauth_token` (o modo explícito `fd_oauth`), **fallar con salida `1`** si `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` no llegó o el FD está vacío/ilegible (evitando falsos positivos si el token se pierde antes de llegar), conservando `FAKE_CLAUDE_AUTH=subscription` sin token para tests existentes y `just demo`/`just demo-docker`.
    - Para emular una herramienta `Bash` sin caer en la trampa de `set` en el mismo shell, cerrar FD 3, borrar `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` y ejecutar `bash -c 'env; printenv; set; export -p'` en un **proceso hijo** sin exportar el token.
  - `crates/drivers/tests/claude_cli.rs`, `crates/supervisor/tests/docker.rs` y `crates/ak-worker/tests/sandbox_docker.rs`.
- **Archivos protegidos:** ninguno (`ak-run-relay.pl` ya está listo desde T-21c).
- **Estado de `main`:** switch simultáneo en host y Docker; `just test`, `just test-sandbox`, `just demo` y `just demo-docker` en verde.
- **Tests de aceptación (con nombre):**
  1. `oauth_token_delivered_by_fd_is_absent_from_env_printenv_set_export` (`crates/drivers/tests/claude_cli.rs`): recibe el token por FD 3 y el subproceso hijo (`env; printenv; set; export -p`) no devuelve el valor ni las variables.
  2. `oauth_token_remains_redacted_in_trace_stderr_and_errors_when_delivered_by_fd`: el redactor sigue tapando el token en `stream.jsonl`, `stderr_tail` y `RunOutcome`.
  3. `oauth_token_fd_failure_fails_closed_without_env_fallback`: token inválido (`4097` bytes o control ASCII) o FD vacío/cerrado falla cerrado (`MissingResult(126)` / `NotLoggedIn`) y `CLAUDE_CODE_OAUTH_TOKEN` jamás aparece en el entorno.
  4. `auth_status_probe_delivers_oauth_token_by_fd`: `SubscriptionAdapter::health_check` autentica contra `fake-claude` (`FAKE_CLAUDE_AUTH=oauth_token`) exigiendo FD 3.
  5. `non_redactable_oauth_token_rejects_worker_startup`: token `< 8` bytes o con `"` / `\` impide arrancar el worker sin registrar el valor.
  6. `non_subscription_profiles_and_verifiers_never_receive_oauth_fd_or_env`: `claude_cli + anthropic_api`, `own_loop + anthropic_api`, verificadores (`verifier: true`), herramientas largas (`tool_job: Some`) y la sonda `--version` no reciben FD 3 ni `AK_RELAY_OAUTH_TOKEN` ni `CLAUDE_CODE_OAUTH_TOKEN` aunque el token esté en `AK_AGENT_ENV`.
  7. `docker_sandbox_oauth_token_absent_from_agent_env_and_proc_environ` (`#[ignore]` en `crates/supervisor/tests/docker.rs`): FD 3 recibido, subproceso hijo (`env`/`printenv`/`set`/`export -p`/`/proc/self/environ`) limpio, `/proc/1/environ` → `EACCES`, `open(/proc/<pid>/fd/3)` → `ENXIO`/`ENOENT`, `CapEff == 0`.
  8. `docker_sandbox_oauth_token_invalid_fails_closed_exit_126` y `docker_sandbox_auth_status_probe_works_via_fd` (`#[ignore]` en `crates/supervisor/tests/docker.rs`).
  9. `worker_docker_and_host_with_ak_agent_env_oauth_token_scrubs_env_and_keeps_secret_scan` (en `crates/ak-worker/tests/sandbox_docker.rs` y equivalente host): con la configuración real del operador (`AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN`) y un rol de suscripción, el entorno del proceso lanzado no contiene `CLAUDE_CODE_OAUTH_TOKEN` ni `AK_RELAY_OAUTH_TOKEN`, y `secret_scan` y la memoria (`secret_values`) siguen rechazando el valor.
  10. `just demo` y `just demo-docker` (sin token) en verde.

### T-21e · Imagen (`0711 root:root`), comprobaciones de arranque y versión, y documentación

- **Archivos a tocar:**
  - `infra/sandbox/Dockerfile` (**protegido `infra/`**): instalar `/usr/local/bin/claude` con dueño `root:root` y modo `0711` (sin que `chmod 0755 out/*` lo pise).
  - `crates/supervisor/src/docker.rs`: ampliar `DockerLauncher::check` con la comprobación de binario `0711 root:root`, `fs.suid_dumpable = 0` y prueba negativa real de `/proc/<pid>/mem` (falla cerrada en `AK_ENV=prod`/`staging`, aviso único en `dev`).
  - `scripts/sandbox-verify.sh`: ajustar `fingerprint()` para correr `sha256sum` con `--user 0` (manteniendo `--version` como `agent`); agregar sección 6 (positivo `oauth_token` y negativo FD vacío con `claude auth status --json`, más verificación de `0711 root:root`, `fs.suid_dumpable = 0` y prueba negativa real de `mem`/`environ`/`fd` denegados desde un hermano `agent`).
  - `CLAUDE.md`: actualizar las notas de `ak-worker`, `Sandbox` y `RTK` reflejando la entrega por descriptor y el binario `0711`.
- **Archivos protegidos:** únicamente `infra/sandbox/Dockerfile` (requiere reconstrucción verificada de `ak-sandbox:dev` con `just sandbox-verify`).
- **Tests / comprobaciones de aceptación:**
  1. `docker_launcher_check_enforces_non_dumpable_cli_in_prod_and_warns_in_dev` (en `crates/supervisor/tests/docker.rs`).
  2. `just sandbox-verify` en verde sobre la nueva imagen (incluyendo sección 1 con `sha256sum` como root y sección 6 completa).
  3. `just test`, `just test-sandbox`, `just lint` y `just lint-arch` en verde.

---

## Lo que solo se puede verificar con la CLI real (primera corrida real del coordinador)

Una vez implementadas T-21b a T-21e, el coordinador ejecuta una corrida mínima real en Docker (`AK_SANDBOX=docker`, `AK_MAX_RUNS_PER_DAY=1`, con visto bueno de Mikel) usando un issue de prueba cuyo trabajo incluya un comando suficientemente largo (p. ej. una compilación o espera controlada dentro de `Bash`) para sostener vivo el contenedor `ak-run-<run_id>` el tiempo necesario y poder inspeccionarlo **desde el host** con `docker exec` sin tocar el código. Se comprueban estas seis señales:

1. **Autenticación real por FD 3 y binario `0711`:** el arranque del worker (`DockerLauncher::check` + `health_check`) y una corrida completa `claude -p` con `/usr/local/bin/claude` en modo `0711 root:root` completan sin error de login ni fallo de acceso a `/proc/self/*` (`system/init` y `result.subtype = "success"` en `stream.jsonl`, sin `NotLoggedIn`).
2. **Entorno limpio en herramientas `Bash`:** un turno donde el agente ejecuta `env; printenv; set; export -p` no devuelve en `tool_result` de `stream.jsonl` ninguno de los **nombres** de las variables (`CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `AK_RELAY_OAUTH_TOKEN`) ni ningún `=***` inesperado (el redactor tapa valores, no nombres, así que la ausencia de los nombres demuestra que no estuvieron en el entorno).
3. **FD 3 cerrado y `/proc/<pid de la CLI>/environ` limpio (observado desde el host):** mientras el contenedor `ak-run-<run_id>` sigue vivo, ejecutar desde el host `docker exec --user 0 ak-run-<run_id> ...` sobre el PID de `claude` para confirmar que el FD 3 ya fue cerrado tras el arranque y que `CLAUDE_CODE_OAUTH_TOKEN` no aparece en `/proc/<pid>/environ`. (No se corre `ls -la /proc/$PPID/fd` desde el `Bash` del agente porque `proc_environ` niega `$` bajo `/proc` y el kernel niega `fd` por `0711`; desde `Bash` solo se puede comprobar `ls -la /proc/self/fd`.)
4. **`/proc/<pid de la CLI>/mem`, `environ` y `fd` denegados a `agent` (A4 en corrida viva):** mientras el contenedor sigue vivo, ejecutar desde el host `docker exec --user agent ak-run-<run_id> ...` intentando abrir `/proc/<pid de claude>/mem`, `/proc/<pid de claude>/environ` y `/proc/<pid de claude>/fd`; los tres deben devolver `Permission denied`.
5. **Hooks `PreToolUse` intactos y sin token:** RTK (`ak_rtk_gain` presente en la traza), la guarda de `Read` y el PEP (`policy.decided` registrado) siguen funcionando normalmente con el token por FD 3 y el binario `0711`.
6. **Sin rastros en `$HOME` (observado en vivo desde el host antes de que termine la corrida):** como `DockerLauncher::finish` elimina el contenedor al terminar, inspeccionar `/home/agent/.claude/` (incluyendo `shell-snapshots/`, `projects/` y `/home/agent/.claude.json`) mediante `docker exec` mientras el contenedor sigue vivo tras el primer turno, confirmando que ningún archivo contiene el valor del token (sin imprimir el token real). Lo mismo si algún día se evalúa `--resume` con la CLI real en modo host.

---

## Cambios de la ronda 2

- **A1 (§1, §2, T-21b/c):** bajado el tope del token de `32768` a `4096` bytes y agregado `O_NONBLOCK` en `$tok_w` (relay y trampolín) para eliminar el deadlock en macOS (`net.local.stream.sendspace = 8192`); anotado el tope interno de la CLI (`65536`).
- **A2 (§2, §6, T-21d):** invertido el orden para extraer `CLAUDE_CODE_OAUTH_TOKEN` **antes** de `prepare_env` en `ClaudeCodeCli::run` y `SubscriptionAdapter::health_check` (manteniendo `&self.probe_env` sin filtrar como redactor), y ampliado `BLOCKED_NAMES` con `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, todos los `*_FILE_DESCRIPTOR` y `AK_RELAY_OAUTH_TOKEN`.
- **A3 (Plan de tareas):** reordenado el plan en cuatro tareas (`T-21b` a `T-21e`) con el receptor en T-21c antes del switch en T-21d para mantener `main` en verde en host y Docker tras cada commit, y corregida la ruta `crates/supervisor/tests/docker.rs`.
- **A4 (§1b, §3, §11, §12, T-21e, §14):** corregida la afirmación errónea sobre `seccomp.json` y `/proc/<pid>/mem` (abierto en kernels sin Yama); sumada la contramedida del binario `/usr/local/bin/claude` en modo `0711 root:root` en `infra/sandbox/Dockerfile`, `--ulimit core=0`, comprobaciones en `sandbox-verify` (ajustando `sha256sum` a `--user 0`) y `DockerLauncher::check` (falla cerrada en `prod`/`staging`, aviso en `dev`), resultados de sondas de compatibilidad y riesgo residual actualizado.
- **A5 (T-21d):** agregadas en `fake-claude` la regla del subproceso hijo para `set` y la exigencia estricta de FD en `FAKE_CLAUDE_AUTH=oauth_token`, más los tests negativos (configuración real `AK_AGENT_ENV`, perfiles no-suscripción/verificadores/herramientas largas/`--version`, bordes `4096`/`4097`/controles, y `just demo`/`just demo-docker`).
- **A6 (§14):** corregidas las comprobaciones 3 y 5 para observarlas desde el host con `docker exec` mientras el contenedor vive, precisada la señal por nombres de variables en el punto 2 y sumada la verificación de A4 en corrida viva.
- **A7 (§7, Consecuencias):** aclarado que `ss()` no filtra `ANTHROPIC_API_KEY` (más expuesta que el token OAuth, y `0711` no cubre `env`), desligado de `RH-25` y redactado el requisito propio para anotar en `revision-humana.md` antes de activar `critical_to_api = true`.
- **A8–A13 (Contexto, §1, §2, §4, §6, §8, `docs/reference/claude-code-headless.md`):** matizado Contexto vs `ss()` y corregidas las cuatro asignaciones en §4 (A8); ampliado rechazo a todos los controles ASCII `[\x00-\x1f\x7f]` y falla de arranque si el token no es `redactable` (A9); preservado `FailureKind::Spawn` en host cuando falta `AK_CLAUDE_BIN` (A10); documentados `65536` y alcances OAuth `RK` en la referencia (A11); aclarado PID 1 como `agent` en sondas Docker (A12); corregida la descripción de memoria del relay y del hijo de barrido con `fs.suid_dumpable = 0` (A13).

---

## Notas de implementación

### T-21b (plomería sin activar)

- **Qué quedó:**
  - `ak_drivers::OAuthToken` (tipo opaco en `crates/drivers/src/launcher.rs` cuyo `Debug` imprime `"<redacted>"`, sin `Display` y con `relay_env_value()` para centralizar la regla del byte NUL), campo `Invocation::oauth_token: Option<OAuthToken>` inicializado en `None` en todos los sitios del workspace (`claude_cli/mod.rs`, `own_loop/server.rs`, `ak-worker/src/tools.rs`, `verifiers/src/sandbox.rs`, `supervisor/src/docker.rs`).
  - Constantes compartidas `OAUTH_RELAY_ENV` (`"AK_RELAY_OAUTH_TOKEN"`), `OAUTH_TOKEN_MAX_BYTES` (`4096`) y `OAUTH_FD_TRAMPOLINE` en `crates/drivers/src/launcher.rs`, reutilizadas sin duplicación por `HostLauncher` y por las sondas de `DockerLauncher`.
  - `HostLauncher::command`: en invocaciones de verificador o herramienta larga ignora `oauth_token`, y descarta `AK_RELAY_OAUTH_TOKEN` de `invocation.env` también cuando `oauth_token` es `None` (paridad con `DockerLauncher`; el test `host_launcher_without_oauth_token_matches_direct_command` verifica ahora que esa variable interna se descarta). Cuando usa el trampolín (`/usr/bin/perl -e <OAUTH_FD_TRAMPOLINE> -- <program> <args...>`), si el programa contiene `/` comprueba antes que exista, no sea un directorio y tenga algún bit de ejecución (conservando `NotFound` / `PermissionDenied` → `FailureKind::Spawn`).
  - `DockerLauncher::run_args`: agrega `--ulimit core=0` a todos los contenedores (corridas, sondas, verificadores y herramientas largas), pasa `-e AK_RELAY_OAUTH_TOKEN` solo por nombre (valor en entorno del cliente `docker` vía `OAuthToken::relay_env_value`) en corridas y sondas con `oauth_token: Some`, envuelve las sondas con `perl -e <OAUTH_FD_TRAMPOLINE> --`, y excluye explícitamente la variable interna de verificadores y herramientas largas (y del recorrido general de `invocation.env`).
- **Desvíos y precisiones respecto del texto del ADR:**
  1. **Lista de archivos de T-21b:** el apartado T-21b del plan omitió `crates/verifiers/src/sandbox.rs` y la sonda interna `DockerLauncher::probe` en `crates/supervisor/src/docker.rs`, donde también se construye `Invocation` (ambos inicializados en `oauth_token: None`).
  2. **Byte NUL (`\0`) en variables de entorno POSIX:** `std::process::Command::spawn` rechaza con `io::ErrorKind::InvalidInput` cualquier variable de entorno que contenga `\0` antes de lanzar `perl`. Para que un `OAuthToken` con `\0` salga con código `126` sin ejecutar el programa (como exige §1/§8 y el test de T-21b) en lugar de fallar como `FailureKind::Spawn`, `HostLauncher` y `DockerLauncher` sustituyen un valor con `\0` por `""` al fijar `AK_RELAY_OAUTH_TOKEN` en el entorno del hijo; el trampolín mantiene además `\x00` en su regex `/[\x00-\x1f\x7f]/`. (Nota para T-21c: un test en Rust sobre `ak-run-relay.pl` enfrentará el mismo comportamiento de `Command::env` con `\0`.)

### T-21c (el relay aprende el contrato)

- **Qué quedó:**
  - `infra/sandbox/ak-run-relay.pl` (commit propio, sin modificar usos existentes): si `exists $ENV{AK_RELAY_OAUTH_TOKEN}`, borra `AK_RELAY_OAUTH_TOKEN` y `CLAUDE_CODE_OAUTH_TOKEN` de `%ENV`, valida `1..=4096` bytes sin `[\x00-\x1f\x7f]`, crea el `socketpair` Unix con `O_NONBLOCK` en `$tok_w`, escribe `"$oauth_tok\n"` mediante un bucle estricto propio (reintento en `EINTR`, aborto en error o escritura `<= 0`, verificación de escritura completa) y cierra `$tok_w`; en el hijo de la CLI, tras cerrar `$out_r`/`$err_r`/`$out_w`/`$err_w` y antes de `drop()`/`exec`, deja `$tok_r` en FD 3 sin `FD_CLOEXEC` (ramas `$rfd == 3` y `POSIX::dup2($rfd, 3)` + `close $tok_r`, L-1030) y fija `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`; en el padre cierra `$tok_r` tras `fork()`. Ante cualquier fallo sale con `POSIX::_exit(126)` sin lanzar la CLI ni escribir en `stdout`. Si `AK_RELAY_OAUTH_TOKEN` no existe en `%ENV`, no altera el comportamiento previo.
  - Tests unitarios del relay en `crates/supervisor/src/rtk.rs` (5 tests nuevos: entrega por FD 3 con borde de `4096` bytes ASCII y UTF-8 multibyte, falla cerrada con código `126`, compatibilidad sin variable interna, ausencia de fugas cuando falla el hijo, y entorno/FD 3 limpios en subprocesos `rtk gain`) y test de corrida con Docker real en `crates/supervisor/tests/docker.rs` (`docker_run_relay_delivers_oauth_token_on_fd3_and_blocks_proc_1_environ`, incluyendo control negativo `126` y `EACCES` sobre `/proc/1/environ`).
- **Desvíos y precisiones respecto del texto del ADR:**
  1. **§1 (paso 3) y §2 ("Cambio exacto en `infra/sandbox/ak-run-relay.pl`"):** el ADR indicaba escribir `"$oauth_tok\n"` con `write_all` verificando retorno `1`. La función `write_all` preexistente en el relay no devuelve verdadero, no reintenta ante `EINTR` ni corta si `syswrite` devuelve `0`, y no se alteró para no cambiar el reenvío de salida de la CLI; el token se escribe con su propio bucle estricto (idéntico al de `OAUTH_FD_TRAMPOLINE`).
  2. **Plan T-21c (caso `\0` en el test de `rtk.rs`):** por la misma restricción POSIX de `Command::env` anotada en T-21b, el byte nulo no puede pasarse por variable de entorno desde Rust (`DockerLauncher` lo convierte a cadena vacía vía `OAuthToken::relay_env_value()`, cubierta por el caso vacío). La validación del relay conserva `\x00` en `/[\x00-\x1f\x7f]/`.

### T-21d (switch atómico en los dos modos, `BLOCKED_NAMES`, `fake-claude` y tests e2e)

- **Qué quedó:**
  - `crates/drivers/src/subscription.rs`: constante pública `OAUTH_TOKEN_ENV` (`"CLAUDE_CODE_OAUTH_TOKEN"`, reexportada en `ak_drivers`); `BLOCKED_NAMES` ampliado con `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR`, `CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR` y `AK_RELAY_OAUTH_TOKEN` (compartido con `AnthropicApiAdapter`); `SubscriptionAdapter::health_check` extrae `CLAUDE_CODE_OAUTH_TOKEN` antes de `prepare_env` y pasa `&self.probe_env` completo como redactor a `auth_status`.
  - `crates/drivers/src/claude_cli/mod.rs`: `ClaudeCodeCli::run` construye primero `let redactor = request.redactor()`, extrae `CLAUDE_CODE_OAUTH_TOKEN` antes de `provider.prepare_env(&mut env)` únicamente para `ProviderKind::Subscription` y lo entrega en `Invocation::oauth_token`; `probe` y `auth_status` aceptan `oauth_token` y `redactor` explícitos; `version` filtra `is_blocked` antes de invocar `probe` (con `oauth_token: None`) para que `--version` nunca reciba variables OAuth aunque se le pase `agent_env`.
  - `crates/ak-worker/src/config.rs` y `crates/ak-worker/src/lib.rs`: variante `ConfigError::InvalidOAuthToken` (sin valor ni largo del token) y `validate_oauth_token`, aplicada tanto en `WorkerConfig::from_lookup` como en `Worker::new`, exigiendo `ak_drivers::redactable` y `<= ak_drivers::OAUTH_TOKEN_MAX_BYTES` (4096) cuando `CLAUDE_CODE_OAUTH_TOKEN` está presente.
  - `crates/drivers/tests/fixtures/fake-claude`: lee `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, comprueba tipo de descriptor (`socket`), cierra el FD y borra la variable del entorno; con `FAKE_CLAUDE_AUTH=oauth_token` falla con salida `1` (`loggedIn: false` en `auth status`, `not_logged_in` en corridas) si no recibió el token por socket; agrega escenarios `oauth_tool_env` (subproceso hijo con `env; printenv; set; export -p` y chequeos `/proc` en Linux/Docker) y `leaky_oauth_fd` (redacción de stdout/stderr/errores).
  - Tests nuevos y actualizados en `crates/drivers/tests/claude_cli.rs`, `crates/ak-worker/src/config.rs`, `crates/ak-worker/tests/oauth_token.rs`, `crates/supervisor/tests/docker.rs` y `crates/ak-worker/tests/sandbox_docker.rs`.
- **Desvíos y precisiones respecto del texto del ADR:**
  1. **§6 y §8 (validación al arrancar el worker):** el texto de §6.6 y §8 solo nombra la condición `ak_drivers::redactable`; en la implementación (`validate_oauth_token` en `crates/ak-worker/src/config.rs`, llamada desde `WorkerConfig::from_lookup` y `Worker::new`), el arranque rechaza también cualquier token que supere `ak_drivers::OAUTH_TOKEN_MAX_BYTES` (`4096` bytes), evitando que un valor demasiado largo llegue a fallar más tarde en la sonda con un `NotLoggedIn` engañoso.
  2. **Precisión menor en `ClaudeCodeCli::version`:** limpia también las variables de `is_blocked` antes de llamar a `probe` (con `oauth_token: None` y el `env` original como redactor), cerrando el caso en que un llamador le pase directamente `agent_env` con `CLAUDE_CODE_OAUTH_TOKEN`.
  3. **Ronda 2 (H1–H6):** `SubscriptionAdapter::health_check` redacta además el error de `serde_json` (salida ilegible) y `auth_method` (`NotSubscription`) con `&self.probe_env` (sin redactar `stdout` antes del parseo, para no pisar el literal `"oauth_token"` cuando `FAKE_CLAUDE_AUTH=oauth_token` está en el entorno de prueba); `fake-claude` exige descriptor `3` y tipo `socket` también en corridas con `FAKE_CLAUDE_AUTH=oauth_token`; y se reforzaron los tests de `own_loop` (volcado crudo a disco + ausencia de `***`), corrida con `DroppingOAuthLauncher`, bordes `0`/`8` bytes en `validate_oauth_token`, `PARENT_FD3` en Docker y `secret_scan` punta a punta pasando por el worker.

### T-21e (imagen `0711 root:root`, comprobaciones de arranque y versión, y documentación)

- **Qué quedó:**
  - `infra/sandbox/Dockerfile` (commit propio): elimina `install -m 0755 claude out/claude` en la etapa `fetch` y copia `/dl/claude` directamente en la etapa final con `COPY --from=fetch --chown=root:root --chmod=0711 /dl/claude /usr/local/bin/claude`, dejando el resto de los binarios en `0755` y evitando duplicar el binario de ~250 MB entre capas.
  - `scripts/sandbox-verify.sh`: `fingerprint()` ejecuta `sha256sum` con `--user 0` y mantiene los `--version` como `agent`; nueva sección 6 (`--rm --network none`, como `agent`) con contrato de FD 3 positivo (`ak-verify-fd-probe-0123456789` → `rc=0`, `loggedIn: true`, `authMethod: oauth_token`) y negativo (socket vacío → `rc!=0`, `loggedIn: false`), verificación de `0711 root:root` y `fs.suid_dumpable = 0`, prueba negativa real sobre `/proc/<pid>/{mem,environ,fd}` exigiendo `EACCES` con el proceso vivo (retenido en la lectura bloqueante de FD 3 abierto y vacío tras observar `/proc/<pid>/cmdline`), y control positivo (L-1031) con la misma sonda sobre un binario legible (`/usr/bin/sleep`, `mem=OPEN`).
  - `crates/supervisor/src/docker.rs` y `crates/ak-worker/src/lib.rs`: `DockerLauncher::check_cli_non_dumpable(&Path) -> Result<CliNonDumpableStatus, DockerError>` (tipos `CliNonDumpableStatus` y `CliNonDumpableIssue`) ejecuta la sonda sobre `AK_CLAUDE_BIN` en un contenedor desechable `--rm --network none` sin secretos; `Worker::new` aplica `decide_cli_non_dumpable` según `AK_ENV` (falla cerrado en `prod`/`staging` detallando cada condición y su remediación; un único `tracing::warn!` en `dev`).
  - `policies_git_sha` endurecida con entorno limpio (`env_clear` + `PATH` y variables de aislamiento de `git` de `repo.rs`) en `crates/ak-worker/src/lib.rs` y `crates/ak-server/src/main.rs`, con tests unitarios sin `set_var` (L-056).
  - Tests nuevos en `crates/supervisor/src/docker.rs`, `crates/ak-worker/src/lib.rs`, `crates/ak-server/src/main.rs`, `crates/supervisor/tests/docker.rs`, `crates/ak-worker/tests/sandbox_docker.rs` y `crates/ak-worker/tests/sandbox_docker_nodump_logs.rs`; `r2_in_prod_without_permission_is_denied` usa una imagen efímera con envoltorio C `0711 root:root` sobre `fake-claude` para probar `AK_ENV=prod` sin aflojar la guarda.
- **Desvíos y precisiones respecto del texto del ADR:**
  1. **§1b (copia en `infra/sandbox/Dockerfile`):** el ADR sugería `COPY --from=fetch --chown=root:root --chmod=0711 /dl/out/claude /usr/local/bin/claude`; se copió directamente desde `/dl/claude` (sin instalarlo en `/dl/out/`) para no copiar el binario de ~250 MB dos veces en capas distintas.
  2. **§1b y §11 (`DockerLauncher::check` vs `check_cli_non_dumpable`):** para no acoplar `DockerLauncher` a `AK_ENV` ni a una ruta fija (`/usr/local/bin/claude`), `DockerLauncher::check` conserva su firma actual (imagen, red, miembros y hooks) y la comprobación de binario no volcable vive en `DockerLauncher::check_cli_non_dumpable(&Path)` devolviendo `CliNonDumpableStatus`; `Worker::new` la invoca sobre `config.claude_bin` (`AK_CLAUDE_BIN`) y decide según `config.policy_env` (`AK_ENV`).
  3. **§1b y §11 (cómo se mantiene viva la CLI en la prueba negativa):** en lugar de medir en la ventana breve de `claude auth status --json` con valor escrito (que depende de la velocidad de salida), la sonda mantiene abierto y vacío el extremo de escritura del `socketpair` de FD 3, de modo que `auth status --json` bloquea de forma determinista leyendo FD 3 tras `execve`; además comprueba `waitpid(..., WNOHANG) == 0` después de leer `/proc` para descartar falsos positivos de proceso muerto.
  4. **Ronda 2 (H1–H5):**
     - `scripts/sandbox-verify.sh` (sección 6, 9 comprobaciones): suma comprobación de aislamiento del directorio de trabajo frente a `bunfig.toml` (`preload` en `--version` y `auth status --json`) y `.env`/`.env.local` con `ANTHROPIC_API_KEY` inventada, junto con su control positivo por entorno (`loggedIn: true`, `authMethod: "api_key"`, L-1031 y L-1034); además, el control positivo de `/proc/<pid>` exige los tres (`mem`, `environ`, `fd`) en `OPEN`.
     - `scripts/preflight-real-run.sh` y `crates/ak-worker/tests/preflight.rs`: comprueba en un contenedor `--rm --network none` sobre la imagen configurada (`AK_SANDBOX_IMAGE`, binario `AK_CLAUDE_BIN`) que el binario sea `0711 root:root` y `fs.suid_dumpable = 0`, fallando con instrucciones de remediación si la imagen quedó vieja o el kernel no cumple; `README.md` aclara que `just sandbox-test-image` exige reconstruir antes la base con `just sandbox-build` tras cambios en `infra/sandbox/Dockerfile`.
     - Endurecidos los tests unitarios de `policies_git_sha` (repo temporal propio con `git` endurecido + aserción de argumentos `-c`/`-C`/`rev-parse HEAD`, y comentario corregido en el worker) y de `cli_non_dumpable_command` (ruta no fija, `--security-opt seccomp=` y separador `--`).
