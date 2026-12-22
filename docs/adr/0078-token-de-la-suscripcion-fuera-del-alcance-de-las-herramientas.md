# ADR-0078 · El token de la suscripción fuera del alcance de las herramientas

Estado: propuesta · Fecha: 2026-12-22 · Plan: T-21a (`docs/status/plan-2026-12-17.md`, Etapa 3 · RH-08 (c), H15) · Extiende ADR-0018, ADR-0019, ADR-0029, ADR-0045, ADR-0046, ADR-0048 y ADR-0051

## Contexto

Hoy la CLI de Claude Code (`claude-code = "2.1.292"`, fijada en `infra/versions.toml`) recibe el token de la suscripción (`claude setup-token`) por la variable de entorno `CLAUDE_CODE_OAUTH_TOKEN`, declarada en `AK_AGENT_ENV` (`crates/ak-worker/src/config.rs:76-78,451-480`, ADR-0018). En modo Docker, `DockerLauncher` pasa cada variable del agente con `-e NOMBRE` (`crates/supervisor/src/docker.rs:542-553`), y el relay `infra/sandbox/ak-run-relay.pl` baja de `root` a `agent` y hace `exec` de la CLI heredando todo `%ENV` (`infra/sandbox/ak-run-relay.pl:79-80`).

Consecuencia (H15 en `docs/status/revision-humana.md:387-393`): cualquier herramienta que la CLI lance dentro del sandbox (en particular `Bash`) hereda `CLAUDE_CODE_OAUTH_TOKEN`. Un agente que ejecute `env`, `printenv`, `set`, `export -p` o `echo $CLAUDE_CODE_OAUTH_TOKEN` lee el token en claro y puede llevarlo al modelo, a un archivo del repositorio o —en cuanto se abra el proxy de egress a registros de paquetes (T-26, ADR-0076) o a GitHub— exfiltrarlo hacia un destino permitido. Hoy se acepta de forma temporal porque la única salida de red es `api.anthropic.com` y la traza se redacta; **antes de abrir el egress hay que cerrarlo**.

La guarda fija `ak_policy::guards::proc_environ` (`crates/policy/src/guards.rs:1-131`, ADR-0045) solo bloquea por texto la lectura de `/proc/*/environ` y no impide `env` ni `printenv`.

### Evidencia recopilada sobre la CLI 2.1.292 (sin ejecutar el modelo ni usar tokens reales)

Toda afirmación sobre la CLI en este documento indica su fuente: **(a) búsqueda de texto en el binario `/usr/local/bin/claude`** dentro de `docker run --rm --network none ak-sandbox:dev` (coordinador + ampliación en esta tarea), **(b) experimento con `claude auth status --json`** en contenedores desechables `--network none` con valores inventados que no se parecen a un token real, **(c) código del repositorio**, o **(d) sin comprobar hasta la primera corrida real**.

Hallazgos clave (detallados en `docs/reference/claude-code-headless.md`):

1. **Soporte de descriptor heredado (búsqueda en el binario: `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `wellKnownPath:dRe,label:"OAuth token"`):** al arrancar fuera del modo remoto (`!CLAUDE_CODE_REMOTE`), la función `L0()` llama a `D({envVar:"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", wellKnownPath:dRe, label:"OAuth token", getCached:JG, setCached:TW, skipInReviewOrigin:!0})`: lee el token una vez y lo guarda en memoria (`TW` / `JG`).
2. **Precedencia (búsqueda en el binario: `cmr`):** `ANTHROPIC_AUTH_TOKEN` → `CLAUDE_CODE_OAUTH_TOKEN` → `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` → `apiKeyHelper` → perfil → `claude.ai`. Si `CLAUDE_CODE_OAUTH_TOKEN` está definida en el entorno, **gana** sobre el descriptor; por eso debe estar ausente del entorno de la CLI.
3. **Diferencia decisiva entre socket (`socketpair`) y tubería (`pipe`/FIFO) (búsqueda en el binario: `function D(`, `function lbr(`, `readInheritedFdSync`):**
   - `lbr(fd)` comprueba `fstatSync(fd).isSocket()`.
   - **Si el descriptor es un socket (`lbr(fd) === true`)** y `!CLAUDE_CODE_REMOTE && typeof process.send !== "function"`: la CLI lee directamente del descriptor hasta `\n` o EOF (`Uhs` → `he` → `ie(..., {untilNewline:!0})`), **cierra el descriptor en el `finally`** (`finally { F(e) }`), y **borra la variable del entorno** (`delete process.env[e], eUn(e)`).
   - **Si el descriptor es una tubería (`pipe`/FIFO) o archivo regular (`lbr(fd) === false`):** la CLI cae en la rama que abre `/proc/self/fd/${fd}` (`I4e`), lo cual **deja el descriptor original abierto** y **no borra** `process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`.
4. **Sin persistencia en disco fuera del modo remoto (búsqueda en el binario: `function k(`):** `k()` escribe `/home/claude/.claude/remote/.oauth_token` **únicamente** si `CLAUDE_CODE_REMOTE` es verdadero (`if (!a.CLAUDE_CODE_REMOTE) return;`).
5. **Confirmación experimental con token inventado (`claude auth status --json`, `--network none`):**
   - Con `socketpair` (`AF_UNIX`, `SOCK_STREAM`) en FD 3 y `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` (sin `CLAUDE_CODE_OAUTH_TOKEN`): responde `{"loggedIn":true,"authMethod":"oauth_token","apiProvider":"firstParty",...}` con código de salida `0`, y `grep` sobre el `$HOME` temporal no encuentra el valor inventado en ningún archivo.
   - Con `pipe` y con archivo regular: también responde `loggedIn: true`, `authMethod: "oauth_token"`, salida `0`.
   - Con `socketpair` vacío (EOF inmediato), descriptor cerrado (`99`) o valor no numérico (`notanumber`): responde `{"loggedIn":false,"authMethod":"none",...}` con código de salida `1`.
   - Mismo experimento con `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR=3` sobre `socketpair`: responde `{"loggedIn":true,"authMethod":"api_key","apiKeySource":"ANTHROPIC_API_KEY",...}` con salida `0` y sin rastros en `$HOME`.

---

## Decisión

Entregar `CLAUDE_CODE_OAUTH_TOKEN` a la CLI de Claude Code exclusivamente a través de un **par de sockets Unix (`socketpair(AF_UNIX, SOCK_STREAM)`) heredado en el descriptor de archivo 3**, anunciándolo con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` y eliminando `CLAUDE_CODE_OAUTH_TOKEN` del entorno de la CLI.

### 1. Mecanismo: `socketpair` en FD 3 (no archivo regular ni tubería)

- **Tipo de descriptor:** par de sockets Unix anónimos (`AF_UNIX`, `SOCK_STREAM`, `PF_UNSPEC`), creado por el proceso lanzador inmediato (`ak-run-relay.pl` en Docker; trampolín Perl mínimo en sondas y modo host).
- **Por qué `socketpair` y no archivo regular:** las herramientas corren con el **mismo usuario** (`agent`, uid 10001) que la CLI. Un archivo regular abierto en la CLI (aunque estuviera desenlazado) puede releerse por `/proc/<pid de la CLI>/fd/<n>`. Un socket Unix, en cambio, no puede reabrirse por `/proc/<pid>/fd/<n>` en Linux (`open` devuelve `ENXIO`, la misma propiedad que ADR-0029 D3 ya usa para stdout/stderr) y su búfer de recepción se vacía al leerse.
- **Por qué `socketpair` y no `pipe` (FIFO):** según la lectura del binario 2.1.292 (`function D` + `lbr`), únicamente cuando `fstatSync(fd).isSocket()` es verdadero la CLI cierra el descriptor al terminar de leerlo (`finally { F(e) }`) y ejecuta `delete process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`. Una tubería (`pipe`) funcionaría para autenticar, pero dejaría el descriptor abierto y la variable en `process.env`.
- **Número de descriptor:** **FD 3**, fijo y determinista (`0` stdin para L2, `1` stdout para `stream-json`, `2` stderr, `3` lectura del token).
- **Ciclo de vida exacto:**
  1. Antes de `fork`/`exec`, el lanzador valida que el token no esté vacío, tenga largo `<= 32768` bytes (holgadamente por debajo del búfer mínimo de `AF_UNIX` en Linux y del tope `uRe` de la CLI) y no contenga `\n`, `\r` ni `\0` (la CLI lee hasta `\n` o EOF). Si no cumple, aborta con código `126` (falla cerrada).
  2. Crea el `socketpair($tok_r, $tok_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC)`.
  3. Escribe `"$token\n"` completo en `$tok_w` (`write_all`, comprobando escritura total; si falla, código `126`) y **cierra `$tok_w` de inmediato**. Los bytes quedan en el búfer del kernel seguidos de EOF, sin bloquear y sin necesitar un hilo escritor.
  4. Borra la variable portadora (`AK_RELAY_OAUTH_TOKEN`) y defensivamente `CLAUDE_CODE_OAUTH_TOKEN` de `%ENV`.
  5. En el proceso que va a ejecutar `claude`: mueve `$tok_r` al FD 3 y limpia `FD_CLOEXEC` (si `fileno($tok_r) == 3`, `fcntl($tok_r, F_SETFD, $flags & ~FD_CLOEXEC)`; si es distinto, `POSIX::dup2(fileno($tok_r), 3)` —que limpia `FD_CLOEXEC` en el descriptor destino— y cierra `$tok_r`), manteniendo el handle léxico vivo hasta el `exec` (L-1030). Fija `$ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3"`.
  6. En Docker, el proceso padre del relay cierra su copia de `$tok_r` y sobreescribe/limpia `$token` apenas retorna `fork()`.
  7. Al arrancar, la CLI lee FD 3 una vez hasta `\n`, guarda el valor en memoria, cierra FD 3 y borra `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` de `process.env`.

### 2. Los dos modos: Docker y host

#### Modo Docker (frontera real de producción)

- **Recorrido del token entre `docker run` y la CLI:**
  1. `ClaudeCodeCli::run` (`crates/drivers/src/claude_cli/mod.rs:488-509`), después de `provider.prepare_env(&mut env)` y después de construir `redactor = request.redactor()`, extrae `CLAUDE_CODE_OAUTH_TOKEN` de `env` (`env.remove(...)`, solo cuando `provider.kind() == ProviderKind::Subscription`) y lo pasa en un campo dedicado `Invocation::oauth_token: Option<&str>` (cuyo `Debug` nunca imprime el valor). `invocation.env` **nunca** contiene `CLAUDE_CODE_OAUTH_TOKEN`.
  2. `DockerLauncher::run_args` (`crates/supervisor/src/docker.rs:545-553`) pasa el token al contenedor mediante `-e AK_RELAY_OAUTH_TOKEN` (solo el nombre en `argv`; el valor únicamente en el entorno del proceso cliente `docker`, nunca en `argv` ni en archivos). Usar un nombre interno (`AK_RELAY_OAUTH_TOKEN`) y no `CLAUDE_CODE_OAUTH_TOKEN` garantiza falla cerrada por construcción (§8): si algo omitiera el relay, la CLI jamás caería en la variable.
  3. **Quién puede leerlo en el tramo `docker run` → relay:**
     - `docker inspect` (`Config.Env`) muestra `AK_RELAY_OAUTH_TOKEN` mientras el contenedor existe, únicamente para quien tenga acceso al socket de Docker (equivalente a root en el host, misma frontera aceptada en ADR-0019 y ADR-0048; `DockerLauncher::finish` elimina el contenedor al terminar).
     - Dentro del contenedor, PID 1 (`tini`, `--init`) y el relay (`perl`, `ak-run-relay.pl`) corren como **`root` (uid 0)** con `--cap-drop ALL --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges`. Sus archivos `/proc/1/environ` y `/proc/<pid del relay>/environ` son `0400 root:root`.
     - La CLI y todas sus herramientas corren como **`agent` (uid 10001)** con `CapEff = 0`: cualquier lectura de `/proc/1/environ` o `/proc/<pid del relay>/environ` recibe `EACCES` del kernel.
- **Cambio exacto en `infra/sandbox/ak-run-relay.pl` (archivo protegido `infra/`):**
  - Agregar `use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);`.
  - Antes del `fork()` de la CLI (`ak-run-relay.pl:68-70`):
    - Leer y borrar `my $oauth_tok = delete $ENV{AK_RELAY_OAUTH_TOKEN};` y ejecutar `delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};` (así ni la CLI, ni el hijo de barrido `kill -KILL -1`, ni `as_agent("rtk", "gain", ...)` ven jamás el token en `%ENV`).
    - Si `defined $oauth_tok`: validar `length($oauth_tok) > 0 && length($oauth_tok) <= 32768 && $oauth_tok !~ /[\r\n\0]/` (si falla, `POSIX::_exit(126)`); crear `socketpair($tok_r, $tok_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC)`; escribir `"$oauth_tok\n"` con `write_all` (verificando retorno `1`, o `POSIX::_exit(126)`); cerrar `$tok_w`; limpiar `$oauth_tok = ""` y `undef $oauth_tok`.
  - En el hijo de la CLI (`if (!$cli)`, `ak-run-relay.pl:72-81`), después de redirigir `STDOUT`/`STDERR` a `$out_w`/`$err_w` y cerrar `$out_r`/`$err_r`/`$out_w`/`$err_w` (de modo que el FD 3 esté libre) y antes de `drop()` y `exec`:
    - Si `defined $tok_r`: mover `$tok_r` al FD 3 limpiando `FD_CLOEXEC` (manteniendo `$tok_r` en el alcance hasta `exec`, L-1030) y fijar `$ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3"`.
  - En el padre, tras `fork()` (`ak-run-relay.pl:82-83`): `close $tok_r if defined $tok_r;`.
- **Sondas en Docker (`claude auth status --json`, `run_id: None`):** hoy las sondas corren como `agent` sin el relay (`crates/supervisor/src/docker.rs:456-457,555-561`). Cuando `invocation.oauth_token.is_some()` en una sonda, `DockerLauncher` la envuelve con un trampolín Perl mínimo (`perl -e <FD_TRAMPOLINE> -- <claude> auth status --json`, como `agent`) pasando `-e AK_RELAY_OAUTH_TOKEN`. Así, el propio `health_check` al arrancar ejercita el mismo contrato de FD 3 y verifica la compatibilidad de la CLI (§11).

#### Modo host (desarrollo y tests)

- `ak-drivers` declara `#![forbid(unsafe_code)]` (`crates/drivers/src/lib.rs:1`), por lo que `HostLauncher` no puede usar `CommandExt::pre_exec`, y `stdin` ya transporta L2.
- **Decisión sin `unsafe`:** cuando `invocation.oauth_token` es `Some(token)`, `HostLauncher::command` (`crates/drivers/src/launcher.rs:79-94`) invoca `/usr/bin/perl -e <HOST_FD_TRAMPOLINE> -- <program> <args...>` (el mismo `DEFAULT_PERL` que ya exige `own_loop` en macOS y Linux, `crates/drivers/src/own_loop/mod.rs:51`), pasando `AK_RELAY_OAUTH_TOKEN` en el entorno del proceso hijo. El trampolín borra `AK_RELAY_OAUTH_TOKEN` y `CLAUDE_CODE_OAUTH_TOKEN`, crea el `socketpair`, escribe `"$token\n"`, cierra el extremo de escritura, mueve el extremo de lectura a FD 3 sin `FD_CLOEXEC`, fija `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` y ejecuta `exec { $ARGV[0] } @ARGV` (reemplazando el proceso Perl en el mismo PID/PGID, sin proceso intermedio ni cambios en `kill_group` ni `SandboxHandle::ProcessGroup`). Cuando `invocation.oauth_token` es `None`, `HostLauncher` lanza `invocation.program` directamente, sin cambios.
- **Frontera honesta:** el modo host sigue sin ser una frontera de seguridad (corre con el mismo usuario del sistema que `ak-worker`, ADR-0018 y H5); el valor del trampolín en host es mantener paridad de contrato con Docker y permitir que la suite `cargo test --workspace` pruebe de punta a punta con `fake-claude` que `env`, `printenv`, `set` y `export -p` no devuelven el token sin requerir Docker ni `unsafe`.

### 3. Qué ve una herramienta después del cambio

| Vía de acceso | Estado tras el cambio | Por qué | Evidencia |
|---|---|---|---|
| `env`, `printenv`, `set`, `export -p`, `declare -x` | **Cerrada** | `CLAUDE_CODE_OAUTH_TOKEN` nunca entra al entorno de la CLI; `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` se borra tras leer el socket (`delete process.env[e]`). | Búsqueda en binario (`function D`, `ss`, `phr`); a validar en tests con `fake-claude` (T-21b/c) y **confirmar en corrida real** (§14). |
| `/proc/self/environ` | **Cerrada** | El subproceso hereda un entorno sin el token. | Mismo fundamento; **confirmar en corrida real** (§14). |
| `/proc/<pid de la CLI>/environ` | **Cerrada** (y bloqueada por guarda) | Al hacer `exec`, el bloque `environ` inicial de la CLI solo contiene `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`, nunca el valor del token. Además `ak_policy::guards::proc_environ` sigue bloqueando la ruta por texto. | Código del relay + `crates/policy/src/guards.rs:15-131`; **confirmar en corrida real** (§14). |
| `/proc/1/environ` y `/proc/<pid del relay>/environ` | **Cerrada** (en Docker) | `tini` y `ak-run-relay.pl` corren como `root` (uid 0); `agent` (uid 10001, `CapEff=0`) recibe `EACCES` del kernel. | Código de `docker.rs:470-481` y `ak-run-relay.pl:24-33`; test en Docker (T-21c). |
| `/proc/<pid de la CLI>/fd/*` | **Cerrada** | FD 3 es un socket Unix (`open` → `ENXIO` incluso antes de leerse), el extremo de escritura se cierra antes de `exec`, y la CLI cierra FD 3 en `finally { F(e) }` tras leerlo al arrancar. | Búsqueda en binario (`Uhs`, `he`, `lbr`); test de `ENXIO` en Docker (T-21c) y **confirmar FD 3 cerrado en corrida real** (§14). |
| `/proc/<pid de la CLI>/mem`, `ptrace`, `process_vm_readv`, `pidfd_getfd` | **Acotada por seccomp** (riesgo residual si se evadiera) | El token cacheado sigue viviendo en memoria heap del proceso `claude` (mismo uid `agent`). `infra/sandbox/seccomp.json` niega esas syscalls con `EPERM` (ADR-0029), pero su test negativo es tarea pendiente (**T-23 / RH-10**). | Código en `crates/supervisor/src/docker.rs:273-276,483-485` y ADR-0029; **test negativo pendiente en T-23**. |
| Archivos en `$HOME` (`~/.claude.json`, sesiones) | **Cerrada en `auth status`**; sesión completa **sin comprobar** | `k()` solo escribe `/home/claude/.claude/remote/.oauth_token` si `CLAUDE_CODE_REMOTE` es verdadero. En `auth status --json` con token inventado por FD 3 no apareció el valor en ningún archivo de `$HOME`. | Búsqueda en binario (`function k`) + experimento con token inventado; **comprobar tras `claude -p` real** (§14). |
| Hooks `PreToolUse` (RTK, guarda de `Read`, PEP) | **Cerrada** | Son subprocesos de la CLI; al no existir `CLAUDE_CODE_OAUTH_TOKEN` en `process.env` ni FD 3 abierto al momento de correr herramientas, tampoco lo heredan. | Búsqueda en binario (`function D`, `ss`); **confirmar en corrida real** (§14). |

### 4. ¿La CLI le vuelve a pasar el token a sus subprocesos?

**Evidencia en el binario 2.1.292 (búsqueda de `function D(`, `function ss()`, `function phr(`, `CLAUDE_CODE_OAUTH_TOKEN=`):**

1. Al leer el token por descriptor (`D()`), la CLI lo guarda en memoria (`setCached: TW` / `getCached: JG`) y **no** asigna `process.env.CLAUDE_CODE_OAUTH_TOKEN`. Para un socket (`lbr(f) === true`), además ejecuta `delete process.env["CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR"]`.
2. Al armar el entorno de subprocesos (`function ss()`), la CLI parte de `process.env` (más `settingsEnvForChildren`) y **elimina** el conjunto `Je`, que incluye `phr()` → `CXt` (donde figuran explícitamente `CLAUDE_CODE_OAUTH_TOKEN` y todos los `*_FILE_DESCRIPTOR` de `RXt`). No existe lógica en `ss()` que inyecte el token desde `JG()` al entorno de hijos.
3. La única asignación encontrada a `process.env.CLAUDE_CODE_OAUTH_TOKEN` en el binario está condicionada a `if (process.env.CLAUDE_CODE_OAUTH_TOKEN)` tras un refresh de OAuth (`Qfr`), rama inalcanzable cuando la variable nunca estuvo definida.

**Conclusión:** según la lectura del binario, la CLI **no** reexporta el token a sus herramientas ni a sus hooks cuando lo leyó por descriptor. Dado que el binario es JS minificado y no se puede probar exhaustivamente cada ruta de `spawn` por inspección estática, queda como verificación explícita de la primera corrida real (§14).

### 5. Defensa en profundidad en el PEP: NO negar `env`, `printenv`, `set` ni `export -p`

- **Decisión:** **no** se agregan denegaciones fijas en el PEP (`crates/policy/src/guards.rs`) para `env`, `printenv`, `set`, `export -p` ni `declare -x`.
- **Balance costo / beneficio:**
  - **Costo alto:** `env VAR=x comando` (shebangs `#!/usr/bin/env`, invocaciones en `Makefile`, compilaciones), `set -euo pipefail`, `set -x` y `printenv PATH` son comandos de rutina al compilar y depurar. Bloquearlos (incluso con heurísticas sobre argumentos) introduce falsos positivos frecuentes y es trivialmente evadible (`compgen -v`, `python3 -c 'import os; ...'`, `perl -e '...'`).
  - **Beneficio marginal nulo para el token de suscripción:** una vez que `CLAUDE_CODE_OAUTH_TOKEN` deja de estar en el entorno de la CLI y de sus subprocesos, ninguno de esos comandos tiene qué devolver.
  - **Credenciales del broker (ADR-0048):** para un rol que reciba una credencial efímera en una variable (p. ej. `GH_TOKEN`), el agente ya puede usarla por diseño; la barrera real es el scope y el TTL del broker (y la credencial de publicación nunca entra al sandbox, ADR-0074).
- **Lo que sí se conserva:** la guarda fija `ak_policy::guards::proc_environ` (`crates/policy/src/guards.rs:15-131`) se mantiene tal cual como defensa en profundidad de costo cero para builds normales. Las denegaciones fijas de **T-22** (CLI anidada y variable en posición de servicio, H17) quedan fuera de este ADR sin cambios.

### 6. Redacción (invariante 5)

El token debe seguir entrando al redactor de toda la corrida (traza `stream.jsonl`, `stderr_tail`, `RunOutcome`, `handoff`, decisiones del PEP `policy.decided`, evidencia de verificadores, título de PR, rechazos de memoria y escaneo previo a publicar de T-14) sin viajar por ningún lugar nuevo registrable.

- **Cómo se logra sin duplicar el valor:**
  1. `WorkerConfig::agent_env` (`crates/ak-worker/src/config.rs:207,471-480`) conserva `CLAUDE_CODE_OAUTH_TOKEN` (proveniente de `AK_AGENT_ENV`, sin cambio de configuración para el operador).
  2. En `ak-worker` (`crates/ak-worker/src/lib.rs:2354-2363`), tanto `redactor` como `secret_values` (donde `memory::is_secret_name` ya reconoce `*_TOKEN`) y la recuperación desde el spool (`lib.rs:1537,1549`) siguen recibiendo el token desde `self.config.agent_env` automáticamente.
  3. En `ClaudeCodeCli::run` (`crates/drivers/src/claude_cli/mod.rs:488-509`), el orden es:
     - `let redactor = request.redactor();` (incluye `request.env` completo con `CLAUDE_CODE_OAUTH_TOKEN`, más `request.credentials`).
     - `provider.prepare_env(&mut env);`
     - Si `provider.kind() == ProviderKind::Subscription`, se extrae `let oauth_token = env.remove("CLAUDE_CODE_OAUTH_TOKEN");` y se pasa en `Invocation::oauth_token`.
  4. `Invocation::oauth_token` se envuelve en un tipo opaco (o `Debug` manual de `Invocation`) que imprime `"<redacted>"` y nunca el valor.
  5. En `ClaudeCodeCli::auth_status` (`crates/drivers/src/claude_cli/mod.rs:155-161`), `env` también se clona y extrae `CLAUDE_CODE_OAUTH_TOKEN` hacia `Invocation::oauth_token` manteniendo `env` original como redactor del error de `probe`.
  6. **Verificación de `redactable`:** si el token de suscripción no cumpliera `ak_drivers::redactable` (`>= 8` bytes, sin `"`, `\` ni controles), la redacción no podría taparlo; el worker ya valida credenciales del broker con `redactable` y el relay rechaza controles (`\r`, `\n`, `\0`).

### 7. Lo que no cambia y por qué

- **Verificadores (`ak-verify-*`, ADR-0042) y herramientas largas (`ak-tool-*`, ADR-0057):** `Worker::verifier_exec` (`crates/ak-worker/src/lib.rs:4532-4563`) en Docker pasa `SandboxEnv::new()` y en host solo `PATH` y `HOME`; las herramientas largas corren con el mismo privilegio de verificador. Ya corren sin el token de suscripción y sin credenciales del broker.
- **Loop propio (`own_loop`, ADR-0069):** solo usa `anthropic_api` y envía la clave en el header HTTP `x-api-key` desde el proceso del worker en el host; la clave jamás entra al sandbox (`ak-own-tool-server.pl`).
- **Failover crítico a la API (`claude_cli` + `anthropic_api`, ADR-0059):**
  - **¿Le aplica el mismo problema?** **Sí.** Cuando el failover usa el arnés `claude_cli`, `ANTHROPIC_API_KEY` llega hoy como variable de entorno en `RunRequest::credentials` (`crates/drivers/src/anthropic_api.rs:15,70-72`), por lo que las herramientas lanzadas por la CLI la heredan.
  - **¿La CLI soporta lo mismo para API key?** **Sí:** en el binario 2.1.292 `Fne()` llama a la misma función `D({envVar:"CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR", ...})`, y en el experimento con token inventado por FD 3 (`socketpair`), `claude auth status --json` respondió `loggedIn: true`, `authMethod: "api_key"`, `apiKeySource: "ANTHROPIC_API_KEY"`.
  - **Alcance en este ADR:** **queda fuera de T-21 y anotado como seguimiento obligatorio antes de encender `critical_to_api = true` (RH-25)**. Razones: hoy el failover está apagado por defecto, `ANTHROPIC_API_KEY` la emite el broker con TTL y revocación (menor exposición que un token de suscripción de larga vida), y mantener T-21 acotada al token de suscripción evita mezclar el flujo del broker en esta entrega. El diseño de `Invocation` puede extenderse trivialmente a `(env_var_fd, value)` en ese seguimiento (reutilizando exactamente el mismo `socketpair` del relay).

### 8. Falla cerrada (nunca caer en la variable de entorno)

Si la entrega por descriptor falla en cualquier eslabón, **jamás** se reintenta ni se cae en `CLAUDE_CODE_OAUTH_TOKEN` por entorno:

| Punto de falla | Señal observable | Clase de error del arnés | Estado del issue / worker |
|---|---|---|---|
| `ak-run-relay.pl` o trampolín host falla al validar el token o al crear/escribir/duplicar el `socketpair` | Sale con código `126` antes de `exec` de `claude` (sin `stream-json`). | `RunOutcome::Failed(FailureKind::MissingResult { exit_code: Some(126), .. })` (o `FailureKind::Spawn` si `perl` no pudo lanzarse). | Corrida `failed` (`missing_result` o `spawn_failed`); en el worker, `Failed` (pasa por verificación y cuenta intento hasta `blocked`) o `InfraFailure` (`Spawn`). |
| La CLI arranca pero no puede leer FD 3 (o una versión futura dejó de soportar la variable) durante `health_check` al iniciar el worker | `claude auth status --json` responde `{"loggedIn":false,"authMethod":"none",...}` con salida `1` (comprobado con token inventado en FD vacío/cerrado/inválido). | `HealthError::NotLoggedIn` (`crates/drivers/src/subscription.rs:173-177`). | **El worker no arranca** (falla cerrada antes de tomar ningún issue). |
| La CLI arranca pero no puede leer FD 3 durante `claude -p` | La CLI informa error de autenticación / `"Not logged in"` sin credenciales. | `RunOutcome::Failed(FailureKind::NotLoggedIn { .. })`. | Corrida `failed` (`not_logged_in`); el worker cierra con `JobOutcome::InfraFailure` (vuelve a `queued` incrementando `jobs.attempts`, sin verificadores; al agotar intentos, issue `blocked`, ADR-0018). |

**Garantía estructural de no respaldo:**
1. `ClaudeCodeCli` elimina `CLAUDE_CODE_OAUTH_TOKEN` de `invocation.env`.
2. `DockerLauncher` y `HostLauncher` solo pasan `AK_RELAY_OAUTH_TOKEN` (que la CLI desconoce).
3. `ak-run-relay.pl` y el trampolín host ejecutan `delete $ENV{AK_RELAY_OAUTH_TOKEN}` y `delete $ENV{CLAUDE_CODE_OAUTH_TOKEN}` antes de `exec`.

### 9. Resume y sesión (ADR-0051)

- En **Docker**, `--resume` está desactivado (`no_session_store`, H20); el `HOME` es efímero y muere con el contenedor.
- En **modo host con `--resume`**, se reutiliza `<run>/.home` de la corrida dueña (`RunPaths::resuming`).
  - Según el binario (`function k`), la CLI nunca escribe el token OAuth en `$HOME/.claude/` (solo escribe `/home/claude/.claude/remote/.oauth_token` cuando `CLAUDE_CODE_REMOTE` está activa).
  - En el experimento con `claude auth status --json` y token inventado por FD 3, `.claude.json` y su respaldo se crearon sin ninguna aparición del token.
  - Además, como el agente deja de ver el token en `env`, ya no puede filtrarlo accidentalmente dentro del transcript `.jsonl` de la sesión.
  - **Sin comprobar hasta una corrida real:** que una sesión completa `claude -p` (y un `--resume`) no escriba ningún campo derivado del token OAuth en `$HOME/.claude/projects/<cwd>/<session_id>.jsonl` ni en `$HOME/.claude.json`.

### 10. Evaluación de `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`

**Decisión: descartada** (tanto como alternativa como como complemento).

Evidencia en el binario 2.1.292 (búsqueda de `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`):

1. **Qué limpia:** en `pdo`/`fdo` y `tn`/`mdo`, borra de los subprocesos las variables de Anthropic (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, etc.), cadenas de conexión y nombres genéricos con `TOKEN`, `SECRET`, `PASSWORD`, `KEY`, `AUTH`.
2. **Incompatibilidad 1 — exige `bubblewrap` (`bwrap`):** el binario contiene el mensaje explícito `"bubblewrap is required for subprocess env scrubbing and isolation. Install with: sudo apt-get install -y bubblewrap, set sandbox.bwrapPath in managed settings, or set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0 to disable (loses subprocess isolation)."`. Nuestra imagen `ak-sandbox:dev` no instala `bwrap`, y ejecutar `bwrap` dentro de un contenedor con `--cap-drop ALL`, `--security-opt no-new-privileges` y seccomp restringido requiere espacios de nombres de usuario (`CLONE_NEWUSER`) y montajes que debilitarían o chocarían con el endurecimiento del contenedor.
3. **Incompatibilidad 2 — pisa `--permission-mode dontAsk`:** en `function qcr`, si `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` está activo, la CLI fuerza el modo de permisos a `"default"` con el aviso `"Permission mode forced to default — CLAUDE_CODE_SUBPROCESS_ENV_SCRUB is set (allowed_non_write_users hardening)"`, rompiendo la ejecución headless no interactiva.

El mecanismo de descriptor (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` por `socketpair`) ofrece una garantía más fuerte —el token nunca existe en `process.env` de la CLI— sin `bwrap` y sin tocar `--permission-mode dontAsk`.

### 11. Cambio de versión de la CLI

Como `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` es una variable no documentada, un bump en `infra/versions.toml` (p. ej. T-25) puede cambiarla o retirarla sin aviso en `--help`. Se fijan **tres capas de detección**:

1. **`scripts/sandbox-verify.sh` (`just sandbox-verify`, obligatorio en todo bump de imagen):** nueva sección 6 que corre dentro de `docker run --rm --network none` sobre la imagen recién construida:
   - **Caso positivo:** pasa un valor inventado no sensible (`ak-verify-fd-probe-0123456789`) por `socketpair` en FD 3 con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` (y `CLAUDE_CODE_OAUTH_TOKEN` ausente) a `claude auth status --json`; exige código `0`, `"loggedIn": true` y `"authMethod": "oauth_token"`.
   - **Caso negativo:** pasa un `socketpair` vacío (EOF inmediato) en FD 3; exige código distinto de `0` y `"loggedIn": false`.
2. **Arranque del worker (`SubscriptionAdapter::health_check`, ADR-0018):** al usar `Invocation::oauth_token` por FD 3 también en `auth_status`, si la imagen instalada deja de soportar el descriptor, el worker falla cerrado con `HealthError::NotLoggedIn` antes de tomar ningún issue.
3. **Referencia (`docs/reference/claude-code-headless.md`, L-001):** en cada bump de `claude-code`, comprobar `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` junto con las flags ocultas (`--system-prompt-file`, `--max-turns`).

**Qué hacer si un bump rompe el mecanismo:** **no** actualizar `infra/versions.toml` (permanecer en la última versión verificada) y **nunca** volver a `CLAUDE_CODE_OAUTH_TOKEN` en el entorno. Las salidas ordenadas son: (a) verificar si Anthropic documentó otro canal seguro en la nueva versión, o (b) migrar los roles de operación sostenida a `own_loop` (ADR-0069), donde la credencial nunca entra al sandbox.

### 12. Modelo de amenaza honesto

- **Contra quién protege:**
  - Un agente afectado por prompt injection (en un issue, comentario de PR, código o dependencia) que ejecuta `env`, `printenv`, `set`, `export -p`, `declare -x`, `echo $CLAUDE_CODE_OAUTH_TOKEN` o lee `/proc/self/environ` / `/proc/<pid de la CLI>/environ` para exfiltrar el token al modelo, a un archivo del repo o a un dominio permitido por el proxy de egress.
  - Fugas accidentales en scripts de build, Makefiles o trazas de error que vuelcan el entorno completo.
  - Hooks `PreToolUse` heredando el token sin necesitarlo.
- **Contra quién NO protege:**
  - **Código arbitrario en el mismo UID que explote una evasión de seccomp/kernel** para leer la memoria heap del proceso `claude` (`/proc/<pid>/mem`, `ptrace`, `process_vm_readv`), donde el token permanece cacheado mientras dura la corrida. Hoy `infra/sandbox/seccomp.json` niega esas syscalls con `EPERM`, pero su test negativo sigue pendiente (**T-23 / RH-10**).
  - **Acceso al socket de Docker o root en el host:** `docker inspect` muestra `AK_RELAY_OAUTH_TOKEN` mientras el contenedor existe (misma frontera de confianza que el proceso `ak-worker` en el host).
  - **Modo host (`AK_SANDBOX=host`):** mismo usuario del sistema que `ak-worker`, sin contenedor, sin seccomp y sin PEP; no es una frontera de seguridad.
  - **Credenciales del broker inyectadas como variables (`credentials = [...]`):** siguen siendo legibles por las herramientas que las usan; su control es scope mínimo y TTL corto en el broker (y la credencial de publicación nunca entra al sandbox, ADR-0074).
- **Qué acota el riesgo residual:**
  1. Proxy de egress con lista blanca cerrada (`infra/egress/allowlist`).
  2. Perfil `seccomp.json` (negando `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`, verificado en T-23).
  3. Redactor de la corrida (`SandboxEnv::redact`) en traza, handoff, PEP y verificadores.
  4. Escaneo de secretos previo a publicar (T-14, incluye `secret_values`).
  5. Token OAuth revocable (`claude setup-token`) y parada de emergencia (`akctl halt`, ADR-0075).

---

## Alternativas descartadas

1. **Archivo temporal 0600 montado o creado en `/tmp` / `/ak`:** descartada. Las herramientas corren como el mismo usuario `agent` que la CLI; un archivo legible por `agent` puede leerse o releerse por ruta o por `/proc/<pid>/fd/<n>` durante toda la corrida, y además viola la regla de ADR-0048 de no dejar secretos en disco.
2. **Tubería (`pipe()`) en lugar de `socketpair`:** descartada. Aunque `claude auth status --json` acepta una tubería, el binario 2.1.292 solo ejecuta el cierre inmediato del descriptor (`finally { F(e) }`) y el borrado de `process.env.CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` cuando `fstatSync(fd).isSocket()` es verdadero; con un `pipe` abre `/proc/self/fd/N` y deja el descriptor original y la variable abiertos. Además, un socket Unix bloquea `open("/proc/<pid>/fd/N")` con `ENXIO` incluso antes de ser leído.
3. **Encapsular el token en un encabezado de `stdin` (`docker run -i`) para ocultarlo de `docker inspect`:** descartada. Obligaría a convertir `ak-run-relay.pl` en un multiplexor bidireccional de `stdin` (hoy `stdin` va directo a la CLI y también lo usa el protocolo JSON-RPC de `ak-own-tool-server.pl`), agregando complejidad y riesgo de corromper L2 para cerrar una superficie (`docker inspect`, equivalente a root en el host) que ya está fuera del modelo de amenaza (ADR-0019, ADR-0048).
4. **Activar `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`:** descartada por los dos bloqueantes verificados en el binario (§10): exige `bubblewrap` (`bwrap`) y fuerza `--permission-mode default` anulando `dontAsk`.
5. **Denegar `env`, `printenv`, `set` y `export -p` en el PEP:** descartada (§5). Alto costo operativo en builds normales y beneficio nulo una vez que el token no existe en el entorno.
6. **Dejar modo host sin entrega por descriptor:** descartada. El trampolín Perl sin `unsafe` mantiene `#![forbid(unsafe_code)]`, evita divergir entre host y Docker, y permite cubrir el criterio de aceptación con `fake-claude` dentro de `just test` sin depender de Docker.

---

## Consecuencias

- Ninguna herramienta lanzada por la CLI en Docker (ni en host) ve `CLAUDE_CODE_OAUTH_TOKEN` en su entorno.
- No cambia la interfaz de configuración del operador (`AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN` sigue igual); el worker y el redactor no requieren nuevas variables de entorno.
- `infra/sandbox/ak-run-relay.pl` (archivo protegido) suma ~25 líneas de Perl estándar (`Socket`, `POSIX`, `Fcntl`, ya disponibles en `perl-base` de la imagen y en macOS).
- `just sandbox-verify` y el `health_check` de arranque detectan automáticamente cualquier versión futura de `claude-code` que retire `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`.
- Queda una dependencia explícita en una variable no documentada de la CLI, acotada por las tres comprobaciones de §11.
- Sigue pendiente **T-23 (RH-10)** para probar negativamente `seccomp.json` (`ptrace`, `process_vm_readv`, `pidfd_getfd`) y el seguimiento opcional para `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR` antes de activar `critical_to_api = true` (RH-25).

---

## Plan de tareas de implementación

La implementación se parte en tres tareas chicas que dejan `main` en verde de a una. No se toca `policies/` (no hay denegaciones nuevas en el PEP).

### T-21b · Contrato de token por descriptor en `ak-drivers`, modo host y `fake-claude`

- **Archivos a tocar:**
  - `crates/drivers/src/launcher.rs` (campo `oauth_token` opaco en `Invocation` con `Debug` redactado; trampolín Perl sin `unsafe` en `HostLauncher` cuando `oauth_token.is_some()`).
  - `crates/drivers/src/claude_cli/mod.rs` (extraer `CLAUDE_CODE_OAUTH_TOKEN` tras `request.redactor()` y `prepare_env` hacia `Invocation::oauth_token`, tanto en `run` como en `auth_status`).
  - `crates/drivers/src/subscription.rs` (ajustes de tests si aplica).
  - `crates/drivers/tests/fixtures/fake-claude` (soportar lectura del token desde `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` en `auth status` y en corridas, cerrando el FD; escenario o modo que ejecuta `env`, `printenv`, `set` y `export -p` para verificar ausencia del token).
  - `crates/drivers/tests/claude_cli.rs` (o archivo de tests equivalente en `crates/drivers/tests/`).
- **Archivos protegidos:** ninguno.
- **Tests de aceptación (con nombre):**
  1. `oauth_token_delivered_by_fd_is_absent_from_env_printenv_set_export`: lanza una corrida con `SubscriptionAdapter` y `fake-claude` pasando un token inventado en `request.env`; comprueba que `fake-claude` recibió el token por FD 3 y que las salidas de `env`, `printenv`, `set` y `export -p` no contienen el token ni `CLAUDE_CODE_OAUTH_TOKEN`.
  2. `oauth_token_remains_redacted_in_trace_stderr_and_errors_when_delivered_by_fd`: comprueba que el redactor de la corrida sigue tapando el token en `stream.jsonl`, `stderr_tail` y `RunOutcome` aunque ya no viaje en `invocation.env`.
  3. `oauth_token_fd_failure_fails_closed_without_env_fallback`: con un token inválido (p. ej. con salto de línea) o un FD cerrado, falla cerrado (`MissingResult` / `NotLoggedIn`) y `CLAUDE_CODE_OAUTH_TOKEN` jamás aparece en el entorno del hijo.
  4. `auth_status_probe_delivers_oauth_token_by_fd`: `SubscriptionAdapter::health_check` autentica contra `fake-claude` leyendo únicamente desde `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`.
  5. `invocation_debug_never_prints_oauth_token`: `format!("{invocation:?}")` no contiene el valor del token.

### T-21c · Relay Docker (`infra/sandbox/ak-run-relay.pl`) y `DockerLauncher`

- **Archivos a tocar:**
  - `infra/sandbox/ak-run-relay.pl` (**protegido `infra/`**): consumir y borrar `AK_RELAY_OAUTH_TOKEN` (y defensivamente `CLAUDE_CODE_OAUTH_TOKEN`), crear `socketpair`, escribir `"$tok\n"`, cerrar extremo de escritura, pasar extremo de lectura en FD 3 sin `FD_CLOEXEC` con `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`.
  - `crates/supervisor/src/docker.rs`: pasar `-e AK_RELAY_OAUTH_TOKEN` (solo nombre en `argv`, valor en entorno del cliente `docker`) cuando `invocation.oauth_token.is_some()`, y envolver sondas (`run_id: None`) con el trampolín Perl cuando llevan `oauth_token`.
  - `crates/supervisor/tests/sandbox_docker.rs` (tests `#[ignore]` de `just test-sandbox`).
- **Archivos protegidos:** `infra/sandbox/ak-run-relay.pl` (requiere revisión antes de mergear; no toca `infra/versions.toml` ni `policies/`).
- **Tests de aceptación (con nombre):**
  1. `docker_run_args_pass_relay_var_by_name_never_claude_oauth_env` (unitario en `crates/supervisor/src/docker.rs`): comprueba que `argv` lleva `-e AK_RELAY_OAUTH_TOKEN` sin el valor, nunca `-e CLAUDE_CODE_OAUTH_TOKEN`, y el valor solo viaja en el entorno del cliente `docker`.
  2. `docker_sandbox_oauth_token_absent_from_agent_env_and_proc_environ` (`#[ignore]` en `crates/supervisor/tests/sandbox_docker.rs`): dentro del contenedor real con `fake-claude`, comprueba que el token llegó por FD 3, que `env`, `printenv`, `set`, `export -p` y `/proc/self/environ` no lo muestran, que `/proc/1/environ` devuelve `EACCES`, que `open(/proc/<pid>/fd/3)` falla (`ENXIO` o `ENOENT`), y que `CapEff` es `0`.
  3. `docker_sandbox_oauth_token_invalid_fails_closed_exit_126` (`#[ignore]` en `crates/supervisor/tests/sandbox_docker.rs`): token con `\n` hace salir al relay con código `126` antes de lanzar la CLI.
  4. `docker_sandbox_auth_status_probe_works_via_fd` (`#[ignore]` en `crates/supervisor/tests/sandbox_docker.rs`): la sonda `auth_status` autentica por FD 3 dentro del contenedor.

### T-21d · Comprobación de versión en `sandbox-verify` y documentación operativa

- **Archivos a tocar:**
  - `scripts/sandbox-verify.sh`: nueva sección 6 (comprobación positiva y negativa de `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` sobre `socketpair` con token inventado contra `claude auth status --json`).
  - `CLAUDE.md`: actualizar las notas de `ak-worker`, `Sandbox` y `RTK` reflejando la entrega por descriptor.
- **Archivos protegidos:** ninguno.
- **Tests / comprobaciones de aceptación:**
  1. `just sandbox-verify` en verde sobre `ak-sandbox:dev` ejecutando la sección 6 (positivo `oauth_token` + negativo FD vacío).
  2. `just test`, `just test-sandbox`, `just lint` y `just lint-arch` en verde.

---

## Lo que solo se puede verificar con la CLI real (primera corrida real del coordinador)

Una vez implementadas T-21b, T-21c y T-21d, el coordinador ejecuta una corrida mínima real en Docker (`AK_SANDBOX=docker`, `AK_MAX_RUNS_PER_DAY=1`, con visto bueno de Mikel) y comprueba estas cinco señales:

1. **Autenticación real por FD 3:** el arranque del worker (`health_check`) y una corrida `claude -p` completan sin error de login (`system/init` y `result.subtype = "success"` en `stream.jsonl`, sin `NotLoggedIn`), confirmando que `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` sobre `socketpair` autentica llamadas reales a la API.
2. **Entorno limpio en herramientas `Bash`:** un turno donde el agente ejecuta `env; printenv; set; export -p` no devuelve el token ni las claves `CLAUDE_CODE_OAUTH_TOKEN` ni `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` (señal: revisar `tool_result` en `stream.jsonl`, además de comprobar que el redactor no tuvo que tapar nada del token en esa salida).
3. **FD 3 cerrado y `/proc/<pid de la CLI>/environ` limpio:** dentro de un `Bash` del agente, inspeccionar `ls -la /proc/$PPID/fd` (o el PID de `claude`) confirma que el FD 3 ya no existe abierto después del arranque y que el token no aparece en el entorno de la CLI.
4. **Hooks `PreToolUse` intactos y sin token:** RTK (`ak_rtk_gain` presente en la traza), la guarda de `Read` y el PEP (`policy.decided` registrado) siguen funcionando normalmente al recibir el token por FD 3.
5. **Sin rastros en `$HOME`:** tras terminar la corrida (o en un contenedor de prueba con `HOME` inspeccionado en el host), ningún archivo de `~/.claude/` ni `~/.claude.json` contiene el valor del token (y lo mismo si algún día se evalúa `--resume` con la CLI real en modo host).
