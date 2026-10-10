# ADR-0019 · Sandbox Docker por corrida: launcher, red con lista blanca y sandbox en `runs`

Estado: aceptada (provisional en los puntos marcados) · Fecha: 2026-10-06

## Contexto
E3-S1 pide un contenedor por corrida desde la imagen de E0-S6, con límites de CPU, memoria y pids, egress solo por lista blanca, timeout y un reconciliador de huérfanos. El esqueleto (ADR-0018) corría la CLI como el usuario del worker, con `HOME` aislado: el agente podía leer fuera de su `cwd`, vaciar su spool y escribir un `pgid` falso que la recuperación leía (deuda R2). La plataforma corre hoy en Docker Desktop de macOS.

## Decisión

**Puerto `Launcher` en `ak-drivers`, implementación Docker en `ak-supervisor`.** El arnés arma binario, argumentos y entorno; el `Launcher` decide cómo se lanza (`command`), qué matar (`handle` → `SandboxHandle::{ProcessGroup, Container}`), cómo matarlo (`kill`) y qué pasó al final (`finish` → `SandboxExit { oom_killed }`, y destruye el contenedor). `HostLauncher` es el modo anterior (grupo de procesos propio). `DockerLauncher` vive en `ak-supervisor` porque es el dueño del sandbox en ARCHITECTURE §4 y deja a `ak-drivers` sin conocimiento de Docker. `FactoryConfig::launcher` lo inyecta; las sondas (`--version`, `auth status`) usan el mismo launcher, así el login se verifica dentro del contenedor.

**CLI `docker`, no bollard.** El arnés es síncrono; `docker run -i` entrega stdin, stdout y stderr como pipes del hijo, igual que el modo host, y la CLI resuelve sola los contextos y sockets de Docker Desktop. El cliente recibe solo `HOME`, `PATH` y `DOCKER_*` del worker (`CLIENT_ENV`).

**Modo por configuración.** `AK_SANDBOX=host|docker` (por defecto `host`, con un warning en el log). En `docker`: `AK_SANDBOX_IMAGE`, `AK_SANDBOX_CPUS`, `AK_SANDBOX_MEMORY` (también `--memory-swap`: sin swap), `AK_SANDBOX_PIDS`, `AK_SANDBOX_NETWORK`, `AK_SANDBOX_PROXY`, `AK_DOCKER_BIN`. `AK_CLAUDE_BIN` sigue siendo obligatorio y absoluto, y en docker es la ruta dentro de la imagen.

**El contenedor.** `docker run -i --init --pull never --log-driver none --user agent --cap-drop ALL --security-opt no-new-privileges --cpus --memory --memory-swap --pids-limit --network`, nombre `ak-run-<run_id>`, etiquetas `ak.run_id` y `ak.owner=<spool_ref>`, sin `--rm` (hay que leer `OOMKilled` antes de borrarlo; `finish` lo borra). Montajes: el `cwd` de la corrida en `/workspace` (lectura y escritura) y `spool/<run>/input/` en `/ak` (solo lectura, prompt y settings). El resto del spool (`stream.jsonl`, `usage.json`) y el `HOME` del worker no se montan: el agente ya no puede tocarlos. `HOME` y `PATH` son los de la imagen. `--log-driver none` evita que el daemon guarde una copia de la salida (puede traer secretos). `kill` y `finish` solo actúan sobre un contenedor con el `ak.owner` propio: si `docker run` falla por nombre repetido, el que existe es de otro.

**Credenciales.** Las variables del agente viajan como `-e NOMBRE` sin valor; docker toma el valor del entorno del proceso cliente. El secreto no está en argv ni en un archivo. **Queda visible** en `docker inspect` (`Config.Env`) mientras el contenedor existe, para quien tenga acceso al socket de Docker (equivale a root en el host); el contenedor se elimina al terminar la corrida. El agente, como antes, puede leer su propio entorno.

**Red.** Probado en Docker Desktop de macOS 29.4.2: una red `--internal` no tiene gateway ni resuelve DNS externo, y un proxy conectado a esa red y a una red puente es la única salida. `scripts/sandbox-net.sh` (o `just sandbox-net`) crea `ak-sandbox` (interna), `ak-sandbox-out` y el proxy `ak-sandbox-egress` (tinyproxy, imagen `ak-egress:dev` de `infra/egress/`), que solo acepta `CONNECT` a 443 y solo a los dominios de `infra/egress/allowlist` (hoy `api.anthropic.com`). El worker inyecta `HTTPS_PROXY`/`HTTP_PROXY` después del filtro del proveedor. Al arrancar, el worker exige que la red exista y sea interna; rechaza `host`, `bridge` y `default`. Sin proxy, `--network none` (por defecto y en los tests salvo el del proxy). Un intento fuera de la lista recibe `403 Filtered` y queda en el log del proxy; el intento del agente queda además en el `stream.jsonl` de la corrida.

**Qué matar vive en `runs` (deuda R2).** Migración `20261007100000`: `sandbox` (`host`/`docker`), `sandbox_pgid`, `sandbox_container`, `sandbox_released_at` y `driver_outcome` (motivo fino: `completed`, `oom`, `timeout`...). El arnés avisa el `SandboxHandle` apenas lanza (`RunRequest::on_spawn`) y el worker lo guarda; la recuperación lo lee de la base y ya no del spool (el archivo `pgid` desaparece; `pgid.dead` pasa a `sandbox_released_at`). Las corridas con sandbox sin liberar del último día entran como candidatas de recuperación.

**Reconciliador.** En modo docker, `Worker::recover` (al arrancar y en cada vuelta) lista los contenedores con su `ak.owner` y elimina los que no tienen corrida viva (terminada, lease vencido, propia al arrancar o inexistente). Las corridas muertas con contenedor se eliminan también por `runs.sandbox_container`, aunque el worker esté ahora en modo host.

**Resultados.** `FailureKind::OutOfMemory` (motivo `oom`) cuando `OOMKilled` es verdadero; gana sobre timeout y falta de `result`, pierde contra una señal de cuota. En el worker cuenta como `Failed` (pasa por verificación y gasta intento): el agente excedió el tope y reintentarlo gratis sería un bucle.

**Tests.** Imagen derivada `ak-sandbox-test:dev` (`infra/sandbox/test.Dockerfile`) con el `claude` falso en `/opt/fake-claude`; escenarios nuevos `oom` y `egress`. Los tests con Docker están `#[ignore]` y los corre `just test-sandbox`: contenedor como `agent` sin nada del worker, OOM, timeout, sin red, proxy con lista blanca, punta a punta del worker en docker y 5 workers muertos con `kill -9` cuyos contenedores el reconciliador elimina (en ~10 s con un lease de 10 s).

## Qué falta para producción (provisional)
- Lista blanca y digest del proxy en `infra/egress/`, no en `policies/` ni en `infra/versions.toml` (la historia no podía tocarlos): moverlos en un PR revisado (invariante 7) y fijar la versión de tinyproxy.
- Contenedores de corridas distintas comparten la red interna y pueden verse entre sí. Falta una red por corrida o reglas de firewall entre contenedores (ICC desactivado también corta el proxy).
- El proxy filtra por nombre en `CONNECT`, sin inspeccionar TLS: un dominio permitido es un canal de salida para lo que el agente pueda mandar ahí.
- En Linux, el `cwd` se abre con modo 0777 para que lo escriba el uid 10001; `AK_WORKSPACES_DIR` no debe ser accesible para otros usuarios. Mejor: userns-remap o Docker rootless.
- El verificador mínimo sigue corriendo en el host, sobre archivos que escribió el agente (riesgo de ADR-0018, acotado a comandos de `akctl`).
- `docker inspect` muestra el entorno del contenedor (ver Credenciales). La inyección por archivo efímero es E3-S2.
- Sin `--read-only`: el `HOME` de la imagen tiene que ser escribible (`~/.claude.json`, `~/.cache`); la capa del contenedor se descarta al terminar.
- Captura de trazas a object store (E3-S5): resuelta en ADR-0028.
- Corrección posterior (QA D3 de E3-S3, ADR-0029): las corridas ya no usan `--user agent` para todo el contenedor. Arrancan como root con solo `SETUID`/`SETGID` bajo un relay que baja la CLI a `agent` con stdout/stderr en socketpairs, para que el agente no pueda escribir en el stream. Las sondas siguen como `agent`.

## Consecuencias
- El spool y el `HOME` del worker quedan fuera del alcance del agente en modo docker: se cierran los riesgos de mismo uid de ADR-0018 para ese modo. El modo host los conserva y lo dice en el log.
- Cada corrida suma el arranque de un contenedor (~0,5 s en Docker Desktop) y tres llamadas a la CLI `docker` al terminar (inspect, rm, confirmación).
- La recuperación necesita la CLI `docker` para corridas con contenedor, aunque el worker esté en modo host.
