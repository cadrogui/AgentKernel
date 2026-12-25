# ADR-0076 · Egress del sandbox: qué sale, por dónde y cómo se comprueba

Estado: aceptada · Fecha: 2026-12-25 · Plan: C-09 (`docs/status/plan-2026-12-17.md`, Etapa 3 · T-26a y T-26b) · Extiende ADR-0015, ADR-0019, ADR-0032, ADR-0034, ADR-0042, ADR-0045, ADR-0057, ADR-0058, ADR-0074 y ADR-0078

## Contexto

El plan original (antes de H81, `docs/status/plan-2026-12-17.md:43,118`) preveía sumar los registros de crates, npm y PyPI a `infra/egress/allowlist` tras sacar el token de suscripción del alcance de las herramientas (T-21, ADR-0078). Al revisar el diseño y medir el proxy actual (`tinyproxy`, ADR-0019) surgió que no conviene abrir ningún registro todavía y que el egress actual tiene huecos propios que cerrar antes de la corrida sostenida (C-10).

Cada afirmación en este documento distingue su fuente: **(a) medido** con `scripts/egress-verify.sh` (T-26a, mergeada en `ca776d6`) en una topología hermética sin salida a Internet sobre `tinyproxy` (`infra/egress/`), **(b) leído en el código** de `main` (`226468a`), o **(c) supuesto / no verificado** (requiere ejecución real o red real, no ejecutado aquí).

### Hechos medidos (T-26a, sin red real)

- **Controles que pasan:** `CONNECT` a puerto 443 hacia el host permitido (`api.anthropic.com`) funciona; se rechazan con `403` (sin llegar al destino) un host no listado, subdominios y variantes del host permitido, IPs literales, `CONNECT` a otros puertos (`80`, `8443`, `22`, `3128`) y un `CONNECT` a un host prohibido con cabecera `Host` de uno permitido. Sin proxy no hay ruta (ni a la IP del destino ni a una IP pública) y no hay DNS externo.
- **Prueba 10 (abierta):** HTTP plano por el proxy (sin `CONNECT`) hacia un host permitido **pasa** en los puertos `80` y `8443`. En `tinyproxy`, `ConnectPort 443` (`infra/egress/tinyproxy.conf:9`) solo limita el método `CONNECT`.
- **Prueba 11 (medida):** en ese HTTP plano, si el cliente envía `Host: evil.example.com`, al destino le llega `Host: api.anthropic.com` (`tinyproxy` reescribe `Host` con el host de la URL).
- **Prueba 12 (abierta):** tras `CONNECT <host permitido>:443`, un TLS con SNI `evil.example.com` y `Host: evil.example.com` llega al destino sin bloqueo. El proxy no inspecciona el `ClientHello`.
- **Identificador de imagen:** en el almacén de containerd de la máquina de desarrollo, reconstruir la imagen del proxy sin cambios produce un identificador de imagen distinto cada vez; si el proxy está al día debe comprobarse por contenido efectivo, no por ID de imagen (`scripts/egress-image-fingerprint.sh`).

### Hechos leídos en el código (`main`, `226468a`)

- **Lista y proxy actuales:** `infra/egress/allowlist:1` contiene solo `^api\.anthropic\.com$`. `infra/egress/tinyproxy.conf:4-15` escucha en `0.0.0.0:3128` sin `Allow`, usa `ConnectPort 443` (`:9`), `FilterType ere`, `FilterDefaultDeny Yes`, `FilterCaseSensitive Off` (`:12`) y `FilterURLs Off`; `infra/egress/Dockerfile:8-9` instala `tinyproxy` sin versión fijada sobre una base `alpine:3.20` fuera de `infra/versions.toml`. Tras T-26a (`ca776d6`), `scripts/sandbox-net.sh:29,40-85` ya fija rotación de logs (`--log-opt max-size=10m --log-opt max-file=3`) y recrea el proxy cuando difiere la huella (`scripts/egress-image-fingerprint.sh`) si no hay otros contenedores en la red; `scripts/preflight-real-run.sh:35-52,121` ya valida esa huella (`check_egress_proxy`), y `.github/CODEOWNERS:6-15` ya cubre `/infra/egress/` (`:9`, quedando fuera `/infra/sandbox/`, aunque `/infra/versions.toml` está en `:8`).
- **Misma red para todos los contenedores:** `Worker::new` crea un único `DockerLauncher` con `AK_SANDBOX_NETWORK` y `AK_SANDBOX_PROXY` (`crates/ak-worker/src/config.rs:526-549`, `crates/ak-worker/src/lib.rs:541-596`) y lo comparte con verificadores (`crates/ak-worker/src/lib.rs:4689-4696`, `crates/verifiers/src/sandbox.rs:137-147`) y herramientas largas (`crates/ak-worker/src/lib.rs:838-844`, `crates/ak-worker/src/tools.rs:589-607`). `DockerLauncher::run_args` (`crates/supervisor/src/docker.rs:806-807,843-850`) pasa el mismo `--network` y las mismas variables `HTTPS_PROXY`/`HTTP_PROXY` a `ak-run-*`, `ak-verify-*`, `ak-tool-*` y a las sondas (`run_id: None`, salvo `check_cli_non_dumpable` que ya fuerza `--network none` en `docker.rs:675-676`).
- **Imagen sin gestores de paquetes:** la etapa final de `infra/sandbox/Dockerfile:90-99` instala `ca-certificates`, `git`, `make`, `gcc`, `libc6-dev`, los binarios externos `claude`, `rtk`, `gh`, `terraform` y `kubectl` (`infra/versions.toml:18-28`), y los binarios del workspace `ak-sandbox-hook` y `ak-pep` compilados en `infra/sandbox/Dockerfile:59-88` (con `rust-builder-image` de `infra/versions.toml:39`), más `bash` y `perl` de la base. No incluye `cargo`, `npm` ni `pip` (`curl` solo se instala en la etapa `fetch`, `infra/sandbox/Dockerfile:31-33`; **no verificado** con `docker run` si alguna dependencia transitiva lo arrastra). `roles/dev.toml:27` ejecuta `make test` sobre Limceron (C99 sin dependencias externas).
- **El PEP no bloquea escrituras HTTP a dominios permitidos:** en `crates/policy/src/rules.rs:93-97,1394`, `cargo`, `npm`, `pnpm`, `yarn`, `pip`, `pip3` y `wget` figuran en `LOCAL_WRITE` y clasifican como `R1 (Reversible)` —incluidos `cargo publish`, `npm publish` y `git push` a rama no principal (`rules.rs:3260`)—, permitidos sin aprobación para cualquier rol y entorno (`policies/base.cedar:26-32`). `curl -X PUT`/`POST` (`rules.rs:4118-4143`) y `git push` a `main`/`master` (`rules.rs:3284-3316`) clasifican como `R2 (ProdChange)`, permitidos sin aprobación fuera de `prod` para `dev`, `sre`, `security` y `demo` (`policies/base.cedar:34-49`); `gh` cae en `R2 unknown` (`rules.rs:1395-1400`), permitido fuera de `prod` también para `auditor` (`policies/base.cedar:51-61`). Toda contención de exfiltración hacia hosts permitidos recae en el egress.
- **Forja y token:** por ADR-0074 (`docs/adr/0074-ciclo-de-vida-del-repo.md:18,38-39,55-79`), toda operación con la forja ocurre en el host y el sandbox trabaja sobre un clon sin remoto. Por ADR-0078, el token de suscripción viaja por descriptor de socket y no es legible por las herramientas del agente (pendiente de validación en sesión real con la CLI).

## Decisión

### 1. La lista global no se amplía

`infra/egress/allowlist` conserva únicamente `api.anthropic.com`. No se abre ningún registro de paquetes mientras no existan a la vez **(a)** un repositorio registrado en `policies/repos.toml` que lo necesite y **(b)** el gestor de paquetes incorporado a `infra/sandbox/Dockerfile`.

**Nunca se abren por `CONNECT` directo:** `crates.io`, `registry.npmjs.org`, `upload.pypi.org`, `test.pypi.org`, `github.com`, `api.github.com` ni `*.githubusercontent.com`. El motivo es que el mismo host atiende lecturas y escrituras, y un proxy que solo filtra `CONNECT` no puede distinguirlas: con un token del propio atacante (inyectado en un issue o archivo) cualquier dominio con escritura se convierte en canal directo de exfiltración.

| Ecosistema | Host | ¿Necesario para instalar? | ¿Acepta escrituras legibles por el atacante? | Fuente: certeza vs. supuesto (no verificado sin red) |
|---|---|---|---|---|
| Crates | `index.crates.io` | Sí (`cargo` ≥ 1.68, protocolo sparse) | No | **Certeza** (RFC 2789 separa índice estático de API REST). **Supuesto (no verificado):** el CDN rechaza verbos distintos de `GET`/`HEAD` y no redirige a otro host. |
| Crates | `static.crates.io` | Sí (descarga directa de `.crate`) | No como almacenamiento arbitrario | **Certeza** (CDN estático; canal encubierto pasivo vía contadores públicos de descarga, muy lento frente a un `PUT`). **Supuesto (no verificado):** sin redirecciones a terceros. |
| Crates | `crates.io` | No | Sí (`PUT /api/v1/crates/new`) | **Certeza.** Prohibido por `CONNECT`. |
| PyPI | `files.pythonhosted.org` | Sí (blobs `.whl`/`.tar.gz`) | No | **Certeza** (CDN de artefactos; subida en `upload.pypi.org`). **Supuesto (no verificado):** sin endpoints mutables ni redirecciones externas. |
| PyPI | `pypi.org` | Sí (`GET /simple/<pkg>/`) | No `twine upload`, pero sí `POST` de la app web Warehouse | **Certeza** (sirve sesiones web, gestión de cuentas/proyectos y OIDC). **Supuesto (no verificado):** con cookie de sesión + CSRF del atacante podría persistir texto público en perfiles o proyectos propios. |
| PyPI | `upload.pypi.org`, `test.pypi.org` | No | Sí (`POST /legacy/`) | **Certeza.** Prohibidos por `CONNECT`. |
| npm | `registry.npmjs.org` | Sí (metadatos y tarballs) | Sí (`PUT /<pkg>`, `dist-tags`, `deprecate`) | **Certeza** (mismo host `:443` para lectura y publicación con token de automatización). Prohibido por `CONNECT`. |

### 2. Paquetes, cuando hagan falta: perfil de egress por repositorio (opt-in)

Este diseño queda fijado pero **no se implementa ahora**:

- **Configuración opt-in:** una clave opcional (p. ej. `egress_profile`) en `policies/repos.toml` (`RawRepoEntry`, hoy con `#[serde(deny_unknown_fields)]` en `crates/policy/src/repos.rs:50-57`) selecciona el perfil del repositorio. El valor por defecto es el actual (`api.anthropic.com`).
- **Aislamiento de red por perfil:** cada perfil tiene su propia red Docker `--internal` y su propio proxy. Dos perfiles **nunca** comparten red: si la compartieran, un contenedor del perfil base podría ignorar `HTTPS_PROXY` y conectarse por TCP directo al proxy de otro perfil (`DockerLauncher` pasará a resolver red/proxy por perfil en lugar de un único `DockerSettings` global en `crates/supervisor/src/docker.rs:542-564`).
- **Rust:** `index.crates.io` y `static.crates.io` por `CONNECT` (nunca `crates.io`).
- **npm y PyPI:** únicamente a través de una **pasarela HTTP de solo lectura** (L7) dentro de la red `--internal` del perfil, que rechace todo método distinto de `GET`/`HEAD`, elimine `Authorization` y `Cookie`, rechace cuerpos (`Content-Length: 0`), acote tamaño de URL/cabeceras y restrinja rutas (p. ej. `/simple/` en PyPI), saliendo por HTTPS desde su red `-out`. Nunca `CONNECT` directo a `registry.npmjs.org` ni a `pypi.org`.
- **Fuera de registro bloqueado por diseño:** las dependencias por `git` (p. ej. `github.com`) y los scripts de instalación (`postinstall` u otros que descarguen binarios fuera del registro) siguen bloqueados por diseño.

### 3. Requisitos previos a sumar un gestor de paquetes a la imagen

Antes de instalar `cargo`, `npm`, `pnpm`, `yarn`, `pip` o `uv` en `infra/sandbox/Dockerfile`:

1. **Endurecer el PEP:** sacar de `LOCAL_WRITE` (`R1`, `crates/policy/src/rules.rs:93-97,1394`) los subcomandos de publicación y credenciales (`publish`, `login`, `adduser`, `owner`, `token`, `yank`, `dist-tag`, `deprecate`, `twine upload`) y clasificarlos como **`R3`** o denegación fija, e incluir también `wget` (`rules.rs:96`) para que sus flags de envío (`--post-data`, `--post-file`, `--method`) no queden en `R1`. No sustituye al bloqueo de red, pero impide invocar el flujo estándar ante prompt injection.
2. **Caché fuera de `/workspace`:** cada contenedor (`ak-run-*`, `ak-tool-*`, `ak-verify-*`) descarta `/home/agent` al salir y hoy solo comparte `/workspace` (`crates/supervisor/src/docker.rs:827-842`, `crates/ak-worker/src/lib.rs:4681-4685`, `crates/ak-worker/src/tools.rs:561-571`). Guardar dependencias dentro de `/workspace` chocaría con `MAX_SNAPSHOT_BYTES = 512 MiB` y haría fallar cerrado a `secret_scan` con `binary_file` (`docs/adr/0074-ciclo-de-vida-del-repo.md:48-49,62`). Cuando haya paquetes, la caché vivirá en un volumen/directorio por corrida fuera de `/workspace` (o excluido como `.home`), compartido con `ak-run-*`, `ak-tool-*` y en **solo lectura** con `ak-verify-*`.

### 4. Verificadores, herramientas largas y sondas sin red (T-26b)

- **`ak-verify-*`, `ak-tool-*` y sondas de arranque (`run_id: None`) corren con `--network none` y sin variables de proxy** (`HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`, `http_proxy`, `NO_PROXY`), salvo la excepción explícita de abajo.
  - Los verificadores locales (`Command`, `Diff`, `Findings`) ejecutan archivos escritos por el agente antes de `pre_publish_secret_scan` (`docs/adr/0074-ciclo-de-vida-del-repo.md:55-60`) y sin pasar por el PEP; ninguno necesita red. Los verificadores de CI (`GithubChecks`, `GitlabChecks`) ya corren en el host con `reqwest::Client::builder().no_proxy()` (`crates/verifiers/src/github.rs:69-70`, `crates/verifiers/src/gitlab.rs:34-35`).
  - Ninguna herramienta larga actual (`policies/long_tools.toml:27-51`, `rtk` con `RTK_TELEMETRY_DISABLED=1`) necesita red (`docs/adr/0057-herramientas-largas-en-background.md:28-31`); el servidor de herramientas del loop propio habla por `stdin`/`stdout` y corre como `ak-run-*`.
  - Ninguna sonda de arranque (`check_cli_non_dumpable`, `check_hook`, `claude --version`, `claude auth status --json` con FD 3) necesita red (`crates/supervisor/src/docker.rs:640-687,1099-1127`).
- **Cómo se expresa en el código:** la política de red pasa a ser un campo explícito en `Invocation` (`crates/drivers/src/launcher.rs:145-163`), **sin red por defecto** salvo para las corridas del agente (`ClaudeCodeCli::execute` y `ToolServer::spawn`). La excepción la solicita **únicamente `CanaryCheck`** (`pin` y `run_canary`, `crates/verifiers/src/canary.rs:681,781`) mediante un método de `SandboxExec` (p. ej. `with_network()`, análogo a `with_secret_env` en `crates/verifiers/src/sandbox.rs:104-109`), de modo que los demás verificadores de la misma suite sigan sin red.
- **Sobre `canary` (corrige `docs/adr/0058-canary-y-rollback-automatico.md:33`):** hoy `canary` solo existe en tests con `fake-kubectl` sin red (`crates/ak-worker/tests/sandbox_docker.rs:42-43,1796-1848`). Cuando exista un rol real con `k8s_token`, la API del clúster **no** se abrirá en la red `ak-sandbox` del agente (expondría el clúster a `ak-run-*` y choca además con puerto `443`, SNI y la guarda anti-SSRF de §5): saldrá por una red propia del verificador o desde el host.

### 5. Proxy endurecido propio en Rust: cerrar pruebas 10 y 12 (T-26b)

Se elige directamente un **proxy propio chico en Rust dentro del workspace** (sin prueba previa de factibilidad de `squid` ni `nginx`/`haproxy`, que pasan a *Alternativas descartadas*).

**Requisitos generales y empaquetado:**
- **Escucha exclusiva en la red interna:** enlaza **solo** la IP de la interfaz conectada a la red `--internal` (`<red>`) —nunca `0.0.0.0` ni `<red>-out`— y acepta solo clientes cuyo origen pertenezca al CIDR de `<red>` (ajustando el arranque en `scripts/sandbox-net.sh:24-32` y `scripts/egress-verify.sh` para que la interfaz interna exista antes de iniciar el proceso, p. ej. `docker create` → `docker network connect` → `docker start`).
- **Guarda anti-SSRF reutilizada:** extraer la lógica pura de direcciones públicas (`is_public`/`check_addrs`, `crates/hooks/src/guard.rs:70-144`) a un módulo o crate liviano sin `sqlx`, `reqwest` ni `aws-lc-rs`, compartido por `ak-hooks` y el proxy, conectando a las direcciones ya verificadas (como `crates/hooks/src/sender.rs:27-55`). El proxy acepta una lista de redes permitidas **vacía por defecto** (`allow: &[IpNet]` en `crates/hooks/src/guard.rs:70`), configurable solo para pruebas mediante una variable de entorno del contenedor del proxy con el mismo criterio que `AK_HOOKS_ALLOW_CIDRS` (`crates/hooks/src/config.rs:13,112-113`). `scripts/sandbox-net.sh` **nunca** la define (el proxy real corre siempre con la lista vacía), mientras que `scripts/egress-verify.sh` la define únicamente con la subred de su red de destino falsa. Al arrancar, el proxy **registra en su log de metadatos** si corre con alguna red permitida, y `just preflight-real-run` marca como faltante un proxy real que tenga esa variable definida (leyendo el entorno del contenedor), evitando que una excepción de prueba quede activa en el proxy real sin aviso.
- **Imagen reproducible y huella completa:** compilar el proxy `--locked` con `rust-builder-image` sobre `base-image` ya fijadas por digest en `infra/versions.toml:35-39` (como `ak-pep` en `infra/sandbox/Dockerfile:75-88`), eliminando la base `alpine:3.20` suelta de `infra/egress/Dockerfile:8-9`. Actualizar `scripts/egress-image-fingerprint.sh:11,23-24` para incluir **el binario del proxy** además de su configuración y `allowlist`.
- **Lista exacta sin regex:** `infra/egress/allowlist` pasa a nombres exactos en ASCII minúsculas LDH (≥ 2 etiquetas, sin punto final ni expresiones regulares), y `scripts/egress-verify.sh:155` (`9_formato_allowlist`) pasa a validar nombres exactos.
- **Registro acotado de metadatos:** hora, IP origen, host, puerto, resultado y bytes enviados/recibidos (`tx`/`rx`), nunca rutas ni cabeceras, con rotación de logs. Criterio de aceptación: `just egress-verify --strict` en verde más la prueba hermética con la CLI real.

**Reglas exactas del `CONNECT` (en este orden):**
1. Rechazar con `403` todo método distinto de `CONNECT`, puerto distinto de `443`, cabeceras `Content-Length` o `Transfer-Encoding`, o **cualquier byte adelantado detrás de `\r\n\r\n`** antes del `200`.
2. Exigir host exacto en `allowlist` (ASCII minúsculas LDH, sin IPs literales IPv4 ni IPv6, **sin punto final** `.`; si viene cabecera `Host`, debe coincidir con el `authority` del `CONNECT`) → `403` si falla.
3. Resolver DNS → `502` si no resuelve (mantiene compatibilidad con `egress_only_through_the_allowlisted_proxy` en `crates/supervisor/tests/docker.rs:354-387` sin Internet).
4. Verificar **todas** las direcciones `A` y `AAAA` con `check_addrs` → `403` si **alguna** no es pública.
5. Responder `200 Connection established`, leer y validar el `ClientHello` completo y **recién entonces** abrir el `TcpStream` al destino (cero paquetes `SYN` al upstream si el SNI falla), probando las `SocketAddr` ya verificadas en orden y sin volver a resolver DNS (tolera `AAAA` sin ruta IPv6 en redes Docker solo-IPv4).

**Reglas del lector de `ClientHello` (sin terminar TLS):**
- **Reensamblado acotado:** reensamblar lecturas TCP y registros `TLSPlaintext` (`0x16`, longitud `1..=16384`, `legacy_record_version` en `0x0300..=0x0303`) hasta completar el primer `ClientHello` (`HandshakeType = 0x01`), con tope de `32 KiB` y `5 s`. Rechazar un `ClientHello` partido rompería a la CLI real con intercambio poscuántico `X25519MLKEM768` (tamaño real de Bun **no verificado**). Rechazar cualquier registro intercalado con `ContentType != 0x16`, bytes sobrantes detrás del `ClientHello` en el último registro o longitudes internas que no cierren exactas.
- **SNI (`0x0000`):** exigir exactamente una extensión `server_name` con exactamente una entrada `host_name (0)`, sin punto final, igual en ASCII minúsculas al host del `CONNECT`. Rechazar ausencia, duplicados o varias entradas.
- **ECH/ESNI y GREASE:** rechazar `0xfe0d`, `0xfd00`, `0xffce` y `0xfe08..=0xfe0c`. Ignorar tipos de extensión desconocidos (GREASE); **nunca** usar lista blanca de extensiones.
- **ALPN (`0x0010`):** si la extensión viene, admitir solo `h2` y `http/1.1`; si no viene, pasa.
- **`HelloRetryRequest` y TLS 1.2:** el proxy inspecciona **solo el primer `ClientHello`** (RFC 8446 §4.1.2 obliga al cliente a repetir el SNI y el servidor ya eligió con el primero; seguir registros posteriores sumaría superficie de análisis en la pieza más delicada; **supuesto sobre el servidor, no verificado contra el CDN**). **TLS 1.2 queda permitido** y el proxy no lee el `ServerHello` (**supuesto:** la renegociación va cifrada y no cambia el destino de la conexión).

**Topes iniciales (constantes en el código, a revisar con la prueba de la CLI real y las primeras corridas):**
- Conexiones simultáneas: `64` en total, `32` por IP de origen.
- Cabecera del `CONNECT`: `4 KiB` y `5 s` (con tope de líneas).
- DNS más conexión al destino: `10 s`.
- `ClientHello`: `32 KiB` reensamblados y `5 s`.
- Inactividad: `900 s` (una herramienta del agente puede tardar varios minutos con la conexión a la API quieta).
- Duración máxima por conexión: `4000 s` (el tope de una corrida es `3600 s`).
- Bytes enviados por conexión (`bytes_tx`): tope duro de `256 MiB` (una corrida larga reenvía la conversación en cada turno por la misma conexión; la contención fina va por registro y alerta en §6).

### 6. Riesgo residual, verificación pendiente y mitigación inmediata

Aun validando el SNI del `ClientHello`, dentro del túnel TLS viajan cifradas la cabecera `Host` (HTTP/1.1) y la pseudo-cabecera `:authority` (HTTP/2, *connection coalescing*), que el proxy no ve sin interceptar TLS. Si el CDN del host permitido (p. ej. `api.anthropic.com` en Cloudflare; **no verificado sin red**) enruta por `Host`/`:authority` hacia otro cliente del mismo CDN (*domain fronting*), queda un canal de salida.

**Riesgo residual principal (sin ningún truco de protocolo):** `api.anthropic.com` es un servicio abierto a cualquier cuenta. Con una clave de API (`x-api-key`) del atacante traída en un texto inyectado, un comando dentro del sandbox puede enviar contenido del repositorio a la cuenta del atacante (p. ej. a `/v1/files` o `/v1/messages`) por el propio host permitido, con SNI y `Host`/`:authority` correctos. El proxy no puede distinguirlo: es el riesgo residual principal del egress mientras el sandbox pueda hablar con la API.

- **Verificación pendiente (a decidir por Mikel):** una única prueba manual con red real, de solo lectura y sin token, abriendo `CONNECT api.anthropic.com:443` con SNI `api.anthropic.com` y `Host`/`:authority` de **otro dominio real alojado en el mismo CDN** (no uno inexistente), y repitiéndola antes de incorporar cualquier dominio nuevo.
- **Costo real si el resultado es malo:** poner una pasarela L7 delante de `api.anthropic.com` en modo suscripción exige **terminar el TLS** —instalando una autoridad de certificación propia en `ak-sandbox:dev` o abriendo `ANTHROPIC_BASE_URL`, hoy bloqueado con todo prefijo `ANTHROPIC_` en `crates/drivers/src/subscription.rs:44,113-115`—, con lo cual el token OAuth de la suscripción (ADR-0078) pasaría en claro por la pasarela (y tampoco bloquearía llamadas con `x-api-key` del atacante). No es un paso chico y solo se evaluaría con evidencia de que hace falta. Para registros de paquetes futuros, el riesgo queda cubierto por la pasarela L7 de solo lectura de §2.
- **Mitigación que sí entra ahora:** el proxy registra `bytes_tx` y cantidad de conexiones por IP de origen (correlacionable con la corrida), emite **alerta** cuando una corrida supera un umbral (a calibrar con las primeras corridas reales) y aplica el tope duro de `256 MiB` por conexión (§5) como último recurso.

### 7. GitHub no se abre desde el sandbox

`github.com`, `api.github.com` y `*.githubusercontent.com` no se abren nunca desde el sandbox. Desde ADR-0074 (`docs/adr/0074-ciclo-de-vida-del-repo.md:18,38-39,55-79`), el agente opera sobre un clon sin remoto y el host realiza `fetch`, `push`, apertura de PR y lectura de checks. Retirar `gh` (`infra/versions.toml:22`, `infra/sandbox/Dockerfile:46,52,96`) de la imagen del sandbox queda programado para la tarea de versiones (**T-25**).

### 8. Orden de ejecución

- **T-26a (hecha, mergeada en `ca776d6`):** script hermético `scripts/egress-verify.sh`, huella de configuración, rotación de logs y protección de `/infra/egress/`.
- **T-26b (antes de C-10):** implementa §4 (verificadores, herramientas largas y sondas sin red) y §5 (proxy propio en Rust que cierra las pruebas 10 y 12).
- **Primera corrida real:** es única y supervisada; **no depende de T-26b**.
- **§2 y §3 (sin fecha):** se implementan recién cuando se incorpore el primer repositorio registrado con dependencias externas.

## Consecuencias

- **Cero superficie nueva en C-10:** Limceron no necesita registros de paquetes; el egress sigue cerrado a `api.anthropic.com` durante la corrida sostenida.
- **Verificadores y sondas herméticos:** un `Makefile` o test modificado por prompt injection pierde toda salida de red antes de `secret_scan`, y `canary` ya no abre la red del agente.
- **Cierre real de desvíos de protocolo:** con `CONNECT`-only, SNI exacto con reensamblado acotado, `bind` en la red interna, guarda anti-SSRF con IP fijada y base reproducible, la invariante del egress pasa a ser verificada automáticamente.
- **Deuda controlada para futuros repositorios:** cuando entre un repo Rust/Node/Python, será necesario ampliar `RawRepoEntry`, `DockerLauncher`, el PEP (`rules.rs`) y añadir volumen de caché compartida, en lugar de agregar líneas a una lista global.

## Alternativas descartadas

- **Opción A (lista global literal en `infra/egress/allowlist` con crates, npm y PyPI):** descartada porque agrega riesgo real con beneficio cero hoy (la imagen no tiene gestores de paquetes y Limceron es C99), y abre `registry.npmjs.org` (escritura directa por `CONNECT`) y `pypi.org` a todas las corridas, incluidos `auditor`, `ak-verify-*` y `ak-tool-*`.
- **Opción C inmediata (montar ahora un espejo/pasarela pull-through de solo lectura como Verdaccio, devpi o nginx L7):** descartada para esta etapa porque introduce un servicio con estado, cuota de disco, reescritura de metadatos y configuración de gestores antes de tener un solo repositorio consumidor. Queda reservada como parte de la arquitectura objetivo (§2) cuando se habiliten npm o PyPI.
- **Squid (`ssl_bump peek` + `splice`) para §5:** descartado porque `acl ssl::server_name` comprueba pertenencia al conjunto permitido pero **no** igualdad `SNI == host(CONNECT)` por conexión (falla apenas §2 habilite ≥ 2 hosts), no reutiliza `guard::check_addrs` con rechazo de respuestas DNS mixtas, requiere CA ficticia y arrastra OpenSSL y una superficie C++ extensa.
- **`nginx` (`ngx_stream_ssl_preread_module`) o `haproxy` (`req.ssl_sni`) en modo de flujo para §5:** descartados porque en modo stream no hablan `CONNECT` HTTP en el mismo listener, pierden el host del `CONNECT` al pasar al flujo TLS y tampoco cubren la guarda anti-SSRF con IP fijada.

## Plan de implementación

| Parte de la decisión | Tarea | Estado / momento | Alcance |
|---|---|---|---|
| Verificación hermética y arreglos operativos | **T-26a** | Hecha (`ca776d6`) | `scripts/egress-verify.sh`, huella (`scripts/egress-image-fingerprint.sh`), recreación y tope de logs del proxy, `/infra/egress/` en `CODEOWNERS`. |
| §4 (aislamiento de red de verificadores, herramientas largas y sondas) | **T-26b-1** | Hecha | Campo explícito `SandboxNetwork` en `Invocation` (`--network none` y sin variables de proxy en `ak-verify-*`, `ak-tool-*` y sondas; excepción solo en `CanaryCheck` vía `SandboxExec::with_network`). |
| §5 (proxy propio en Rust: crates y tests) | **T-26b-2a** | Hecha | Guarda anti-SSRF extraída en `crates/net-guard` (`ak-net-guard`, reutilizada por `ak-hooks`) y proxy en `crates/egress-proxy` (`ak-egress-proxy`, lib + binario, lector puro de `ClientHello`, tests unitarios, `proptest` y punta a punta en `127.0.0.1`). |
| §5 (proxy propio en Rust: imagen y despliegue) | **T-26b-2b** | Hecha (script opt-in de CLI pendiente de ejecución con visto bueno humano) | Empaquetado de `ak-egress-proxy` sobre `infra/versions.toml` (`infra/egress/Dockerfile`, `scripts/egress-build.sh`), huella con binario y lista exacta, arranque `create` → `network connect` → `start` en `scripts/sandbox-net.sh`, validación de `AK_EGRESS_ALLOW_CIDRS` en `preflight-real-run.sh`, `just egress-verify` cerrado en verde y script opt-in `scripts/egress-verify-cli.sh`. |
| §7 (retiro de `gh`) | **T-25** | Etapa 3 (versiones) | Quitar `gh` de `infra/versions.toml` e `infra/sandbox/Dockerfile`. |
| §6 (prueba de *domain fronting*) | **Manual (Mikel)** | A decidir por Mikel | Una única sonda de solo lectura con red real contra `api.anthropic.com` usando como `Host`/`:authority` otro dominio real del mismo CDN, sin token. |
| §2 y §3 (perfiles por repo, pasarela L7, PEP y cachés) | **Sin fecha** | Al aparecer el primer repo con dependencias | `egress_profile` en `policies/repos.toml`, red/proxy por perfil, pasarela `GET`/`HEAD` para npm/PyPI, `publish`/`login`/`wget` en R3/deny en `rules.rs`, caché fuera de `/workspace`. |

## Pruebas

- **Hoy (`scripts/egress-verify.sh` en `main`, siempre hermético; flags `[--allowlist <archivo>] [--egress-dir <dir>] [--strict]`):** sobre dos redes Docker `--internal` y un upstream TLS/HTTP falso (sin salir a Internet), verifica el proxy propio `ak-egress-proxy` en dos configuraciones:
  - *Configuración (a), con `AK_EGRESS_ALLOW_CIDRS` limitada a la subred de destino falsa:* `CONNECT api.anthropic.com:443` completa TLS y recibe el marcador del upstream; `ClientHello` grande con `openssl s_client` (`X25519MLKEM768`) pasa; se rechazan con `403` y 0 conexiones host no listado, bordes de la lista exacta, IPs literales IPv4 e IPv6 (`[::1]`, `[2001:db8::1]`), `CONNECT` a puertos `80`/`8443`/`22`/`3128`, `CONNECT` a host prohibido con `Host` permitido y HTTP plano en `:80`/`:8443` (pruebas 10–11 cerradas); se cortan con 0 conexiones TLS con SNI distinto (prueba 12 cerrada) y TLS sin SNI; el proxy no escucha en la red de salida; sin proxy no hay ruta ni DNS externo; el registro JSON solo contiene metadatos sin rutas ni contenido del túnel.
  - *Configuración (b), real sin `AK_EGRESS_ALLOW_CIDRS`:* el host permitido que resuelve a la IP privada del upstream falso se rechaza con `403` y 0 conexiones (guarda anti-SSRF), y el registro de arranque no lleva aviso de excepción.
  - *Prueba hermética con la CLI real (`scripts/egress-verify-cli.sh`, `just egress-verify-cli`):* escrita como receta opt-in (`AK_EGRESS_VERIFY_CLI=1`), pendiente de ejecución con visto bueno humano.
- **Después de T-26b (`just egress-verify --strict` + prueba con CLI real + tests de `ak-supervisor`/`ak-worker`):**
  - Las pruebas 10 y 12 fallan cerrado (solo `CONNECT`; corte inmediato con `0` paquetes `SYN` al upstream si el SNI no coincide, falta, viene duplicado o trae ECH/ESNI), `9_formato_allowlist` valida nombres exactos sin regex, y la prueba de IP literal añade `CONNECT [::1]:443`.
  - Nueva prueba anti-SSRF: un host listado que resuelva a loopback, privada o enlace local (en `A` o `AAAA`) es rechazado con `403` sin conectar. En particular, `egress-verify` prueba **las dos configuraciones**: con la excepción de la subred de destino falsa la prueba positiva pasa, y **sin** ella (la configuración real) el mismo host que resuelve a una dirección privada se rechaza con `403` y cero conexiones al destino —siendo esa segunda corrida la prueba anti-SSRF.
  - **Prueba hermética con el binario real `/usr/local/bin/claude` (condición de T-26b):** sobre las dos redes `--internal` (cero ruta a Internet), con token sintético inventado por FD 3 y el servidor falso anunciado como `api.anthropic.com`, comprueba que el `ClientHello` real de Bun/BoringSSL pasa el proxy (y opcionalmente el túnel bidireccional completo montando la CA efímera; **no verificado** el tamaño real del `ClientHello` de Bun ni su almacén de certificados en Linux).
  - Verificación de logs del proxy (solo metadatos `tx`/`rx`, sin rutas ni cabeceras, con tope de tamaño) y de escucha exclusiva en la red interna.
  - Tests unitarios (`crates/supervisor/src/docker.rs:1099-1228`) y de Docker (`crates/supervisor/tests/docker.rs:354-387`, `crates/ak-worker/tests/sandbox_docker.rs`): `ak-verify-*` (salvo `canary`), `ak-tool-*` y sondas arrancan con `--network none` y sin `HTTPS_PROXY`/`HTTP_PROXY`, y `egress_only_through_the_allowlisted_proxy` sigue en verde sin Internet.
