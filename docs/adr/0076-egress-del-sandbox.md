# ADR-0076 · Egress del sandbox: qué sale, por dónde y cómo se comprueba

Estado: aceptada · Fecha: 2026-12-25 · Plan: C-09 (`docs/status/plan-2026-12-17.md`, Etapa 3 · T-26a y T-26b) · Extiende ADR-0015, ADR-0019, ADR-0032, ADR-0042, ADR-0045, ADR-0057, ADR-0074 y ADR-0078

## Contexto

El plan original (`docs/status/plan-2026-12-17.md:43,118`) preveía sumar los registros de crates, npm y PyPI a `infra/egress/allowlist` tras sacar el token de suscripción del alcance de las herramientas (T-21, ADR-0078). Al revisar el diseño y medir el proxy actual (`tinyproxy`, ADR-0019) surgió que no conviene abrir ningún registro todavía y que el egress actual tiene huecos propios que cerrar antes de la corrida sostenida (C-10).

Cada afirmación en este documento distingue su fuente: **(a) medido** con `scripts/egress-verify.sh` (T-26a, rama `plan/t-26a`) en una topología hermética sin salida a Internet sobre `tinyproxy` (`infra/egress/`), **(b) leído en el código** de `main` (`bdaf8e2`), o **(c) supuesto / no verificado** (requiere red real, no ejecutado aquí).

### Hechos medidos (T-26a, sin red real)

- **Controles que pasan:** `CONNECT` a puerto 443 hacia el host permitido (`api.anthropic.com`) funciona; se rechazan con `403` (sin llegar al destino) un host no listado, subdominios y variantes del host permitido, IPs literales, `CONNECT` a otros puertos (`80`, `8443`, `22`, `3128`) y un `CONNECT` a un host prohibido con cabecera `Host` de uno permitido. Sin proxy no hay ruta (ni a la IP del destino ni a una IP pública) y no hay DNS externo.
- **Prueba 10 (abierta):** HTTP plano por el proxy (sin `CONNECT`) hacia un host permitido **pasa** en los puertos `80` y `8443`. En `tinyproxy`, `ConnectPort 443` (`infra/egress/tinyproxy.conf:8`) solo limita el método `CONNECT`.
- **Prueba 11 (medida):** en ese HTTP plano, si el cliente envía `Host: evil.example.com`, al destino le llega `Host: api.anthropic.com` (`tinyproxy` reescribe `Host` con el host de la URL).
- **Prueba 12 (abierta):** tras `CONNECT <host permitido>:443`, un TLS con SNI `evil.example.com` y `Host: evil.example.com` llega al destino sin bloqueo. El proxy no inspecciona el `ClientHello`.
- **Identificador de imagen:** en el almacén de containerd de la máquina de desarrollo, reconstruir la imagen del proxy sin cambios produce un identificador de imagen distinto cada vez; si el proxy está al día debe comprobarse por contenido de la configuración, no por ID de imagen.

### Hechos leídos en el código (`main`, `bdaf8e2`)

- **Lista y proxy actuales:** `infra/egress/allowlist:1` contiene solo `^api\.anthropic\.com$`. `infra/egress/tinyproxy.conf:3-12` escucha en `0.0.0.0:3128` sin `Allow`, usa `FilterType ere` con `FilterDefaultDeny Yes` y `FilterURLs Off`, y `infra/egress/Dockerfile:8-9` instala `tinyproxy` sin versión fijada desde `alpine:3.20`. `scripts/sandbox-net.sh:26-33` no recrea el contenedor si ya existe ni fija rotación de logs, y `scripts/preflight-real-run.sh:96-102` solo comprueba `State.Running == true`. `.github/CODEOWNERS:6-14` aún no cubre `/infra/egress/` ni `/infra/sandbox/`.
- **Misma red para todos los contenedores:** `Worker::new` crea un único `DockerLauncher` con `AK_SANDBOX_NETWORK` y `AK_SANDBOX_PROXY` (`crates/ak-worker/src/config.rs:526-549`, `crates/ak-worker/src/lib.rs:541-596`) y lo comparte con verificadores (`crates/ak-worker/src/lib.rs:4689-4696`, `crates/verifiers/src/sandbox.rs:137-147`) y herramientas largas (`crates/ak-worker/src/lib.rs:838-844`, `crates/ak-worker/src/tools.rs:589-607`). `DockerLauncher::run_args` (`crates/supervisor/src/docker.rs:806-807,843-850`) pasa el mismo `--network` y las mismas variables `HTTPS_PROXY`/`HTTP_PROXY` a `ak-run-*`, `ak-verify-*` y `ak-tool-*`.
- **Imagen sin gestores de paquetes:** la etapa final de `infra/sandbox/Dockerfile:90-99` instala `ca-certificates`, `git`, `make`, `gcc`, `libc6-dev` y los binarios `claude`, `rtk`, `gh`, `terraform`, `kubectl`, `ak-sandbox-hook` y `ak-pep` (`infra/versions.toml:18-28`), más `bash` y `perl` de la base. No incluye `cargo`, `npm` ni `pip` (y `curl` solo se instala en la etapa intermedia `fetch`, `infra/sandbox/Dockerfile:31-33`; **no verificado** con `docker run` si alguna dependencia transitiva lo arrastra). `roles/dev.toml:27` ejecuta `make test` sobre Limceron (C99 sin dependencias externas).
- **El PEP no bloquea escrituras HTTP a dominios permitidos:** en `crates/policy/src/rules.rs:93-97,1394`, `cargo`, `npm`, `pnpm`, `yarn`, `pip` y `pip3` figuran en `LOCAL_WRITE` y clasifican como `R1 (Reversible)` —incluidos `cargo publish` y `npm publish`—, permitidos sin aprobación en cualquier entorno (`policies/base.cedar:26-32`). `curl -X PUT`/`POST` clasifica como `R2 (ProdChange)` (`crates/policy/src/rules.rs:4118-4143`), `git push` a una rama no principal como `R1` y a `main`/`master` como `R2` (`crates/policy/src/rules.rs:3260,3284-3316`), y `gh` cae en `R2 unknown` (`crates/policy/src/rules.rs:1395-1400`): todos permitidos sin aprobación fuera de `prod` (`policies/base.cedar:34-61`). Toda contención de exfiltración hacia hosts permitidos recae en el egress.
- **Forja y token:** por ADR-0074 (`docs/adr/0074-ciclo-de-vida-del-repo.md:18,38-39,55-79`), toda operación con la forja ocurre en el host y el sandbox trabaja sobre un clon sin remoto. Por ADR-0078, el token de suscripción viaja por descriptor de socket y no es legible por las herramientas del agente (aún pendiente de validación en sesión real con la CLI).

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
- **Aislamiento de red por perfil:** cada perfil tiene su propia red Docker `--internal` y su propio proxy. Dos perfiles **nunca** comparten red: si la compartieran, un contenedor del perfil base podría ignorar `HTTPS_PROXY` y conectarse por TCP directo al proxy de otro perfil. (`DockerLauncher` pasará a resolver red/proxy por perfil en lugar de un único `DockerSettings` global en `crates/supervisor/src/docker.rs:542-564`.)
- **Rust:** `index.crates.io` y `static.crates.io` por `CONNECT` (nunca `crates.io`).
- **npm y PyPI:** únicamente a través de una **pasarela HTTP de solo lectura** (L7) dentro de la red `--internal` del perfil, que rechace todo método distinto de `GET`/`HEAD`, elimine `Authorization` y `Cookie`, rechace cuerpos de pedido (`Content-Length: 0`), acote tamaño de URL/cabeceras y restrinja rutas (p. ej. `/simple/` en PyPI), saliendo por HTTPS desde su red `-out`. Nunca `CONNECT` directo a `registry.npmjs.org` ni a `pypi.org`.

### 3. Requisitos previos a sumar un gestor de paquetes a la imagen

Antes de instalar `cargo`, `npm`, `pnpm`, `yarn`, `pip` o `uv` en `infra/sandbox/Dockerfile`:

1. **Endurecer el PEP:** sacar los subcomandos de publicación y credenciales (`publish`, `login`, `adduser`, `owner`, `token`, `yank`, `dist-tag`, `deprecate`, `twine upload`) de `LOCAL_WRITE` (`R1`, `crates/policy/src/rules.rs:93-97,1394`) y clasificarlos como **`R3`** o denegación fija. No sustituye al bloqueo de red, pero impide invocar el flujo estándar ante prompt injection.
2. **Caché fuera de `/workspace`:** cada contenedor (`ak-run-*`, `ak-tool-*`, `ak-verify-*`) descarta `/home/agent` al salir y hoy solo comparte `/workspace` (`crates/supervisor/src/docker.rs:827-842`, `crates/ak-worker/src/lib.rs:4681-4685`, `crates/ak-worker/src/tools.rs:561-571`). Guardar dependencias dentro de `/workspace` chocaría con el tope de `repo_save` (`MAX_SNAPSHOT_BYTES = 512 MiB`) y haría fallar cerrado a `secret_scan` con `binary_file` (`docs/adr/0074-ciclo-de-vida-del-repo.md:48-49,62`). Cuando haya paquetes, la caché vivirá en un volumen/directorio por corrida fuera de `/workspace` (o excluido igual que `.home`), compartido con `ak-run-*`, `ak-tool-*` y en **solo lectura** con `ak-verify-*`.

### 4. Verificadores y herramientas largas sin red (T-26b)

- **`ak-verify-*` corre con `--network none` y sin variables de proxy**, salvo el verificador que declare explícitamente necesitar red (hoy únicamente `canary`, que invoca `kubectl` contra un clúster con `AK_CANARY_TOKEN`, `crates/verifiers/src/canary.rs:9-10,30`). Motivo: los verificadores locales (`verify_cmd`, `command`) ejecutan archivos escritos por el agente (un `Makefile`, un test) **antes** de `pre_publish_secret_scan` (`docs/adr/0074-ciclo-de-vida-del-repo.md:55-60`) y sin pasar por el PEP; además, la hermeticidad evita que fallos transitorios de red tumben verificaciones y alimenten el breaker.
- **`ak-tool-*` corre con `--network none` y sin variables de proxy por defecto** hasta que existan los perfiles de §2. Hoy ninguna herramienta larga (`policies/long_tools.toml:27-51`) necesita salir a Internet ni hablar con `api.anthropic.com` (`docs/adr/0057-herramientas-largas-en-background.md:28-31`).
- En código (`crates/supervisor/src/docker.rs:806-807,843-850`), `DockerLauncher::run_args` dejará de inyectar `--network <s.network>` y `HTTPS_PROXY`/`HTTP_PROXY` cuando la invocación sea verificador sin red o herramienta larga sin perfil.

### 5. Proxy endurecido: cerrar pruebas 10 y 12 (T-26b)

Sea cual sea la pieza elegida, el proxy de egress debe cumplir estos seis requisitos:

1. **Solo `CONNECT`:** cualquier otro método HTTP (`GET`, `POST`, `PUT`, etc.) se rechaza (cierra prueba 10).
2. **Solo puerto 443 y hosts exactos:** coincidencia exacta contra la lista permitida (sin regex si la pieza lo permite; si usa regex, un host por línea con anclas `^...$` y puntos escapados, verificado por `egress-verify`).
3. **Inspección de SNI sin terminar TLS:** lee el `ClientHello` inicial sin interceptar TLS y corta la conexión si el SNI no coincide exactamente con el host del `CONNECT`, si falta SNI o si viene cifrado (ECH) (cierra prueba 12).
4. **Guarda anti-SSRF con fijación de IP:** resuelve el nombre, rechaza direcciones privadas, loopback, enlace local y demás rangos no públicos (mismo criterio que `crates/hooks/src/guard.rs:70-140`), y abre la conexión TCP a la dirección ya verificada (como `crates/hooks/src/sender.rs:27-55`), cerrando DNS rebinding.
5. **Registro acotado solo de metadatos:** hora, origen, host, puerto, resultado y bytes enviados/recibidos (`tx`/`rx`), nunca rutas ni cabeceras, con rotación/tope de tamaño.
6. **Criterio de aceptación:** `just egress-verify --strict` en verde.

**Candidatas evaluadas y orden en T-26b:**

| Candidata | Costos | Riesgos |
|---|---|---|
| **(i) Proxy existente con SNI sin MITM** (p. ej. `squid` con *peek and splice*, o `nginx`/`haproxy` en modo stream con `ssl_preread` detrás de un proxy `CONNECT`) | Configuración no trivial (`ssl_bump` en Squid; dos procesos encadenados en `nginx`/`haproxy`). Imagen más pesada. | `nginx`/`haproxy` no hablan `CONNECT` y pierden el host original del `CONNECT` al pasar al flujo TLS. Squid en Alpine depende de flags de compilación (`openssl`), tiene historial denso de CVEs en C/C++ y no ofrece fijación anti-SSRF post-resolución tan limpia como `crates/hooks`. |
| **(ii) Proxy propio chico en Rust dentro del workspace** (binario estático compilado `--locked`, como `ak-pep` en `infra/sandbox/Dockerfile:75-88`) | Escribir y mantener ~300–500 líneas de Rust (manejo de `CONNECT`, lectura acotada del primer registro `ClientHello` para extraer SNI, `copy_bidirectional` con contadores). | Posibles bordes en el parser de `ClientHello` (mitigado fallando cerrado ante tramas fragmentadas o malformadas, con timeout y tope de bytes). |

**Regla de ejecución en T-26b:** T-26b empieza con una prueba corta de factibilidad de **(i)** usando el paquete fijado de la base actual; si no cumple todos los requisitos con `just egress-verify --strict`, se implementa **(ii)**.

**Recomendación del redactor:** recomiendo **(ii) el proxy propio chico en Rust**. El protocolo requerido es mínimo (solo `CONNECT` + verificación de SNI + túnel TCP), permite reutilizar directamente la guarda anti-SSRF verificada de `crates/hooks/src/guard.rs` con conexión a la `SocketAddr` resuelta, elimina regex y superficie de CVEs de proxies generales en C/C++, garantiza logs estrictos de metadatos con conteo `tx`/`rx` y se compila reproduciblemente con el mismo flujo `--locked` que ya usa `ak-pep`.

### 6. Riesgo residual y verificación pendiente con red real

Aun validando que el SNI del `ClientHello` coincida con el host del `CONNECT`, la cabecera HTTP `Host` viaja cifrada dentro del túnel TLS y el proxy no la ve porque no intercepta TLS. Si el CDN que aloja un dominio permitido (p. ej. `api.anthropic.com` en Cloudflare; **no verificado sin red**) enruta por `Host` hacia otro cliente del mismo CDN (*domain fronting*), quedaría un canal de salida.

- **Verificación pendiente (a decidir por Mikel):** una única prueba manual con red real, de solo lectura y sin enviar token, abriendo `CONNECT api.anthropic.com:443` con SNI `api.anthropic.com` y cabecera `Host` de otro dominio, y repitiéndola antes de incorporar cualquier dominio nuevo.
- **Plan si el resultado es malo (el CDN enruta a otro cliente):** para `api.anthropic.com`, evaluar una pasarela L7 dedicada en el borde que fije `Host: api.anthropic.com` (y limite rutas a `/v1/*`) o restrinja el tráfico saliente sin exponer credenciales en el sandbox; para cualquier registro de paquetes futuro, el riesgo queda cubierto al obligar la pasarela L7 de solo lectura de §2 (que fija `Host` y método).

### 7. GitHub no se abre desde el sandbox

`github.com`, `api.github.com` y `*.githubusercontent.com` no se abren nunca desde el sandbox. Desde ADR-0074 (`docs/adr/0074-ciclo-de-vida-del-repo.md:18,38-39,55-79`), el agente opera sobre un clon sin remoto y el host realiza `fetch`, `push`, apertura de PR y lectura de checks. Retirar `gh` (`infra/versions.toml:22`, `infra/sandbox/Dockerfile:46,52,96`) de la imagen del sandbox queda programado para la tarea de versiones (**T-25**).

### 8. Orden de ejecución

- **T-26a (hecha, rama `plan/t-26a`):** script hermético `scripts/egress-verify.sh` y arreglos operativos sobre el proxy actual. Se mergea antes que este ADR.
- **T-26b (antes de C-10):** implementa §4 (verificadores y herramientas largas sin red) y §5 (proxy endurecido que cierra las pruebas 10 y 12).
- **Primera corrida real:** es única y supervisada; **no depende de T-26b**.
- **§2 y §3 (sin fecha):** se implementan recién cuando se incorpore el primer repositorio registrado con dependencias externas.

## Consecuencias

- **Cero superficie nueva en C-10:** Limceron no necesita registros de paquetes; el egress sigue cerrado a `api.anthropic.com` durante la corrida sostenida.
- **Verificadores herméticos:** un `Makefile` o test modificado por prompt injection pierde toda salida de red antes de `secret_scan`, salvo `canary` cuando lo declare.
- **Cierre real de desvíos de protocolo:** al exigir `CONNECT`-only, SNI exacto y guarda anti-SSRF con IP fijada, la invariante documentada ("solo TLS en 443 a los hosts listados") pasa a ser verificada automáticamente.
- **Deuda controlada para futuros repositorios:** cuando entre un repo Rust/Node/Python, será necesario ampliar `RawRepoEntry`, `DockerLauncher`, el PEP (`rules.rs`) y añadir volumen de caché compartida, en lugar de agregar líneas a una lista global.

## Alternativas descartadas

- **Opción A (lista global literal en `infra/egress/allowlist` con crates, npm y PyPI):** descartada porque agrega riesgo real con beneficio cero hoy (la imagen no tiene gestores de paquetes y Limceron es C99), y abre `registry.npmjs.org` (escritura directa por `CONNECT`) y `pypi.org` a todas las corridas, incluidos `auditor`, `ak-verify-*` y `ak-tool-*`.
- **Opción C inmediata (montar ahora un espejo/pasarela pull-through de solo lectura como Verdaccio, devpi o nginx L7):** descartada para esta etapa porque introduce un servicio con estado, cuota de disco, reescritura de metadatos y configuración de gestores antes de tener un solo repositorio consumidor. Queda reservada como parte de la arquitectura objetivo (§2) cuando se habiliten npm o PyPI.

## Plan de implementación

| Parte de la decisión | Tarea | Estado / momento | Alcance |
|---|---|---|---|
| Verificación hermética y arreglos operativos | **T-26a** | Hecha (`plan/t-26a`) | `scripts/egress-verify.sh` (`--offline`), recreación y tope de logs del proxy, protección de `infra/egress/`. |
| §4 y §5 (aislamiento de red y proxy endurecido) | **T-26b** | Antes de C-10 (no bloquea la primera corrida real) | `--network none` para `ak-verify-*` (salvo `canary`) y `ak-tool-*` en `DockerLauncher::run_args`; prueba corta de factibilidad de (i) o implementación de (ii) en Rust hasta pasar `just egress-verify --strict`. |
| §7 (retiro de `gh`) | **T-25** | Etapa 3 (versiones) | Quitar `gh` de `infra/versions.toml` e `infra/sandbox/Dockerfile`. |
| §6 (prueba de *domain fronting*) | **Manual (Mikel)** | A decidir por Mikel | Una única sonda de solo lectura con red real contra `api.anthropic.com` sin token. |
| §2 y §3 (perfiles por repo, pasarela L7, PEP y cachés) | **Sin fecha** | Al aparecer el primer repo con dependencias | `egress_profile` en `policies/repos.toml`, red/proxy por perfil, pasarela `GET`/`HEAD` para npm/PyPI, `publish`/`login` en R3/deny en `rules.rs`, caché fuera de `/workspace`. |

## Pruebas

- **Hoy (`scripts/egress-verify.sh` en T-26a, modo `--offline`):** sobre dos redes Docker `--internal` y un upstream TLS/HTTP falso (sin salir a Internet), comprueba:
  - *Positivas:* `CONNECT api.anthropic.com:443` completa TLS y recibe el marcador del upstream.
  - *Negativas (con 0 conexiones al upstream):* host no listado (`403`), subdominios y variantes de borde de regex (`403`), IP literal por proxy (`403`), `CONNECT` a puertos `80`/`8443`/`22`/`3128` (`403`), `CONNECT` a host prohibido con `Host` permitido (`403`), conexión directa sin proxy a IP del upstream o pública (sin ruta), y ausencia de resolución DNS externa.
  - *Huecos documentados (pruebas 10 y 12):* detecta que HTTP plano a `:80`/`:8443` pasa (con `Host` reescrito en prueba 11) y que un SNI falso dentro del túnel `CONNECT` llega al upstream.
- **Después de T-26b (`just egress-verify --strict` + tests de `ak-supervisor`/`ak-worker`):**
  - Las pruebas 10 y 12 deben **fallar cerrado** (rechazo de todo método distinto de `CONNECT`; corte inmediato si el SNI no coincide exactamente con el host del `CONNECT`, falta o viene cifrado).
  - Nueva prueba anti-SSRF: un host listado que resuelva a loopback, privada o enlace local en la red de pruebas es rechazado por el proxy sin conectar.
  - Verificación de logs del proxy: solo metadatos de conexión (sin rutas ni cabeceras) y contenedor con tope de tamaño de log.
  - Tests unitarios y de Docker (`crates/supervisor/src/docker.rs`, `crates/supervisor/tests/docker.rs:354-387`): `ak-verify-*` (salvo `canary`) y `ak-tool-*` arrancan con `--network none` y sin variables `HTTPS_PROXY`/`HTTP_PROXY`.
