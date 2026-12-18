# ADR-0074 · Ciclo de vida del repo

Estado: propuesta · Fecha: 2026-12-18 · Plan: C-04 (`docs/status/plan-2026-12-17.md`, RH-04 y RH-05) · Extiende ADR-0018, ADR-0019, ADR-0042, ADR-0043/0048, ADR-0051, ADR-0052, ADR-0057 y ADR-0063

## Contexto

Hoy el directorio de trabajo de cada corrida (`<workspaces_dir>/<run_id>`) nace vacío (`crates/ak-worker/src/config.rs:123-124`; `crates/ak-worker/src/spool.rs:41-51,94`). En `AK_SANDBOX=docker` la red interna del sandbox solo permite salida a `api.anthropic.com` (`infra/egress/allowlist`) y el agente no tiene credenciales de la forja.

Esta brecha deja cuatro consecuencias documentadas en `docs/status/revision-humana.md` (H16, H19, H25 y D12):

1. El verificador `diff` no puede fijar una base simbólica (p. ej. `main`): `DiffCheck::pin_base` comprueba `host_root.join(&self.dir).join(".git").is_dir()` (`crates/verifiers/src/checks.rs:501`) y devuelve `BasePin::Unpinned("sin repositorio al empezar la corrida")` (`checks.rs:505`), lo que produce `diff_unavailable` al verificar (`checks.rs:555-560`).
2. En Docker no existe reanudación de sesión (`crates/ak-worker/src/lib.rs:2734`), por lo que cada wake arranca en un directorio nuevo y pierde el trabajo previo del issue.
3. Un issue creado por un operador con `akctl issue create` nace con `Subject::default()` y `fingerprint = None` (`crates/store/src/issues.rs:1041,1055`): nadie crea la rama ni el PR, ni vincula el issue con los webhooks del PR.
4. Si se entregara un token de la forja al sandbox (o un credential helper dentro de él, como se evaluó en D12), habría que abrir egress a GitHub desde el contenedor mientras el token de suscripción sigue siendo legible por las herramientas (H15).

## Decisión

La plataforma —nunca el agente— gestiona el ciclo de vida completo del repositorio: registro, espejo en el host, clon de la corrida, resguardo de la rama y publicación en la forja. **El token de la forja nunca entra al sandbox** y el sandbox no necesita salida a GitHub.

### 1. Registro de repositorios (`AK_REPOS_FILE`)

- Archivo TOML protegido en `AK_REPOS_FILE` (por defecto `policies/repos.toml`; en el repositorio solo se versiona el borrador `policies/repos.toml.example`).
- Por cada repositorio `dueño/repo` declara el origen del clon (`origin`, ruta local o URL permitida) y su rama por defecto (`default_branch`).
- **Validación al arrancar:** el nombre debe cumplir `ak_context::is_safe_project_field` (`crates/context/src/section.rs:148-154`) y el formato `dueño/repo`; el origen debe ser válido y alcanzable según el esquema configurado; `default_branch` debe ser un nombre de rama válido sin `..` ni `-` inicial. Un archivo explícito ausente o un archivo inválido impide arrancar.
- **Compatibilidad sin registro:** si no se define `AK_REPOS_FILE` y no existe el archivo por defecto, todo sigue funcionando como hoy (directorio vacío).
- Los issues creados por operador llevan el repositorio en `subject.repo` del evento `issue.requested` (`akctl issue create --repo` / `POST /v1/issues`), validado contra el registro (T-06).

### 2. Espejo en el host (`AK_REPOS_DIR`)

- El worker mantiene un espejo bare (`git clone --mirror` / `git fetch --prune`) por repositorio registrado bajo `AK_REPOS_DIR`, fuera de `AK_WORKSPACES_DIR` y nunca montado en ningún contenedor.
- Cada operación de `git` sobre el espejo corre endurecida en el host: sin configuración del sistema ni del usuario (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`), sin hooks (`-c core.hooksPath=/dev/null`), sin `refs/replace` (`GIT_NO_REPLACE_OBJECTS=1`), sin `fsmonitor` (`-c core.fsmonitor=false`), con entorno mínimo (limpiando variables `GIT_*` heredadas) y con tope de tiempo explícito.
- Las actualizaciones y lecturas de un mismo espejo se serializan con un candado por repositorio. Si el origen está caído o `ensure_mirror` falla, el error queda registrado y la corrida no se lanza.

### 3. Directorio de la corrida (`fresh` y rama por issue)

- En un wake nuevo (`SessionDecision::Fresh`) de un issue cuyo evento de origen tiene `subject.repo` registrado (obtenido igual que `memory_run` en `crates/ak-worker/src/lib.rs:3235-3244`), el worker prepara `<workspaces_dir>/<run_id>` como **clon autocontenido** del espejo (`git clone --no-local` / `--no-hardlinks`; nunca `--shared` ni `git worktree`).
- La rama de trabajo del issue es `ak/issue-<id>`:
  - Si `refs/heads/ak/issue-<id>` ya existe en el espejo (porque un wake anterior guardó commits), el clon parte de esa rama.
  - Si no existe, se crea desde `<default_branch>` del registro.
  - El clon conserva la ref local `<default_branch>` para que los diffs contra la rama base funcionen en wakes sucesivos, pero **no conserva ningún remoto** (`git remote remove origin`): el agente no ve rutas del host ni URLs de la forja.

### 4. Guardar la rama al cerrar la corrida

- Al terminar la corrida, el worker trae únicamente `refs/heads/ak/issue-<id>` desde `<workspaces_dir>/<run_id>` hacia el espejo, tratando el directorio de la corrida como **entrada no confiable** (ver §Seguridad).
- Solo se admite **avance rápido (fast-forward)** respecto del último commit de `ak/issue-<id>` en el espejo (sin `+` en el refspec; si la rama aún no existía en el espejo, debe ser descendiente de la base desde la que se creó). Una historia reescrita se rechaza y queda auditada.
- El SHA del commit guardado se registra en una columna nueva de `runs` (escritura única por trigger, como `runs.l0_hash` y `runs.tools_fingerprint` en `migrations/20261020190000_runs_tools_fingerprint.sql:19-45`).

### 5. Publicar desde la plataforma (escaneo, `push`, PR y vínculo)

- Publicar es responsabilidad exclusiva del worker desde el host, **nunca** del agente:
  1. **Escaneo de secretos (T-14):** antes de cualquier `push`, el worker escanea el diff completo de `ak/issue-<id>` contra `<default_branch>` y todos los mensajes de commit de la rama usando `ak_domain::memory::find_secret` (`crates/domain/src/memory.rs:400-482`, que ya cubre AWS, GitHub, GitLab, Slack, claves privadas, JWT, keys `ak_*` y credenciales en URL, ampliado si falta algún patrón) más los valores secretos del entorno de la corrida (`secret_values`, `crates/ak-worker/src/lib.rs:1750-1757`). Ante un hallazgo no se publica: el issue pasa a `blocked` con `secret_detected` y se emite un evento sin el contenido del secreto.
  2. **`push` desde el espejo (T-16):** con los verificadores en verde y escaneo limpio, el worker solicita al broker una credencial efímera de GitHub atada a la corrida (nunca inyectada al sandbox), ejecuta `git push` desde el espejo hacia el remoto configurado pasando el token sin que aparezca en `argv` ni en `.git/config` (p. ej. vía `GIT_ASKPASS` temporal 0700 o cabecera efímera fuera del repo + `GIT_TERMINAL_PROMPT=0`), redacta cualquier salida de error (`without_url()`, redactor del worker) y revoca la credencial al terminar. Fallas de red/5xx/429 tienen reintento acotado.
  3. **PR y vínculo issue ↔ PR (T-17):** el worker abre el PR desde `ak/issue-<id>` contra `<default_branch>` (o actualiza el PR abierto existente en un segundo wake) usando el cliente de la forja (`crates/verifiers/src/forge.rs`) y asocia el issue a la huella `github:pr:<repo>#<n>` para que los webhooks posteriores del PR (CI, revisiones, comentarios) se enruten al mismo issue (`policies/routing.toml:87`).

## Integración con lo existente

### Reanudación de sesión (E4-S4, ADR-0051)

- `plan_session` (`crates/ak-worker/src/lib.rs:2692-2765`) decide con `ak_domain::decide_session` (`crates/domain/src/session.rs:195-257`) antes de construir `RunPaths` (`crates/ak-worker/src/lib.rs:1627-1634`).
- En **`resume`** (solo modo host: `session_store: matches!(self.config.sandbox, SandboxMode::Host)` en `lib.rs:2734`), `RunPaths::resuming` (`crates/ak-worker/src/spool.rs:55-64`) reutiliza el `workdir` y el `.home` de `workspace_run_id` y `RunPaths::create` omite crear el directorio (`spool.rs:84-93`). En este caso **no se vuelve a clonar**: el directorio ya contiene el clon en `ak/issue-<id>` con el estado que dejó la corrida anterior. Al cerrar una corrida `resume`, el worker sí trae los commits nuevos de `ak/issue-<id>` al espejo para que un wake `fresh` posterior no pierda ese avance.
- En **`fresh`** (siempre en Docker y cuando `decide_session` devuelve `Fresh` en host), `RunPaths::new` crea un `workdir` nuevo y el worker clona desde el espejo partiendo de `ak/issue-<id>` si existe. La continuidad entre wakes en Docker pasa por el espejo, nunca por reutilizar el directorio.

### Verificador `diff` (ADR-0042)

- `self.pin_bases` corre justo después de `prepare_request` y antes de lanzar al agente (`crates/ak-worker/src/lib.rs:1788-1793`).
- Al clonar el repo dentro de `prepare_request` (solo en `fresh`, después de `paths.create()` en `lib.rs:3602`), `paths.workdir/.git` ya existe cuando `Suite::pin_bases` (`crates/verifiers/src/lib.rs:447-457`) ejecuta `DiffCheck::pin_base` (`crates/verifiers/src/checks.rs:494-549`). Una base simbólica como `main` se resuelve al SHA real y se persiste en `runs.base_pins` (`lib.rs:2666`), eliminando `diff_unavailable` (`base_unpinned`).
- En `resume`, `pin_bases` ya reutiliza `runs.base_pins` de `workspace_run` (`lib.rs:2640-2660`) para no ocultar cambios de corridas anteriores. En `fresh` sucesivos sobre `ak/issue-<id>`, la presencia de la ref local `<default_branch>` en el clon garantiza que `base = "<default_branch>"` fije la rama base y evalúe el diff acumulado del issue.

### Verificador `github_checks` y merge (ADR-0042, ADR-0052)

- Hoy `ForgeChecks::verify` (`crates/verifiers/src/github.rs:342-420`) obtiene el commit a verificar consultando `AgentPushRef` (`crates/ak-worker/src/lib.rs:4273-4311`), que ejecuta `verifications::agent_pushes` (`crates/store/src/verifications.rs:78-117`): webhooks `push` firmados de la identidad del agente (`subject.self_actor = true`) recibidos en `[r.started_at, COALESCE(r.ended_at, now()) + AK_PUSH_WEBHOOK_GRACE_SECS]` (`crates/ak-worker/src/config.rs:159-162`).
- Cuando es la plataforma quien hace `push` usando la identidad del agente (`AK_GITHUB_SELF_LOGINS` / `AK_GITHUB_SELF_APP_IDS`), el webhook de GitHub sigue llegando con `subject.self_actor = true` (`crates/ingress/src/github.rs:90`), por lo que el router lo anota sin crear trabajo (`crates/rules/src/router.rs:371`).
- Sin embargo, como el agente ya no empuja durante su corrida, `github_checks` **no puede correr antes del `push` de la plataforma**: los verificadores locales (`command`, `diff`) validan el trabajo antes de publicar, y `github_checks` (T-18) verifica el commit publicado por la plataforma después del `push` (ver §Preguntas abiertas sobre la partición de `Suite::run` y la ventana de `OWN_PUSH`).
- El merge autónomo (ADR-0052, `crates/ak-worker/src/merge.rs:68-85`) sigue leyendo `evidence.repo/sha` del veredicto `github_checks` en verde (`crates/ak-worker/src/lib.rs:2454`), con la ventaja de que el PR ya existe y está vinculado al issue desde T-17 (cierra H19).

### Herramientas largas (ADR-0057) y evals (ADR-0063)

- **Herramientas largas:** `ak_worker::tools::run` (`crates/ak-worker/src/tools.rs:150-158,226-264`) monta `owner_paths.workdir` (de `runs::workspace_owner(job.run_id)`, o `job.run_id` en Docker) en `/workspace` del contenedor `ak-tool-<id>`. La herramienta larga recibe automáticamente el clon con las ediciones que dejó la corrida que la invocó, sin credenciales ni acceso al espejo.
- **Evals:** `crates/evals/src/runner.rs:261-295,368-393` crea un `AK_WORKSPACES_DIR` temporal en `env.scratch.join("workspaces")`, pasa `profile.flags` al `WorkerConfig` y crea los issues con `issues::request` (hoy con `Subject::default()` y sin campo `repo` en `Case`, `crates/evals/src/case.rs:42-56`). Los evals sintéticos actuales (sin `AK_REPOS_FILE` ni `repo`) siguen recibiendo un directorio vacío. Los evals reales sobre Limceron (T-30) pasarán `AK_REPOS_FILE` / `AK_REPOS_DIR` locales en el perfil y el `repo` en el caso, sin publicar a GitHub.

### Docker: propiedad de archivos y `safe.directory`

- En Docker, `paths.workdir` se monta por bind mount en `/workspace` (`crates/ak-worker/src/lib.rs:3688-3692,2594-2598`; `crates/ak-worker/src/tools.rs:252-256`). La corrida del agente arranca como `root` con `SETUID`/`SETGID` bajo `infra/sandbox/ak-run-relay.pl` y baja a `agent` (`uid 10001`, `gid 10001`, `infra/sandbox/Dockerfile:95`; `crates/supervisor/src/docker.rs:470-479`); verificadores y herramientas largas arrancan directamente como `--user agent` sin capacidades (`docker.rs:456-479`).
- Hoy `prepare_request` solo ajusta `chmod 0777` sobre la raíz `paths.workdir` (`lib.rs:3678-3682`). Al clonar el repo desde el usuario del host (uid distinto de `10001`), aparecen dos requisitos:
  1. **Permisos de escritura en Linux:** todo el árbol clonado (archivos de trabajo y `.git/`, incluidos `objects`, `refs`, `logs` e índice) queda con el uid del host; `agent` (`10001`) no podrá editar ni commitear salvo que el worker ajuste permisos tras clonar (directorios `0777`, archivos `0666` preservando `+x` cuando corresponda, sin seguir enlaces simbólicos, siempre dentro de `AK_WORKSPACES_DIR` con directorio padre privado `0700`).
  2. **`safe.directory` de git:** desde git 2.35.2, operar sobre un `.git` cuyo propietario no coincide con el uid efectivo (`10001`) falla con `dubious ownership`. `DiffCheck` ya pasa `-c safe.directory='*'` (`crates/verifiers/src/checks.rs:200,245`), pero los comandos `git` del agente no. Debe configurarse `safe.directory = /workspace` (acotado únicamente a `/workspace`, no `*`) en `/etc/gitconfig` de la imagen o mediante `GIT_CONFIG_COUNT=1` / `GIT_CONFIG_KEY_0=safe.directory` / `GIT_CONFIG_VALUE_0=/workspace` en el entorno del contenedor (preferible a `~/.gitconfig`, que es escribible por `agent`, `Dockerfile:127`).

## Seguridad: traer objetos de un directorio no confiable

Al terminar la corrida, el agente tuvo control total de escritura sobre `paths.workdir` y su `.git/`. El worker reutiliza y amplía el modelo de aislamiento de `DiffCheck` (`crates/verifiers/src/checks.rs:85-90,200-201,234-247`):

| Vector | Riesgo | Cierre |
|---|---|---|
| **Hooks** (`.git/hooks/*`, `core.hooksPath`) | Ejecución arbitraria en el host al leer o traer del clon | Ejecutar `git` con `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `-c core.hooksPath=/dev/null` y nunca contra el `.git` del clon como `GIT_DIR` de un comando que dispare hooks |
| **Configuración local del clon** (`.git/config`: `core.fsmonitor`, `uploadpack.packObjectsHook`, `core.sshCommand`, filtros `clean`/`smudge`, `include.path`) | Un `git fetch <workdir>` invoca `git-upload-pack` sobre `<workdir>/.git`, que lee su `.git/config` | **Nunca** hacer `git fetch` directamente desde `<workdir>`. Leer la ref validada (`refs/heads/ak/issue-<id>`) desde un `GIT_DIR` temporal limpio con `GIT_ALTERNATE_OBJECT_DIRECTORIES=<workdir>/.git/objects` (mismo patrón que `checks.rs:242-244`) y trasladar los objetos al espejo desde ese `GIT_DIR` limpio; `.git/config` del clon jamás se lee |
| **Alternates** (`.git/objects/info/alternates`) | El agente apunta a otro espejo o repo del host para exfiltrar objetos en su rama | Comprobar antes de leer que `.git/objects/info/alternates` no existe (ni como archivo ni como symlink); si existe, rechazar |
| **Enlaces simbólicos** | `.git`, `.git/objects` o `.git/refs/...` apuntando fuera de `workdir`; symlinks en el árbol | Verificar con `symlink_metadata` (sin seguir enlaces) que `.git`, `.git/objects`, `.git/refs` y los componentes de la ref son directorios/archivos reales dentro de `workdir`. El espejo es bare: los symlinks dentro de commits quedan como blobs y nunca se despliegan en el host |
| **Submódulos / gitlinks** (modo `160000`, `.gitmodules`) | Fetch recursivo a URLs arbitrarias o evasión de rutas prohibidas | `--no-recurse-submodules`, deshabilitar protocolos externos en la lectura local; `DiffCheck` ya rechaza gitlinks sobre `forbidden_paths` (`checks.rs:168-188,528-534`) y cuenta repos anidados (`checks.rs:287-300`) |
| **Objetos corruptos, `refs/replace`, grafts, historia reescrita** | Corrupción del espejo, reemplazo de commits o bombas de objetos | `transfer.fsckObjects=true`, `fetch.fsckObjects=true`, `GIT_NO_REPLACE_OBJECTS=1`, rechazar `.git/info/grafts` y `.git/shallow`, traer **solo** `refs/heads/ak/issue-<id>` en avance rápido estricto (sin `+`), con tope de tiempo y tamaño |

## Invariantes

- **Invariante 5 (credenciales efímeras, nunca en sandbox, logs ni trazas):** el token de la forja lo emite el broker únicamente en el host para `push` y PR, se pasa fuera de `argv` y de `.git/config`, se redacta en toda salida/error y se revoca al concluir. El sandbox jamás recibe el token ni acceso de red a GitHub.
- **Invariante 7 (archivos protegidos por PR revisado):** `policies/repos.toml` vive bajo `policies/`, ya protegido por `.github/CODEOWNERS:6`. El repositorio solo versiona `policies/repos.toml.example`; habilitar un repo real requiere PR revisado por humano.

## Alternativas descartadas

1. **Que el agente clone con un token en el sandbox:** exige abrir egress a GitHub desde el contenedor y expone el token de la forja al proceso del agente (y a sus herramientas, H15).
2. **Credential helper de git dentro del sandbox (sugerencia de QA en D12):** evita dejar el token en `.git/config` o `argv`, pero mantiene la capacidad de autenticarse contra la forja dentro del sandbox, obliga a abrir salida a GitHub y permite empujar a ramas arbitrarias o abrir PRs sin verificación ni escaneo de secretos.
3. **Clon `--shared` o `git worktree` del espejo:** comparte `.git/objects`, referencias o configuración del espejo con `/workspace`; el agente podría corromper el espejo, inspeccionar ramas de otros issues o manipular archivos compartidos.
4. **Clonar directamente de la forja en cada corrida sin espejo:** acopla cada wake a la red y cuotas de GitHub, multiplica el tráfico en repos grandes, obliga a empujar trabajo sin verificar para conservar estado entre wakes y requiere credenciales de la forja al inicio de toda corrida.

## Plan de implementación

Relación con las tareas de `docs/status/plan-2026-12-17.md`:

| Parte de la decisión | Tareas del plan | Alcance |
|---|---|---|
| §1 Registro de repos (`AK_REPOS_FILE`) | **T-05** (protegido), **T-06** | Parser y validación al arrancar + `policies/repos.toml.example` (T-05); `--repo` en `akctl` y `POST /v1/issues` con `subject.repo` (T-06) |
| §2 Espejo en el host (`AK_REPOS_DIR`) | **T-07** | Módulo `ak_worker::repo::ensure_mirror` con git endurecido, candado y tope de tiempo |
| §3 Clon por corrida + Docker + `pin_bases` | **T-08** | Clon autocontenido en `ak/issue-<id>` sin remoto, permisos/`safe.directory` en Docker, `diff` con base simbólica en verde |
| §4 Guardar la rama al cerrar + `runs` | **T-09** | Ingesta segura desde directorio no confiable en avance rápido + migración nueva para el commit en `runs` |
| §5.1 Escaneo de secretos antes de publicar | **T-14** | Escaneo de diff y mensajes de commit con `find_secret` + secretos de la corrida → `blocked`/`secret_detected` |
| §5.2 `push` desde el espejo con broker | **T-16** | Credencial efímera del broker en el host, `git push` sin token en argv/`.git/config`/sandbox, reintento acotado |
| §5.3 Abrir PR y vincular huella | **T-17** | Crear/actualizar PR en `GithubForge` y asociar el issue a `github:pr:<repo>#<n>` (cierra H19) |
| Integración con `github_checks` | **T-18** | Verificador de CI encontrando el commit publicado por la plataforma |

## Consecuencias y riesgos residuales

- **Sin archivo `AK_REPOS_FILE` nada cambia:** los tests existentes, `just demo` y los evals sintéticos siguen corriendo sobre un directorio vacío.
- **El agente actualiza su rama sin reescribir historia:** `git push --force` ya era R3 (`crates/policy/src/rules.rs:525`); ahora el resguardo local al espejo también exige avance rápido, evitando que un agente borre commits previos del issue.
- **Operaciones de git en disco local:** el espejo consume espacio proporcional a cada repo registrado y cada corrida `fresh` duplica los archivos del repo en `AK_WORKSPACES_DIR/<run_id>` (se acota con limpieza/retención de workspaces, fuera de este ADR).
- **Riesgo residual en Linux con `0777`/`0666`:** mientras el contenedor corra como `uid 10001` distinto del usuario del host, dar escritura a otros sobre el clon exige que el directorio padre `AK_WORKSPACES_DIR` sea `0700` del usuario del worker (ya señalado en `crates/ak-worker/src/lib.rs:3675-3677`).

## Preguntas abiertas

Los siguientes puntos salen de contrastar la decisión y el plan contra el código actual en `main`; requieren decisión explícita antes de implementar las tareas afectadas:

1. **Orden entre `Suite::run` (`github_checks`) y publicar (T-16 / T-18):**
   - El plan ubica `push` y PR "después de los verificadores en verde" (T-16), pero hoy `Suite::run` (`crates/verifiers/src/lib.rs:466-520`) corre todos los verificadores juntos en `self.verify` (`crates/ak-worker/src/lib.rs:2384-2394`), incluido `github_checks`, que espera un `push` en `verifications::agent_pushes` (`crates/verifiers/src/github.rs:355`, `crates/store/src/verifications.rs:78-117`). Sin un `push` previo, `github_checks` nunca pasa (`HeadRef::Missing`).
   - Además, `OWN_PUSH` (`verifications.rs:83`) limita el `push` a `r.ended_at + AK_PUSH_WEBHOOK_GRACE_SECS` (300 s, `config.rs:160`), y `r.ended_at` se fija en `self.scheduler.finish` (`lib.rs:2317`) *antes* de `self.verify`: si los verificadores locales tardan más de 300 s, el `push` de la plataforma quedaría fuera de ventana.
   - También la segunda mirada de `Suite::run` (`crates/verifiers/src/lib.rs:517-520`) vuelve a correr `DiffCheck` contra `agent_push_commits` (`crates/verifiers/src/checks.rs:318-328`).
   - **A decidir:** si la verificación se parte en dos fases (verificadores locales → escaneo → `push`/PR → verificadores remotos `github_checks`) y si `github_checks` pasa a leer el commit publicado por la plataforma (registrado en `runs`) en lugar de —o además de— `OWN_PUSH`.

2. **Emisión de la credencial del broker tras cerrar la corrida (T-16 / T-17):**
   - Al terminar la corrida del agente, `self.scheduler.finish` (`crates/ak-worker/src/lib.rs:2317`) fija `runs.ended_at`. El trigger `credentials_issued_guard` (`migrations/20261020110100_approval_single_use.sql:264-268`) rechaza `issue_credential` si `v_run.ended_at IS NOT NULL`; después de la corrida solo admite `verification = true` con lease de verificación vivo (líneas 245-263) o `merge_request_id IS NOT NULL` con issue en `merging` (líneas 269-288).
   - Además, si la credencial de publicación figurara en `role.credentials` del `.toml` del rol, `self.issue_credentials` (`lib.rs:1711`) la inyectaría en el sandbox, violando la decisión.
   - **A decidir:** cómo se declara la credencial de publicación (p. ej. en el registro de repos o en una clave separada del rol, fuera de `role.credentials`) y si se emite por `issue_for_verification` (mientras vive el lease de verificación) o con una función dedicada en el broker (análoga a `issue_merge_credential` de ADR-0052).

3. **Mutabilidad y colisiones de `issues.fingerprint` (T-17):**
   - Un issue creado con `akctl` nace con `fingerprint = None` (`crates/store/src/issues.rs:1055`). `issues_guard` (`migrations/20261017170100_merge_requests.sql:209-270`) hoy no restringe cambios de `fingerprint`, y existe el índice único `issues_one_active_per_fingerprint` (`migrations/20261007112000_router_qa_fixes.sql:14-15`).
   - **A decidir:** si `fingerprint` pasa a ser de escritura única (`NULL → github:pr:<repo>#<n>`) y qué hacer cuando un issue ya nació con otro `fingerprint` (p. ej. desde un issue de GitHub `github:issue:<repo>#<m>` o una alerta): sobrescribirlo rompería el ruteo de eventos del origen, y no hacerlo impediría recibir eventos del PR.

4. **Validación de `AK_REPOS_FILE` en `ak-server` frente a `ak-worker` (T-05 / T-06):**
   - T-05 asigna `AK_REPOS_FILE` al worker, pero T-06 exige que `akctl issue create --repo` (vía `POST /v1/issues`, `crates/api/src/handlers.rs:169-187`) rechace un repo fuera del registro. Hoy `ak-server` solo carga `AK_ROLES_DIR` de forma opcional (`crates/ak-server/src/main.rs:101`, `crates/api/src/lib.rs:41`).
   - **A decidir:** si `ak-server` también carga y valida `AK_REPOS_FILE` al arrancar (fallando cerrado ante un archivo inválido) y qué ocurre si `ak-server` corre sin `AK_REPOS_FILE` y recibe `--repo`.

5. **Cambios sin commit al cerrar la corrida o al delegar una herramienta larga (T-09 / ADR-0057):**
   - En `finish_awaiting_tool` (`crates/ak-worker/src/lib.rs:2272-2285`), el worker retorna antes del cierre normal y lanza la herramienta larga sobre `owner_paths.workdir` (`crates/ak-worker/src/tools.rs:252-256`). En Docker, el wake siguiente tras `tool_completed` crea un `RunPaths::new` y clona desde el espejo.
   - Asimismo, `DiffCheck` evalúa el árbol de trabajo unido a `HEAD` (`crates/verifiers/src/checks.rs:121-123`), mientras que el resguardo al espejo (T-09) solo trae commits de `ak/issue-<id>`.
   - **A decidir:** (a) si el worker también trae `ak/issue-<id>` al espejo al cerrar en `awaiting_tool`, `awaiting_approval`, `needs_human` y `max_turns`; (b) si dejar cambios sin commitear en el árbol de trabajo se rechaza explícitamente (verificador o fallo de resguardo) o se descarta al terminar la corrida.

6. **Propagación de `repo` en `crates/evals` (T-30):**
   - `Case` (`crates/evals/src/case.rs:42-56`) e `IssueRequest` (`crates/store/src/issues.rs:986-1005`) no tienen campo `repo`, y `crates/evals/src/runner.rs:368-385` crea issues sin `subject.repo`.
   - **A decidir:** añadir `repo: Option<String>` a `Case` (en T-30 o antes) y garantizar un modo explícito de "no publicar" para que ningún eval intente ejecutar T-16/T-17 contra GitHub real.
