# ADR-0074 · Ciclo de vida del repo

Estado: aceptada · Fecha: 2026-12-18 · Plan: C-04 (`docs/status/plan-2026-12-17.md`, RH-04 y RH-05) · Extiende ADR-0018, ADR-0019, ADR-0042, ADR-0043/0048, ADR-0051, ADR-0052, ADR-0057 y ADR-0063

## Contexto

Hoy el directorio de trabajo de cada corrida (`<workspaces_dir>/<run_id>`) nace vacío (`crates/ak-worker/src/config.rs:123-124`; `crates/ak-worker/src/spool.rs:41-51,94`). En `AK_SANDBOX=docker` la red interna solo permite salida a `api.anthropic.com` (`infra/egress/allowlist`) y el agente no tiene credenciales de la forja.

Esta brecha deja cuatro consecuencias documentadas en `docs/status/revision-humana.md` (H16, H19, H25 y D12):

1. El verificador `diff` no puede fijar una base simbólica (p. ej. `main`): `DiffCheck::pin_base` comprueba `host_root.join(&self.dir).join(".git").is_dir()` (`crates/verifiers/src/checks.rs:501`) y devuelve `BasePin::Unpinned` (`checks.rs:505`), lo que produce `diff_unavailable` (`checks.rs:555-560`).
2. En Docker no existe reanudación de sesión (`crates/ak-worker/src/lib.rs:2734`), por lo que cada wake arranca en un directorio nuevo y pierde el trabajo previo del issue.
3. Un issue creado con `akctl issue create` nace con `Subject::default()` y `fingerprint = None` (`crates/store/src/issues.rs:1041,1055`): nadie crea la rama ni el PR, ni vincula el issue con los webhooks del PR.
4. Entregar un token de la forja al sandbox (o un credential helper dentro de él, D12) obligaría a abrir egress a GitHub mientras el token de suscripción sigue siendo legible por las herramientas (H15).

## Decisión

La plataforma —nunca el agente— gestiona el ciclo de vida completo del repositorio: registro, espejo en el host, clon de la corrida, resguardo con foto del árbol de trabajo y publicación en la forja. **El token de la forja nunca entra al sandbox** y el sandbox no necesita salida a GitHub.

### 1. Registro de repositorios (`AK_REPOS_FILE`)

- Archivo TOML protegido en `AK_REPOS_FILE` (por defecto `policies/repos.toml`; en el repo solo se versiona `policies/repos.toml.example`).
- Cada entrada `dueño/repo` declara el origen del clon (`origin`), su rama por defecto (`default_branch`) y, opcionalmente, el nombre de la credencial de publicación (`publish_credential`). **Regla de no publicar:** un repo sin `publish_credential` nunca se publica (ni `push` ni PR); ese es el modo "no publicar" para auditorías y evals.
- **Validación al arrancar:** el nombre cumple `ak_context::is_safe_project_field` (`crates/context/src/section.rs:148-154`) y formato `dueño/repo`; `origin` es válido y alcanzable según el esquema; `default_branch` es un nombre de rama válido sin `..` ni `-` inicial. Si `publish_credential` aparece también en `credentials` de algún rol, `ak-worker` no arranca (evita que `self.issue_credentials`, `crates/ak-worker/src/lib.rs:1711`, la inyecte al sandbox).
- **`ak-server` y `ak-worker`:** ambos cargan `AK_REPOS_FILE` igual que `AK_ROLES_DIR` (`crates/ak-server/src/main.rs:101-104`, `crates/api/src/lib.rs:41-42`). Un archivo explícito ausente o inválido impide arrancar. Sin archivo, ambos arrancan como hoy (directorio vacío), pero `POST /v1/issues` (`crates/api/src/handlers.rs:169-187`) rechaza todo pedido con `repo` (o con un `repo` fuera del registro) devolviendo **HTTP 422** (`ApiError::Unprocessable`, `crates/api/src/error.rs:51`), que en `akctl` sale con código **2** (`EXIT_USAGE`, `crates/cli/src/lib.rs:66,115`).

### 2. Espejo en el host (`AK_REPOS_DIR`)

- El worker mantiene un espejo bare (`git clone --mirror` / `git fetch --prune`) por repo registrado bajo `AK_REPOS_DIR`, fuera de `AK_WORKSPACES_DIR` y nunca montado en ningún contenedor.
- Toda operación `git` sobre el espejo corre endurecida: `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `-c core.hooksPath=/dev/null`, `GIT_NO_REPLACE_OBJECTS=1`, `-c core.fsmonitor=false`, entorno sin `GIT_*` heredadas y un plazo total explícito por llamada.
- Las operaciones sobre un mismo espejo se serializan con un candado por repo. Si `ensure_mirror` falla (p. ej. origen caído), el error queda registrado y la corrida no se lanza.
- **Nota de implementación (2026-12-18, T-07):** en lugar de `git clone --mirror`, el espejo se crea y actualiza por un único camino: si `<espejo>/HEAD` no existe (directorio ausente, vacío o un espejo poblado que perdió `HEAD`), corre `git init --bare --quiet <espejo>` (idempotente: no toca refs ni objetos), seguido de `git --git-dir=<espejo> fetch --atomic --prune --no-tags --no-recurse-submodules` con la URL del origen y refspecs explícitos en la línea de comandos (`+refs/heads/*:refs/heads/*`, `+refs/tags/*:refs/tags/*` y los dos refspecs negativos `^refs/heads/ak` y `^refs/heads/ak/*`), sin guardar ningún remoto configurado en el espejo. La limpieza ante una falla (`remove_dir_all`) es independiente de inicializar: solo borra `<espejo>` si al entrar a la llamada (ya con el candado tomado) el directorio no existía o estaba vacío; un espejo que ya tenía contenido nunca se borra, falle lo que falle (evita perder ramas `refs/heads/ak/issue-<id>` sin publicar). Toda invocación sobre el espejo (`fetch`, `rev-parse`, `symbolic-ref`) lo nombra con `--git-dir=<espejo>`, nunca con `-C`, para impedir que git descubra otro repo en directorios padre. Los dos refspecs negativos reservan tanto la rama exacta `refs/heads/ak` como todo `refs/heads/ak/*` para la plataforma (ni se podan en actualizaciones ni se importan desde el origen, evitando colisiones con `refs/heads/ak/issue-<id>`). `--atomic` garantiza que ante una falla al actualizar refs ninguna ref del espejo se mueva; como `--prune` entra en la misma transacción recién desde `git 2.36` (y los refspecs negativos requieren `git 2.29`), el host requiere **`git ≥ 2.36`**. El plazo `AK_REPO_GIT_TIMEOUT_SECS` es un único plazo total por llamada a `ensure_mirror` (abarca la espera del candado y todas las invocaciones a `git`).

### 3. Directorio de la corrida (`fresh` y rama por issue)

- En un wake `SessionDecision::Fresh` cuyo evento de origen tiene `subject.repo` registrado (obtenido igual que `memory_run` en `crates/ak-worker/src/lib.rs:3235-3244`), el worker prepara `<workspaces_dir>/<run_id>` como **clon autocontenido** (`--no-local` / `--no-hardlinks`; nunca `--shared` ni `git worktree`).
- Rama del issue: `ak/issue-<id>`. Si `refs/heads/ak/issue-<id>` ya existe en el espejo, el clon parte de ella; si no, nace desde `<default_branch>`. El clon conserva la ref local `<default_branch>` para diffs y **elimina todo remoto** (`git remote remove origin`).

### 4. Guardar la rama y foto del árbol de trabajo al cerrar toda corrida

- **Lo publicado es exactamente lo verificado.** Al cerrar **toda** corrida —sea cual sea su resultado (`completed`, `failed`, `max_turns`, `needs_human`, `awaiting_tool`, `awaiting_approval`, o corte por timeout, OOM o presupuesto)— el worker guarda la rama del issue en el espejo antes de pasar a verificación o liberar el turno. Tras una herramienta larga (ADR-0057), `ak_worker::tools::run` (`crates/ak-worker/src/tools.rs:150-185`) vuelve a guardar antes de llamar a `tool_jobs::complete` (wake `tool_completed`).
- **Commit tomado del clon:** se lee `HEAD` como **dato** desde archivos planos del `.git` (ver §Seguridad), nunca ejecutando `git -C <workdir>` ni `GIT_DIR=<workdir>/.git`. Se guarda ese `HEAD` (esté en `ak/issue-<id>`, en otra rama o en `HEAD` desprendido) como `ak/issue-<id>` siempre que cumpla **avance rápido estricto** respecto del espejo (o descendencia desde la base si es el primer guardado). Justificación: `DiffCheck` evalúa el árbol de trabajo unido a `HEAD` (`crates/verifiers/src/checks.rs:121-123,238-240,269-270`), por lo que tomar `HEAD` garantiza que lo guardado coincida con lo verificado; si el agente saltó a una historia incompatible o reescribió commits, el avance rápido lo rechaza.
- **Foto del árbol de trabajo:** desde el host, con un `GIT_DIR` temporal limpio, `GIT_ALTERNATE_OBJECT_DIRECTORIES=<workdir>/.git/objects`, `GIT_WORK_TREE=<workdir>` y un `GIT_INDEX_FILE` temporal (sin leer `.git/config` ni `.git/index` del clon y sin ejecutar filtros `clean`/`smudge`, deshabilitando atributos locales con `--attr-source=<base>` y `-c core.attributesFile=/dev/null`), el worker arma el árbol con las mismas reglas que `DiffCheck` (`checks.rs:251-258`): parte del árbol de `HEAD`, actualiza archivos rastreados (`add -u`) e incluye archivos sin seguimiento (`ls-files --others`) filtrados **solo** por el `.gitignore` raíz de la base (`<base>:.gitignore`), ignorando `.git/info/exclude` y tratando un `.gitignore` tocado por el agente como un archivo más. Si el árbol resultante coincide con el de `HEAD`, no se crea commit de foto; si difiere, la plataforma crea un commit con padre `HEAD`, identidad fija `AgentKernel <platform@agentkernel.local>` y mensaje fijo `ak: snapshot working tree (run <run_id>)`.
- **Registro y falla:** el SHA guardado se registra en una columna nueva de escritura única en `runs` (trigger como `runs.tools_fingerprint`, `migrations/20261020190000_runs_tools_fingerprint.sql:19-45`). Si guardar falla (historia reescrita, `.git` manipulado, symlinks, `alternates`, `reftable`, objetos corruptos), el espejo no se modifica, el issue pasa a `blocked` con motivo `repo_save_failed` (al cerrar corrida desde `leased` ya existe `IssueEvent::Block`, `crates/domain/src/issue.rs:184-185`; tras herramienta larga requiere admitir `awaiting_tool -> blocked` en `issue.rs` y `issue_state_edge_allowed`, `migrations/20261019120100_tool_jobs.sql:25-40`) y se emite el evento de auditoría `repo.save_failed` (kind reservado, `ignore` en las dos tablas de ruteo y entrada en `known_events.json`).

### 5. Publicar y verificación en dos fases

1. **Orden de fases:** verificadores locales (`command`, `diff`, etc.) → escaneo de secretos → `push` y PR (solo si el repo tiene `publish_credential`) → verificadores remotos (`github_checks`/`gitlab_checks`).
   - El lease de verificación (`verification_leases`, `crates/ak-worker/src/lib.rs:2377-2395`) sigue vivo y latiendo durante todas las fases (locales, escaneo, `push`, PR y espera del CI); perder el lease corta la fase en curso (`CancelFlag`).
   - Un rol **sin** verificador de CI publica tras los locales y el escaneo (si el repo tiene `publish_credential`) y cierra la verificación con `record_verification` como hoy.
2. **Escaneo de secretos (T-14):** antes de cualquier `push`, el worker escanea el diff completo de `ak/issue-<id>` contra `<default_branch>` y todos los mensajes de commit de la rama (incluido el commit de foto) usando `ak_domain::memory::find_secret` (`crates/domain/src/memory.rs:398-560`, que ya cubre AWS, GitHub, GitLab, Slack, claves privadas, Stripe, Google, `sk-*`, JWT, keys `ak_*`, credenciales en URL y asignaciones genéricas; no se amplía el escáner) más los valores secretos del entorno de la corrida (`secret_values`, `crates/ak-worker/src/lib.rs:1750-1757`). Ante un hallazgo no se publica: el issue pasa a `blocked` con motivo `secret_detected` y se emite un evento sin el contenido del secreto.
3. **Credencial de publicación y `push` (T-16a / T-16b):**
   - El broker expone una función propia (`Broker::issue_for_publish` → SQL SECURITY DEFINER `issue_publish_credential`), análoga a `issue_merge_credential` (ADR-0052, `migrations/20261017170100_merge_requests.sql:391-458`, `crates/broker/src/lib.rs:447-468`): exige el lease de verificación vivo de esa corrida (`verification_leases.lease_until > now()`, issue en `verifying`), nunca R3, vence en ≤ 10 min y se revoca al usarse (`publish_done`).
   - La credencial se declara en `repos.toml` (`publish_credential`), debe existir en `credential_catalog` y la política Cedar (`policies/credentials.cedar`) sigue decidiendo. El trigger `credentials_issued_guard` (`migrations/20261020110100_approval_single_use.sql:225-288`) se amplía en una migración **nueva** (append-only).
   - El `push` corre desde el espejo hacia `origin` pasando el token fuera de `argv` y `.git/config` (`GIT_ASKPASS` temporal `0700` + `GIT_TERMINAL_PROMPT=0`), redactando todo error (`without_url()`, redactor del worker). El SHA publicado se registra en una columna de escritura única de `runs`. Fallas de red/5xx/429 tienen reintento acotado; al agotarse, el issue pasa a `blocked` con motivo `push_failed` (extiende `IssueEvent::Block` en `crates/domain/src/issue.rs:184-188` para `Verifying -> Blocked`, ya permitida en SQL en `migrations/20261019120100_tool_jobs.sql:34`, junto con su tabla de test y `docs/ARCHITECTURE.md §6`) y se emite auditoría.
4. **PR y huellas adicionales (T-17a / T-17b):**
   - El worker abre el PR desde `ak/issue-<id>` contra `<default_branch>` (o actualiza el existente en un segundo wake) con el cliente de la forja (`crates/verifiers/src/forge.rs`) y vincula la huella `github:pr:<repo>#<n>` para enrutar webhooks posteriores del PR (`policies/routing.toml:87`).
   - `issues.fingerprint` original no se toca. Se crea una tabla de huellas adicionales (`issue_fingerprints`) que `issues::find_active_by_fingerprint` (`crates/store/src/issues.rs:831-844`, llamada por el router en `crates/rules/src/consumer.rs:92,105,167,212`) también consulta. Unicidad: una huella activa no puede apuntar a dos issues activos (`state NOT IN ('done', 'failed')`) del mismo tenant, contando también `issues.fingerprint` (`migrations/20261007112000_router_qa_fixes.sql:14-15`). Solo una función `SECURITY DEFINER` (`link_issue_fingerprint`) inserta filas (la app no tiene `INSERT` directo) y emite el evento reservado `issue.fingerprint_linked`, que lleva regla `ignore` en las dos tablas de ruteo (`policies/routing.toml` y `crates/rules/fixtures/routing.toml`) y entrada en `crates/rules/fixtures/known_events.json`.
5. **Verificadores remotos de CI y segunda mirada (T-18a / T-18b):**
   - `ForgeChecks::verify` (`crates/verifiers/src/github.rs:342-420`) lee el commit publicado por la plataforma registrado en `runs` y no depende de la ventana `OWN_PUSH` atada a `ended_at` (`crates/store/src/verifications.rs:78-117`, `crates/ak-worker/src/config.rs:159-162`).
   - En repos gestionados por la plataforma el agente no empuja, así que no existen pushes paralelos: `DiffCheck` ya evaluó el commit exacto publicado (con foto), y `Verifier::recheck` (`crates/verifiers/src/lib.rs:517-531`, `github.rs:298-340`, `checks.rs:318-328,632-662`) confirma que el commit verificado por el CI coincide con el registrado en `runs` (`agent_push_commits` queda solo para el camino sin repo gestionado).
   - El merge autónomo (ADR-0052, `crates/ak-worker/src/merge.rs:68-85`, `crates/ak-worker/src/lib.rs:2454`) sigue leyendo `evidence.repo/sha` del veredicto de CI en verde.

## Integración con lo existente

- **Reanudación de sesión (ADR-0051):** en `resume` (solo host, `crates/ak-worker/src/lib.rs:2734`), `RunPaths::resuming` (`crates/ak-worker/src/spool.rs:55-64,84-93`) reutiliza el `workdir` sin volver a clonar; al cerrar la corrida igual se guarda `ak/issue-<id>` al espejo. En `fresh` (siempre en Docker), la continuidad entre wakes pasa por el espejo.
- **Verificador `diff` (ADR-0042):** al clonar dentro de `prepare_request` (tras `paths.create()`, `lib.rs:3602`), `paths.workdir/.git` ya existe cuando `Suite::pin_bases` (`lib.rs:1788-1793`, `crates/verifiers/src/lib.rs:447-457`) ejecuta `DiffCheck::pin_base` (`checks.rs:494-549`), fijando bases simbólicas como `main` en `runs.base_pins`.
- **Herramientas largas (ADR-0057) y evals (ADR-0063):** `ak_worker::tools::run` (`tools.rs:226-264`) monta `owner_paths.workdir` en `/workspace` sin credenciales ni acceso al espejo y guarda la rama al terminar antes de `tool_completed`. En evals (`crates/evals/src/runner.rs:261-295,368-393`), el campo `repo: Option<String>` en `Case` (`crates/evals/src/case.rs:42-56`) se agrega en **T-30**; los repos de eval no declaran `publish_credential` y nunca se publican.
- **Docker: permisos y `safe.directory`:** el agente corre como `agent` (`uid/gid 10001`, `infra/sandbox/Dockerfile:95`; `crates/supervisor/src/docker.rs:456-479`). Tras clonar desde el host, el worker ajusta permisos del árbol dentro de `AK_WORKSPACES_DIR` (padre `0700`, `lib.rs:3675-3682`: directorios `0777`, archivos `0666` preservando `+x`, sin seguir symlinks) y configura `safe.directory = /workspace` (acotado, no `*`) vía `/etc/gitconfig` de la imagen o `GIT_CONFIG_COUNT=1` / `GIT_CONFIG_KEY_0=safe.directory` / `GIT_CONFIG_VALUE_0=/workspace` en el contenedor.

## Seguridad: traer objetos de un directorio no confiable

Al terminar la corrida el agente tuvo escritura total sobre `paths.workdir` y `.git/`. Se reutiliza y amplía el aislamiento de `DiffCheck` (`checks.rs:85-90,200-201,234-247`):

| Vector | Riesgo | Cierre |
|---|---|---|
| **Lectura del commit (`HEAD`/refs)** | `git -C <workdir>` o `GIT_DIR=<workdir>/.git` lee `.git/config` y ejecuta `core.fsmonitor`, hooks o filtros | Leer `.git/HEAD`, ref suelta `.git/refs/heads/<rama>` y `.git/packed-refs` como **archivos planos** (sin `git` sobre `<workdir>/.git`). Validar id hexadecimal completo (`is_object_id`, `checks.rs:81-83`). Permitir una sola ref simbólica bajo `refs/heads/` (sin `..` ni symlinks); rechazar refs encadenadas, rutas fuera de `refs/heads/` y `reftable` (`.git/reftable` o `ref: refs/heads/.invalid`). `HEAD` desprendido o en otra rama se acepta solo si cumple avance rápido |
| **Configuración, hooks e índice del clon** | `git fetch <workdir>` invoca `git-upload-pack` sobre `<workdir>/.git`; filtros `clean`/`smudge` ejecutan código | **Nunca** hacer `git fetch` desde `<workdir>` ni leer `.git/config` o `.git/index`. Armar la foto y trasladar objetos desde un `GIT_DIR` temporal limpio con `GIT_ALTERNATE_OBJECT_DIRECTORIES=<workdir>/.git/objects`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `-c core.hooksPath=/dev/null`, `--attr-source=<base>` y `-c core.attributesFile=/dev/null` |
| **Alternates y symlinks** | Exfiltración de objetos del host o lectura fuera de `workdir` | Comprobar con `symlink_metadata` (sin seguir enlaces) que `.git`, `HEAD`, `objects`, `refs`, `packed-refs` son reales dentro de `workdir` y que `.git/objects/info/alternates` no existe (ni archivo ni symlink) |
| **Submódulos, `refs/replace`, grafts, historia reescrita** | Fetch recursivo, reemplazo de commits o pérdida de historia | `--no-recurse-submodules`, `transfer.fsckObjects=true`, `fetch.fsckObjects=true`, `GIT_NO_REPLACE_OBJECTS=1`, rechazar `.git/info/grafts` y `.git/shallow`, avance rápido estricto (sin `+`), tope de tiempo y tamaño |

## Invariantes y alternativas descartadas

- **Invariante 5:** el token de la forja lo emite el broker solo en el host para `push`/PR, fuera de `argv` y `.git/config`, redactado y revocado al terminar. El sandbox nunca lo recibe ni abre egress a GitHub.
- **Invariante 7:** `policies/repos.toml` vive bajo `policies/` (`.github/CODEOWNERS:6`); solo se versiona `.example`.
- **Descartadas:** (1) token de la forja en el sandbox (abre egress y expone el token a herramientas, H15); (2) credential helper dentro del sandbox (D12: mantiene auth en el contenedor y permite empujar sin verificación ni escaneo); (3) clon `--shared` o `git worktree` del espejo (comparte objetos/config con `/workspace`); (4) clonar directo de la forja en cada wake (acopla wakes a red/cuotas y pierde estado sin verificar).

## Decisiones del 2026-12-18

Todas tomadas por Mikel el 2026-12-18:

1. **Verificación en dos fases:** locales → escaneo → `push`/PR → remotos (`github_checks`/`gitlab_checks`), leyendo el commit publicado en `runs` sin depender de `OWN_PUSH` (§5.1, §5.5).
2. **Credencial de publicación propia en el broker:** `issue_publish_credential` atada al lease de verificación, nunca R3, ≤ 10 min, declarada en `repos.toml` y prohibida en `credentials` del rol (§1, §5.3).
3. **Huellas adicionales por issue:** tabla `issue_fingerprints` escrita por función `SECURITY DEFINER`, unicidad global con `issues.fingerprint` y evento reservado (§5.4).
4. **`ak-server` carga `AK_REPOS_FILE` igual que los roles:** sin archivo rechaza pedidos con `repo` (HTTP 422 / `akctl` 2); archivo inválido impide arrancar (§1).
5. **Foto del árbol de trabajo en todo cierre:** commit de foto con las reglas de `DiffCheck` en cualquier resultado de corrida y tras herramienta larga, para que lo publicado sea exactamente lo verificado (§4).
6. **Evals y modo no publicar:** campo `repo` en `Case` en T-30; un repo sin `publish_credential` nunca se publica (§1, Integración).

## Plan de implementación

Relación con las tareas de `docs/status/plan-2026-12-17.md`:

| Parte de la decisión | Tareas del plan | Alcance |
|---|---|---|
| §1 Registro (`AK_REPOS_FILE`) | **T-05** (protegido), **T-06** | Parser/validación + `policies/repos.toml.example` (T-05); `ak-server` carga `AK_REPOS_FILE`, `--repo` en `akctl` y `POST /v1/issues` con 422/código 2 (T-06) |
| §2 Espejo (`AK_REPOS_DIR`) | **T-07** | `ak_worker::repo::ensure_mirror` con git endurecido, candado y timeout |
| §3 Clon + Docker + `pin_bases` | **T-08** | Clon autocontenido en `ak/issue-<id>` sin remoto, permisos/`safe.directory`, `diff` con base simbólica |
| §4 Ingesta segura + foto + todo cierre | **T-09a**, **T-09b** | Lectura de `HEAD` como dato, foto con reglas de `DiffCheck`, avance rápido y migración en `runs` (T-09a); guardar en todo cierre y tras herramienta larga + `repo_save_failed` (T-09b) |
| §5.2 Escaneo de secretos | **T-14** | Escanear diff + mensajes de commit (incluido foto) + `secret_values` con `find_secret` → `blocked`/`secret_detected` |
| §5.3 Broker de publicación y `push` | **T-16a** (protegido), **T-16b** | `issue_publish_credential`, `credentials_issued_guard`, `publish_credential` en registro (T-16a); `push` desde espejo, reintento y `push_failed` (T-16b) |
| §5.4 Huellas adicionales y PR | **T-17a**, **T-17b** | Tabla `issue_fingerprints`, `link_issue_fingerprint`, router y evento (T-17a); abrir/actualizar PR y vincular huella (T-17b) |
| §5.1 y §5.5 Dos fases + CI | **T-18a**, **T-18b** | Partición locales/remotos con lease vivo y camino sin CI (T-18a); `ForgeChecks` leyendo el commit publicado en `runs` (T-18b) |
| Evals con `repo` y no publicar | **T-30** | `Case::repo` propagado a `IssueRequest` y perfiles de Limceron sin `publish_credential` |

## Consecuencias y riesgos residuales

- **Sin `AK_REPOS_FILE` nada cambia:** tests existentes, `just demo` y evals sintéticos siguen con directorio vacío.
- **Sin reescritura de historia:** `git push --force` ya era R3 (`crates/policy/src/rules.rs:525`); el resguardo al espejo también exige avance rápido.
- **Disco local:** el espejo y cada clon `fresh` consumen espacio proporcional al repo (retención de workspaces fuera de este ADR).
- **Permisos `0777`/`0666` en Linux:** exige que `AK_WORKSPACES_DIR` sea `0700` del usuario del worker (`lib.rs:3675-3677`).
