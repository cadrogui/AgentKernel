# ADR-0077 · El issue espera el desenlace de su PR

Estado: aceptada (2026-12-22) · Fecha: 2026-12-22 · Plan: T-18c (`docs/status/plan-2026-12-17.md`, H63) · Extiende ADR-0014, ADR-0020, ADR-0033, ADR-0034, ADR-0052, ADR-0056, ADR-0074 y ADR-0075

## Contexto

Desde T-16b, T-17a/b y T-18a/b (ADR-0074 §5), la plataforma empuja la rama `ak/issue-<id>`, abre o reutiliza su PR en GitHub, vincula la huella `github:pr:<repo>#<n>` al issue y verifica el CI sobre el commit publicado.

Sin embargo, para el primer repositorio real (Limceron) el merge autónomo está apagado por decisión explícita (D14 en `docs/status/revision-humana.md:298-303`): ningún rol declara `[merge]` y una persona revisa y mergea los PRs. En ese modo, hoy el issue pasa a `done` apenas termina la verificación, con el PR recién abierto. Esto produce cuatro fallas funcionales (H63):

1. Al pasar a `done`, la huella `github:pr:<repo>#<n>` se libera de inmediato.
2. Si una persona pide cambios en el PR (`pr_review.submitted`, `pr_comment.created`, `pr_review_comment.created`) o el CI falla después, las reglas de ruteo buscan un issue activo con esa huella: no encuentran ninguno, emiten `rules.unmatched` y el agente nunca se entera.
3. Un issue `done` es terminal y no se puede reabrir; crear un issue nuevo trabaja en otra rama (`ak/issue-<otro id>`) y abre un segundo PR.
4. Las métricas de eficiencia (`role_efficiency`, ADR-0056) cuentan el trabajo como "entregado" antes de que nadie lo haya revisado ni mergeado.

Este documento describe el estado actual con evidencia del código, evalúa dos opciones de diseño —reutilizar la maquinaria de `merging`/`merge_requests` con un modo manual o introducir un estado propio del issue—, adopta la opción recomendada, fija las reglas de comportamiento sin ambigüedad y establece el plan de implementación en tareas chicas.

---

## 1. Estado actual, con evidencia

### 1.1 Cómo cierra hoy la verificación en un rol sin `[merge]`

En `Worker::run_job`, tras correr los verificadores locales, el escaneo de secretos, el `push`/PR y los verificadores remotos, el worker consulta si el rol tiene configuración `[merge]` (`crates/ak-worker/src/lib.rs:3571-3614`):

- Si `merge_spec` es `Some(spec)` y `verdict.passed`, llama a `Scheduler::record_verification_then_merge` (`crates/ak-worker/src/lib.rs:3576-3602`), que transiciona el issue `verifying → merging` y crea la fila en `merge_requests` atada al número de PR publicado (`crates/scheduler/src/merges.rs:97-146`).
- Si `merge_spec` es `None` (rol sin `[merge]`), llama a `Scheduler::record_verification` (`crates/ak-worker/src/lib.rs:3603-3612`), sin mirar `report.published_pr`.
- `Scheduler::record_verification` (`crates/scheduler/src/lib.rs:691-712`) consume el lease de verificación, inserta el veredicto en `verifications` y llama a `passed_in` (`crates/scheduler/src/lib.rs:864-882`). Si no llegó trabajo pendiente durante la corrida (`issues::has_pending_work == false`), aplica `IssueEvent::VerificationPassed` (`crates/domain/src/issue.rs:131-135`), cerrando el issue en `done`.

### 1.2 Cuándo se libera la huella del PR

La unicidad de huellas activas vive en `issue_active_fingerprints`, mantenida por el trigger `issues_sync_active_fingerprints` cuya definición vigente está en `migrations/20261222160000_link_fingerprint_verifying_and_guards.sql:84-156`:

- En cuanto un issue pasa a `done` o `failed` (`OLD.state NOT IN ('done', 'failed') AND NEW.state IN ('done', 'failed')`), el trigger ejecuta `DELETE FROM public.issue_active_fingerprints WHERE issue_id = NEW.id` (`migrations/20261222160000_link_fingerprint_verifying_and_guards.sql:107-110`), conservando solo el histórico en `issue_fingerprints`.
- Además, `issues::find_active_by_fingerprint` (`crates/store/src/issues.rs:904-929`) filtra `state NOT IN ('done', 'failed')` en la consulta.
- Resultado: `pre_publish_push` vincula `github:pr:<repo>#<n>` mediante `issues::link_fingerprint` (`crates/ak-worker/src/lib.rs:4153-4166`, ADR-0074 §5.4). Si el rol no tiene verificadores remotos, `record_verification` cierra el issue en `done` enseguida; si el rol declara CI remoto (`suite.has_remote()`, `crates/ak-worker/src/lib.rs:3374-3382`), el cierre en `done` ocurre al terminar la fase remota (`record_verification`, `crates/ak-worker/src/lib.rs:3603-3612`). En ambos casos, apenas termina la verificación, esa huella deja de resolver a ningún issue activo.

### 1.3 Qué hace hoy el router con `update_issue` según el estado del issue

`RouterConsumer::apply` (`crates/rules/src/consumer.rs:155-204`) resuelve `Decision::UpdateIssue` buscando un issue no terminal vía `issues::find_active_by_fingerprint` (o `issues::find_active_by_id`, `crates/store/src/issues.rs:1072-1087`):

- **En `done` o `failed`:** la búsqueda devuelve `None`. El router emite `rules.unmatched` con `reason = "no_target_issue"` (`crates/rules/src/consumer.rs:193-202`) y el evento se descarta.
- **En cualquier estado no terminal (`open`, `queued`, `leased`, `verifying`, `waiting_approval`, `blocked`, `paused`, `merging`, `awaiting_tool`):** la búsqueda devuelve el issue y el router llama a `attach()` (`crates/rules/src/consumer.rs:176-189`) → `issue_events::attach` (`crates/store/src/issue_events.rs:145-213`). Esta función inserta la fila en `issue_events` con `action = 'update'` y `job_id = NULL`, sube `issues.last_event_seq` vía `issues::attach_event` (`crates/store/src/issues.rs:1134-1150`) y, si no existe un job en `queued`, devuelve `Attached::Pending` (`issue_events.rs:184-201`).
- **Diferencia entre `merging` y `blocked`:**
  - En **`merging`**, `Scheduler::merge_step` revisa `issues::has_pending_work` (`crates/scheduler/src/merges.rs:261-285`) y devuelve el issue a `queued`.
  - En **`blocked`** (o `paused`), el evento queda adjunto en `issue_events` con `job_id = NULL`, pero la función SQL `issue_is_actionable` (`migrations/20261007111000_issue_events_and_coalescing.sql:98-114`) solo selecciona issues en `open` o `queued` —y el `match` defensivo posterior en `crates/scheduler/src/lib.rs:473-489` descarta todos los demás estados—, por lo que el issue no despierta hasta que un humano lo reabra (`reopen_issue`) o levante la pausa; al reabrirse, el siguiente job cubre esos eventos pendientes.

### 1.4 Cómo funciona `superseded` y qué pasa ante una revisión que pide cambios en `merging`

En `policies/routing.toml:197-222`:

- `pr_review.submitted` con `payload.state = "approved"` cae en la regla `pr-review-approved` (`action = "annotate"`, líneas 197-208): `issue_events::attach` inserta `action = 'annotate'` y sale sin tocar `last_event_seq` ni crear trabajo (`crates/store/src/issue_events.rs:180-182`).
- Cualquier otro `pr_review.submitted` (p. ej. `changes_requested` o `commented`) cae en `pr-review` (`action = "update_issue"`, `class = "review"`, `human_mention = true`, ventana de 120 s para `dev`, líneas 46-49 y 210-222).

Si llega una revisión con `changes_requested` mientras el issue está en `merging` (por ejemplo con su `merge_request` en `awaiting_review`):

1. El router adjunta el evento en `issue_events` con `action = 'update'` y `job_id = NULL`, subiendo `last_event_seq`.
2. En la vuelta del worker (`Worker::tick`, `crates/ak-worker/src/lib.rs:1025-1026`), corre `route_pending()` y luego `process_merges()` → `Scheduler::merge_step` (`crates/scheduler/src/merges.rs:159-316`).
3. Dentro de `merge_step`, después de comprobar `pr_closure` (líneas 194-232), el brazo `Requested` (líneas 235-248) y la parada de emergencia (líneas 256-260), se evalúa `issues::has_pending_work` (línea 261). Al dar `true`:
   - El pedido de `merge_requests` pasa a estado terminal `superseded` con `reason = "pending_events"` y se emite `merge.superseded` (`crates/scheduler/src/merges.rs:262-278`).
   - Se aplica `issues::apply(..., IssueEvent::PendingEvents)` (línea 279): si `pending_reentries < max_pending_reentries` (3 por defecto, `crates/rules/src/consumer.rs:25`, `crates/api/src/handlers.rs:191`), el issue pasa `merging → queued` sumando 1 a `pending_reentries`; si alcanzó el tope, `enforce_caps` (`crates/store/src/issues.rs:601-603`) lo convierte en `IssueEvent::PendingEventsExhausted` → `blocked` (`pending_events_limit`).
4. En cambio, si el evento fue una aprobación (`annotate`), `has_pending_work` es `false`: `AwaitingReview` detecta `last_pr_event_seq > mr.event_cursor` (`crates/scheduler/src/merges.rs:287-295`) y reclama `MergeStep::Evaluate` para reevaluar el PDP sin despertar al agente.

### 1.5 De dónde lee el merge `pr.closed` y bordes detectados en el código actual

- **Lectura directa de `events`:** la regla `pr-lifecycle` de `policies/routing.toml:307-311` ignora todo `pr.*` para no generar trabajo en el router. El merge no depende del router: `merges::pr_closure` (`crates/store/src/merges.rs:278-308`) consulta directamente la tabla `events` buscando el último evento (`ORDER BY e.seq DESC LIMIT 1`) de `source = 'github'` con `kind IN ('pr.closed', 'pr.reopened')` del mismo tenant, `repo` y `pr`, aprovechando el índice parcial `events_github_pr` (`migrations/20261017170100_merge_requests.sql:84-85`). Si el último evento fue `pr.reopened`, devuelve `None`.
- **Restricciones del merge autónomo en SQL:** `merge_confirmation_matches` (`migrations/20261017190000_merge_confirmation_not_self.sql:7-25`) exige igualdad exacta de `e.payload ->> 'head_sha' = p_mr.head_sha`, `e.subject ->> 'repo' = p_mr.repo` (sensible a mayúsculas) y que, si `self_actor = true`, exista una fila en `credentials_issued` con `merge_request_id = p_mr.id`. Si un humano suma un commit al PR antes de mergear, `merge_step` bloquea el issue con `merged_other_head` (`crates/scheduler/src/merges.rs:195,224-231`).
- **Huecos encontrados en ingress, ruteo y worker relevantes para revisión de PRs:**
  1. **Sin filtro de bots ni de asociación del autor:** `crates/ingress/src/github.rs:150-152` define `struct Account { login: String }` y descarta `type` (`"Bot"` vs `"User"`), y ni `Review` (`github.rs:251-258`) ni `Comment` (`github.rs:306-313`) leen `author_association`. En un repositorio público, hoy cualquier cuenta externa o bot de terceros que comente o deje una revisión `commented` dispara `update_issue`, gasta corridas, inyecta texto no confiable en el contexto de un agente con escritura sobre la rama y puede agotar el tope de vueltas.
  2. **Comentarios inline en el diff (`pull_request_review_comment`):** `crates/ingress/src/github.rs:57-69` no tiene brazo para `pull_request_review_comment`; cae en `generic()` (`github.rs:696-704`), que emite `pull_request_review_comment.created` sin `subject.pr`, `author`, ruta, línea ni texto (termina en `rules.unmatched`). Una revisión hecha solo con comentarios por línea llega como `pull_request_review` con cuerpo vacío más los `pull_request_review_comment`; como el agente en Docker no tiene acceso a la forja, despertaría sin ver el pedido.
  3. **Cálculo de `self_actor` en eventos de PR y revisión:** en `crates/ingress/src/github.rs:55,59-60,216-238,266-285`, para `pull_request` y `pull_request_review` la marca `self_actor` se calcula solo por `sender_is_self` (`SelfIdentity::is_login`), sin mirar id de GitHub App (a diferencia de `issue_comment`, líneas 346-349, que también revisa `performed_via_github_app`).
  4. **Regla `pr-comment` inalcanzable:** `policies/routing.toml:171-181` enruta `issue_comment.created` con `subject.pr`, pero `crates/ingress/src/github.rs:320-343` emite `pr_comment.created` (con `subject.pr`) cuando el comentario es sobre un PR y `issue_comment.created` (con `subject.issue`, sin `subject.pr`) cuando es sobre un issue.
  5. **Tope de 8 huellas evaluado después de abrir el PR:** en `crates/ak-worker/src/lib.rs:4115-4166`, `pre_publish_push` primero llama a `repo_pr::ensure_open_pr` (que hace `POST /pulls`) y recién después llama a `issues::link_fingerprint`, donde se valida `MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE = 8` (`crates/store/src/issues.rs:16`, `migrations/20261222160000_link_fingerprint_verifying_and_guards.sql:173`). Si el issue ya está en el tope, queda un PR huérfano abierto en la forja.
  6. **Lista escrita a mano en planificación:** `planning::has_live_work` (`crates/store/src/planning.rs:185-186`) enumera a mano los estados vivos del issue (`'queued', 'leased', 'verifying', 'waiting_approval', 'paused', 'merging', 'awaiting_tool'`). Todo estado nuevo no terminal que no se sume ahí hace que el objetivo se declare agotado apenas un issue planificado entra en él.
  7. **`process_merges` corre incluso sin `[merge]`:** `Worker::tick` llama siempre a `process_merges()` (`crates/ak-worker/src/lib.rs:1026,1258-1292`). Si un pedido llegara a `MergeStep::Evaluate` en un worker sin `self.merger`, se bloquea con `role_without_merge` (`lib.rs:1281-1285`).

---

## 2. Opciones evaluadas

### Opción A · Reutilizar `IssueState::Merging` y `merge_requests` con modo manual

La idea es agregar un discriminador `mode` (`autonomous` | `manual`) a `merge_requests` (y un estado `awaiting_manual` en `merge_request_state`) para que un rol sin `[merge]` que abrió/reutilizó un PR entre también en `IssueState::Merging` y sea atendido por `Scheduler::merge_step` sin pasar jamás por `Merger`, el PDP de merge ni el broker.

| Dimensión | Qué toca la Opción A |
|---|---|
| **Dominio (`crates/domain`, `ARCHITECTURE.md §6`)** | Sin cambios en `IssueState` (reutiliza `Merging`, `MergeRequested`, `MergeConfirmed`, `MergeBlocked`, `PendingEvents`). |
| **Base de datos y guardas** | Enum `merge_request_mode` + valor `awaiting_manual` en `merge_request_state`; columna `mode` en `merge_requests`; redefinir `merge_requests_guard`, `merge_confirmation_matches` e `issue_merge_credential` con bifurcaciones `IF mode = 'manual'`; ampliar `block_reason` si se quiere distinguir `pr_closed` de `merge_blocked`. |
| **`merge_requests` y scheduler** | Bifurcar `Scheduler::merge_step` para que `mode = 'manual'` nunca devuelva `MergeStep::Evaluate`, acepte `head_sha` distinto si mergeó un humano, aplique intervalo mínimo y tope de vueltas propios, y emita aviso de espera larga. |
| **API y OpenAPI (`crates/api`, `docs/openapi.json`)** | Sin cambios en `IssueStateDto` (salvo `BlockReasonDto` nuevo). |
| **Estado visible (`agent.state_changed`)** | Muestra `waiting/merge` (sin cambios en `AgentState` ni `agent_visible_state`). |
| **Métricas (`role_efficiency`, ADR-0056)** | Sin cambios: `done_at` se estampa recién en `merging → done` y `runs.progressed` queda `true` al pasar `verifying → merging`. |
| **`akctl` y `ak-notify`** | Sin cambios en filtros de estado ni plantillas (un PR esperando revisión humana se muestra como `merging` / `waiting/merge`). |

**Costos y riesgos de la Opción A:**
- **Costo inicial menor:** aprovecha `due_merges`, `process_merges`, `issues_guard` y la mayoría de los `match` existentes.
- **Riesgo de acoplamiento y regresiones en el merge autónomo:** obliga a tocar cuatro piezas críticas de seguridad de ADR-0052 (`merge_requests_guard`, `merge_confirmation_matches`, `issue_merge_credential`, `merge_step`), metiendo ramas condicionales `manual` vs `autonomous` exactamente donde el requisito es que nada cambie para los roles con `[merge]`.
- **Frontera de seguridad compartida:** un pedido manual vive en la misma tabla `merge_requests` a la que apunta `credentials_issued.merge_request_id`; impedir la emisión de credenciales depende de no equivocarse en el `IF` de las guardas, en lugar de ser imposible por construcción.
- **Semántica confusa para el operador:** `state = merging` y `waiting/merge` dicen lo contrario de la realidad cuando el rol tiene el merge autónomo apagado y el PR está esperando revisión humana.
- **Deuda estructural:** `merge_requests` tiene columnas específicas del merge autónomo (`attempts`, `decision`, `requested_at`, `event_cursor`) que quedan inertes, mientras las propias de la revisión manual (rondas de revisión, intervalo mínimo, aviso por espera larga) tendrían que apilarse en la misma tabla.

---

### Opción B · Estado propio del issue (`awaiting_pr`) y tabla liviana `pr_watches`

La idea es agregar un estado no terminal propio `IssueState::AwaitingPr` (siguiendo exactamente el patrón de `WaitingApproval` en ADR-0047 y `AwaitingTool` en ADR-0057) respaldado por una tabla dedicada `pr_watches` que solo observa webhooks de cierre y trabajo pendiente en SQL, sin red, sin PDP y sin broker.

| Dimensión | Qué toca la Opción B |
|---|---|
| **Dominio (`crates/domain`, `ARCHITECTURE.md §6`)** | Nuevo estado `IssueState::AwaitingPr`; nuevos eventos propios `IssueEvent::{PrPublished, PrMerged, PrClosed, PrReviewRequested, PrReviewLimitExhausted}`; nuevo `WaitReason::Review` en `AgentState::derive`; actualizar el diagrama y tabla de `ARCHITECTURE.md §6`. |
| **Base de datos y guardas** | Migración de enums (`issue_state`, `block_reason`, `pr_watch_state`); tabla `pr_watches` con trigger `pr_watches_guard` y funciones `pr_watch_confirmation_matches`/`pr_watch_closure_matches`; índices parciales `events_github_pr_ci` e `issues_blocked_pr_closed`; columnas `pr_review_rounds`/`max_pr_review_rounds` en `issues`; redefinir `issue_state_edge_allowed`, `issues_guard`, `reopen_issue*` y `agent_visible_state`. **Cero cambios en `merge_requests`, `credentials_issued` e `issue_merge_credential`.** |
| **`merge_requests`, planificación y scheduler** | **Sin tocar `crates/scheduler/src/merges.rs` ni `crates/ak-worker/src/merge.rs`.** Sumar `'awaiting_pr'` en `planning::has_live_work` (`crates/store/src/planning.rs:185-186`). Nuevos módulos `crates/store/src/pr_watches.rs` y `crates/scheduler/src/pr_watches.rs`, más `process_pr_watches()` en `Worker::tick`. |
| **API y OpenAPI (`crates/api`, `docs/openapi.json`)** | `IssueStateDto::AwaitingPr`, `WaitReasonDto::Review`, `BlockReasonDto::{PrClosed, PrReviewLimit}`, campos `pr_review_rounds`/`max_pr_review_rounds` en `Issue`, regenerar `docs/openapi.json` y sumar casos en `crates/api/tests/http.rs`. |
| **Estado visible (`agent.state_changed`)** | `awaiting_pr` mapea a `waiting/review` en `AgentState::derive` y `agent_visible_state` (distinguible de `waiting/merge` y `waiting/human`). |
| **Métricas (`role_efficiency`, ADR-0056)** | Sin cambios en `role_efficiency`: `done_at` se estampa solo al entrar en `done` (`awaiting_pr → done`, o los caminos de cierre tardío de §4.2) y `runs.progressed` queda `true` al pasar `verifying → awaiting_pr`. |
| **`akctl` y `ak-notify`** | Agregar `awaiting_pr` al filtro/ayuda de `akctl issues` (`crates/cli/src/lib.rs:506-507`); sumar `"repo"`, `"pr"`, `"waiting_since"` a `FIELDS`, título para `waiting/review` y `pr_watch.stale` en `crates/notify/src/template.rs`, y ruteo en tiempo real (solo `source = internal`) en `crates/notify/src/route.rs`. |

**Costos y riesgos de la Opción B:**
- **Mayor superficie de edición:** toca los `match` exhaustivos de `IssueState` en `domain`, `store`, `scheduler`, `api`, `ak-worker` y `cli`, las listas de estados escritas a mano (`planning::has_live_work`, `issues_guard`, `akctl`), y suma una tabla nueva con sus guardas.
- **Pequeña duplicación de patrón:** `pr_watches` repite la estructura de seguimiento por poll SQL de `merge_requests` (aunque mucho más chica: sin estado `requested`, sin `attempts`, sin `decision`, sin cliente HTTP, sin broker).
- **Riesgo de desalineación de `pr_closure`:** se mitiga extrayendo la consulta de cierre de PR (`pr.closed`/`pr.reopened` en `events`) a un helper compartido o manteniendo ambas probadas con los mismos casos.

---

## 3. Decisión adoptada

**Se adopta la Opción B (`IssueState::AwaitingPr` + tabla `pr_watches`).**

Motivos decisivos:

1. **Aislamiento total respecto del merge autónomo (ADR-0052):** no se modifica ni una sola línea de `merge_requests`, `merge_requests_guard`, `merge_confirmation_matches`, `issue_merge_credential`, `Scheduler::merge_step` ni `ak-worker::merge`. El requisito de que nada cambie para los roles con `[merge]` queda garantizado por construcción, no por cobertura de `if`.
2. **Frontera de seguridad por construcción:** un issue en `awaiting_pr` no tiene fila en `merge_requests`. Es estructuralmente imposible que el broker emita una credencial de merge o que el worker ejecute un `PUT /pulls/{n}/merge` para un issue en modo manual.
3. **Reglas genuinamente distintas:** el merge autónomo exige coincidencia exacta de `head_sha` (lo mergeado debe ser exactamente lo verificado por el CI), mientras que en revisión manual una persona puede sumar un commit o actualizar la rama antes de mergear. Separar ambas tablas y funciones de confirmación evita aflojar por accidente la guarda del merge autónomo.
4. **Visibilidad honesta para humanos:** en `akctl status`, `akctl issues`, Slack y Telegram, un operador distingue de inmediato `waiting/review` (el PR está listo y espera revisión humana) de `waiting/merge` (la plataforma está gestionando el merge autónomo) y de `waiting/human` (issue bloqueado que requiere destrabe).
5. **Coherencia arquitectónica:** AgentKernel ya adopta un estado propio + tabla dedicada para cada espera con semántica y frontera distintas (`waiting_approval` + `approvals` en ADR-0047; `awaiting_tool` + `tool_jobs` en ADR-0057; `merging` + `merge_requests` en ADR-0052).

---

## 4. Reglas del comportamiento adoptado

### 4.1 Cuándo aplica

Al cerrar una verificación **en verde** en `Worker::run_job` (después de verificadores locales, escaneo de secretos, `push`/PR y verificadores remotos, y fuera de issues de planificación `is_planning_issue`):

| Rol | Repo y `publish_credential` | Origen del repo | `report.published_pr` | Estado destino tras verificación en verde |
|---|---|---|---|---|
| Con `[merge]` | Cualquiera válido para `[merge]` | Cualquiera | `Created`, `Reused` o `None` | **`merging`** (ADR-0052, sin cambios) |
| Sin `[merge]` | Registrado con `publish_credential` | `https://` (GitHub) | `Created { number, .. }` o `Reused { number, .. }` | **`awaiting_pr`** (crea fila activa en `pr_watches`) |
| Sin `[merge]` | Registrado con `publish_credential` | Ruta local (`RepoOrigin::Local`) | `SkippedLocalOrigin` | **`done`** (no hay PR que esperar) |
| Sin `[merge]` | Registrado **sin** `publish_credential` | Cualquiera | `None` | **`done`** (modo no publicar: auditoría, evals T-30) |
| Sin `[merge]` | Sin `workspace_repo` (sin `--repo` o sin `AK_REPOS_FILE`) | — | `None` | **`done`** (`just demo`, tests sin repo) |

Reglas adicionales:
- Si el rol no tiene verificador de CI (`github_checks`), pero sí tiene `workspace_repo` con `publish_credential` y origen `https://`, la plataforma igualmente publica y abre/reutiliza el PR (ADR-0074 §5.1), por lo que `published_pr` es `Created | Reused` y el issue **sí** entra en `awaiting_pr`.
- Si durante la corrida ya llegó trabajo pendiente (`issues::has_pending_work == true`), igual que en `record_verification` (`crates/scheduler/src/lib.rs:870-874`) y `record_verification_then_merge` (`crates/scheduler/src/merges.rs:113-121`), el issue **no** entra en `awaiting_pr`: aplica `IssueEvent::PendingEvents` (`verifying → queued`, o `blocked`/`pending_events_limit` si agotó reentradas) para atenderlo antes de pasar a espera.
- Si la verificación falló, el escaneo detectó secretos, falló el `push`/PR o hubo parada de emergencia, siguen sus caminos actuales (`RecoverableFailure`/`AttemptsExhausted`, `secret_detected`, `push_failed`, `platform_halted`). Nunca entran en `awaiting_pr`.
- Planificación por objetivo: `planning::has_live_work` (`crates/store/src/planning.rs:185-186`) incluye `'awaiting_pr'` entre los estados vivos para que un objetivo no se declare agotado mientras un issue planificado espera revisión de su PR.
- Alcance de forja: hoy T-17b solo abre PRs en GitHub (H62). `pr_watches` guarda `source = 'github'` para facilitar soporte futuro de GitLab sin cambiar el esquema.

### 4.2 Cómo se cierra (y cierre durante vueltas de revisión o desde `blocked`)

El seguimiento lee la tabla `events` (webhook firmado `pr.closed` / `pr.reopened` de `source = 'github'`, mismo `tenant_id`, `lower(e.subject ->> 'repo') = lower(w.repo)`, `e.subject -> 'pr' = to_jsonb(w.pr_number)`), servido por el índice parcial sin distinción de mayúsculas `events_github_pr_ci` (§6). La regla `pr-lifecycle` de `policies/routing.toml:307-311` sigue en `ignore`.

1. **PR mergeado (`pr.closed` con `payload.merged = true`, sin `pr.reopened` posterior):**
   - **Cabeza mergeada (`head_sha`):** **no se exige** que `payload.head_sha` sea igual a `pr_watches.head_sha` (`published_commit`). En merge manual una persona puede sumar un commit de ajuste o pulsar *Update branch* en GitHub antes de mergear; exigir igualdad bloquearía falsamente trabajo aceptado. Para auditoría, el evento `pr_watch.merged` incluye tanto `head_sha` (el commit publicado por la plataforma) como `merged_head_sha` (el `payload.head_sha` efectivamente mergeado del evento `pr.closed`).
   - **Quién puede haberlo mergeado:** cualquier cuenta **distinta** de la identidad propia del agente (`COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false`). En un rol sin `[merge]`, la plataforma jamás invoca el endpoint de merge; si `self_actor = true`, significa que la identidad del agente mergeó por fuera de la plataforma → se marca `pr_watches.state = 'blocked'` (`reason = 'merged_outside_platform'`), se emite `pr_watch.blocked` y el issue pasa `awaiting_pr → blocked` con `block_reason = 'pr_closed'` (detalle `merged_outside_platform` en `pr_watches.reason` y en el evento).
   - **Requisito de despliegue (identidad dedicada):** como consecuencia de `self_actor → blocked` (y de anotar ecos propios), **la plataforma nunca debe publicar con el usuario personal de quien revisa y mergea PRs**; si la credencial de publicación pertenece al revisor y su login figura en la identidad propia, todas sus revisiones se anotan como eco propio (nunca despiertan) y todo merge suyo bloquea el issue. En producción debe publicarse con una identidad dedicada (una GitHub App o una cuenta bot aparte). Además, como en `crates/ingress/src/github.rs:55,59-60,216-238,266-285` el `self_actor` de los eventos `pull_request` y `pull_request_review` se calcula hoy solo por login (`SelfIdentity::is_login`, no por id de app), cuando se use una GitHub App el login de su bot (`<slug>[bot]`) **debe** figurar en la lista de logins propios (`AK_GITHUB_SELF_LOGINS`). Este requisito se documenta en `README.md`.
   - **Efecto normal:** `pr_watches` pasa a `merged` con `confirm_event_id = event_id`, se emite `pr_watch.merged` (con `head_sha` y `merged_head_sha`), el issue pasa `awaiting_pr → done` (`IssueEvent::PrMerged`), se emite `issue.done`, el trigger `issues_stamp_done_at` fija `done_at`, `issues_sync_active_fingerprints` libera todas las huellas activas del issue (incluida `github:pr:<repo>#<n>`) y el worker llama a `recompute_objective_after(issue_id)`.
2. **PR cerrado sin mergear (`pr.closed` con `payload.merged = false`, sin `pr.reopened` posterior):**
   - `pr_watches` pasa a `closed` con `close_event_id = event_id`, `reason = 'pr_closed'`, se emite `pr_watch.closed` y el issue pasa `awaiting_pr → blocked` (`IssueEvent::PrClosed`) con `block_reason = 'pr_closed'`, emitiendo `issue.blocked`.
   - El issue queda visible como `waiting/human` y es reabrible por una persona con `akctl issue reopen <id> [--comment "..."]`. Mientras esté en `blocked`, su huella sigue asociada al issue (estado no terminal).
3. **PR cerrado y reabierto (`pr.reopened`), incluido merge tardío desde `blocked`:**
   - **Reabierto antes de que el worker procese el `pr.closed`:** la consulta mira el último evento entre `pr.closed` y `pr.reopened` por `seq DESC` (y las guardas SQL rechazan cualquier `pr.closed` si existe un `pr.reopened` posterior del mismo PR). Si el último es `pr.reopened`, no hay cierre vigente y el issue sigue normalmente en `awaiting_pr`.
   - **Reabierto después de que el issue ya pasó a `blocked`/`pr_closed`:** `pr.reopened` por sí solo **sigue sin sacar** al issue de `blocked` (ningún tercero en GitHub reactiva corridas de un issue bloqueado sin el operador). Si el operador lo reabre con `akctl issue reopen`, la nueva corrida parte de `ak/issue-<id>`, y al publicar `ensure_open_pr` reutiliza el PR reabierto.
   - **Mergeado por una persona mientras el issue sigue en `blocked`/`pr_closed`:** si tras reabrirse el PR una persona lo mergea (`pr.closed` con `payload.merged = true`, `self_actor = false`, sin `pr.reopened` posterior, de cualquier PR vinculado al issue en `issue_fingerprints` y con `e.seq` **estrictamente mayor** que el `seq` del evento de cierre que lo bloqueó), el issue pasa **`blocked → done`** (`IssueEvent::PrMerged`) directamente, sin despertar al agente ni gastar tokens. Se asienta la fila de confirmación en `pr_watches` (`state = 'merged'`, `confirm_event_id = event_id`), se emite `pr_watch.merged` e `issue.done`, se liberan las huellas y se recomputa el objetivo. El sondeo de estos issues usa un índice parcial dedicado `issues_blocked_pr_closed` (`WHERE state = 'blocked' AND block_reason = 'pr_closed'`, §6) con lote acotado, sin barrer la tabla `issues`.
4. **Cierre o merge del PR durante una vuelta de revisión (o tras una parada en verificación):**
   - Mientras el issue está en `queued`, `leased` o `verifying` por una vuelta de revisión —o si una parada de emergencia cortó la verificación después de `pre_publish_push` y antes de crear el primer `pr_watch`— no existe ninguna fila `waiting` en `pr_watches`. Si una persona mergea o cierra el PR en esa ventana, continuar la corrida gastaría tokens o abriría un segundo PR.
   - Por eso, para roles sin `[merge]` y fuera de issues de planificación, el worker consulta el cierre del **último PR vinculado** en dos puntos adicionales de `Worker::run_job`:
     1. **Antes de lanzar el agente** (en `leased`, después de comprobar `platform_halts::is_halted` y antes de asignar brazo, reclamar aprobaciones R3 o levantar el sandbox): evita gastar una corrida si el PR ya se cerró mientras el issue esperaba en la cola.
     2. **Antes de publicar** (en `verifying`, justo antes de `pre_publish_push`): evita empujar o abrir un segundo PR si el PR se cerró mientras el agente corría o corría la verificación local.
   - **Identificación del último PR vinculado:** se lee de `issue_fingerprints` la fila más reciente por `seq DESC` del issue cuya huella coincida con `^github:pr:[^[:cntrl:][:space:]#]+#[1-9][0-9]*$` (extrayendo `repo` y `pr_number`). Si el issue no tiene ninguna huella de PR vinculada, no aplica.
   - **Cierres ya asentados que no se vuelven a procesar:** se ignora todo `pr.closed` cuyo `id` ya figure como `close_event_id` o `confirm_event_id` en `pr_watches` para ese issue, y también cualquier `pr.closed` del mismo `(repo, pr_number)` con `e.seq <= max_settled_close_seq` del issue (esto evita que un issue reabierto por un humano tras `pr_closed` para abrir un PR nuevo se vuelva a bloquear de inmediato con el `pr.closed` viejo del PR cerrado).
   - **Efecto si hay cierre vigente no asentado:**
     - **Mergeado por una persona (`merged = true`, `self_actor = false`):** se cierra el job y la corrida en curso (sin lanzar el agente ni empujar), se asienta la confirmación en `pr_watches` (`state = 'merged'`, `confirm_event_id = event_id`, atado a la última corrida que publicó ese PR o a la corrida vigente si fue la que publicó antes de la parada) y el issue pasa a `done` (`leased → done` o `verifying → done`, `IssueEvent::PrMerged`), emitiendo `pr_watch.merged` e `issue.done` y recomputando el objetivo.
     - **Cerrado sin mergear (`merged = false`), o mergeado con `self_actor = true`:** se cierra el job y la corrida en curso sin empujar ni abrir otro PR, se asienta la fila en `pr_watches` (`closed` con `close_event_id = event_id`, o `blocked` con `reason = 'merged_outside_platform'`) y el issue pasa a `blocked` (`leased → blocked` o `verifying → blocked`, `IssueEvent::PrClosed`) con `block_reason = 'pr_closed'`.
5. **Cierre ocurrido durante la verificación remota:** como `pr_closure` consulta el último `pr.closed`/`pr.reopened` del PR (descartando los ya asentados), si el PR se cierra o mergea mientras corre la fase remota del CI, el primer `pr_watch_step` lo detecta y cierra el issue correctamente.

### 4.3 Eventos que despiertan al agente, eventos que solo se anotan y contexto del wake

**Quién puede despertar al agente (seguridad en repos públicos):** filtrar bots no alcanza porque en un repositorio público cualquier cuenta puede comentar un PR o dejar una revisión `commented`. Por eso, solo los **autores de confianza del repositorio** pueden despertar al agente; el resto siempre se anota.

- **Normalización en ingress (`crates/ingress/src/github.rs`):**
  - `Account` agrega `#[serde(rename = "type")] account_type: Option<String>`.
  - En `pull_request_review`, `issue_comment` (cuando `on_pr`) y `pull_request_review_comment`, el ingress lee la asociación del **autor del comentario o de la revisión** (`review.author_association` o `comment.author_association`; **nunca** `pull_request.author_association` ni `issue.author_association`).
  - Emite en el payload normalizado:
    - `payload.author_association`: texto tal cual del webhook (o `null` si falta).
    - `payload.author_trusted`: booleano verdadero **solo si** el autor no es bot (`account_type != Some("Bot")` y `!login.ends_with("[bot]")`) **y** `author_association` es `"OWNER"`, `"MEMBER"` o `"COLLABORATOR"`. Si `author_association` falta o es cualquier otro valor (`CONTRIBUTOR`, `FIRST_TIME_CONTRIBUTOR`, `FIRST_TIMER`, `MANNEQUIN`, `NONE`, desconocido), `author_trusted` es `false`.
  - En `pull_request_review`, el ingress emite además `payload.body_empty: bool`, verdadero cuando `review.body` es `None` o solo espacios en blanco (`trim().is_empty()`).
  - **Límite conocido de `MEMBER`:** en una organización grande de GitHub, `MEMBER` incluye integrantes con permiso de solo lectura sobre el repositorio; si algún día aplica ese escenario, se acota con una lista explícita de logins permitidos.

- **Comentarios inline sobre líneas del diff (`pull_request_review_comment`):** entran desde el primer día.
  - Nuevo normalizador en `crates/ingress/src/github.rs` para `event_name == "pull_request_review_comment"`:
    - `action == "created"` emite kind `pr_review_comment.created`, `subject.pr = pull_request.number`, `subject.repo`, `subject.self_actor = sender_is_self || comment.performed_via_github_app.is_some_and(|app| identity.is_app(app.id))`, y payload con: `action`, `comment_id`, `html_url`, `author` (`comment.user.login`), `author_association`, `author_trusted`, `path` (recortado a `MAX_PATH_CHARS = 300`), `line` (`comment.line.or(comment.original_line)`), `diff_hunk` (recortado a `MAX_DIFF_HUNK_CHARS = 1000`, con `diff_hunk_truncated: bool`), `body` (recortado a `MAX_BODY_CHARS = 2000`, con `body_truncated: bool`), `in_reply_to_id` (opcional) y `pr_url`.
    - `action == "edited"` / `"deleted"` (y cualquier otra acción distinta de `created`) se normalizan como `pr_review_comment.<action>` y se ignoran en el ruteo (`pr-review-comment-other`, `action = "ignore"`), siguiendo el mismo patrón auditable que `issue_comment.*`.

- **Reglas de ruteo (`policies/routing.toml`):** como `when` en `crates/rules/src/router.rs:234-237` + `crates/rules/src/template.rs:64-71` solo admite igualdad exacta de texto (donde los booleanos se comparan como `"true"` / `"false"` y un campo ausente no hace match), las reglas que anotan van **antes** de las que despiertan, las que despiertan exigen `when = { "payload.author_trusted" = "true" }` y llevan un respaldo `annotate` detrás para fallar cerrado si el campo faltara:

| Evento | Condición (`when`) | Acción del router | Efecto en `awaiting_pr` |
|---|---|---|---|
| `pr_review.submitted` | `payload.state = "approved"` | `annotate` (`pr-review-approved`, ya existe) | Solo queda registrado; **no** despierta |
| `pr_review.submitted` | `payload.author_trusted = "false"` | `annotate` (`pr-review-untrusted`, antes de `pr-review`) | No confiable o bot; **no** despierta |
| `pr_review.submitted` | `payload.state = "commented"` y `payload.body_empty = "true"` | `annotate` (`pr-review-empty-comment`, antes de `pr-review`) | Revisión sin cuerpo (sus comentarios inline despiertan aparte); **no** despierta |
| `pr_review.submitted` | `payload.author_trusted = "true"` | `update_issue` (`pr-review`, `class = "review"`, `human_mention = true`) | **Despierta** (`awaiting_pr → queued`) |
| `pr_review.submitted` | *(respaldo sin `when`, detrás de `pr-review`)* | `annotate` (`pr-review-fallback`) | Falta `author_trusted` (fail-closed); **no** despierta |
| `pr_comment.created` | `payload.author_trusted = "false"` | `annotate` (`pr-comment-untrusted`, antes de `pr-review-comment`) | No confiable o bot; **no** despierta |
| `pr_comment.created` | `payload.author_trusted = "true"` | `update_issue` (`pr-review-comment`, `class = "review"`) | **Despierta** (`awaiting_pr → queued`) |
| `pr_comment.created` | *(respaldo sin `when`, detrás de `pr-review-comment`)* | `annotate` (`pr-comment-fallback`) | Falta `author_trusted` (fail-closed); **no** despierta |
| `pr_review_comment.created` | `payload.author_trusted = "false"` | `annotate` (`pr-inline-comment-untrusted`, antes de `pr-inline-comment`) | No confiable o bot; **no** despierta |
| `pr_review_comment.created` | `payload.author_trusted = "true"` | `update_issue` (`pr-inline-comment`, `class = "review"`, `human_mention = true`) | **Despierta** (`awaiting_pr → queued`, agrupado con los demás comentarios inline) |
| `pr_review_comment.created` | *(respaldo sin `when`, detrás de `pr-inline-comment`)* | `annotate` (`pr-inline-comment-fallback`) | Falta `author_trusted` (fail-closed); **no** despierta |
| `pr_review_comment.*` | *(otras acciones: `edited`, `deleted`)* | `ignore` (`pr-review-comment-other`) | Ignorado; **no** despierta |
| `check_suite.completed` / `check_run.completed` | `payload.failed = "true"` | `update_issue` (`class = "ci"`, ventana 300 s, sin mirar autor) | **Despierta** (`awaiting_pr → queued`) |
| `comment.human` | En hilo del issue | `update_issue` por `issue_id` | **Despierta** (`awaiting_pr → queued`) |
| Cualquier evento | `subject.self_actor = true` (fuente `github`/`gitlab`/`internal`) | `annotate` (`crates/rules/src/router.rs:470-500`) | Eco propio; **no** despierta |
| `pr.*`, `push`, `pr_watch.*` | — | `ignore` | No crea trabajo en el router (`pr.closed`/`pr.reopened` los lee `pr_watch_step`) |

**Qué recibe el agente en su contexto y topes de tamaño:** sin cambios en `crates/context`. Cuando `pr_watch_step` pasa el issue a `queued`, `schedule_actionable` crea un job que asigna todos los `issue_events` pendientes (`action <> 'annotate'`, `job_id IS NULL`) vía `issue_events::assign_pending` (`crates/store/src/issue_events.rs:251-267`), agrupando en el mismo job todos los comentarios inline y revisiones llegados durante la ventana. Al preparar la corrida, `build_context` (`crates/ak-worker/src/lib.rs:1941,4701-4726`) lee `issue_events::for_job`, filtra `Action::Update` y pasa los últimos `COVERED_EVENTS_LIMIT` eventos en `WakeContext::events` → L2 cercado (`~~~~ dato:evento ... ~~~~ fin:evento`, ADR-0025), junto con el `handoff` de la corrida previa (`WakeCause` normal, no reset). Topes explícitos por evento en el resumen de L2: `body ≤ 2000` caracteres (`MAX_BODY_CHARS`), `diff_hunk ≤ 1000` caracteres (`MAX_DIFF_HUNK_CHARS`), `path ≤ 300` caracteres (`MAX_PATH_CHARS`), y cantidad total acotada por `COVERED_EVENTS_LIMIT` (y el presupuesto de L2). Las anotaciones (`approved`, no confiables, revisiones vacías, eco propio) nunca entran como trabajo pendiente.

### 4.4 Transición al despertar, continuidad de rama y reutilización del PR

1. Cuando `pr_watch_step` detecta `issues::has_pending_work == true` (y se cumplen el intervalo mínimo y el tope de vueltas, §4.5):
   - Marca la fila activa de `pr_watches` como `superseded` (`reason = 'pending_events'`) y emite `pr_watch.superseded`.
   - Aplica el evento de dominio propio **`IssueEvent::PrReviewRequested`** (`awaiting_pr → queued`), incrementando `issues.pr_review_rounds` en exactamente 1 (sin tocar `issues.pending_reentries` ni consumir `issues.attempts`).
2. La huella `github:pr:<repo>#<n>` permanece activa en `issue_active_fingerprints` durante todo el ciclo porque el issue nunca tocó un estado terminal.
3. En el wake siguiente (`Fresh` en Docker), tras confirmar que el PR sigue abierto (§4.2.4), `prepare_run_workspace` (`ADR-0074 §3`) clona desde `refs/heads/ak/issue-<id>` del espejo local —exactamente la punta publicada en la ronda anterior—.
4. Al terminar la corrida y pasar verificadores locales + escaneo de secretos, tras volver a confirmar que el PR sigue abierto (§4.2.4), `pre_publish_push` hace `git push` de avance rápido a `ak/issue-<id>` y `ensure_open_pr` (`ADR-0074 §5.4`, T-17b) encuentra el PR abierto y devuelve `PublishedPr::Reused { number, .. }`. `link_issue_fingerprint` es idempotente (`changed = false`).
   - **Tope de PR distintos antes de crear:** si no existiera PR abierto para la rama, antes de llamar a `POST /pulls` la plataforma verifica que `issues::list_fingerprints().len() < MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE` (8); si el issue ya alcanzó el tope, falla cerrado con `pr_fingerprint_limit` **sin** crear un PR huérfano en la forja. (Reutilizar un PR ya vinculado no consume cupo).
5. Al pasar la verificación remota (si la hay), `record_verification_awaiting_pr` crea una nueva fila `waiting` en `pr_watches` apuntando a la nueva corrida y al nuevo `published_commit`, con el mismo `pr_number`, volviendo a `awaiting_pr`.
6. **Límite conocido — commits humanos en la rama del agente:** si una persona usa *Update branch* o *Commit suggestion* en GitHub (o empuja commits manualmente a `ak/issue-<id>`) y después pide cambios al agente, el `push` siguiente falla con `non_fast_forward` → `blocked`/`push_failed`. **Tampoco se destraba reabriendo el issue**, porque `ensure_mirror` excluye `^refs/heads/ak/*` del `fetch` (`ADR-0074 §2`), de modo que el espejo local nunca trae esos commits del origen. Es el lado seguro (la plataforma nunca pisa commits humanos ni hace force-push).
   - **Regla operativa para el revisor (va a `README.md`):** usar *Update branch* solo justo antes de mergear; si hace falta actualizar la rama contra la rama principal y seguir iterando, pedírselo al agente en un comentario del PR (desde T-18d-2 / ADR-0042, un merge limpio de la principal se mide bien en el verificador `diff` contando solo los cambios del issue, mientras que un conflicto con la principal falla cerrado con `merge_conflict` hasta que el agente actualice su rama). Además, la garantía del verificador `diff` vale para *merge commit* y *squash*, no para *rebase*: en cualquier repositorio donde un rol con `diff` publique PR hay que deshabilitar *Rebase and merge* en la forja para evitar que una persona lo elija al mergear a mano.
   - **Nota para una solución futura:** cualquier soporte futuro para incorporar commits hechos desde la interfaz web de GitHub deberá contemplar que el escaneo de secretos rechaza cabeceras extra de commit como `gpgsig` (`crates/ak-worker/src/secret_scan.rs:23,828`), presentes en los commits firmados por la forja.

### 4.5 Topes duros en código (ADR-0034 §7)

La protección contra bucles (bots ruidosos, terceros en repos públicos, ping-pong infinito de revisiones o tormentas de webhooks) vive en código y en SQL, nunca en el prompt, en tres capas:

1. **Filtro de procedencia y confianza (capa 1):** `self_actor = true`, `author_trusted = false` (o ausente) y revisiones `commented` sin cuerpo siempre se anotan y nunca disparan `has_pending_work`.
2. **Intervalo mínimo entre wakes y ventana de agrupación (capa 2):** constante en código `DEFAULT_PR_REVIEW_MIN_INTERVAL = 300 s` (**5 minutos**, configurable vía `AK_PR_REVIEW_MIN_INTERVAL_SECS` acotada `0..=3600`). Cuando `pr_watch_step` ve `has_pending_work == true`, obtiene `first_pending_event_at = MIN(ie.attached_at)` de los eventos pendientes del issue (`issue_events` con `job_id IS NULL AND action <> 'annotate'`, ya indexado por `issue_events_pending`, `migrations/20261007111000_issue_events_and_coalescing.sql:38-39,56`) y habilita el wake solo cuando:
   ```
   now >= GREATEST(w.created_at, first_pending_event_at) + min_interval
   ```
   - Esto garantiza a la vez **5 minutos mínimos entre corridas** (`w.created_at + 5 min`) y **5 minutos de agrupación desde que llega el primer evento de cada tanda** (`first_pending_event_at + 5 min`), para **cualquier rol** (hoy la ventana del router es de 120 s solo para `dev` y 0 s para los demás roles). Si el PR lleva horas abierto y un revisor empieza a dejar comentarios inline, el agente espera 5 minutos desde el primero para recoger la tanda entera en un solo wake.
   - Mientras `now < wake_at`, `pr_watch_step` no despierta al agente y programa `next_check_at = now + poll` (15 s), manteniendo vivo el sondeo de `pr.closed`.
3. **Máximo de vueltas de revisión por issue (capa 3):** columnas `issues.pr_review_rounds` (default 0) e `issues.max_pr_review_rounds` (default **5**, techo duro en SQL `BETWEEN 1 AND 20`).
   - Cada transición `awaiting_pr → queued` aplica `IssueEvent::PrReviewRequested` e incrementa `pr_review_rounds` en exactamente 1 (totalmente separado de `pending_reentries`, que sigue acotando reentradas *durante* la corrida con tope 3).
   - Al alcanzar `pr_review_rounds >= max_pr_review_rounds`, el siguiente evento accionable no vuelve a `queued`: marca `pr_watches.state = 'blocked'` (`reason = 'review_limit'`), emite `pr_watch.blocked` y aplica el evento de dominio propio **`IssueEvent::PrReviewLimitExhausted`** (`awaiting_pr → blocked`, `block_reason = 'pr_review_limit'`, emitiendo `issue.blocked` en tiempo real).
   - `pr_review_rounds` solo se reinicia a 0 al entrar en `done` o cuando un humano reabre el issue desde `blocked` (`reopen_issue` / `reopen_issue_with_key`), y permanece inmutable en cualquier otra transición (§6).

### 4.6 Espera sin fin (un PR que nadie mira)

- **Nunca se bloquea solo por tiempo:** un issue en `awaiting_pr` no consume tokens, leases, contenedores ni cupos de concurrencia (`bulkheads`). Bloquearlo automáticamente tras N días obligaría a la persona a reabrirlo en `akctl` antes de revisar o mergear el PR.
- **Aviso único por espera larga, en tiempo real:** parámetro `AK_PR_STALE_NOTIFY_SECS` (por defecto **3 días** = `259_200` s; `0` lo apaga). Si `w.state = 'waiting'`, `w.stale_notified_at IS NULL`, el tenant no está parado y `now >= w.created_at + stale_after`, `pr_watch_step` fija `stale_notified_at = now()` (escritura única en SQL) y emite el evento interno `pr_watch.stale` con clave de deduplicación estable `pr_watch.stale:<pr_watch_id>` y payload `{ pr_watch_id, issue_id, role, repo, pr, waiting_since }` (`ignore` en `policies/routing.toml`).
- **Entrega en `ak-notify`:**
  - `crates/notify/src/route.rs`: `pr_watch.stale` con `source == "internal"` se enruta a **`Route::Realtime`** (cualquier fuente externa cae al digest, igual que `platform.*`, `crates/notify/src/route.rs:87-93`).
  - `crates/notify/src/template.rs`: agregar `"repo"`, `"pr"` y `"waiting_since"` a `FIELDS` (`template.rs:10-35`), `Some("review") => "Agente esperando revisión del PR"` en `wait_title` (`template.rs:119-130`) y `"pr_watch.stale" => (Tone::Waiting, "PR esperando revisión")` en `title` (`template.rs:144-166`).
- Cada nueva ronda de revisión crea un `pr_watch` nuevo con su reloj limpio y su propio `pr_watch_id`.

### 4.7 Orden en la vuelta del worker, precedencia, parada de emergencia, pausas, presupuesto y breaker

- **Orden en `Worker::tick` (`crates/ak-worker/src/lib.rs:1025-1068`):**
  1. `route_pending()` (enruta webhooks recién llegados).
  2. `process_merges()` (ADR-0052).
  3. **`process_pr_watches()`** (avanza `pr_watches` en `waiting` y revisa cierres tardíos de `blocked`/`pr_closed`).
  4. Reapers, herramientas largas, objetivos.
  5. `schedule_actionable()` (crea jobs para los issues que acaban de volver a `queued`).
- **Precedencia dentro de `pr_watch_step` (siempre revalidando `issue.state == AwaitingPr` y `w.state == Waiting` después de tomar los candados `issues FOR UPDATE` → `pr_watches FOR UPDATE SKIP LOCKED`):**
  1. **Cierre del PR** (`pr.closed` mergeado / cerrado / `self_actor`) — corre incluso si la plataforma está parada.
  2. **Parada de emergencia** (`platform_is_halted`) — si está parada, sale sin despertar ni avisar.
  3. **Trabajo pendiente** (`issues::has_pending_work`) — comprueba intervalo mínimo (§4.5) y tope de vueltas (`PrReviewRequested` vs `PrReviewLimitExhausted`).
  4. **Aviso de espera larga** (`pr_watch.stale`, §4.6).
- **Parada de emergencia (`platform_is_halted`, ADR-0075 §2 y §5):**
  - El cierre por `pr.closed` (mergeado → `done`, cerrado sin mergear → `blocked`/`pr_closed`, incluido el cierre tardío desde `blocked`/`pr_closed` de §4.2.3) **sigue activo** durante la parada, porque solo cierra estado coherente sin gastar tokens ni tocar sistemas externos.
  - La vuelta a la cola por eventos pendientes (`has_pending_work`) y el aviso `pr_watch.stale` **se retienen** mientras `platform_is_halted(w.tenant_id)` es verdadero, sin incrementar `pr_review_rounds` ni marcar `superseded`. Al reanudar la plataforma, el siguiente tick procesa lo pendiente.
- **Pausas manuales (`pause_role` / `pause_issue`, ADR-0060):**
  - `pause_role`: no impide que `pr.closed` cierre el issue; si un evento de revisión lo devuelve a `queued`, `job_dispatchable` lo retiene hasta `resume_role`.
  - `pause_issue`: sigue acotada a `queued` (`migrations/20261019080100_manual_pause_functions.sql:120-123`). Para detener un issue en `awaiting_pr`, el operador cierra el PR en la forja (o pausa el rol).
- **Presupuesto (`budgets`, ADR-0022):** mientras espera en `awaiting_pr` no gasta ni se pausa. Si al volver a `queued` por una revisión el presupuesto está agotado, `schedule_actionable` / `enforce_budgets` lo pasa a `paused` (`budget_hard`) y lo reanuda automáticamente cuando haya presupuesto.
- **Breaker (`no_progress` / `consecutive_failures`, ADR-0022):** al pasar `verifying → awaiting_pr`, `runs::settle_progress` compara `issue_state_at_start` (`queued`) con `awaiting_pr` y fija `runs.progressed = true`. Así, publicar un PR verificado cuenta como progreso real y limpia la racha del breaker. Si en una ronda de revisión posterior el agente falla repetidamente las verificaciones (`verifying → queued`), esas fallas sí cuentan para el breaker.

### 4.8 Interacción con el merge autónomo (ADR-0052)

Nada cambia para los roles con `[merge]`:
- `Worker::run_job` evalúa primero `merge_spec`: si está presente y `verdict.passed`, sigue llamando a `record_verification_then_merge` → `merging`.
- Las consultas adicionales de cierre de PR en `run_job` (§4.2.4) solo aplican a roles sin `[merge]`.
- Ningún código ni guarda SQL de `merge_requests`, `issue_merge_credential` ni `ak-worker::merge` se modifica.

### 4.9 Métricas (ADR-0056)

- **`delivered_issues`:** sigue midiendo entradas en `done` (`issues.done_at`, `migrations/20261018040000_efficiency_done_at.sql:21-35`). Un issue en `awaiting_pr` **no** cuenta como entregado hasta que su PR se mergea (`done`). Un PR cerrado sin mergear (`blocked`/`pr_closed`) no suma, salvo que posteriormente se reabra y una persona lo mergee (§4.2.3).
- **`weighted_tokens_per_delivered_issue`:** al acumular todas las rondas de revisión en el mismo `issue_id` y `role`, el cociente refleja el costo total real hasta la aceptación del PR.
- **`runs_without_progress`:** la corrida que llega a `awaiting_pr` tiene `progressed = true` (no suma).
- **`wakes_idle_total`:** permanece en 0 porque `issue_is_actionable` excluye `awaiting_pr` y el regreso a `queued` exige `has_pending_work == true`.
- **Sin cambios en `role_efficiency`:** la función SQL vigente ya funciona sin migración adicional.

---

## 5. Archivos protegidos que habría que tocar

Esta tarea de diseño **no** modifica ningún archivo protegido. Para la implementación, el único archivo protegido (invariante 7, `.github/CODEOWNERS`) que habría que tocar es:

1. **`policies/routing.toml`** (y su espejo de tests `crates/rules/fixtures/routing.toml` + `crates/rules/fixtures/known_events.json`):
   - Agregar regla `ignore` `pr-watches` para `kind = "pr_watch.*"`, `source = "internal"` (eventos `pr_watch.waiting`, `pr_watch.merged`, `pr_watch.closed`, `pr_watch.blocked`, `pr_watch.superseded`, `pr_watch.stale`).
   - Reemplazar la confianza implícita en `pr-review` y `pr-review-comment`:
     - Antes de `pr-review` (y después de `pr-review-approved`): `pr-review-untrusted` (`when = { "payload.author_trusted" = "false" }`, `annotate`) y `pr-review-empty-comment` (`when = { "payload.state" = "commented", "payload.body_empty" = "true" }`, `annotate`). En `pr-review`: exigir `when = { "payload.author_trusted" = "true" }`. Detrás: `pr-review-fallback` (`annotate`, sin `when`).
     - Antes de `pr-review-comment`: `pr-comment-untrusted` (`when = { "payload.author_trusted" = "false" }`, `annotate`). En `pr-review-comment`: exigir `when = { "payload.author_trusted" = "true" }`. Detrás: `pr-comment-fallback` (`annotate`, sin `when`).
   - Agregar las reglas para comentarios inline `pr_review_comment.created` (`source = "github"`):
     - `pr-inline-comment-untrusted` (`when = { "payload.author_trusted" = "false" }`, `annotate`).
     - `pr-inline-comment` (`when = { "payload.author_trusted" = "true" }`, `update_issue`, `class = "review"`, `human_mention = true`, `fingerprint = "github:pr:{subject.repo}#{subject.pr}"`, `summary = ["payload.author", "payload.path", "payload.line", "payload.diff_hunk", "payload.body", "payload.html_url"]`).
     - `pr-inline-comment-fallback` (`annotate`, sin `when`) y `pr-review-comment-other` (`kind = "pr_review_comment.*"`, `ignore`, para `edited`/`deleted`).

No hace falta tocar `policies/*.cedar`, `roles/*.toml`, `policies/repos.toml.example`, `policies/merge.toml` ni `infra/versions.toml`.

---

## 6. Migraciones previstas

Solo descripción (dos migraciones nuevas, respetando la restricción de Postgres de no usar valores nuevos de enum en la misma transacción en que se crean):

### Migración 1 · Enums (`pr_watches_enums`)
- `ALTER TYPE issue_state ADD VALUE 'awaiting_pr';`
- `ALTER TYPE block_reason ADD VALUE 'pr_closed';`
- `ALTER TYPE block_reason ADD VALUE 'pr_review_limit';`
- `CREATE TYPE pr_watch_state AS ENUM ('waiting', 'merged', 'closed', 'superseded', 'blocked');`

### Migración 2 · Tabla `pr_watches`, índices, topes en `issues` y guardas (`pr_watches`)
- **Columnas en `issues`:**
  - `pr_review_rounds integer NOT NULL DEFAULT 0 CHECK (pr_review_rounds >= 0)`
  - `max_pr_review_rounds integer NOT NULL DEFAULT 5 CHECK (max_pr_review_rounds BETWEEN 1 AND 20)`
  - Permiso **aditivo**: `GRANT UPDATE (pr_review_rounds) ON issues TO agentkernel_app;` (sin revocar ningún permiso existente sobre `issues`, y sin conceder `UPDATE` sobre `max_pr_review_rounds`).
- **Índices nuevos en tablas existentes:**
  - `CREATE INDEX events_github_pr_ci ON events (tenant_id, lower(subject ->> 'repo'), (subject -> 'pr'), seq DESC) WHERE source = 'github' AND kind IN ('pr.closed', 'pr.reopened');` (cubre el sondeo frecuente sin distinguir mayúsculas del repo, que `events_github_pr` no cubre).
  - `CREATE INDEX issues_blocked_pr_closed ON issues (tenant_id, updated_at) WHERE state = 'blocked' AND block_reason = 'pr_closed';` (permite sondear issues elegibles para cierre tardío §4.2.3 sin barrer `issues`).
- **Tabla `pr_watches`:**
  - Columnas: `id uuid PK`, `tenant_id uuid NOT NULL`, `issue_id uuid NOT NULL REFERENCES issues(id)`, `run_id uuid NOT NULL REFERENCES runs(id)`, `source text NOT NULL DEFAULT 'github' CHECK (source IN ('github'))`, `repo text NOT NULL` (mismo CHECK que `merge_requests.repo`), `pr_number bigint NOT NULL CHECK (pr_number > 0)`, `head_sha text NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}$')`, `state pr_watch_state NOT NULL DEFAULT 'waiting'`, `reason text CHECK (reason ~ '^[a-z0-9_]{1,64}$')`, `next_check_at timestamptz NOT NULL DEFAULT now()`, `stale_notified_at timestamptz`, `confirm_event_id uuid REFERENCES events(id)`, `close_event_id uuid REFERENCES events(id)`, `created_at timestamptz NOT NULL DEFAULT now()`, `updated_at timestamptz NOT NULL DEFAULT now()`.
  - Restricciones CHECK: `(state = 'merged') = (confirm_event_id IS NOT NULL)`; `(state = 'closed') = (close_event_id IS NOT NULL)`; `state NOT IN ('blocked', 'superseded', 'closed') OR reason IS NOT NULL`.
  - Índices:
    - `UNIQUE (issue_id) WHERE state = 'waiting'` (`pr_watches_one_active_per_issue`).
    - `UNIQUE (confirm_event_id) WHERE confirm_event_id IS NOT NULL` (`pr_watches_unique_confirm_event`): un mismo evento de confirmación no puede cerrar dos esperas.
    - `(next_check_at) WHERE state = 'waiting'` (`pr_watches_due`).
  - Permisos: `REVOKE ALL FROM PUBLIC`, `GRANT SELECT, INSERT ON pr_watches TO agentkernel_app`, `GRANT UPDATE (state, reason, next_check_at, stale_notified_at, confirm_event_id, close_event_id, updated_at) ON pr_watches TO agentkernel_app`.
- **Funciones de coincidencia (sin reuso de `pr.closed` viejo):**
  - `pr_watch_confirmation_matches(p_event_id uuid, p_watch pr_watches) RETURNS boolean` (`STABLE`): verifica en `events` que exista `e` con `e.id = p_event_id`, `e.tenant_id = p_watch.tenant_id`, `e.source = p_watch.source`, `e.kind = 'pr.closed'`, `e.payload -> 'merged' = 'true'::jsonb`, `lower(e.subject ->> 'repo') = lower(p_watch.repo)`, `e.subject -> 'pr' = to_jsonb(p_watch.pr_number)`, `COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false` (sin exigir `head_sha` igual), **y** que `NOT EXISTS` ningún evento `r` del mismo tenant, `source`, `repo` (case-insensitive) y `pr_number` con `r.kind = 'pr.reopened'` y `r.seq > e.seq`.
  - `pr_watch_closure_matches(p_event_id uuid, p_watch pr_watches) RETURNS boolean` (`STABLE`): verifica `e.id = p_event_id`, mismo `tenant_id`, `source`, `kind = 'pr.closed'`, `COALESCE(e.payload -> 'merged' = 'true'::jsonb, false) = false`, `lower(e.subject ->> 'repo') = lower(p_watch.repo)`, `e.subject -> 'pr' = to_jsonb(p_watch.pr_number)`, **y** que `NOT EXISTS` ningún `pr.reopened` posterior (`r.seq > e.seq`) del mismo PR.
- **Trigger `pr_watches_guard` (`BEFORE INSERT OR UPDATE OR DELETE`) y `pr_watches_no_truncate` (`BEFORE TRUNCATE`):**
  - En `INSERT` (camino normal `waiting`, desde `verifying → awaiting_pr`):
    - Nace `waiting` con `reason`/`confirm_event_id`/`close_event_id`/`stale_notified_at` nulos.
    - Exige issue en `awaiting_pr`, corrida terminada del mismo issue y tenant con verificación en verde, `runs.published_commit = NEW.head_sha`, **`runs.workspace_repo IS NOT NULL` y `lower(NEW.repo) = lower(runs.workspace_repo)`**, **y** que exista la huella de **ese** PR en `issue_fingerprints` (`f.tenant_id = NEW.tenant_id AND f.issue_id = NEW.issue_id AND lower(f.fingerprint) = lower(NEW.source || ':pr:' || NEW.repo || '#' || NEW.pr_number)`). Esto cierra la sustitución de PR.
  - En `INSERT` directo de cierre/confirmación fuera de `awaiting_pr` (caminos de §4.2.3 `blocked/pr_closed → done` y §4.2.4 cierre en `leased`/`verifying`, incluida la parada tras `pre_publish_push` sin veredicto en verde): solo mediante función `SECURITY DEFINER` dedicada (`settle_pr_closure_for_issue`), que verifica `v_owner_side`, existencia de la huella del PR en `issue_fingerprints`, `lower(NEW.repo) = lower(v_run.workspace_repo)`, `v_run.published_commit = NEW.head_sha`, `pr_watch_confirmation_matches` (o `pr_watch_closure_matches`) y que `e.seq` sea estrictamente mayor que el `seq` de cualquier `close_event_id` previo del mismo issue si viene de `blocked`/`pr_closed`.
  - En `UPDATE`: terminales (`merged`, `closed`, `superseded`, `blocked`) inmutables; identidad (`id`, `tenant_id`, `issue_id`, `run_id`, `source`, `repo`, `pr_number`, `head_sha`, `created_at`) inmutable; `stale_notified_at` de escritura única; `merged` exige `pr_watch_confirmation_matches`; `closed` exige `pr_watch_closure_matches`.
  - Sin `DELETE` ni `TRUNCATE`.
- **Redefiniciones desde la última versión vigente:**
  - `issue_state_edge_allowed` (desde `migrations/20261218120000_tool_jobs_repo_save.sql:17-33`): añade `verifying>awaiting_pr`, `awaiting_pr>done`, `awaiting_pr>blocked`, `awaiting_pr>queued`, **`leased>done`** (§4.2.4) y **`blocked>done`** (§4.2.3).
  - `issues_guard` (desde `migrations/20261017170100_merge_requests.sql:209-270`):
    - `verifying → awaiting_pr`: exige último veredicto del issue en verde.
    - `awaiting_pr → done` y `leased → done`: exigen (también para el dueño) `EXISTS (SELECT 1 FROM public.pr_watches w WHERE w.issue_id = NEW.id AND w.state = 'merged')`.
    - `blocked → done`: exige (también para el dueño) `OLD.block_reason = 'pr_closed'` **y** `EXISTS (SELECT 1 FROM public.pr_watches w WHERE w.issue_id = NEW.id AND w.state = 'merged' AND w.confirm_event_id IS NOT NULL)` (donde la confirmación ya fue validada por `pr_watches_guard` con `seq` posterior al cierre previo y sin `pr.reopened` posterior).
    - **Tope exacto de vueltas en `pr_review_rounds`:**
      - En `awaiting_pr → queued`: exige `NEW.pr_review_rounds = OLD.pr_review_rounds + 1`, `NEW.pr_review_rounds <= NEW.max_pr_review_rounds`, y `NOT EXISTS (SELECT 1 FROM public.pr_watches w WHERE w.issue_id = NEW.id AND w.state = 'waiting')`.
      - En `v_reset` (`(OLD.state IN ('verifying', 'merging', 'awaiting_pr', 'blocked') AND NEW.state = 'done') OR (OLD.state = 'blocked' AND NEW.state = 'queued')`): permite reiniciar `pending_reentries` y `pr_review_rounds` a 0.
      - En cualquier otra transición sin reinicio: exige `NEW.pr_review_rounds = OLD.pr_review_rounds`.
  - `reopen_issue` y `reopen_issue_with_key`: reiniciar `pr_review_rounds = 0` junto con `pending_reentries = 0`.
  - `agent_visible_state` (desde `migrations/20261019120100_tool_jobs.sql:63-94`): `WHEN 'awaiting_pr' THEN 'waiting'` y `reason = 'review'`.
- **Orden de candados:**
  - Al abrir la espera (`record_verification_awaiting_pr`): `issues (FOR UPDATE)` → `verification_leases` → `verifications` → `pr_watches` → `event_seq`.
  - Al avanzar la espera (`pr_watch_step`): `issues (FOR UPDATE)` → `pr_watches (FOR UPDATE SKIP LOCKED)` → `event_seq` (idéntico a `Scheduler::merge_step` para evitar deadlocks).
  - Al cerrar un issue en `blocked`/`pr_closed`, `leased` o `verifying` (`settle_pr_closure_for_issue`): `issues (FOR UPDATE)` → `jobs` (si aplica) → `pr_watches` → `event_seq`.
- **Sin cambios en:** `issue_active_fingerprints` / `issues_sync_active_fingerprints` (ya consideran activo todo `state NOT IN ('done', 'failed')`), `job_dispatchable`, `issue_is_actionable`, `role_efficiency` y `merge_requests`.

---

## 7. Plan de implementación en tareas chicas

Cuatro tareas ordenadas para mergear de a una dejando `main` siempre en verde:

### T-18c-1 · Dominio, migraciones, `planning::has_live_work` y contrato de API/CLI/notify
- **Alcance:**
  - `crates/domain`: `IssueState::AwaitingPr`, eventos propios `IssueEvent::{PrPublished, PrMerged, PrClosed, PrReviewRequested, PrReviewLimitExhausted}` (con aristas `AwaitingPr|Leased|Verifying|Blocked → Done` para `PrMerged` y `AwaitingPr|Leased|Verifying → Blocked` para `PrClosed`), `WaitReason::Review` en `AgentState::derive`, actualización de `docs/ARCHITECTURE.md §6`.
  - Migraciones 1 y 2 completas descritas en §6 (enums, `pr_watches`, índices `events_github_pr_ci` e `issues_blocked_pr_closed`, `GRANT UPDATE (pr_review_rounds)` aditivo, guardas de C2 y C6, `settle_pr_closure_for_issue`).
  - `crates/store`: `codec.rs` (incluido `issue_state_roundtrip`), `BlockReason::{PrClosed, PrReviewLimit}`, `pr_review_rounds`/`max_pr_review_rounds` en `IssueRecord`/`issues::apply`, agregar `'awaiting_pr'` a `planning::has_live_work` (`crates/store/src/planning.rs:185-186`) con test de objetivo no agotado.
  - `crates/api`, `crates/cli`, `crates/notify`: DTOs nuevos, `just openapi`, agregar `awaiting_pr` a la ayuda/filtro de `akctl issues` (`crates/cli/src/lib.rs:506-507`), agregar `"repo"`, `"pr"`, `"waiting_since"` a `FIELDS`, `waiting/review` y `pr_watch.stale` en `crates/notify/src/template.rs`, y ruteo en tiempo real (`source == "internal"`) para `pr_watch.stale` en `crates/notify/src/route.rs`.
  - Ningún camino del worker pasa todavía issues a `awaiting_pr`, así que el comportamiento en ejecución no cambia.
- **Criterios de aceptación y tests:**
  - Tests de máquina de estados en `crates/domain` (terminales y tabla de `ARCHITECTURE.md §6`).
  - Paridad `AgentState::derive` ↔ `agent_visible_state` en `crates/store/tests/agent_state.rs`.
  - Test de `planning::has_live_work` con un issue planificado en `awaiting_pr`.
  - Tests SQL en `crates/store/tests/` cubriendo todas las guardas de `pr_watches` e `issues_guard`: sustitución de PR rechazada (`workspace_repo` distinto o huella no vinculada en `issue_fingerprints`), unicidad de `confirm_event_id`, `pr.closed` viejo seguido de `pr.reopened` rechazado, `awaiting_pr → queued` exige exactamente `+1`, tope `max_pr_review_rounds` y cero `pr_watches` en `waiting`, inmutabilidad de `pr_review_rounds` en otras transiciones, `blocked/pr_closed → done` solo con merge humano posterior (también para el dueño), rechazo de `self_actor = true`, aceptación de `head_sha` distinto, reinicio al reabrir.
  - `crates/api/tests/openapi.rs`, `crates/api/tests/http.rs`, `crates/cli/tests/akctl.rs`, `crates/notify` unit tests, `just lint` y `just lint-arch`.

### T-18c-2 · Ingress (confianza del autor, cuerpo vacío, comentarios inline) y reglas de ruteo (PR protegido)
- **Alcance:**
  - `crates/ingress/src/github.rs`: leer `account_type` en `Account` y `author_association` en `Review`/`Comment` (nunca en PR/issue); emitir `author_association` y `author_trusted` en `pr_review.submitted`, `pr_comment.created` y `pr_review_comment.created`; emitir `body_empty` en `pr_review.submitted`; agregar normalizador de `pull_request_review_comment` con topes `MAX_BODY_CHARS = 2000`, `MAX_DIFF_HUNK_CHARS = 1000`, `MAX_PATH_CHARS = 300`; actualizar snapshots.
  - `policies/routing.toml` (protegido), `crates/rules/fixtures/routing.toml` y `crates/rules/fixtures/known_events.json`: reglas descritas en §5 (`pr-watches`, `*-untrusted`, `pr-review-empty-comment`, `when = { "payload.author_trusted" = "true" }` en las reglas que despiertan, `*-fallback`, `pr-inline-comment*` y `pr-review-comment-other`).
  - Actualizar los payloads construidos a mano en tests existentes que esperan `update_issue` de `pr_review.submitted` / `pr_comment.created` para incluir `"author_trusted": true`: `crates/rules/fixtures/known_events.json:79-80`, `crates/rules/tests/routing.rs:644-656`, `crates/rules/tests/reconcile.rs:220-231` y `crates/ak-worker/tests/repo_pr_run.rs:1465-1491`.
- **Criterios de aceptación y tests:**
  - Snapshots en `crates/ingress/tests/github_normalize.rs` para autor confiable (`OWNER`/`MEMBER`/`COLLABORATOR`), autor externo (`NONE`/`CONTRIBUTOR`), bot (`type = "Bot"` y `[bot]`), revisión `commented` con y sin cuerpo, y `pull_request_review_comment` (`created` con truncamiento de `diff_hunk`/`body`, `edited` y `deleted`).
  - Tests en `crates/rules/tests/` verificando: no confiable y ausente se anotan; revisión `commented` vacía se anota; comentarios inline confiables disparan `update_issue` con `path`, `line` y `diff_hunk`; `edited`/`deleted` se ignoran; cobertura de kinds en verde.

### T-18c-3 · Store y scheduler de `pr_watches` (incluido cierre tardío desde `blocked`/`leased`/`verifying`)
- **Alcance:**
  - `crates/store/src/pr_watches.rs` (vive en la misma tarea que lo consume) y `crates/scheduler/src/pr_watches.rs`:
    - `record_verification_awaiting_pr`, `due_pr_watches`, `due_blocked_pr_closed` (usando `issues_blocked_pr_closed`).
    - `pr_watch_step` con orden de candados, revalidación tras candado y precedencia fija (§4.7): cierre del PR → parada de emergencia → trabajo pendiente (con fórmula `GREATEST(w.created_at, first_pending_event_at) + min_interval` y eventos `PrReviewRequested` / `PrReviewLimitExhausted`) → aviso `pr_watch.stale` con dedupe `pr_watch.stale:<pr_watch_id>`.
    - Inclusión de `merged_head_sha` en `pr_watch.merged`.
    - `settle_pr_closure_if_closed` para resolver cierres en `leased`, `verifying` (§4.2.4) y `blocked`/`pr_closed` (§4.2.3), ignorando cierres ya asentados.
- **Criterios de aceptación y tests:**
  - Tests en `crates/scheduler/tests/pr_watches.rs`: cierre mergeado (mismo `head_sha` y `head_sha` distinto con `merged_head_sha` en el evento), `self_actor` bloqueado, cierre sin merge → `blocked`/`pr_closed`, `pr.reopened` antes y después de bloquear, `blocked`/`pr_closed` → `done` ante merge humano posterior (y rechazo si el `pr.closed` es anterior o tiene `pr.reopened` posterior), fórmula de intervalo mínimo desde `GREATEST(created_at, first_pending_event_at)` (incluido PR abierto hace horas que recibe comentarios), tope `pr_review_limit`, `pr_watch.stale` único a los 3 días con dedupe estable, retención durante `platform_is_halted`, y cierre durante `leased`/`verifying` (incluida parada tras `pre_publish_push` sin veredicto en verde).

### T-18c-4 · Enganche en `ak-worker`, tope de huellas previo a `POST /pulls`, actualización de `repo_pr_run.rs` y `README.md`
- **Alcance:**
  - `crates/ak-worker/src/config.rs` (`AK_PR_REVIEW_MIN_INTERVAL_SECS` default 300, `AK_PR_STALE_NOTIFY_SECS` default 259_200) y `crates/ak-worker/src/lib.rs`:
    - Llamar a `process_pr_watches()` en `Worker::tick` después de `route_pending()` / `process_merges()` y antes de `schedule_actionable()` (con `recompute_objective_after` al cerrar).
    - Consultar cierre del último PR vinculado antes de lanzar el agente (en `leased`) y antes de publicar (en `verifying`, antes de `pre_publish_push`).
    - Evaluar el tope de 8 huellas (`MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE`) antes de llamar a `POST /pulls` cuando no hay PR abierto para reutilizar.
    - Elegir `record_verification_awaiting_pr` cuando `merge_spec.is_none() && verdict.passed && matches!(published_pr, Created | Reused)`.
  - Actualizar los 6 tests existentes de `crates/ak-worker/tests/repo_pr_run.rs` que hoy esperan `IssueState::Done` en roles sin `[merge]` con PR creado/reutilizado (pasan a esperar `IssueState::AwaitingPr`):
    1. `happy_path_creates_pr_links_fingerprint_and_revokes_single_credential` (`repo_pr_run.rs:540,576`).
    2. `transient_post_error_after_creation_reuses_pr_on_retry` (`repo_pr_run.rs:690,722`).
    3. `already_exists_422_recovers_by_searching_open_pr` (`repo_pr_run.rs:738,774`).
    4. `title_with_secret_or_controls_is_sanitized_in_pr` (`repo_pr_run.rs:1098,1132,1168`).
    5. `emergency_halt_during_pr_cuts_verification_and_resumes_idempotently` (`repo_pr_run.rs:1181,1278`).
    6. `forbidden_403_rate_limit_retries_and_succeeds` (`repo_pr_run.rs:1800,1840`).
    (Y verificar en `fingerprint_limit_exceeded_blocks_with_pr_fingerprint_limit`, `repo_pr_run.rs:1026`, que `post_count == 0`; `local_origin_publishes_without_pr`, `repo_pr_run.rs:647,671`, sigue esperando `IssueState::Done`).
  - Documentar en `README.md` el requisito de despliegue de identidad dedicada (GitHub App o bot aparte, nunca el usuario del revisor; login del bot en `AK_GITHUB_SELF_LOGINS`) y la regla operativa de *Update branch* (§4.4.6).
- **Criterios de aceptación y tests:**
  - Tests punta a punta en `crates/ak-worker/tests/pr_watches.rs` (con la forja falsa, nunca GitHub real):
    1. Rol sin `[merge]` + PR abierto → `awaiting_pr`, huella activa, `delivered_issues == 0`.
    2. Revisión `commented` sin cuerpo + comentarios inline en líneas del diff de autor confiable → un solo wake, el agente recibe los comentarios inline cercados en L2, parte de `ak/issue-<id>`, avanza la rama y reutiliza el mismo PR → vuelve a `awaiting_pr`.
    3. `pr.closed` mergeado por humano → `done`, huella liberada, `delivered_issues == 1`.
    4. Merge ocurrido mientras el issue está en `queued`/`leased` o en `verifying` (vuelta de revisión o tras parada) → cierra en `done` sin lanzar el agente ni abrir segundo PR.
    5. PR cerrado → `blocked`/`pr_closed`; luego reabierto y mergeado por humano → `done` sin despertar al agente.
    6. Comentario de autor externo (`NONE`), bot y aprobación → solo anotan, 0 wakes extra.
    7. Regresión: origen local, repo sin `publish_credential` y rol con `[merge]` conservan exactamente su comportamiento previo.

---

## 8. Lo que queda afuera y decisiones de parámetros por defecto

### Fuera de alcance de T-18c
- **Limpieza de la regla `pr-comment` inalcanzable** (`policies/routing.toml:171-181`) y **soporte de PR/MR en GitLab** (T-17b todavía no abre MRs en GitLab, H62).
- **Lista de logins permitidos para acotar `MEMBER`** en organizaciones grandes con miembros de solo lectura (§4.3).
- **Rebase o `git pull` automático cuando una persona empuja commits a `ak/issue-<id>`** (*Update branch* / *Commit suggestion*): el espejo conserva su aislamiento de `^refs/heads/ak/*` y cualquier solución futura tendrá que contemplar el rechazo de cabeceras `gpgsig` en `crates/ak-worker/src/secret_scan.rs:23,828` (§4.4.6).
- **Exposición de `pr_watches` en endpoints propios de API / `akctl pr`:** el estado del issue (`awaiting_pr`, `waiting/review`, `pr_review_rounds`) ya es visible en `GET /v1/issues` y `akctl issues`.
- **Revert dentro de 48 h en la definición de "entregado"** (ADR-0056, E13).

### Decisiones de parámetros por defecto (tomadas por el coordinador, ajustables por una persona)
1. **Revisión `pr_review.submitted` con `state = "commented"`:** despierta solo si el autor es de confianza **y** trae cuerpo no vacío; sin cuerpo, solo se anota (§4.3).
2. **Aviso de PR sin atender (`pr_watch.stale`):** a los **3 días** (`AK_PR_STALE_NOTIFY_SECS = 259_200`), una sola vez por espera, entregado en **tiempo real** (§4.6).
3. **Topes de revisión:** **5** vueltas de revisión por issue (`max_pr_review_rounds = 5`) y **5 minutos** (`AK_PR_REVIEW_MIN_INTERVAL_SECS = 300`) de intervalo mínimo y agrupación medidos desde `GREATEST(w.created_at, first_pending_event_at)` (§4.5).
4. **Comentarios sobre líneas del diff (`pull_request_review_comment`):** incluidos desde el primer día (§4.3, T-18c-2).

---

## Nota de implementación · T-18c-1 (2026-12-22)

- **Alcance implementado:**
  - Dominio (`crates/domain`): `IssueState::AwaitingPr`, eventos `IssueEvent::{PrPublished, PrMerged, PrClosed, PrReviewRequested, PrReviewLimitExhausted}` con `apply` total, `WaitReason::Review` en `AgentState::derive`, tabla exhaustiva en `crates/domain/tests/state_machines.rs` y diagrama/tabla en `docs/ARCHITECTURE.md §6`.
  - Migraciones: `migrations/20261222190000_pr_watches_enums.sql` (enums `issue_state`, `block_reason`, `pr_watch_state`), `migrations/20261222190100_pr_watches.sql` (columnas `pr_review_rounds`/`max_pr_review_rounds` con `GRANT UPDATE (pr_review_rounds)` aditivo, índices `events_github_pr_ci` e `issues_blocked_pr_closed`, tabla `pr_watches`, `pr_watch_confirmation_matches`/`pr_watch_closure_matches`, `pr_watches_guard`/`pr_watches_no_truncate`, redefiniciones de `issue_state_edge_allowed`, `issues_insert_guard`, `issues_guard`, `reopen_issue`, `reopen_issue_with_key` y `agent_visible_state`, y función SECURITY DEFINER `settle_pr_closure_for_issue`) y `migrations/20261222190200_pr_watches_hardening.sql` (endurecimiento ronda 2: restricción simétrica `pr_watches_terminal_reason`, índice único parcial `pr_watches_unique_close_event`, trigger de restricción diferido `pr_watches_merged_requires_done`, constante `'github'` para `events_github_pr_ci`, `issues_guard`, `settle_pr_closure_for_issue`, `role_efficiency` y `experiment_issues`).
  - Guardas agregadas (ronda 2): `leased → done` y `blocked → done` quedan restringidos al lado dueño (`v_owner_side`, vía `settle_pr_closure_for_issue`), además de exigir la confirmación en `pr_watches` también para el dueño; toda salida de `awaiting_pr` (`queued`, `blocked` o `done`) exige cero filas en `waiting`; el trigger de restricción diferido `pr_watches_merged_requires_done` (`DEFERRABLE INITIALLY DEFERRED`) exige que al confirmar la transacción toda espera `merged` tenga su issue en `done` (también para el dueño); y `issues::apply` rechaza `PrMerged`/`PrClosed` fuera de `AwaitingPr` con `StoreError::Invalid`.
  - Tratamiento de corridas cortadas (`driver_outcome = 'pr_settled'`): cuando `settle_pr_closure_for_issue` corta una corrida abierta en `leased`/`verifying` antes de lanzar al agente, fija `driver_outcome = 'pr_settled'` y `progressed = false`; las corridas `pr_settled` se excluyen de `runs::{count_started_since, recent_for_issue, recent_for_role}`, `model_routing::{failure_traces, profile_success}`, `role_efficiency` (tanto `started`/`runs` como `settled`/`runs_without_progress`) y `experiment_issues` (`outside`, junto con `platform_halted` y `usage_limit`). Para corridas ya terminadas con `progressed IS NULL` (caso `verifying`), se aplica la regla `progressed = (issue_state_at_start <> estado_final)` de `runs::settle_progress`.
  - Regla del último PR vinculado: en `leased` y `verifying`, `settle_pr_closure_for_issue` exige que el PR coincida con la huella de PR más reciente del issue en `issue_fingerprints` (`ORDER BY seq DESC LIMIT 1`, patrón de §4.2.4); en `blocked/pr_closed` (§4.2.3) sigue valiendo cualquier PR vinculado.
  - Store, API, OpenAPI, CLI y avisos: `codec.rs`, `BlockReason::{PrClosed, PrReviewLimit}`, campos y transiciones en `issues.rs`, `'awaiting_pr'` en `planning::has_live_work`, DTOs y `docs/openapi.json`, ayuda/filtro `--state awaiting_pr` en `akctl issues`, y campos/plantillas/ruteo en tiempo real de `waiting/review` y `pr_watch.stale` en `ak-notify`.
  - Sin cambios de comportamiento en ejecución: ningún camino del worker ni del scheduler lleva issues a `awaiting_pr` ni escribe en `pr_watches`.
- **Desvíos y aclaraciones respecto de §6 (cuerpo del ADR sin reescribir):**
  1. En `issues_guard`, `v_reset` incluye también `'leased'` (`OLD.state IN ('verifying', 'merging', 'awaiting_pr', 'blocked', 'leased') AND NEW.state = 'done'`) para permitir reiniciar `pr_review_rounds` y `pending_reentries` a 0 en el cierre `leased → done` de §4.2.4; §6 listaba solo `('verifying', 'merging', 'awaiting_pr', 'blocked')`.
  2. En `issues_guard`, §6 describía `leased → done` y `blocked → done` como guardas "también para el dueño" sin restringir el rol llamador; en la implementación esas dos aristas son exclusivas del lado dueño (`v_owner_side`, es decir, `settle_pr_closure_for_issue`) **además** de exigir la confirmación en `pr_watches` también para el dueño.
  3. Orden de candados de `settle_pr_closure_for_issue`: §6 listaba `issues → jobs → pr_watches → event_seq`; para coincidir con `jobs::lock_leased` / `Scheduler::finish` (ADR-0014) y evitar interbloqueos, el orden implementado es **`jobs (ORDER BY id) → issue → corridas (ORDER BY id) → pr_watches → event_seq`**, dejando las escrituras que disparan revocación de credenciales (`verification_leases`, cierre de `runs`) al final justo antes de los `append_event`.
  4. §4.9 y §6 decían "sin cambios en `role_efficiency`"; al introducir `driver_outcome = 'pr_settled'` para las corridas cortadas en `leased`, se redefinió `role_efficiency` (y `experiment_issues`) en `20261222190200_pr_watches_hardening.sql` para excluirlas.
  5. Se redefinió también `issues_insert_guard` (desde `20261007130000_budgets_and_breaker.sql`) para exigir `NEW.pr_review_rounds = 0` al crear un issue (no listado explícitamente en §6).
  6. En `crates/cli/src/lib.rs`, la ayuda de `akctl issues --state` sumó `awaiting_tool` junto con `awaiting_pr` (faltaba `awaiting_tool` en el texto previo).

---

## Nota de implementación · T-18c-2 (2026-12-22)

- **Alcance implementado:**
  - Ingress de GitHub (`crates/ingress/src/github.rs`): `Account` lee `#[serde(rename = "type")] account_type`; en `pull_request_review`, `issue_comment` (cuando `on_pr`) y `pull_request_review_comment` se lee `author_association` del autor de la revisión o del comentario (nunca del PR ni del issue) y se emiten `payload.author_association` y `payload.author_trusted`. En ronda 2 (H1/H3) la comprobación de cuenta humana pasó a **lista blanca** (`is_human_account`: `type` exactamente `"User"` y login sin sufijo `[bot]` comparando en minúsculas ASCII; tipo ausente, `Bot`, `Organization`, `Mannequin` o desconocido fallan cerrado como no confiables) combinada con asociación `OWNER`, `MEMBER` o `COLLABORATOR` (nunca copiado del cuerpo del webhook), y `pull_request_review` normaliza `payload.state` a minúsculas ASCII antes de emitirlo (para que `"APPROVED"` coincida con `pr-review-approved`) además de emitir `payload.body_empty`. Nuevo normalizador de `pull_request_review_comment` → `pr_review_comment.<action>` con `subject.pr`, `subject.self_actor` (por `sender` o `comment.performed_via_github_app`), `line` (`line.or(original_line)`), `in_reply_to_id`, `path` (≤ 300 chars), `diff_hunk` (≤ 1000 chars + `diff_hunk_truncated`) y `body` (≤ 2000 chars + `body_truncated`).
  - Fixtures y snapshots: nuevo fixture real `crates/ingress/fixtures/github/pull_request_review_comment.created.json` y snapshots regenerados (`issue_comment.created_by_agent.json`, `issue_comment.created_on_pr.json`, `pull_request_review.submitted.json` y `pull_request_review_comment.created.json`).
  - Reglas de ruteo en `policies/routing.toml` (commit propio del archivo protegido), `crates/rules/fixtures/routing.toml` y `crates/rules/fixtures/known_events.json`: reglas `pr-comment-untrusted`, `pr-comment-fallback`, `pr-review-untrusted`, `pr-review-empty-comment`, `pr-review-fallback`, `pr-inline-comment-untrusted`, `pr-inline-comment`, `pr-inline-comment-fallback`, `pr-review-comment-other` (todas `source = "github"`) y `pr-watches` (`kind = "pr_watch.*"`, `source = "internal"`, `ignore`), más `when = { "payload.author_trusted" = "true" }` en `pr-review` y `pr-review-comment`. En ronda 2 (H4, arrastre en commit propio del archivo protegido) se agregaron además las reglas `ignore` `budgets` (`budget.*`) y `breakers` (`breaker.*`), ambas con `source = "internal"`, y sus cinco ejemplos (`budget.set`, `budget.soft_threshold`, `budget.exhausted`, `breaker.tripped`, `breaker.reset`) en `known_events.json`.
  - GitLab sin cambios; `crates/rules/tests/gitlab_parity.rs` siguió pasando sin modificaciones porque el fixture `issue_comment.created_on_pr.json` tiene autor humano `MEMBER` (`author_trusted = true`) y produce el mismo `Flow` que `note.created_on_mr.json`.
  - Tests existentes actualizados para incluir `"author_trusted": true` en payloads manuales de `pr_review.submitted` / `pr_comment.created`: `crates/rules/fixtures/known_events.json`, `crates/rules/tests/routing.rs`, `crates/rules/tests/reconcile.rs` y `crates/ak-worker/tests/repo_pr_run.rs`.
- **Desvíos respecto de §4.3 / §5:** ninguno. Aclaración menor: `pr-review-comment-other` lleva `source = "github"` (acorde a §5 y al alcance solo GitHub) y no había ninguna regla previa para el kind genérico `pull_request_review_comment.*` (antes caía en `rules.unmatched`).

---

## Nota de implementación · T-18c-3 (2026-12-22)

- **Alcance implementado:**
  - **Decisión pura (`crates/domain/src/pr_watch.rs`):** `PrWatchState` (`Waiting`, `Merged`, `Closed`, `Superseded`, `Blocked`), `PrClosureObservation`, `PrWatchStepInputs`, `PrWatchDecision` y `decide_pr_watch_step` con precedencia fija (§4.7): estado terminal o `next_check_at > now` (`Idle`) → salida previa de `awaiting_pr` (`SupersedeLeftAwaitingPr`) → cierre del PR (`MergeConfirmed` / `BlockMergedOutsidePlatform` / `CloseWithoutMerge`, incluso con plataforma parada) → parada de emergencia (`Wait`) → trabajo pendiente con intervalo mínimo desde `GREATEST(created_at, first_pending_event_at)` y tope `pr_review_rounds >= max_pr_review_rounds` (`WakeForReview` / `BlockReviewLimit`) → aviso único de espera larga (`NotifyStale`) → `Wait`. Las sumas de fecha más intervalo usan `checked_add_signed` (ronda 2, H7): si desbordan, el intervalo mínimo se trata como "todavía no" y el aviso de espera larga como "no avisar". Cubierta con 9 tests unitarios de tabla.
  - **Store (`crates/store/src/pr_watches.rs`, `jobs.rs`, `runs.rs`, `codec.rs` e `issue_events.rs`):** `pr_watch_state`/`parse_pr_watch_state` exhaustivos en `codec.rs`; `issue_events::first_pending_attached_at` (sobre `issue_events_pending`); `jobs::lock_leased_for_issue`; `pr_watches::{create, get, lock, last_for_issue, due_ids, blocked_pr_closed_issue_ids, confirm_merged, mark_closed, mark_superseded, mark_blocked, reschedule, mark_stale_notified, pr_closure, is_closure_unsettled, unsettled_pr_closure, linked_github_prs, published_run_for_pr, latest_published_run_for_repo, settle_closure, emit, emit_stale}` y constantes SQL compartidas (`PR_CLOSURE_SQL`, `DUE_IDS_SQL`, `BLOCKED_PR_CLOSED_ISSUE_IDS_SQL`) usadas tanto en producción como en el test de `EXPLAIN`.
    - **Lista filtrada de `blocked`/`pr_closed` (ronda 2, H1):** `blocked_pr_closed_issue_ids` filtra en SQL para devolver solo issues `blocked`/`pr_closed` con algún PR vinculado (patrón de huella acotado a 1..18 dígitos para evitar desbordes de `bigint`) cuyo último evento de cierre/reapertura sea `pr.closed` mergeado, no `self_actor`, aún no asentado en `pr_watches` y con `seq` posterior al último cierre asentado del issue. Así los issues bloqueados sin novedad no ocupan lugar en el `LIMIT` ni tapan a los nuevos. Comprobado con `EXPLAIN` sobre la consulta real: usa `issues_blocked_pr_closed` y `events_github_pr_ci` (`source = 'github'` literal, `lower(...)` y `to_jsonb(<bigint>)`).
    - **Elección de la corrida por PR (ronda 2, H3):** `published_run_for_pr` elige la corrida asociada al PR en cuestión (tanto en `blocked`/`pr_closed` como en `leased`/`verifying`): primero la de la última fila de `pr_watches` para `(issue, repo, pr_number)`, luego `issue_fingerprints.run_id` si tiene `published_commit` sobre ese repo, y solo como último recurso `latest_published_run_for_repo`.
    - **Exclusiones adicionales de `driver_outcome = 'pr_settled'` (ronda 2, H4):** en `crates/store/src/runs.rs`, las corridas cortadas sin lanzar al agente quedan excluidas de `previous_for_issue` (para no perder el handoff de la última corrida real tras reabrir), `previous_driver_outcome`, `retry_profile_for_issue` y de la rama "sin asiento en el ledger" de `recovery_candidates` (manteniendo intacta la rama de sandbox sin liberar por seguridad).
  - **Scheduler (`crates/scheduler/src/pr_watches.rs`):** `PrWatchTiming` (valores por defecto de §4.5–§4.6: `poll = 15 s`, `min_review_interval = 300 s`, `stale_after = Some(259_200 s)` sin leer variables de entorno), `PrWatchStep`, `PrClosureSettlement` y métodos `Scheduler::{record_verification_awaiting_pr, due_pr_watches, due_blocked_pr_closed, pr_watch_step, settle_pr_closure_if_closed}`. En `pr_watch_step` siempre se cierra la fila de `pr_watches` antes de llamar a `issues::apply` y los eventos `pr_watch.*` se emiten al final (candado `event_seq` siempre último).
    - **Orden de candados y carreras en `settle_pr_closure_if_closed` (ronda 2, H2/H6):** toma primero los candados en el orden del resto del sistema —`job arrendado (FOR UPDATE, si existe)` → `issues (FOR UPDATE)`— reintentando si el issue entró en `leased` entre ambas lecturas; revalida estado bajo candado, elige el candidato (descartando cierres que no son merge humano en `blocked` antes de consultar `pr_watches`, H6) e invoca `settle_pr_closure_for_issue` dentro de un savepoint. Si la base rechaza con `23514` (`check_violation`, p. ej. porque entró un `pr.reopened` desde ingress), deshace el savepoint, revalida el cierre vigente y devuelve `Open` si desapareció o cambió (propagando cualquier otro error). **Advertencia sobre `settle_pr_closure_for_issue`:** la función SQL toma `jobs (state IN ('leased', 'queued'))` antes de `issues`; **nunca debe llamarse sin tener ya tomado el candado del issue** (después del job arrendado si existe), o puede interbloquearse con el router (`issue → job en cola`).
  - **Tests (`crates/scheduler/tests/pr_watches.rs`):** 18 tests de integración como `agentkernel_app` con `ManualClock` cubriendo apertura, cierres (merge mismo/otro commit, `self_actor`, sin merge), `pr.reopened` antes/después de bloquear, cierre tardío desde `blocked`/`pr_closed`, filtro de `due_blocked_pr_closed` con `LIMIT` (H1), carreras concurrentes en `pr_watch_step` y `settle_pr_closure_if_closed`, no interbloqueo con el router sobre job en cola y carrera con `pr.reopened` en savepoint disparados por hitos en `pg_stat_activity` (H2), atribución de corrida y commit por PR con dos PRs (H3), exclusión de `pr_settled` en `runs` (H4), cierre sin merge y `self_actor` en `leased`/`verifying` y `wakes_idle_total == 0` tras un wake real (H5), intervalo mínimo desde `first_pending_event_at`, tope `pr_review_limit` y reinicio al reabrir, `pr_watch.stale` único y retenido bajo parada, parada de emergencia y `EXPLAIN` sobre las consultas reales del store.
  - Sin cambios en `crates/ak-worker`, `policies/` ni migraciones: el enganche del worker queda para T-18c-4.
- **Desvíos y aclaraciones respecto de §6:**
  1. En `record_verification_awaiting_pr`, `runs::settle_progress` se ejecuta después de `pr_watches::create` y **antes** de `pr_watches::emit` para que el candado de `event_seq` quede estrictamente último (`issues → verification_leases → verifications → pr_watches → runs → event_seq`).
  2. Si `has_pending_work = true` y todavía no se cumplió el intervalo mínimo (`now < GREATEST(created_at, first_pending_event_at) + min_review_interval`), `decide_pr_watch_step` devuelve `Wait` sin caer al paso 4 (`NotifyStale`), evitando emitir un aviso falso de PR desatendido mientras ya hay comentarios agrupándose.
  3. El orden efectivo de candados de `settle_pr_closure_if_closed` es `job arrendado (si existe) → issue → job en cola (si existe) → runs → pr_watches → event_seq`, alineado con `jobs::lock_leased` y con el router (`issue → job en cola`).

---

## Nota de implementación · T-18c-4 (2026-12-22)

- **Alcance implementado:**
  - **Configuración (`crates/ak-worker/src/config.rs`):** nuevas variables `AK_PR_REVIEW_MIN_INTERVAL_SECS` (por defecto `300`, rango `0..=3600`) y `AK_PR_STALE_NOTIFY_SECS` (por defecto `259_200` = 3 días, `0` apaga el aviso → `None`, techo `7_776_000` = 90 días), expuestas en `WorkerConfig::{pr_review_min_interval, pr_stale_notify}` y convertidas a `PrWatchTiming` mediante `WorkerConfig::pr_watch_timing()` (manteniendo `DEFAULT_PR_WATCH_POLL = 15 s`).
  - **Vuelta del worker (`crates/ak-worker/src/lib.rs`):** nuevo paso `Worker::process_pr_watches()` ejecutado en `Worker::tick` inmediatamente después de `process_merges()` y antes de los reapers y `schedule_actionable()` (§4.7). Recorre lotes acotados (`BUS_BATCH`) de `due_pr_watches` (`pr_watch_step`) y `due_blocked_pr_closed` (`settle_pr_closure_if_closed`), aislando errores por ítem (registra y sigue con el resto), recalculando el objetivo (`recompute_objective_after`) al cerrar en `Done` o `Blocked`, operando también durante parada de emergencia (§4.7) y exponiendo `TickReport::pr_watches_settled` para que `run_until_idle` (`--until-idle`) termine con esperas abiertas sin novedad pero no antes de procesar un cierre o wake ya vencido.
  - **Cierre en verde en `run_job` (`crates/ak-worker/src/lib.rs`):** fuera de `planning_issue` y de roles con `[merge]`, cuando `verdict.passed` y `report.published_pr` es `Created` o `Reused` (con `workspace_repo` y `published_commit`), se llama a `Scheduler::record_verification_awaiting_pr` (§4.1); el resto de la tabla (`[merge]`, origen local `SkippedLocalOrigin`, repo sin `publish_credential`, sin `workspace_repo`, fallas) conserva su camino previo.
  - **Cierre durante vueltas de revisión (§4.2.4):** `planning_issue` se calcula al inicio de `run_job` (junto con `has_merge`) para consultar `Scheduler::settle_pr_closure_if_closed` en roles sin `[merge]` fuera de planificación en dos puntos: (1) tras la primera revalidación de parada de emergencia y antes de `assign_arm`, `approvals::claim_for_run`, credenciales y clon del repo; (2) en verificación tras `PrePublishScan::Clean` y justo antes de `pre_publish_push`. En `Settled` suelta los tasks activos (`halt_watch`, `heartbeat`), no invoca `finish`, `record_verification*`, `pre_publish_push` ni `run_remote`, devuelve `RunReport` con el estado final (`outcome = "pr_settled"` antes de lanzar, `job_outcome = None`) para que `tick` recompute el objetivo sin activar backoff; en `Err` propaga el error sin seguir adelante.
  - **Tope de huellas previo a `POST /pulls` (§4.4):** `pre_publish_with_credential` consulta `issues::list_fingerprints().len() < MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE` (8) y pasa `allow_create` en `EnsurePrRequest`; `ensure_open_pr` (`crates/ak-worker/src/repo_pr.rs`) reutiliza el PR abierto si existe, y si no existe y `!allow_create` devuelve `PrError::FingerprintLimit` (`pr_fingerprint_limit`) sin enviar `POST /pulls`.
  - **Tests y documentación:** actualizados los 6 tests de `crates/ak-worker/tests/repo_pr_run.rs` (más `post_count == 0` y sin `payload["pr"]` en `fingerprint_limit_exceeded_blocks_with_pr_fingerprint_limit`), 1 test en `crates/ak-worker/tests/repo_pr_logs.rs` y 8 tests en `crates/ak-worker/tests/two_phase_verify.rs` (todos roles sin `[merge]` que abren/reutilizan un PR sobre `https://`, conforme a §4.1); nuevos 11 tests punta a punta en `crates/ak-worker/tests/pr_watches.rs` (los 7 de §7 más parada de emergencia, `--until-idle`, aislamiento de error por ítem, `wakes_idle == 0` y preservación de aprobación R3 / brazo de experimento / breaker); y documentación operativa en `README.md` y `CLAUDE.md`.
  - **Endurecimiento tras errores (ronda 2, H1/H2):** en `crates/scheduler/src/pr_watches.rs`, `record_verification_awaiting_pr`, `pr_watch_step` y `settle_pr_closure_if_closed` ejecutan `rollback().await` explícito en todo camino de error para no dejar transacciones abiertas ni candados tomados cuando el llamador atrapa el error y sigue (L-190, L-1029; fijado en `pr_watch_step_error_releases_locks_explicitly`); y tras un `Err` de `pr_watch_step`, `Worker::process_pr_watches` invoca `Scheduler::reschedule_pr_watch_after_error` (transacción aparte y corta con `FOR UPDATE SKIP LOCKED`, solo si sigue `waiting`) para aplazar `next_check_at = ahora + sondeo` y no reintentar en cada vuelta.
- **Desvíos y aclaraciones respecto del cuerpo del ADR:**
  1. §7 listaba solo los 6 tests de `crates/ak-worker/tests/repo_pr_run.rs` que pasaban de `Done` a `AwaitingPr`; en el código actual también entraban en la fila "sin `[merge]` + `https://` + `publish_credential`" 1 test en `crates/ak-worker/tests/repo_pr_logs.rs` y 8 tests en `crates/ak-worker/tests/two_phase_verify.rs`, que se actualizaron igual. Además, en `title_with_secret_or_controls_is_sanitized_in_pr` (`repo_pr_run.rs`), como el Caso A ahora queda en `AwaitingPr` conservando activa la huella `github:pr:acme/api#1`, la forja falsa del Caso B numera desde `next_pr = 2`.
  2. En `AK_PR_STALE_NOTIFY_SECS` (§4.6 no fijaba techo explícito), se adoptó un techo de 90 días (`7_776_000` s).
