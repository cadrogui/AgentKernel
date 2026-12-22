# ADR-0077 · El issue espera el desenlace de su PR

Estado: propuesta · Fecha: 2026-12-22 · Plan: T-18c (`docs/status/plan-2026-12-17.md`, H63) · Extiende ADR-0014, ADR-0020, ADR-0033, ADR-0034, ADR-0052, ADR-0056, ADR-0074 y ADR-0075

## Contexto

Desde T-16b, T-17a/b y T-18a/b (ADR-0074 §5), la plataforma empuja la rama `ak/issue-<id>`, abre o reutiliza su PR en GitHub, vincula la huella `github:pr:<repo>#<n>` al issue y verifica el CI sobre el commit publicado.

Sin embargo, para el primer repositorio real (Limceron) el merge autónomo está apagado por decisión explícita (D14 en `docs/status/revision-humana.md:298-303`): ningún rol declara `[merge]` y una persona revisa y mergea los PRs. En ese modo, hoy el issue pasa a `done` apenas termina la verificación, con el PR recién abierto. Esto produce cuatro fallas funcionales (H63):

1. Al pasar a `done`, la huella `github:pr:<repo>#<n>` se libera de inmediato.
2. Si una persona pide cambios en el PR (`pr_review.submitted`, `pr_comment.created`) o el CI falla después, las reglas de ruteo buscan un issue activo con esa huella: no encuentran ninguno, emiten `rules.unmatched` y el agente nunca se entera.
3. Un issue `done` es terminal y no se puede reabrir; crear un issue nuevo trabaja en otra rama (`ak/issue-<otro id>`) y abre un segundo PR.
4. Las métricas de eficiencia (`role_efficiency`, ADR-0056) cuentan el trabajo como "entregado" antes de que nadie lo haya revisado ni mergeado.

Este documento describe el estado actual con evidencia del código, evalúa dos opciones de diseño —reutilizar la maquinaria de `merging`/`merge_requests` con un modo manual o introducir un estado propio del issue—, recomienda una, fija las reglas de comportamiento sin ambigüedad y propone un plan de implementación en tareas chicas.

---

## 1. Estado actual, con evidencia

### 1.1 Cómo cierra hoy la verificación en un rol sin `[merge]`

En `Worker::run_job`, tras correr los verificadores locales, el escaneo de secretos, el `push`/PR y los verificadores remotos, el worker consulta si el rol tiene configuración `[merge]` (`crates/ak-worker/src/lib.rs:3571-3614`):

- Si `merge_spec` es `Some(spec)` y `verdict.passed`, llama a `Scheduler::record_verification_then_merge` (`crates/ak-worker/src/lib.rs:3576-3602`), que transiciona el issue `verifying → merging` y crea la fila en `merge_requests` atada al número de PR publicado (`crates/scheduler/src/merges.rs:97-146`).
- Si `merge_spec` es `None` (rol sin `[merge]`), llama a `Scheduler::record_verification` (`crates/ak-worker/src/lib.rs:3603-3612`), sin mirar `report.published_pr`.
- `Scheduler::record_verification` (`crates/scheduler/src/lib.rs:691-712`) consume el lease de verificación, inserta el veredicto en `verifications` y llama a `passed_in` (`crates/scheduler/src/lib.rs:864-882`). Si no llegó trabajo pendiente durante la corrida (`issues::has_pending_work == false`), aplica `IssueEvent::VerificationPassed` (`crates/domain/src/issue.rs:131-135`), cerrando el issue en `done`.

### 1.2 Cuándo se libera la huella del PR

La unicidad de huellas activas vive en `issue_active_fingerprints`, mantenida por el trigger `issues_sync_active_fingerprints` (`migrations/20261222150000_issue_fingerprints.sql:76-142`):

- En cuanto un issue pasa a `done` o `failed` (`OLD.state NOT IN ('done', 'failed') AND NEW.state IN ('done', 'failed')`), el trigger ejecuta `DELETE FROM public.issue_active_fingerprints WHERE issue_id = NEW.id` (`migrations/20261222150000_issue_fingerprints.sql:92-95`), conservando solo el histórico en `issue_fingerprints`.
- Además, `issues::find_active_by_fingerprint` (`crates/store/src/issues.rs:904-929`) filtra `state NOT IN ('done', 'failed')` en la consulta.
- Resultado: segundos después de que `pre_publish_push` vincula `github:pr:<repo>#<n>` (`crates/ak-worker/src/lib.rs:4227-4235`, ADR-0074 §5.4), `record_verification` cierra el issue en `done` y esa huella deja de resolver a ningún issue activo.

### 1.3 Qué hace hoy el router con `update_issue` según el estado del issue

`RouterConsumer::apply` (`crates/rules/src/consumer.rs:155-204`) resuelve `Decision::UpdateIssue` buscando un issue no terminal vía `issues::find_active_by_fingerprint` (o `issues::find_active_by_id`, `crates/store/src/issues.rs:1072-1087`):

- **En `done` o `failed`:** la búsqueda devuelve `None`. El router emite `rules.unmatched` con `reason = "no_target_issue"` (`crates/rules/src/consumer.rs:193-202`) y el evento se descarta.
- **En cualquier estado no terminal (`open`, `queued`, `leased`, `verifying`, `waiting_approval`, `blocked`, `paused`, `merging`, `awaiting_tool`):** la búsqueda devuelve el issue y el router llama a `attach()` (`crates/rules/src/consumer.rs:176-189`) → `issue_events::attach` (`crates/store/src/issue_events.rs:145-213`). Esta función inserta la fila en `issue_events` con `action = 'update'` y `job_id = NULL`, sube `issues.last_event_seq` vía `issues::attach_event` (`crates/store/src/issues.rs:1134-1150`) y, si no existe un job en `queued`, devuelve `Attached::Pending` (`issue_events.rs:184-201`).
- **Diferencia entre `merging` y `blocked`:**
  - En **`merging`**, `Scheduler::merge_step` revisa `issues::has_pending_work` (`crates/scheduler/src/merges.rs:261-285`) y devuelve el issue a `queued`.
  - En **`blocked`** (o `paused`), el evento queda adjunto en `issue_events` con `job_id = NULL`, pero `issue_is_actionable` solo selecciona issues en `open` o `queued` (`crates/scheduler/src/lib.rs:473-489`), por lo que el issue no despierta hasta que un humano lo reabra (`reopen_issue`) o levante la pausa; al reabrirse, el siguiente job cubre esos eventos pendientes.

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
- **Huecos encontrados en ingress y ruteo relevantes para revisión de PRs:**
  1. **Sin filtro de bots:** `crates/ingress/src/github.rs:150-152` define `struct Account { login: String }` y descarta `type` (`"Bot"` vs `"User"`). Hoy cualquier bot de terceros que comente en un PR dispara `pr_comment.created` → `update_issue` y despertaría al agente.
  2. **Comentarios inline en el diff (`pull_request_review_comment`):** `crates/ingress/src/github.rs:57-69` no tiene brazo para `pull_request_review_comment`; cae en `generic()` (`github.rs:696-704`), que emite `pull_request_review_comment.created` sin `subject.pr`, `author` ni `body` (termina en `rules.unmatched`). La revisión padre (`pull_request_review`) sí se normaliza (`github.rs:266-285`), pero el detalle por línea de los comentarios inline no llega hoy al resumen.
  3. **Regla `pr-comment` inalcanzable:** `policies/routing.toml:171-181` enruta `issue_comment.created` con `subject.pr`, pero `crates/ingress/src/github.rs:320-343` emite `pr_comment.created` (con `subject.pr`) cuando el comentario es sobre un PR y `issue_comment.created` (con `subject.issue`, sin `subject.pr`) cuando es sobre un issue.
  4. **`process_merges` corre incluso sin `[merge]`:** `Worker::tick` llama siempre a `process_merges()` (`crates/ak-worker/src/lib.rs:1026,1258-1292`). Si un pedido llegara a `MergeStep::Evaluate` en un worker sin `self.merger`, se bloquea con `role_without_merge` (`lib.rs:1281-1285`).

---

## 2. Opciones evaluadas

### Opción A · Reutilizar `IssueState::Merging` y `merge_requests` con modo manual

La idea es agregar un discriminador `mode` (`autonomous` | `manual`) a `merge_requests` (y un estado `awaiting_manual` en `merge_request_state`) para que un rol sin `[merge]` que abrió/reutilizó un PR entre también en `IssueState::Merging` y sea atendido por `Scheduler::merge_step` sin pasar jamás por `Merger`, el PDP de merge ni el broker.

| Dimensión | Qué toca la Opción A |
|---|---|
| **Dominio (`crates/domain`, `ARCHITECTURE.md §6`)** | Sin cambios en `IssueState` ni `IssueEvent` (reutiliza `Merging`, `MergeRequested`, `MergeConfirmed`, `MergeBlocked`, `PendingEvents`). |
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
| **Dominio (`crates/domain`, `ARCHITECTURE.md §6`)** | Nuevo estado `IssueState::AwaitingPr`; nuevos eventos `IssueEvent::{PrPublished, PrMerged, PrClosed}`; ampliar `PendingEvents` y `PendingEventsExhausted` (o `PrReviewLimitExhausted`) desde `AwaitingPr`; nuevo `WaitReason::Review` en `AgentState::derive`; actualizar el diagrama y tabla de `ARCHITECTURE.md §6`. |
| **Base de datos y guardas** | Migración de enums (`issue_state`, `block_reason`, `pr_watch_state`); tabla `pr_watches` con trigger `pr_watches_guard` y función `pr_watch_confirmation_matches`; columnas `pr_review_rounds`/`max_pr_review_rounds` en `issues`; redefinir `issue_state_edge_allowed`, `issues_guard` y `agent_visible_state`. **Cero cambios en `merge_requests`, `credentials_issued` e `issue_merge_credential`.** |
| **`merge_requests` y scheduler** | **Sin tocar `crates/scheduler/src/merges.rs` ni `crates/ak-worker/src/merge.rs`.** Nuevo módulo liviano `crates/store/src/pr_watches.rs` y `crates/scheduler/src/pr_watches.rs` (puede compartir un helper puro de consulta `pr_closure` sobre `events`), más `process_pr_watches()` en `Worker::tick`. |
| **API y OpenAPI (`crates/api`, `docs/openapi.json`)** | `IssueStateDto::AwaitingPr`, `WaitReasonDto::Review`, `BlockReasonDto::{PrClosed, PrReviewLimit}`, campos `pr_review_rounds`/`max_pr_review_rounds` en `Issue`, regenerar `docs/openapi.json` y sumar casos en `crates/api/tests/http.rs`. |
| **Estado visible (`agent.state_changed`)** | `awaiting_pr` mapea a `waiting/review` en `AgentState::derive` y `agent_visible_state` (distinguible de `waiting/merge` y `waiting/human`). |
| **Métricas (`role_efficiency`, ADR-0056)** | Sin cambios en `role_efficiency`: `done_at` se estampa solo en `awaiting_pr → done` y `runs.progressed` queda `true` al pasar `verifying → awaiting_pr`. |
| **`akctl` y `ak-notify`** | Agregar `awaiting_pr` al filtro/ayuda de `akctl issues` (`crates/cli/src/lib.rs:507`), plantilla para `waiting/review` y `pr_watch.stale` en `crates/notify/src/template.rs`. |

**Costos y riesgos de la Opción B:**
- **Mayor superficie de edición:** toca los `match` exhaustivos de `IssueState` en `domain`, `store`, `scheduler`, `api`, `ak-worker` y `cli`, y suma una tabla nueva con sus guardas.
- **Pequeña duplicación de patrón:** `pr_watches` repite la estructura de seguimiento por poll SQL de `merge_requests` (aunque mucho más chica: sin estado `requested`, sin `attempts`, sin `decision`, sin cliente HTTP, sin broker).
- **Riesgo de desalineación de `pr_closure`:** se mitiga extrayendo la consulta de cierre de PR (`pr.closed`/`pr.reopened` en `events`) a un helper compartido o manteniendo ambas probadas con los mismos casos.

---

## 3. Recomendación

**Se recomienda la Opción B (`IssueState::AwaitingPr` + tabla `pr_watches`).**

Motivos decisivos:

1. **Aislamiento total respecto del merge autónomo (ADR-0052):** no se modifica ni una sola línea de `merge_requests`, `merge_requests_guard`, `merge_confirmation_matches`, `issue_merge_credential`, `Scheduler::merge_step` ni `ak-worker::merge`. El requisito de que nada cambie para los roles con `[merge]` queda garantizado por construcción, no por cobertura de `if`.
2. **Frontera de seguridad por construcción:** un issue en `awaiting_pr` no tiene fila en `merge_requests`. Es estructuralmente imposible que el broker emita una credencial de merge o que el worker ejecute un `PUT /pulls/{n}/merge` para un issue en modo manual.
3. **Reglas genuinamente distintas:** el merge autónomo exige coincidencia exacta de `head_sha` (lo mergeado debe ser exactamente lo verificado por el CI), mientras que en revisión manual una persona puede sumar un commit o actualizar la rama antes de mergear. Separar ambas tablas y funciones de confirmación evita aflojar por accidente la guarda del merge autónomo.
4. **Visibilidad honesta para humanos:** en `akctl status`, `akctl issues`, Slack y Telegram, un operador distingue de inmediato `waiting/review` (el PR está listo y espera revisión humana) de `waiting/merge` (la plataforma está gestionando el merge autónomo) y de `waiting/human` (issue bloqueado que requiere destrabe).
5. **Coherencia arquitectónica:** AgentKernel ya adopta un estado propio + tabla dedicada para cada espera con semántica y frontera distintas (`waiting_approval` + `approvals` en ADR-0047; `awaiting_tool` + `tool_jobs` en ADR-0057; `merging` + `merge_requests` en ADR-0052). Además, el costo adicional es acotado y encaja en tres tareas chicas.

---

## 4. Reglas del comportamiento recomendado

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
- Alcance de forja: hoy T-17b solo abre PRs en GitHub (H62). `pr_watches` guarda `source = 'github'` para facilitar soporte futuro de GitLab sin cambiar el esquema.

### 4.2 Cómo se cierra

El seguimiento lee la tabla `events` (webhook firmado `pr.closed` / `pr.reopened` de `source = 'github'`, mismo `tenant_id`, `lower(e.subject ->> 'repo') = lower(w.repo)`, `e.subject -> 'pr' = to_jsonb(w.pr_number)`). La regla `pr-lifecycle` de `policies/routing.toml:307-311` sigue en `ignore`.

1. **PR mergeado (`pr.closed` con `payload.merged = true`):**
   - **Cabeza mergeada (`head_sha`):** **no se exige** que `payload.head_sha` sea igual a `pr_watches.head_sha` (`published_commit`). En merge manual una persona puede sumar un commit de ajuste o pulsar *Update branch* en GitHub antes de mergear; exigir igualdad bloquearía falsamente trabajo aceptado.
   - **Quién puede haberlo mergeado:** cualquier cuenta **distinta** de la identidad propia del agente (`COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false`). En un rol sin `[merge]`, la plataforma jamás invoca el endpoint de merge; si `self_actor = true`, significa que la identidad del agente mergeó por fuera de la plataforma → se marca `pr_watches.state = 'blocked'` (`reason = 'merged_outside_platform'`), se emite `pr_watch.blocked` y el issue pasa `awaiting_pr → blocked` con `block_reason = 'pr_closed'` (detalle `merged_outside_platform` en `pr_watches.reason` y en el evento).
   - **Efecto normal:** `pr_watches` pasa a `merged` con `confirm_event_id = event_id`, se emite `pr_watch.merged`, el issue pasa `awaiting_pr → done` (`IssueEvent::PrMerged`), se emite `issue.done`, el trigger `issues_stamp_done_at` fija `done_at`, `issues_sync_active_fingerprints` libera todas las huellas activas del issue (incluida `github:pr:<repo>#<n>`) y el worker llama a `recompute_objective_after(issue_id)`.
2. **PR cerrado sin mergear (`pr.closed` con `payload.merged = false`):**
   - `pr_watches` pasa a `closed` con `close_event_id = event_id`, `reason = 'pr_closed'`, se emite `pr_watch.closed` y el issue pasa `awaiting_pr → blocked` (`IssueEvent::PrClosed`) con `block_reason = 'pr_closed'`, emitiendo `issue.blocked`.
   - El issue queda visible como `waiting/human` y es reabrible por una persona con `akctl issue reopen <id> [--comment "..."]`. Mientras esté en `blocked`, su huella sigue asociada al issue (estado no terminal).
3. **PR cerrado y reabierto (`pr.reopened`):**
   - **Reabierto antes de que el worker procese el `pr.closed`:** la consulta mira el último evento entre `pr.closed` y `pr.reopened` por `seq DESC`. Si el último es `pr.reopened`, no hay cierre vigente y el issue sigue normalmente en `awaiting_pr`.
   - **Reabierto después de que el issue ya pasó a `blocked`/`pr_closed`:** el issue **no** se desbloquea solo. Salir de `blocked` es siempre una acción humana explícita en la plataforma (`reopen_issue_with_key`, `issues_guard`); un tercero en GitHub no debe poder reactivar un issue bloqueado sin el operador. Si el operador lo reabre con `akctl issue reopen`, la nueva corrida parte de `ak/issue-<id>`, y al publicar `ensure_open_pr` reutiliza el PR reabierto (y `link_issue_fingerprint` es idempotente).
4. **Cierre ocurrido durante la verificación:** como `pr_closure` consulta el último `pr.closed`/`pr.reopened` del PR (sin exigir `seq` posterior a la creación del watch), si el PR se cierra o mergea mientras corre la fase remota del CI, el primer `pr_watch_step` lo detecta y cierra el issue correctamente.

### 4.3 Eventos que despiertan al agente, eventos que solo se anotan y contexto del wake

| Evento | Condición | Acción del router | Efecto en `awaiting_pr` |
|---|---|---|---|
| `pr_review.submitted` | `payload.state = "approved"` | `annotate` (ya existe, `policies/routing.toml:198-207`) | Solo queda registrado; **no** despierta |
| `pr_review.submitted` | `payload.author_is_bot = true` | `annotate` (regla nueva, antes de `pr-review`) | Solo queda registrado; **no** despierta |
| `pr_review.submitted` | Humano, `changes_requested` o `commented` (con texto) | `update_issue` (`class = "review"`, ventana 120 s) | **Despierta** (`awaiting_pr → queued`) |
| `pr_comment.created` | `payload.author_is_bot = true` | `annotate` (regla nueva, antes de `pr-review-comment`) | Solo queda registrado; **no** despierta |
| `pr_comment.created` | Humano | `update_issue` (`class = "review"`, ventana 120 s) | **Despierta** (`awaiting_pr → queued`) |
| `check_suite.completed` / `check_run.completed` | `payload.failed = true` | `update_issue` (`class = "ci"`, ventana 300 s) | **Despierta** (`awaiting_pr → queued`) |
| `comment.human` | En hilo del issue | `update_issue` por `issue_id` | **Despierta** (`awaiting_pr → queued`) |
| Cualquier evento | `subject.self_actor = true` (fuente `github`/`gitlab`/`internal`) | `annotate` (`crates/rules/src/router.rs:470-500`) | Eco propio; **no** despierta |
| `pr.*`, `push`, `pr_watch.*` | — | `ignore` | No crea trabajo en el router (`pr.closed`/`pr.reopened` los lee `pr_watch_step`) |

**Detección de bots en ingress:** en `crates/ingress/src/github.rs`, `Account` agrega `#[serde(rename = "type")] account_type: Option<String>` y calcula `author_is_bot = account_type.as_deref() == Some("Bot") || login.ends_with("[bot]")` en `pr_comment.created` y `pr_review.submitted` (en el JSON normalizado del payload, derivado exclusivamente del webhook firmado).

**Qué recibe el agente en su contexto:** sin cambios en `crates/context`. Cuando `pr_watch_step` pasa el issue a `queued`, `schedule_actionable` crea un job que asigna todos los `issue_events` pendientes (`action <> 'annotate'`, `job_id IS NULL`) vía `issue_events::assign_pending` (`crates/store/src/issue_events.rs:251-267`). Al preparar la corrida, `build_context` (`crates/ak-worker/src/lib.rs:1941,4701-4726`) lee `issue_events::for_job`, filtra `Action::Update` y pasa los últimos `COVERED_EVENTS_LIMIT` eventos en `WakeContext::events` → L2 cercado (`~~~~ dato:evento ... ~~~~ fin:evento`, ADR-0025), junto con el `handoff` de la corrida previa (`WakeCause` normal, no reset). Las anotaciones (`approved`, bots, eco propio) nunca entran como trabajo pendiente.

### 4.4 Transición al despertar, continuidad de rama y reutilización del PR

1. Cuando `pr_watch_step` detecta `issues::has_pending_work == true` (y se cumplen el intervalo mínimo y el tope de vueltas, §4.5):
   - Marca la fila activa de `pr_watches` como `superseded` (`reason = 'pending_events'`) y emite `pr_watch.superseded`.
   - Aplica `IssueEvent::PendingEvents` (`awaiting_pr → queued`), incrementando `issues.pr_review_rounds` en 1 (sin consumir `issues.attempts`, ya que no es una falla de verificación).
2. La huella `github:pr:<repo>#<n>` permanece activa en `issue_active_fingerprints` durante todo el ciclo porque el issue nunca tocó un estado terminal.
3. En el wake siguiente (`Fresh` en Docker), `prepare_run_workspace` (`ADR-0074 §3`) clona desde `refs/heads/ak/issue-<id>` del espejo local —exactamente la punta publicada en la ronda anterior—.
4. Al terminar la corrida y pasar verificadores locales + escaneo de secretos, `pre_publish_push` hace `git push` de avance rápido a `ak/issue-<id>` y `ensure_open_pr` (`ADR-0074 §5.4`, T-17b) encuentra el PR abierto y devuelve `PublishedPr::Reused { number, .. }`. `link_issue_fingerprint` es idempotente (`changed = false`).
5. Al pasar la verificación remota (si la hay), `record_verification_awaiting_pr` crea una nueva fila `waiting` en `pr_watches` apuntando a la nueva corrida y al nuevo `published_commit`, con el mismo `pr_number`, volviendo a `awaiting_pr`.
6. **Borde de commits humanos en la misma rama:** como `ensure_mirror` excluye `^refs/heads/ak/*` del `fetch` (`ADR-0074 §2`), si una persona empujó commits directamente a `ak/issue-<id>` en GitHub y luego pidió cambios al agente, el `push` siguiente fallará con `non_fast_forward` → `blocked`/`push_failed`. Es el lado seguro (la plataforma nunca pisa commits humanos ni hace force-push); queda documentado como límite conocido.

### 4.5 Topes duros en código (ADR-0034 §7)

La protección contra bucles (bots ruidosos, ping-pong infinito de revisiones o tormentas de webhooks) vive en código y en SQL, nunca en el prompt, en tres capas:

1. **Filtro de procedencia (capa 1):** `self_actor = true` y `author_is_bot = true` siempre se anotan y nunca disparan `has_pending_work`.
2. **Intervalo mínimo entre wakes por eventos del PR (capa 2):** constante en código `DEFAULT_PR_REVIEW_MIN_INTERVAL = 300 s` (5 min, configurable vía `AK_PR_REVIEW_MIN_INTERVAL_SECS` acotada `0..=3600`, solo para tests/operación). Cuando `pr_watch_step` ve `has_pending_work == true`, comprueba si `now < w.created_at + min_interval`:
   - Si todavía no venció el intervalo, **no** despierta al agente: actualiza `next_check_at = LEAST(now + poll, w.created_at + min_interval)` (o `w.created_at + min_interval` si se sondea `pr.closed` por separado; fijar `next_check_at = now + poll` mantiene el sondeo de `pr.closed` cada 15 s y evalúa el wake apenas `now >= w.created_at + min_interval`). Todos los comentarios o checks que lleguen en esos 5 minutos se agrupan en un solo wake.
3. **Máximo de vueltas de revisión por issue (capa 3):** columnas `issues.pr_review_rounds` (default 0) e `issues.max_pr_review_rounds` (default **5**, techo duro en SQL `BETWEEN 1 AND 20`).
   - Cada transición `awaiting_pr → queued` por eventos del PR incrementa `pr_review_rounds` en 1 (separado de `pending_reentries`, que sigue acotando reentradas *durante* la corrida con tope 3).
   - Al alcanzar `pr_review_rounds >= max_pr_review_rounds`, el siguiente evento accionable no vuelve a `queued`: marca `pr_watches.state = 'blocked'` (`reason = 'review_limit'`), emite `pr_watch.blocked` y transiciona el issue `awaiting_pr → blocked` con `block_reason = 'pr_review_limit'` (`issue.blocked` en tiempo real).
   - `pr_review_rounds` solo se reinicia a 0 al entrar en `done` o cuando un humano reabre el issue desde `blocked` (`reopen_issue` / `reopen_issue_with_key`), igual que `pending_reentries` (`migrations/20261017170100_merge_requests.sql:262-267`).

### 4.6 Espera sin fin (un PR que nadie mira)

- **Nunca se bloquea solo por tiempo:** un issue en `awaiting_pr` no consume tokens, leases, contenedores ni cupos de concurrencia (`bulkheads`). Bloquearlo automáticamente tras N días obligaría a la persona a reabrirlo en `akctl` antes de revisar o mergear el PR.
- **Aviso único por espera larga:** parámetro `AK_PR_STALE_NOTIFY_SECS` (por defecto **7 días** = `604_800` s; `0` lo apaga). Si `w.state = 'waiting'`, `w.stale_notified_at IS NULL`, el tenant no está parado y `now >= w.created_at + stale_after`, `pr_watch_step` fija `stale_notified_at = now()` (escritura única en SQL) y emite el evento interno `pr_watch.stale` con `{ pr_watch_id, issue_id, role, repo, pr, waiting_since }` (`ignore` en ruteo; `ak-notify` lo entrega al canal). Cada nueva ronda crea un `pr_watch` nuevo con su reloj limpio.

### 4.7 Parada de emergencia (ADR-0075), pausas manuales, presupuesto y breaker

- **Parada de emergencia (`platform_is_halted`, ADR-0075 §2 y §5):**
  - El cierre por `pr.closed` (mergeado → `done`, cerrado sin mergear → `blocked`/`pr_closed`) **sigue activo** durante la parada, porque solo cierra estado coherente sin gastar tokens ni tocar sistemas externos (mismo criterio que `MergeState::Requested`).
  - La vuelta a la cola por eventos pendientes (`has_pending_work`) y el aviso `pr_watch.stale` **se retienen** mientras `platform_is_halted(w.tenant_id)` es verdadero (mismo patrón que `Scheduler::merge_step` en `crates/scheduler/src/merges.rs:256-260`), sin incrementar `pr_review_rounds` ni marcar `superseded`. Al reanudar la plataforma, el siguiente tick procesa lo pendiente.
- **Pausas manuales (`pause_role` / `pause_issue`, ADR-0060):**
  - `pause_role`: no impide que `pr.closed` cierre el issue; si un evento de revisión lo devuelve a `queued`, `job_dispatchable` lo retiene hasta `resume_role`.
  - `pause_issue`: sigue acotada a `queued` (`migrations/20261019080100_manual_pause_functions.sql:120-123`). Para detener un issue en `awaiting_pr`, el operador cierra el PR en la forja (o pausa el rol).
- **Presupuesto (`budgets`, ADR-0022):** mientras espera en `awaiting_pr` no gasta ni se pausa. Si al volver a `queued` por una revisión el presupuesto está agotado, `schedule_actionable` / `enforce_budgets` lo pasa a `paused` (`budget_hard`) y lo reanuda automáticamente cuando haya presupuesto.
- **Breaker (`no_progress` / `consecutive_failures`, ADR-0022):** al pasar `verifying → awaiting_pr`, `runs::settle_progress` compara `issue_state_at_start` (`queued`) con `awaiting_pr` y fija `runs.progressed = true`. Así, publicar un PR verificado cuenta como progreso real y limpia la racha del breaker. Si en una ronda de revisión posterior el agente falla repetidamente las verificaciones (`verifying → queued`), esas fallas sí cuentan para el breaker.

### 4.8 Interacción con el merge autónomo (ADR-0052)

Nada cambia para los roles con `[merge]`:
- `Worker::run_job` evalúa primero `merge_spec`: si está presente y `verdict.passed`, sigue llamando a `record_verification_then_merge` → `merging`.
- Ningún código ni guarda SQL de `merge_requests`, `issue_merge_credential` ni `ak-worker::merge` se modifica.

### 4.9 Métricas (ADR-0056)

- **`delivered_issues`:** sigue midiendo entradas en `done` (`issues.done_at`, `migrations/20261018040000_efficiency_done_at.sql:21-35`). Un issue en `awaiting_pr` **no** cuenta como entregado hasta que su PR se mergea (`awaiting_pr → done`). Un PR cerrado sin mergear (`blocked`/`pr_closed`) nunca suma.
- **`weighted_tokens_per_delivered_issue`:** al acumular todas las rondas de revisión en el mismo `issue_id` y `role`, el cociente refleja el costo total real hasta la aceptación del PR.
- **`runs_without_progress`:** la corrida que llega a `awaiting_pr` tiene `progressed = true` (no suma).
- **`wakes_idle_total`:** permanece en 0 porque `issue_is_actionable` excluye `awaiting_pr` y el regreso a `queued` exige `has_pending_work == true`.
- **Sin cambios en `role_efficiency`:** la función SQL vigente ya funciona sin migración adicional.

---

## 5. Archivos protegidos que habría que tocar

Esta tarea de diseño **no** modifica ningún archivo protegido. Para la implementación, el único archivo protegido (invariante 7, `.github/CODEOWNERS`) que habría que tocar es:

1. **`policies/routing.toml`** (y su espejo de tests `crates/rules/fixtures/routing.toml` + `crates/rules/fixtures/known_events.json`):
   - Agregar regla `ignore` `pr-watches` para `kind = "pr_watch.*"`, `source = "internal"` (eventos de auditoría `pr_watch.waiting`, `pr_watch.merged`, `pr_watch.closed`, `pr_watch.blocked`, `pr_watch.superseded`, `pr_watch.stale`), para cumplir el test de cobertura de kinds.
   - Agregar reglas `annotate` `pr-comment-bot` y `pr-review-bot` (antes de `pr-review-comment` y `pr-review`) con `when = { "payload.author_is_bot" = "true" }` para que bots de terceros nunca despierten al agente.

No hace falta tocar `policies/*.cedar`, `roles/*.toml`, `policies/repos.toml.example`, `policies/merge.toml` ni `infra/versions.toml`.

---

## 6. Migraciones previstas

Solo descripción (dos migraciones nuevas, respetando la restricción de Postgres de no usar valores nuevos de enum en la misma transacción en que se crean):

### Migración 1 · Enums (`pr_watches_enums`)
- `ALTER TYPE issue_state ADD VALUE 'awaiting_pr';`
- `ALTER TYPE block_reason ADD VALUE 'pr_closed';`
- `ALTER TYPE block_reason ADD VALUE 'pr_review_limit';`
- `CREATE TYPE pr_watch_state AS ENUM ('waiting', 'merged', 'closed', 'superseded', 'blocked');`

### Migración 2 · Tabla `pr_watches`, topes en `issues` y guardas (`pr_watches`)
- **Columnas en `issues`:**
  - `pr_review_rounds integer NOT NULL DEFAULT 0 CHECK (pr_review_rounds >= 0)`
  - `max_pr_review_rounds integer NOT NULL DEFAULT 5 CHECK (max_pr_review_rounds BETWEEN 1 AND 20)`
  - Actualizar `GRANT UPDATE` de `agentkernel_app` sobre `issues` para incluir `pr_review_rounds` (nunca `max_pr_review_rounds`, igual que los demás topes).
- **Tabla `pr_watches`:**
  - Columnas: `id uuid PK`, `tenant_id uuid NOT NULL`, `issue_id uuid NOT NULL REFERENCES issues(id)`, `run_id uuid NOT NULL REFERENCES runs(id)`, `source text NOT NULL DEFAULT 'github' CHECK (source IN ('github'))`, `repo text NOT NULL` (mismo CHECK que `merge_requests.repo`), `pr_number bigint NOT NULL CHECK (pr_number > 0)`, `head_sha text NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}$')`, `state pr_watch_state NOT NULL DEFAULT 'waiting'`, `reason text CHECK (reason ~ '^[a-z0-9_]{1,64}$')`, `next_check_at timestamptz NOT NULL DEFAULT now()`, `stale_notified_at timestamptz`, `confirm_event_id uuid REFERENCES events(id)`, `close_event_id uuid REFERENCES events(id)`, `created_at timestamptz NOT NULL DEFAULT now()`, `updated_at timestamptz NOT NULL DEFAULT now()`.
  - Restricciones CHECK: `(state = 'merged') = (confirm_event_id IS NOT NULL)`; `(state = 'closed') = (close_event_id IS NOT NULL)`; `state NOT IN ('blocked', 'superseded', 'closed') OR reason IS NOT NULL`.
  - Índices: `UNIQUE (issue_id) WHERE state = 'waiting'` (`pr_watches_one_active_per_issue`); `(next_check_at) WHERE state = 'waiting'` (`pr_watches_due`).
  - Permisos: `REVOKE ALL FROM PUBLIC`, `GRANT SELECT, INSERT ON pr_watches TO agentkernel_app`, `GRANT UPDATE (state, reason, next_check_at, stale_notified_at, confirm_event_id, close_event_id, updated_at) ON pr_watches TO agentkernel_app`.
- **Funciones de confirmación y guardas:**
  - `pr_watch_confirmation_matches(p_event_id uuid, p_watch pr_watches) RETURNS boolean` (`STABLE`): verifica en `events` que `e.id = p_event_id`, mismo `tenant_id`, `e.source = p_watch.source`, `e.kind = 'pr.closed'`, `e.payload -> 'merged' = 'true'::jsonb`, `lower(e.subject ->> 'repo') = lower(p_watch.repo)`, `e.subject -> 'pr' = to_jsonb(p_watch.pr_number)`, y `COALESCE(e.subject -> 'self_actor' = 'true'::jsonb, false) = false` (sin exigir `head_sha` igual).
  - `pr_watch_closure_matches(p_event_id uuid, p_watch pr_watches) RETURNS boolean` (`STABLE`): verifica `pr.closed` con `merged` falso del mismo tenant, `repo` (case-insensitive) y `pr_number`.
  - Trigger `pr_watches_guard` (`BEFORE INSERT OR UPDATE OR DELETE`) y `pr_watches_no_truncate` (`BEFORE TRUNCATE`):
    - En `INSERT`: nace `waiting` con `reason`/`confirm_event_id`/`close_event_id`/`stale_notified_at` nulos; exige issue en `awaiting_pr`, corrida terminada del mismo issue con verificación en verde y `runs.published_commit = NEW.head_sha`.
    - En `UPDATE`: terminales (`merged`, `closed`, `superseded`, `blocked`) inmutables; identidad (`id`, `tenant_id`, `issue_id`, `run_id`, `source`, `repo`, `pr_number`, `head_sha`, `created_at`) inmutable; `stale_notified_at` de escritura única; `merged` exige `pr_watch_confirmation_matches`; `closed` exige `pr_watch_closure_matches`.
    - Sin `DELETE` ni `TRUNCATE`.
- **Redefiniciones desde la última versión vigente:**
  - `issue_state_edge_allowed` (desde `migrations/20261218120000_tool_jobs_repo_save.sql:17-33`): añade `verifying>awaiting_pr`, `awaiting_pr>done`, `awaiting_pr>blocked`, `awaiting_pr>queued`.
  - `issues_guard` (desde `migrations/20261017170100_merge_requests.sql:209-270`): añade exigencia de último veredicto en verde para `verifying → awaiting_pr`, exigencia de `EXISTS pr_watches WHERE issue_id = NEW.id AND state = 'merged'` para `awaiting_pr → done` (también para el dueño), y monotonía/reinicio de `pr_review_rounds` (solo se reinicia al llegar a `done` o al reabrir desde `blocked`).
  - `reopen_issue` y `reopen_issue_with_key`: reiniciar `pr_review_rounds = 0` junto con `pending_reentries = 0`.
  - `agent_visible_state` (desde `migrations/20261019120100_tool_jobs.sql:63-94`): `WHEN 'awaiting_pr' THEN 'waiting'` y `reason = 'review'`.
- **Orden de candados:**
  - Al abrir la espera (`record_verification_awaiting_pr`): `issues (FOR UPDATE)` → `verification_leases` → `verifications` → `pr_watches` → `event_seq`.
  - Al avanzar la espera (`pr_watch_step`): `issues (FOR UPDATE)` → `pr_watches (FOR UPDATE SKIP LOCKED)` → `event_seq` (idéntico a `Scheduler::merge_step` para evitar deadlocks).
- **Sin cambios en:** `issue_active_fingerprints` / `issues_sync_active_fingerprints` (ya consideran activo todo `state NOT IN ('done', 'failed')`), `job_dispatchable`, `issue_is_actionable`, `role_efficiency` y `merge_requests`.

---

## 7. Plan de implementación en tareas chicas

Tres tareas ordenadas para mergear de a una dejando `main` siempre en verde:

### T-18c-1 · Dominio, migraciones, store `pr_watches` y contrato de API/CLI
- **Alcance:**
  - `crates/domain`: `IssueState::AwaitingPr`, `IssueEvent::{PrPublished, PrMerged, PrClosed}`, `PendingEvents`/`PendingEventsExhausted` desde `AwaitingPr`, `WaitReason::Review` en `AgentState::derive`, actualización de `docs/ARCHITECTURE.md §6`.
  - Migraciones 1 y 2 descritas en §6.
  - `crates/store`: `codec.rs`, `BlockReason::{PrClosed, PrReviewLimit}`, `pr_review_rounds`/`max_pr_review_rounds` en `IssueRecord`/`issues::apply`, módulo `crates/store/src/pr_watches.rs`.
  - `crates/api`, `crates/cli`, `crates/notify`: DTOs nuevos, `just openapi`, ayuda/filtro de `akctl issues`, título para `waiting/review` y `pr_watch.stale` en `crates/notify/src/template.rs`.
  - Todavía ningún camino del worker pasa issues a `awaiting_pr`, así que el comportamiento en ejecución no cambia.
- **Criterios de aceptación y tests:**
  - Tests de máquina de estados en `crates/domain` (incluidas propiedades de terminales y tabla de `ARCHITECTURE.md §6`).
  - Paridad `AgentState::derive` ↔ `agent_visible_state` en `crates/store/tests/agent_state.rs`.
  - Tests SQL en `crates/store/tests/` probando todas las guardas de `pr_watches` e `issues_guard` (rechazo de `awaiting_pr → done` sin `pr.closed` mergeado; rechazo de `self_actor = true`; aceptación de `head_sha` distinto; rechazo de mutar terminales o `DELETE`; reinicio de `pr_review_rounds` al reabrir).
  - `crates/api/tests/openapi.rs`, `crates/api/tests/http.rs`, `crates/cli/tests/akctl.rs`, `just lint` y `just lint-arch`.

### T-18c-2 · Detección de bots en ingress y reglas de ruteo (PR protegido)
- **Alcance:**
  - `crates/ingress/src/github.rs`: leer `type` en `Account` y emitir `payload.author_is_bot` en `pr_comment.created` y `pr_review.submitted`; actualizar snapshots.
  - `policies/routing.toml` (protegido), `crates/rules/fixtures/routing.toml` y `crates/rules/fixtures/known_events.json`: reglas `pr-comment-bot`, `pr-review-bot` (`annotate`) y `pr-watches` (`ignore`).
- **Criterios de aceptación y tests:**
  - Snapshots de `crates/ingress/tests/github_normalize.rs` con caso de bot (`type = "Bot"` y login `[bot]`) y caso humano.
  - Tests en `crates/rules/tests/` verificando que comentarios y revisiones de bots se anotan (no disparan `update_issue`), que humanos sí actualizan el issue y que el test de cobertura de kinds pasa sobre ambas tablas.

### T-18c-3 · Scheduler (`record_verification_awaiting_pr`, `pr_watch_step`) y enganche en `ak-worker`
- **Alcance:**
  - `crates/scheduler/src/pr_watches.rs`: `record_verification_awaiting_pr`, `due_pr_watches`, `pr_watch_step` (cierre por `pr.closed` mergeado/cerrado/`self_actor`, retención en `platform_is_halted`, intervalo mínimo `AK_PR_REVIEW_MIN_INTERVAL_SECS`, tope `max_pr_review_rounds`, aviso único `pr_watch.stale` con `AK_PR_STALE_NOTIFY_SECS`).
  - `crates/ak-worker/src/config.rs` y `crates/ak-worker/src/lib.rs`: elegir `record_verification_awaiting_pr` cuando `merge_spec.is_none() && verdict.passed && matches!(published_pr, Created | Reused)`, ejecutar `process_pr_watches()` en `Worker::tick` (con `recompute_objective_after` al cerrar).
- **Criterios de aceptación y tests:**
  - Tests de scheduler (`crates/scheduler/tests/pr_watches.rs`): cierre mergeado (mismo `head_sha` y `head_sha` distinto), `self_actor` bloqueado, cierre sin merge → `blocked`/`pr_closed`, `pr.reopened` antes y después de bloquear, intervalo mínimo, tope `pr_review_limit`, `pr_watch.stale` único, retención durante `platform_is_halted`.
  - Tests punta a punta en `crates/ak-worker/tests/pr_watches.rs` (con la forja falsa, nunca GitHub real):
    1. Rol sin `[merge]` + PR abierto → `awaiting_pr`, huella activa, `delivered_issues == 0`.
    2. Revisión humana `changes_requested` → vuelve a `queued`, el agente recibe el comentario cercado en L2, parte de `ak/issue-<id>`, avanza la rama y reutiliza el mismo PR → vuelve a `awaiting_pr`.
    3. `pr.closed` mergeado por humano → `done`, huella liberada, `delivered_issues == 1`.
    4. Comentario de bot y aprobación → solo anotan, 0 wakes extra.
    5. Regresión: origen local, repo sin `publish_credential` y rol con `[merge]` conservan exactamente su comportamiento previo.

---

## 8. Lo que queda afuera y preguntas abiertas

### Fuera de alcance de T-18c
- **Comentarios inline sobre líneas del diff (`pull_request_review_comment`):** requiere un normalizador propio en `crates/ingress/src/github.rs` y reglas nuevas en `policies/routing.toml`. Queda fuera para mantener T-18c acotado (la revisión `pull_request_review` padre ya despierta al agente); conviene abrirlo como tarea chica aparte si en la práctica se dejan comentarios inline sin texto en el resumen de la revisión.
- **Limpieza de la regla `pr-comment` inalcanzable** (`policies/routing.toml:171-181`) y **soporte de PR/MR en GitLab** (T-17b todavía no abre MRs en GitLab, H62).
- **Rebase o `git pull` automático cuando una persona empuja commits a `ak/issue-<id>`:** el espejo conserva su aislamiento de `^refs/heads/ak/*`; si un humano toca la rama del agente antes de pedir cambios, el `push` falla cerrado (`non_fast_forward`).
- **Exposición de `pr_watches` en endpoints propios de API / `akctl pr`:** el estado del issue (`awaiting_pr`, `waiting/review`, `pr_review_rounds`) ya es visible en `GET /v1/issues` y `akctl issues`.
- **Revert dentro de 48 h en la definición de "entregado"** (ADR-0056, E13).

### Preguntas abiertas para decisión humana
1. **`pr_review.submitted` con `state = "commented"`:** ¿debe despertar al agente (como hoy en `policies/routing.toml:210-222`, útil cuando un revisor comenta sin marcar *Request changes*), o solo `changes_requested` y `pr_comment.created` deben despertarlo para evitar wakes por comentarios informativos?
2. **Umbral y entrega de `pr_watch.stale`:** ¿7 días está bien como valor por defecto de `AK_PR_STALE_NOTIFY_SECS` (o preferís 3 días), y el aviso debe ir al digest diario o en tiempo real?
3. **Valores por defecto de los topes:** ¿5 vueltas de revisión (`max_pr_review_rounds`) y 5 minutos de intervalo mínimo (`AK_PR_REVIEW_MIN_INTERVAL_SECS`) calzan con el ritmo esperado en Limceron?
4. **Comentarios inline (`pull_request_review_comment`):** ¿preferís incluir su normalizador en T-18c-2 para que los comentarios línea por línea entren a L2 desde el día 1, o dejarlo como tarea separada?
