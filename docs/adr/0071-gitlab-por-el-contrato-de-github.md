# ADR-0071 · GitLab por el mismo contrato que GitHub

Estado: propuesta · Fecha: 2026-10-20 · Historia: E12-S1 · Extiende ADR-0023 (ingress, procedencia), ADR-0020 (router, `self_actor`), ADR-0042 (verificadores de CI, pushes propios), ADR-0043 (broker), ADR-0052 (merge autónomo), ADR-0067 (modelo del mundo)

## Contexto
E12-S1 pide paridad con GitHub sobre el mismo modelo canónico: cada webhook de GitLab tiene que producir el mismo `kind` que su equivalente de GitHub, y un pipeline fallido tiene que disparar el mismo flujo que un `check_suite.completed` fallido. GitLab no firma con HMAC: manda un token secreto tal cual en `X-Gitlab-Token`. Las reglas, el modelo del mundo, los verificadores y el merge leen campos del payload de GitHub (`failed`, `check_suite_id`, `head_sha`, `merged`, `after`...) y estaban atados a `source = 'github'` en varios lugares.

## Decisión

### 1. Ingress (`POST /hooks/gitlab`, `crates/ingress/src/gitlab.rs`)
- **Autenticación:** `X-Gitlab-Token` contra `AK_GITLAB_WEBHOOK_TOKEN` (o `_FILE`, nunca las dos) con `signature::token_matches` (SHA-256 de los dos lados, tiempo constante) antes de leer otros headers o el JSON. Un token ausente, inválido o repetido (dos headers) es 401, igual que sin token configurado (nunca 404, L-005). Un `Authorization: Bearer` no sirve.
- **Identidad propia obligatoria:** con el token configurado, `AK_GITLAB_SELF_USERNAMES` y/o `AK_GITLAB_SELF_USER_IDS` (los bots de tokens de proyecto o grupo son usuarios: conviene el id, que no cambia); sin ellas `ak-server` no arranca (`ConfigError::MissingGitlabSelfIdentity`).
- **Repos permitidos (T-19):** con el token configurado, `AK_GITLAB_ALLOWED_REPOS` es obligatoria (lista separada por comas de rutas `grupo/[subgrupos/]proyecto`, ≤ 64 entradas, sin comodines ni duplicados, coherente en mayúsculas con `AK_REPOS_FILE`); antes de normalizar, el filtro lee un sobre mínimo que acepta `object_kind` o `event_name` (los hooks de grupo y de sistema mandan `event_name` sin `object_kind`) y `project.path_with_namespace` si viene, de modo que un webhook autenticado sin proyecto o de un proyecto fuera de la lista (incluso con forma desconocida) responde 200 sin evento (`ingress_rejected_total{source="gitlab",reason}`), y los permitidos escriben `subject.repo` con la grafía de la lista. En `pipeline`, `merge_request` solo se conserva en `subject.pr` y `payload.pull_requests` si `merge_request.target_project_id` coincide con `project.id`.
- **Procedencia:** `subject.self_actor` solo de campos tipados del cuerpo ya autenticado: `user.id`/`user.username` (MR, notas, issues, deployments) o `user_id`/`user_username` (push). Nunca de un campo `actor`/`self_actor` del payload (test con el campo falsificado). Igual que en GitHub, los resultados de CI (`pipeline`, `build`) nunca son propios aunque los haya disparado el push del agente.
- **Dedupe:** `gitlab:delivery:<object_kind>:<id>`, con `id` = `Idempotency-Key` (GitLab ≥ 17.4, constante entre reintentos) o, si no viene, `X-Gitlab-Event-UUID`; sin ninguno, 400. El `object_kind` va en la clave porque los webhooks recursivos comparten el UUID.
- **Despacho por `object_kind`** del cuerpo (el header `X-Gitlab-Event` tiene espacios y cambia entre versiones; solo se valida su forma). Fechas en RFC 3339 o `2016-08-12 15:23:28 UTC`/`+0200`; una fecha ilegible usa la de recepción. Textos recortados a 2000/300 caracteres; nunca logs, variables del pipeline, runner ni contenido de la wiki. `payload.project_id` y `payload.sender` siempre que vengan.

### 2. Equivalencias (mismos `kind` y campos que GitHub)
| GitLab | kind | notas |
|---|---|---|
| MR `open`/`close`/`reopen` | `pr.opened`/`pr.closed`/`pr.reopened` | `number` = `iid`; `head_sha` = `last_commit.id` |
| MR `merge` | `pr.closed` | `merged = true`, `state = "closed"`, `gitlab_state = "merged"` |
| MR `update` con `oldrev` | `pr.synchronize` | commits nuevos; sin `oldrev`, `pr.edited` |
| MR `approval` / `unapproval` | `pr_review.submitted` (`state = "approved"`) / `pr_review.dismissed` | una aprobación individual = una revisión aprobada; `approved`/`unapproved` (todas las reglas) quedan en `pr.*` |
| nota en MR / en issue | `pr_comment.<acción>` / `issue_comment.<acción>` | `create` → `created`, `update` → `edited`; notas de sistema → `.system` (las escribe GitLab) |
| nota en commit / snippet | `commit_comment.*` / `note.*` | ignoradas |
| issue `open`/`close`/`reopen`/`update` | `issue.opened`/`closed`/`reopened`/`edited` | etiquetas por `title`; un issue confidencial entra igual que uno público (recortado) |
| push / tag push | `push` | `created`/`deleted` por SHA en ceros; `head_commit` = el de `after` en la lista; `forced = null` (GitLab no lo informa) |
| pipeline terminado / en curso | `check_suite.completed` / `check_suite.requested` | `check_suite_id` = id del pipeline; `failed` solo con `status = failed`; `conclusion` con el vocabulario de GitHub (`failure`, `cancelled`, `skipped`); `checks_url` = URL del pipeline; además `failed_jobs` (≤ 20, sin `allow_failure`, con URL) y `failed_job_count` |
| job terminado / en curso | `check_run.completed` / `check_run.created` | `failed` excluye `allow_failure`; `output_title` = `failure_reason` |
| deployment | `deployment_status.<estado>` | `failed` → `failure`, `running` → `in_progress`, `created` → `pending`, `blocked` → `waiting`, `canceled` → `cancelled` (sin equivalente); `sha` del final de `commit_url` (o `short_sha`) |
| otro (`wiki_page`, ...) | `<object_kind>.<acción>` | `wiki_page.*` ignorado; el resto termina en `rules.unmatched`, como en GitHub |

### 3. Router y tablas
- `SELF_ACTOR_SOURCES` = GitHub, GitLab e Internal: un eco de GitLab se anota y nunca crea trabajo.
- Reglas espejo con `source = "gitlab"` y huella `gitlab:pr:{repo}#{pr}` (cada forja su espacio de huellas): `gitlab-ci-failed-on-mr` (misma clase `ci`, rol, prioridad y riesgo que `ci-failed-on-pr`; `coalesce_key = ci:pipeline:<id>`; resumen con `failed_jobs`), `gitlab-mr-comment`, `gitlab-mr-approved` (anota) e ignores `gitlab-issues`, `gitlab-other-notes`, `gitlab-notes-other`, `gitlab-wiki`. En la tabla de referencia y en `policies/routing.toml` (borrador protegido).
- `check-run-failed` no tiene espejo a propósito: el webhook de un job no trae el MR (la regla no podría encontrar el issue) y el pipeline ya trae sus jobs fallidos.
- Test de paridad (`crates/rules/tests/gitlab_parity.rs`): cada par GitLab/GitHub decide el mismo flujo en las dos tablas, y de punta a punta un pipeline fallido entra al issue del MR con clase `ci`, espera la misma ventana y sale en un job.

### 4. Modelo del mundo
`push`, `pr.closed` (merged) y `deployment_status.*` se proyectan desde GitHub o GitLab (`forge_repo`). Un mismo nombre de repo en las dos forjas es el mismo nodo: los hechos afirmados (`built_from`) nombran el repo sin forja. El paquete de incidente (E12-S2, ADR-0070) lee los commits desde el último deploy sano con `ak_store::incidents::pushes_for_repo`, que toma pushes de las dos forjas: el payload de GitLab tiene los mismos campos (`head_commit.id/message`, `commit_count`, `ref`) y `forced = null` se lee como `false`.

### 5. Verificadores de CI detrás del mismo puerto
- `kind = "gitlab_checks"` (`repo` = `grupo/[subgrupos/]proyecto`, `required_jobs = ["test", ...]`). El verificador es el mismo de `github_checks` (`ForgeChecks`, con `forge`); cambia la fuente (`SuiteDeps::gitlab_checks`, `ak_verifiers::GitlabApi`, `AK_GITLAB_API_URL` por defecto `https://gitlab.com/api/v4`, `AK_GITLAB_TOKEN` opcional con `read_api`, header `PRIVATE-TOKEN` sensible). R2 exige `required_jobs` como `required_checks`.
- `GitlabApi` lee solo los jobs del último pipeline del commit (`pipelines?sha=&order_by=id&sort=desc`, después `pipelines/:id/jobs`); nunca los commit statuses externos (`/statuses`), que crea cualquier token con rol developer. Es el equivalente de atar un check de GitHub a su app (E8-S8), y por eso un requerido de GitLab va sin `app_id` (`RequiredCheck::app_id` pasa a `Option`, obligatoria en `github_checks`). Un job manual sin correr cuenta como `skipped`; uno fallido con `allow_failure`, como `neutral`. Cien jobs o más es un error (falla cerrado), como más de una página de check runs. El estado del pipeline entra como un check más, `(pipeline)` (QA): los trigger jobs a pipelines hijos o de otro proyecto no salen en `/jobs`, así que un hijo rojo con todos los jobs verdes solo se ve ahí. Límite conocido: un pipeline de resultados combinados (merged results) corre sobre el commit de merge, no sobre el `after` del push, y un MR de fork puede correr en el proyecto del fork; en los dos casos no hay pipeline para el sha y el verificador vence por tope (falla cerrado).
- Pushes propios por forja: `HeadRefSource::head_ref(forge, repo)` y `verifications::agent_pushes(.., source, repo, ..)`. Un push a GitLab nunca verifica un `github_checks` del repo con el mismo nombre (ni al revés). `agent_push_commits` (el `diff`) compara lo publicado en las dos forjas, y el `repo` de un `diff` acepta subgrupos. Índice parcial `events_forge_push` (migración `20261021030000`) en lugar de `events_github_push`.
- La protección de lo que corre el CI es la misma que en GitHub: `.gitlab-ci.yml` ya es ruta protegida en `ak_policy::tools`, y el `diff` puede prohibirla.

### 6. Tokens de proyecto o grupo (broker)
Los `kind` del catálogo son libres: hoy una entrada `kind = "gitlab_project_token"` funciona con el proveedor `static` (desarrollo) y el mismo TTL, registro y revocación del broker. Ejemplo (no está en `policies/credentials.toml`, que es protegido y necesitaría además su permiso en `credentials.cedar`):

```toml
[[credential]]
name = "gitlab-dev"
kind = "gitlab_project_token"
provider = "static"
risk = "R1"
reason = "reversible"
ttl_secs = 3600
env_var = "GITLAB_TOKEN"
scope = { project = "acme/api", scopes = ["read_repository", "write_repository"], access_level = 30 }
```

El proveedor real (`POST /projects/:id/access_tokens` o `/groups/:id/access_tokens`, revocación con `DELETE .../access_tokens/:token_id`) queda documentado y sin implementar, como `github_app` (ADR-0043), por dos decisiones humanas:
1. `expires_at` de GitLab es una fecha (vence a medianoche UTC), no una hora: no se puede cumplir "vencimiento ≤ `grant.expires_at`" con concesiones de ≤ 60 min. Opciones: aceptar la fecha siguiente con revocación al terminar la corrida como cota real, o no usar tokens de GitLab para corridas.
2. Revocar exige el id del token: hay que persistirlo (columna en `credentials_issued` o tabla propia) para que un worker reiniciado no deje tokens vivos hasta medianoche.

## Consecuencias
- **Pipelines de rama sin MR:** GitLab manda `merge_request` en el webhook del pipeline solo para pipelines `merge_request_event`. Un pipeline rojo de una rama (sin MR) llega sin `subject.pr` y cae en `ci-not-failed`: no despierta a nadie. GitHub sí manda `pull_requests` en el `check_suite` de un push a la rama de un PR. Requisito operativo: los proyectos de GitLab tienen que correr pipelines de MR (`workflow:rules` con `merge_request_event`).
- **Merge autónomo en GitLab: pendiente (historia aparte).** `[merge]` sigue exigiendo exactamente un `github_checks`: un rol con `gitlab_checks` y `[merge]` no carga. Falta: columna `merge_requests.forge` (y su guarda, y el `CHECK` del repo con subgrupos), `merge_confirmation_matches` redefinida desde `20261017190000_merge_confirmation_not_self.sql` con la forja, el índice `events_github_pr` ampliado, las consultas de `ak_store::merges`, un puerto `Forge` (hoy `GithubForge` es concreto en `ak-worker::merge`) con `GitlabForge` (`PUT /projects/:id/merge_requests/:iid/merge` con `sha`, `.../diffs` con `old_path`), y atar la aprobación humana al commit: las aprobaciones de GitLab no llevan sha, así que hace falta `reset_approvals_on_push` del proyecto (o reglas de aprobación) verificado antes de contar una.
- La tabla de producción (`policies/routing.toml`) cambió: queda como borrador para revisión humana.
- `RequiredCheck::app_id` es `Option<u64>`: un `github_checks` sin `app_id` se sigue rechazando al cargar el rol.
