# ADR-0052 · Cierre autónomo y merge confirmado por la forja

Estado: propuesta · Fecha: 2026-10-17 · Historia: E8-S5 · Extiende ADR-0042 (verificadores), ADR-0038 (PDP), ADR-0043/0048 (broker)

## Contexto
E8-S5 pide que un agente pueda mergear y cerrar sin humanos cuando la política lo permite, que el cierre lo confirme un evento de la forja (no el agente) y que las rutas marcadas `human_review` bloqueen el merge hasta una revisión humana (política, no R3). Hasta ahora un veredicto en verde pasaba el issue de `verifying` a `done`.

## Decisión

**Quién mergea.** El código, nunca el agente. El agente abre el PR y empuja; el worker, cuando el veredicto está en verde, decide (PDP) y llama a la forja. El agente no elige el PR ni el commit ni ve la credencial del merge (no va en `credentials` del rol ni en el sandbox).

**Rol.** `[merge]` en `roles/*.toml` (revisado por humanos): `credential` (nombre del catálogo, ADR-0043) y `method` (`merge|squash|rebase`, por defecto `squash`). Exige exactamente un verificador `github_checks`: el CI de la forja es lo mínimo para mergear y da el repo. Inválido → el worker no arranca. `ak-drivers` acepta la clave como `_merge`.

**Estado `merging`.** `verifying → merging` (veredicto en verde de un rol con `[merge]`); `merging → done` solo con el merge confirmado; `merging → blocked` (motivo `merge_blocked`, detalle en `merge_requests.reason` y `merge.blocked`); `merging → queued` por eventos nuevos (`PendingEvents`, con su tope). Visible como `waiting/merge`. `issue_is_actionable` no lo mira: nadie despierta por estar en `merging` (invariante 2).

**`merge_requests`.** Una fila por intento: issue, corrida verificada, repo y commit **de la evidencia del `github_checks` en verde** (`evidence.repo/sha`; nunca del agente ni de `head_sha()`), PR, estado (`pending`, `awaiting_review`, `requested`, `merged`, `blocked`, `superseded`), motivo, intentos, cursor de eventos, decisión. Guardas de las dos caras (L-067): nace `pending` para un issue en `merging` con una corrida verificada en verde; issue, corrida, repo, commit y fecha no cambian; el PR se fija una vez; transiciones listadas; terminales inmutables; sin DELETE/TRUNCATE; `merged` exige `confirm_event_id` que sea un `pr.closed` de `source = github` con `merged = true` del mismo tenant, repo, PR y commit cabeza. `issues_guard`: `verifying → merging` solo con el último veredicto en verde y `merging → done` solo con un pedido `merged` (también para el dueño). Un vivo por issue.

**Ciclo (worker, cada vuelta; base en `ak-scheduler::merges`, red en `ak-worker::merge`).**
1. `merge_step` (transacción, issue → pedido → `event_seq`): si hay `pr.closed` del PR → confirmado (`done`, `issue.done`) si es merged con el commit verificado, si no `blocked` (`pr_closed` / `merged_other_head`); `requested` vencido (`AK_MERGE_CONFIRM_TIMEOUT_SECS`, 1800) → `merge_unconfirmed`; trabajo pendiente → `superseded` y el issue a la cola; `awaiting_review` sin eventos nuevos del PR → espera (no consulta la forja); `attempts ≥ 5` → `merge_unavailable`; si no, reclama el pedido 120 s y devuelve `Evaluate`.
2. Forja (lectura con `AK_GITHUB_TOKEN`): el único PR abierto cuya cabeza es el commit (`open_prs_for_commit` exige `head.repo` presente y coincidente con el mismo repo sin distinguir mayúsculas, descartando PRs desde forks; `ambiguous_pr`/`no_open_pr` bloquean), estado y cabeza actuales (`head_moved` bloquea), archivos (hasta 1000, con la ruta anterior de los renombrados; más cuenta como rutas marcadas) y revisiones. En repos gestionados donde la plataforma abrió o reutilizó el PR (T-18b, ADR-0074 §5.5), el pedido de merge nace atado a ese número de PR en la misma transacción (`merges::create` + `merges::update` en `pending`), así que el merger consulta ese PR concreto y nunca adopta otro con la misma cabeza. Con algún `[merge]`, el worker no arranca sin `AK_GITHUB_SELF_LOGINS`; si ya ningún rol mergea, los pedidos vivos se bloquean con `role_without_merge`.
3. PDP: `action = merge`, `resource = Repo` (`name`, `env` = `AK_ENV`), contexto `{risk = clase del issue, tenant, human_review, human_approved}`. Se registra `policy.decided` con `action = merge`. `human_review` sale de `policies/merge.toml` (globs por repo y por defecto, calculados en Rust sobre la lista de la forja: Cedar no compara patrones contra conjuntos). `human_approved`: la última revisión de alguna persona que no es la identidad del agente (`AK_GITHUB_SELF_LOGINS`) ni `[bot]` está `APPROVED` en el commit verificado.
4. `deny` con `human_review_required` → `awaiting_review` (el issue sigue en `merging`; se reevalúa con un evento nuevo del PR); `approval_required` (R3) → `blocked`: un merge R3 nunca se autoaprueba y hoy no hay aprobación que lo destrabe (E6-S3); otro `deny` → `blocked` (`policy_denied`).
5. `allow`: `Broker::issue_for_merge` → `PUT /pulls/{n}/merge` con `sha` fijado (si la cabeza se movió la forja responde 409) → `Broker::revoke_merge` en el acto. 2xx con `merged` → `requested`; 405/409/422/403 → `blocked` (`forge_rejected`, salvo que el PR ya figure mergeado: entonces `requested`); red/5xx/429 → reintento con backoff (30 s × 2ⁿ, tope 15 min).

**Credencial del merge.** La corrida ya terminó cuando se mergea, y ADR-0043 exige corrida activa. `credentials_issued.merge_request_id` + `issue_merge_credential(merge_request_id, name, policy_digest, policies)` (SECURITY DEFINER, solo identificadores, L-350): pedido vivo de un issue en `merging`, catálogo de la base, nunca R3, vida ≤ 10 min, tope 6 por pedido (`ak_broker::MAX_ISSUES_PER_MERGE`, test estructural). El PDP de credenciales (`credentials.cedar`) decide igual que para una corrida. Revocación `merge_done` (nuevo valor del CHECK).

**Confirmación.** El webhook firmado lo agrega ingress; si mergeó la identidad del agente llega con `self_actor = true`, que el router anota y nunca convierte en trabajo. Un merge con `self_actor = true` confirma solo si la plataforma emitió la credencial de merge de ese pedido (intentó el `PUT`); si no, lo hizo el agente por su cuenta (p. ej. desde otra corrida, saltando la revisión humana) y el pedido se bloquea con `merged_outside_platform` (QA; Rust y `merge_confirmation_matches`). Un merge de una persona confirma desde cualquier estado vivo. El worker lo lee de `events` (no depende del ruteo: `pr.*` sigue en `ignore`).

**Ruteo.** `merge.*` (internos: `pending`, `awaiting_review`, `requested`, `confirmed`, `blocked`, `superseded`) en `ignore`. `pr_review.submitted` con `state = approved` se **anota** (antes era `update_issue`): una aprobación no es trabajo para el agente; destraba el merge sin despertar a nadie. En `policies/routing.toml` (protegido) y en el fixture.

## Consecuencias
- Un rol sin `[merge]` sigue igual (`verifying → done`).
- El repo del PR y el commit salen del CI verificado. Desde E8-S7 (`verifications::agent_pushes`, en main) ese commit es el `after` del push propio del agente posterior al arranque de la corrida, con al menos un check `success`; el merge se apoya en ese veredicto sin repetirlo (lee `evidence.repo/sha`). `record_verification_then_merge` consume el lease de verificación de E8-S7 igual que `record_verification`.
- Revisión por un agente de otro rol (opcional en el backlog): fuera de esta historia; encaja como un verificador más.
- Cerrar el issue no espera "sin revert en 48 h" (definición de entregado): eso es de E13.

## Riesgos aceptados
- La app puede agregar un evento `source = github` (ingress corre como la app): la guarda de la base no distingue un webhook firmado de uno fabricado por un proceso con la URL de la app. La frontera es la firma en ingress.
- Un worker que muere entre el `PUT` y `merge_resolve` deja el pedido reclamado 120 s; el siguiente ve el PR mergeado (o el webhook) y no mergea dos veces.
- El token de lectura de la forja es del worker (como `github_checks`), no efímero.
- Si el worker muere entre `issue_for_merge` y `revoke_merge`, la credencial queda vigente hasta su vencimiento (≤ 10 min); el proveedor estático no revoca en origen.
- Un veredicto en verde sin `repo/sha` del `github_checks` (no debería pasar: la evidencia de un pass los trae) bloquea el issue con `merge_blocked` sin fila en `merge_requests`; el detalle queda solo en el log del worker.
- `pr_review.submitted` aprobado pasa a anotarse para todos los roles: una aprobación ya no despierta al agente aunque el rol no tenga `[merge]`.
- H16 (quién provee el repo) sigue abierto: un issue creado por un operador no se vincula solo a un PR; hoy el merge necesita que `github_checks` haya verificado un push del agente (el mismo requisito que el verificador).

## Hallazgos de QA para decidir (2026-10-16)
- La rama base del PR no se mira: el agente puede abrir el PR con el commit verificado hacia cualquier rama (`release/*`, una rama de despliegue) y se mergea solo. Propuesta: ramas permitidas por repo en `merge.toml` y la base en la decisión.
- `human_approved` acepta a cualquier cuenta que no sea del agente ni `[bot]`: en un repo público, cualquiera. Propuesta: aprobadores por identidad (como `policies/approvers.toml`) o `author_association` OWNER/MEMBER/COLLABORATOR. Toda otra identidad de agente (un rol revisor con su propio token) tiene que estar en `AK_GITHUB_SELF_LOGINS`.
- `awaiting_review` no vence ni avisa (`merge.awaiting_review` está en `ignore`): sin revisión, el issue espera en `merging` para siempre. Propuesta: `AK_MERGE_REVIEW_TIMEOUT_SECS` → `blocked` (`review_timeout`) o rutear el evento a un aviso.
- "La plataforma intentó el merge" = existe una fila de `credentials_issued` del pedido; también queda una si `mint` falla (`provider_error`) o el catálogo cambió (`catalog_changed`) sin `PUT`. En esa ventana un merge propio del agente confirmaría. Endurecer: exigir una fila revocada con `merge_done`.
- `role_without_merge` (en `evaluate` y sin ningún `[merge]`) supone que todos los workers cargan el mismo `AK_ROLES_DIR`: dos workers con roles distintos se bloquearían los pedidos.
- R3 sale de `issues.risk_class`, no del contenido del PR: un issue R1 cuyo PR toca IAM o secretos solo se frena si algún glob de `human_review` lo cubre.

## Pendiente de revisión humana
`policies/merge.cedar`, `policies/merge.toml`, `policies/tests/merge.toml`, el cambio de `policies/agentkernel.cedarschema` (entidad `Repo`, acción `merge`) y de `policies/routing.toml` (regla `pr-review-approved`, `merges`).
