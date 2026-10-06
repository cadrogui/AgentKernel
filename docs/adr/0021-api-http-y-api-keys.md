# ADR-0021 · API HTTP v1 y API keys con scopes

Estado: aceptada · Fecha: 2026-10-07

## Contexto
E9-S1 pide un contrato único (OpenAPI) para UI, canales, CLI y el adaptador de Teams, con auth por API key y scopes `read`, `operate`, `approve`, 401/403/404 distinguidos (L-005), paginación por cursor y `docs/openapi.json` versionado. Varios recursos del alcance dependen de historias que no están (approvals E6-S3, objectives y key_results E8-S3, policies E6-S1) y la pausa de un rol vive en memoria del worker (ADR-0018).

## Decisión
- `crates/api` (`ak-api`, axum + utoipa 5) es plano de control: sin LLM ni prompts; `scripts/lint-arch.sh` lo revisa junto con los otros ocho crates. Se monta en `ak-server` bajo `/v1`; `/health`, `/metrics` y `/openapi.json` quedan sin auth. DTOs propios (`ak_api::dto`), separados de `ak-domain`, con conversión por `match` exhaustivo.
- Recursos v1: `issues` (listar, ver, crear, reabrir), `runs`, `ledger`, `events` (lectura), `roles` (los `*.toml` de `AK_ROLES_DIR`, los mismos archivos que carga el worker; sin la variable la lista es vacía) y la decisión de `approvals` (`POST /v1/approvals/{id}/approve|reject`). Este último existe solo porque el criterio "una key `read` que intenta aprobar recibe 403" lo exige: valida la key y el scope, y con scope `approve` responde 501 hasta E6-S3. `objectives`, `key_results`, `policies`, la lectura de `approvals` y pause/resume de rol quedan fuera hasta sus historias (E8-S3, E6-S1, E6-S3, E5-S3/E9-S2); no hay estado persistido que exponer.
- Auth: `Authorization: Bearer ak_<prefix>_<secreto>`; `prefix` son 16 hex públicos y el secreto 64 hex (32 bytes de `getrandom`). En la base solo el SHA-256 del secreto (`api_keys`); la comparación es en tiempo constante. La key se muestra una sola vez (`akctl key create`) y en memoria viaja como `ak_telemetry::Secret`. Orden de las respuestas: sin header o key inválida/revocada → 401 (con `WWW-Authenticate`), también en rutas inexistentes bajo `/v1` (nunca 404 sin auth); key válida sin el scope → 403; recurso inexistente o de otro tenant → 404.
- Scopes como conjunto: `read` lee; `operate` crea issues y reabre; `approve` decide aprobaciones. `operate` y `approve` implican `read`. `approve` no implica `operate` (el canal que aprueba no crea trabajo) ni al revés (aprobar R3 es otra clase de decisión, invariante 6). Reabrir exige `operate`: no es una aprobación R3 atada a un hash, es la arista humana `blocked → queued`; queda registrada con el `owner` de la key como `human` en `issue.reopened`.
- La key pertenece a un tenant y toda lectura filtra por él.
- Frontera en la base (L-045, L-067): la aplicación solo tiene SELECT sobre `api_keys`; crear y revocar van por `create_api_key` y `revoke_api_key` (SECURITY DEFINER, `search_path` fijo) que dejan `api_key.created` / `api_key.revoked` en el log. **Corregido por ADR-0024:** esas funciones se ejecutan solo con el rol administrativo `agentkernel_admin`, nunca con la aplicación (L-077). Un trigger exige que la key nazca vigente y que la única actualización sea revocar, sin vuelta atrás.
- Crear un issue usa el mismo camino que `akctl` (`ak_store::issues::request`): evento interno `issue.requested` + issue `open`; `requested_by` es `api:<owner>`.
- Paginación por keyset: `?limit=` (1..=200, por defecto 50) y `?cursor=` opaco; la respuesta trae `next_cursor` o `null`. Issues, runs y ledger van del más nuevo al más viejo; events en orden de `seq`.
- `docs/openapi.json` lo genera `ak-server openapi` (`just openapi`); un test de `ak-api` falla si el archivo difiere. El test de contrato recorre cada operación del documento y valida estado y cuerpo de cada respuesta contra el schema declarado (`jsonschema`).

## Consecuencias
- Cada request autenticado hace una consulta por prefijo; sin caché, una revocación aplica en el request siguiente.
- El secreto con 256 bits de entropía hace innecesario un hash lento; si alguna vez hay secretos elegidos por humanos, hay que cambiar a argon2.
- El test de contrato valida respuestas contra el documento, no un cliente generado con codegen; si la UI (fase 3) genera su cliente, ese test se agrega allá.
- Los endpoints de approvals cambian de 501 a la decisión real en E6-S3 sin cambiar la ruta ni la auth.
