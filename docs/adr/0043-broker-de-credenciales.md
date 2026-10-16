# ADR-0043 · Broker de credenciales: emisión atada a la corrida y al PDP

Estado: propuesta · Fecha: 2026-10-15 · Historia: E6-S4

## Contexto
ADR-0008 fija que ningún agente tiene credenciales permanentes: el broker las emite por corrida, con el alcance que dicta la política y no el pedido. ADR-0007 y la invariante 6 exigen que una credencial R3 solo salga con una aprobación vigente. La saga de aprobación (E6-S3) y la inyección en el sandbox (E3-S2) todavía no existen.

## Decisión
- **Crate `ak-broker`** (plano de control, sin LLM). `Broker::issue(IssueRequest { run_id, name, run_max, approval_id })`:
  1. el rol y el tenant salen de `runs`, no del pedido; una corrida terminada se niega (`run_not_active`) y una inexistente devuelve `unknown_run` sin evento (no hay tenant al que atribuirlo);
  2. el agente pide por nombre. El catálogo da `kind`, `provider`, clase de riesgo y motivo, `ttl_secs` (60–3600), `env_var` y `scope`; ni el scope ni el riesgo vienen del agente ni del proceso que pide (ver **Catálogo en la base**);
  3. el PDP de ADR-0038 decide con `resource.tool = "credential:<nombre>"` y la clase del catálogo. `policies/credentials.cedar` dice qué rol recibe cada credencial (`credential_not_granted` si no está) y `base.cedar` sigue aplicando, también la regla de R3 con aprobación;
  4. la base registra la emisión con `issue_credential(run_id, name, policy_digest, policies, run_max_secs, approval_id)` y recién después el proveedor produce el secreto, con el `kind` y el `scope` que devolvió la base. Si el proveedor falla, el registro se revoca con `provider_error`. Si el riesgo o el proveedor registrados ya no son los que evaluó el PDP (el catálogo cambió en el medio), se revoca con `catalog_changed` y se niega.
  Cualquier rechazo deja `broker.denied` con el código (`unknown_credential`, `catalog_invalid`, `provider_unavailable`, `provider_not_allowed_in_prod`, el motivo del PDP, `approval_invalid`, `issue_rejected` o `catalog_changed`) y el detalle de la decisión.
- **Catálogo en la base (corrección de QA D1)**: en la primera versión, `issue_credential` recibía `kind`, `provider`, `scope`, `risk` y `ttl` del llamador, así que un proceso con la URL de la app podía registrar como R0 una credencial R3 y con cualquier alcance. Ahora:
  - `credential_catalog` (name, kind, provider, risk, reason, ttl_secs, env_var, scope, updated_by, updated_at) la escribe solo `agentkernel_admin`, por `set_credential_spec` y `remove_credential_spec` (SECURITY DEFINER), igual que los destinos de hooks (ADR-0032, L-077). Se eligió el rol administrativo y no el de operador (ADR-0022) porque fijar riesgo y alcance de un secreto es configuración de seguridad, no operación diaria. La app solo tiene SELECT (el rol administrativo también lee, para las bajas de `sync`); `verify_app_privileges` rechaza una URL de app que pueda ejecutar `set_credential_spec`.
  - Cada alta o cambio deja `credential.catalog_set` (con `previous_risk`) y cada baja `credential.catalog_removed`, en el tenant interno; son kinds reservados (solo los emite la base).
  - `policies/credentials.toml` sigue siendo la fuente revisada por PR; `akctl credentials sync --file <toml> --by <humano>` (rol administrativo, una transacción) deja la tabla igual al archivo: altas, cambios y bajas. El archivo se valida antes (`ak_broker::Catalog::parse`); uno inválido sale con código 2 y no toca la base.
  - `issue_credential` toma kind, provider, scope, riesgo y TTL de la fila del catálogo; un nombre que no está se rechaza con 42501. La firma vieja no existe. R3 sigue exigiendo `credential_approval_is_valid`, sin autoaprobación posible: la función no tiene grant para nadie y E6-S3 la ata al hash.
  - El broker lee la entrada de la base en cada emisión (un cambio rige sin reiniciar).
- **`credentials_issued`**: id, tenant_id, run_id, approval_id, name, kind, provider, scope, risk, policy_digest, policies, issued_at, expires_at, revoked_at y revoke_reason. Nunca guarda el secreto. La app solo tiene SELECT. Escribe por funciones SECURITY DEFINER: `issue_credential`, `deny_credential`, `revoke_credential` y `revoke_run_credentials`. La guarda (BEFORE INSERT, UPDATE y DELETE, más TRUNCATE) vale también para el dueño (L-067):
  - el registro nace vigente, para una corrida activa del mismo tenant y con un `policy_digest` cargado en `policy_versions`;
  - `issued_at` lo pone la base y `expires_at` no puede pasar de 60 minutos;
  - R3 exige `credential_approval_is_valid(approval_id, run_id)`;
  - después de nacer, el registro solo se revoca, una vez y sin vuelta atrás.
- **Vencimiento**: la base fija `expires_at = least(now() + ttl, runs.started_at + run_max, now() + 60 min)`. Si ya pasó la vida máxima de la corrida, no emite. El proveedor recibe el vencimiento en el `Grant` y no puede pasarlo.
- **Revocación**: un trigger AFTER UPDATE OF `ended_at` en `runs` revoca los registros vigentes en la misma transacción (`run_ended`, con un `credential.revoked` por cada uno). `Broker::revoke_run` llama además a `revoke` en cada proveedor (idempotente).
- **R3 hoy**: `credential_approval_is_valid` devuelve `false` siempre. Toda credencial R3 se niega: sin `approval_id`, el PDP la rechaza con `approval_required`; con uno, la base la rechaza con `approval_invalid`. E6-S3 reemplaza la función con `CREATE OR REPLACE`, contra `approvals` (aprobada, vigente y atada al hash). La función no tiene grant para nadie.
- **Eventos reservados**: `credential.*` y `broker.*` (kind o dedupe) los emite solo la base (`broker_event` → `append_event_core`). `append_event` los rechaza con 42501, igual que `bus.*`, `router.*` y `agent.*` (la lista combinada vive en 20261016150000, L-390). En la tabla de ruteo son `ignore`.
- **Object-capability**: los proveedores implementan `CredentialProvider` (`mint`/`revoke` con un `Grant`). `Grant` no tiene constructor público, así que el único camino a un secreto es `Broker::issue`. El secreto viaja en `Secret<String>` (`ak-telemetry`) y su `Debug` y `Display` lo redactan. `IssuedCredential` expone `env_var()` y `secret()` para E3-S2.
- **Proveedores**:
  - Implementado: `StaticProvider`, solo para desarrollo. Lee `AK_CRED_<NOMBRE>` de las variables que le pasa el llamador, o `<dir>/<nombre>`. No vence ni se revoca en origen, y por eso el broker lo rechaza con `AK_ENV=prod`.
  - Los tests usan un proveedor falso propio (`crates/broker/tests/broker.rs`) que simula el 403 de GitHub fuera del scope.
  - Documentados, sin implementar, se agregan cuando un rol los use:
    - GitHub App: token de instalación con `repositories` y `permissions` del scope; vence en 1 h como máximo, así que se pide al emitir y se revoca con `DELETE /installation/token`.
    - AWS STS: `AssumeRole` con la `session_policy` del scope y `DurationSeconds` hasta `expires_at`, entre 900 y 3600 s. STS no revoca, así que la revocación es por vencimiento.
    - Kubernetes `TokenRequest` sobre la ServiceAccount del rol, con `expirationSeconds`.
    - Vault: token o lease con TTL, que `revoke` invalida.

## Consecuencias
- Cambiar quién recibe qué credencial es un PR sobre `policies/credentials.{toml,cedar}` (invariante 7) y, para el catálogo, además un `akctl credentials sync` de un humano con el rol administrativo. El digest del PDP no incluye `credentials.toml`, pero sí `credentials.cedar`.
- La clase de riesgo la pone el catálogo. La base no puede verificar que una credencial marcada R1 no sea en realidad R3: esa revisión es humana, en el PR del catálogo.
- `issue_credential` está concedida a la app (`ak-worker` aloja el broker). Con ella, un proceso comprometido puede crear un registro dentro de las guardas, pero no obtiene un secreto: los secretos los da el proveedor, y la base no le deja elegir riesgo, scope ni TTL, emitir R3 sin aprobación, emitir para corridas terminadas ni alargar la vida.
- Riesgo residual: la base no evalúa Cedar. Un proceso con la URL de la app puede registrar una credencial R0–R2 del catálogo para un rol al que `credentials.cedar` no se la daría (con un `policy_digest` cargado y `policies` inventadas). El registro queda auditado (`credential.issued` con rol y políticas), pero el control de qué rol recibe qué es del broker, no de la base.
- Las corridas largas renuevan pidiendo otra credencial antes del vencimiento (el supervisor, ADR-0008).

## Pendiente de revisión humana
`policies/credentials.toml` (el catálogo inicial, a cargar con `akctl credentials sync`), `policies/credentials.cedar` y `policies/tests/credentials.toml`.
