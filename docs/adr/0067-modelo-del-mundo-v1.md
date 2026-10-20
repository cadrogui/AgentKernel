# ADR-0067 · Modelo del mundo v1: proyección del log, con procedencia

Estado: propuesta · Fecha: 2026-10-20 · Historia: E12-S5 · Extiende ADR-0002 (event log como fuente de verdad), ADR-0020/0031 (bus y consumidores idempotentes), ADR-0025 (compilador de contexto), ADR-0037 (memoria sin LLM con procedencia), ADR-0058 (eventos `deploy.*`)

## Contexto
`crates/worldmodel` estaba vacío. E8-S2 ya emite `deploy.healthy`, `deploy.rolled_back` y `deploy.rollback_failed` pensando en que este modelo los proyecte; ingress emite `alert.*` (E1-S3) y la actividad de GitHub (E1-S2). E12-S5 pide un grafo tipado (servicio, repo, entorno, deploy, incidente, decisión, procedimiento) que se pueda reconstruir desde el log con el mismo resultado que la proyección incremental, consultas rápidas (último deploy sano de un servicio en < 50 ms) y `world.query` / `world.assert` para los agentes, con hechos validados.

Restricciones: sin LLM (invariante 1); el sandbox no llega a Postgres ni a la API (ADR-0034 §8); todo dato de terceros entra a L2 cercado y nunca a L0/L1 (ADR-0025); la memoria de un agente es la fuente menos confiable y se cita con su procedencia (ADR-0037).

## Decisión

### 1. Proyección (CQRS read model)
- Tablas `world_nodes` (clave natural `(tenant, kind, key)`) y `world_edges` (clave `(tenant, from, rel, to)`), migración `20261020180000_worldmodel`. Tipos de nodo y de arista son enums de Postgres que espejan `ak_domain::world::{NodeKind, Rel}`; cada arista admite un solo par de tipos (`Rel::allows`).
- Toda fila lleva su procedencia y nada más variable: `event_id`, `seq`, `occurred_at` del evento y `via` (su kind). Sin `DEFAULT now()` ni ids generados.
- Determinismo frente al orden de entrega del bus: un nodo guarda lo del evento de **mayor** `seq` que lo nombró (último escritor por `seq`); una arista guarda la **primera** evidencia (menor `seq`). Así la proyección incremental, aunque reciba eventos desordenados o se caiga a mitad y recupere con `catch_up`, converge al mismo grafo que la reconstrucción en orden.
- La proyección es pura (`ak_worldmodel::project`: evento → escrituras) y se aplica en la transacción del reclamo del consumidor `worldmodel` (`impl ak_store::bus::Consumer`, idempotente por `(nombre, event_id)`), con un advisory lock por tenant. Un evento que no aporta deja `{"skipped": motivo}` en `event_consumptions.outcome`; nunca un error (un error se reintentaría para siempre).
- Fuentes v1 y confianza por `source` (L-680: el kind no basta):
  | Kind | Source exigido | Efecto |
  |---|---|---|
  | `deploy.healthy\|rolled_back\|rollback_failed` | `internal` | nodo `deploy` (`<run_id>:<verificador>`), `service` (= deployment), `env` (= namespace); aristas `of`, `in`, `runs_in` |
  | `alert.firing\|repeated\|resolved` | `alertmanager`, `grafana` | nodo `incident` (`<fuente>:<fingerprint>`, estado `firing\|resolved`), arista `affects` al servicio |
  | `push`, `pr.closed` (merged) | `github` | nodo `repo` |
  | `deployment_status.success\|failure\|error` | `github` | `repo` → `env` (`deploys_to`) |
  | `world.asserted` | `internal` | el hecho validado (§3) |
- Nunca se guarda texto libre de terceros (resúmenes de alertas, cuerpos de PR): solo claves validadas (`valid_key`: ASCII `[A-Za-z0-9._:/@-]`, ≤ 200 bytes) y valores de un conjunto cerrado. El detalle queda en el evento y se cita por `event_id` (ADR-0037 §1). Un evento con una clave inválida se salta entero.
- `decision` y `procedure` existen en v1 solo por `world.assert`: no hay eventos de la plataforma que los produzcan (`crates/procedures` está vacío; promover un procedimiento sigue siendo humano, invariante 7).

### 2. Reconstrucción y digest
- `ak_worldmodel::rebuild(pool, tenant)` borra la proyección del tenant y relee del log los kinds proyectados (`PROJECTED_KINDS`, índice `events_tenant_kind_seq`) en orden, en una transacción con el lock del tenant. El consumidor espera y, al seguir, lo que reaplique no cambia nada (idempotente). Binario: `ak-server world-rebuild` (tenant interno, con la URL de la app).
- `ak_worldmodel::digest` = SHA-256 de nodos y aristas en orden canónico con las claves de los JSON ordenadas a mano (no depende de `preserve_order`). El criterio 1 se prueba con entrega inversa, caída y `catch_up` (`crates/worldmodel/tests/projection.rs`).

### 3. `world.assert` (hechos de agentes)
- Sin red desde el sandbox, el agente afirma en su **texto final**: una línea `AK-WORLD-ASSERT: <json>` por hecho, como `AK-STATUS` (ADR-0036). El texto ya llega redactado y acotado por el driver. Schema cerrado (`deny_unknown_fields`, `ak_worldmodel::facts::Fact`): `depends_on` (servicio → servicio), `built_from` (servicio → repo), `runs_in` (servicio → entorno), `decision` (clave, título ≤ 120 caracteres sin controles ni `~`/`` ` ``, sobre un servicio, repo o entorno) y `procedure` (referencia a un runbook de un servicio). Un agente no afirma deploys ni incidentes: esos los observa la plataforma.
- El worker valida al terminar una corrida elegible para `AK-STATUS` (sin error, sin reintento ni cuota diferida) y emite, en una transacción, `world.asserted` (el hecho validado, con issue, corrida y rol; dedupe `world.asserted:<run>:<n>`) o `world.assert_rejected` (solo el motivo: código fijo, nunca el mensaje de serde, que cita la entrada, L-702). Topes: 5 hechos aceptados por corrida (el resto `too_many`), 10 rechazos registrados (el resto se cuenta en `dropped`), 1000 bytes por línea.
- Solo un rol con `[context] world = true` afirma; en otro rol cada línea se rechaza con `disabled`. La proyección vuelve a validar `world.asserted` con el mismo schema (defensa en profundidad).
- `world.*` va a `ignore` en las dos tablas de ruteo: un hecho no es trabajo nuevo y no despierta a nadie (invariante 2).

### 4. `world.query` (lectura)
- **Para el agente**, v1 es el extracto que el worker pone en L2 (`ak_worldmodel::cite`), anclado en el `subject` del evento que originó el issue: del servicio, el último deploy sano, los 3 deploys más recientes, hasta 5 incidentes abiertos, relaciones y decisiones; del repo, sus relaciones. Cada línea cita `ev:<event_id>` y si la afirmó un agente. Topes: 2400 caracteres, 10 aristas; deploys, incidentes y decisiones de más de 30 días no se citan. Va en la sección `dato:mundo` (proveedor `WorldFacts`, prioridad 120, recortable) y L0 suma una regla del rol que explica el bloque y el marcador: L0 sigue idéntica para todos los agentes del rol (invariante 4). Apagado por defecto (`[context] world`): cuesta tokens y se medirá como experimento (E13-S2), igual que la memoria (ADR-0037 §5). Una herramienta interactiva queda para cuando existan tools diferidas (E10-S3).
- **Para humanos y canales**, API v1 (scope `read`): `GET /v1/world/neighborhood?kind=&key=&limit=`, `GET /v1/world/services/{name}/last-healthy-deploy` (índice parcial `world_nodes_healthy_deploys`) y `GET /v1/world/services/{name}/incidents?state=`. `akctl world node|last-healthy|incidents`.

### 5. Topes de tamaño y retención (en código)
- Por cantidad, aplicados igual en la incremental y en la reconstrucción (deterministas por `seq`): 200 deploys y 200 incidentes por servicio, 1000 decisiones y 500 procedimientos por tenant (se podan los más viejos con sus aristas) y 2000 nodos de identidad (servicio, repo, entorno) por tipo y tenant (un evento que crearía uno más se salta con `identity_cap`); un `world.asserted` solo crea identidad mientras haya menos de 1500 (`RESERVED_OBSERVED_IDENTITY` = 500 quedan para lo observado, QA, L-840).
- La retención por tiempo es un filtro de lectura del extracto de L2 (30 días), no un borrado: un borrado por reloj rompería la igualdad reconstrucción = incremental.

## Consecuencias
- Kinds nuevos `world.asserted` y `world.assert_rejected` (regla `world-facts` en `policies/routing.toml`, borrador para revisión humana, y en la tabla de referencia; `known_events.json`).
- `ak-worldmodel` entra a la lista de `lint-arch` como plano de control.
- Limitaciones conocidas: el tope de nodos de identidad depende del orden de llegada si se alcanza (solo bajo abuso); un deploy podado que reaparece con la misma clave puede guardar otra evidencia en una arista; la clave de servicio es el nombre del deployment (sin namespacing por clúster en v1). El extracto se arma en el worker con la proyección que mantiene `ak-server`: sin server, el grafo no avanza.
