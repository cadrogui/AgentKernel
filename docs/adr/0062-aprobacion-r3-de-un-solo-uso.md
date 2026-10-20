# ADR-0062 · Aprobación R3 de un solo uso, atada al artefacto y revisada por llamada

Estado: propuesta · Fecha: 2026-10-20 · Historia: H21 (QA de E6-S3) · Extiende ADR-0047, ADR-0043, ADR-0045 y ADR-0048

## Contexto
La QA de E6-S3 dejó tres hallazgos de diseño sobre la invariante 6 (H21 de `docs/status/revision-humana.md`):
- **D1.** `credential_approval_is_valid` ataba la credencial R3 al issue y al tiempo, no al artefacto aprobado. Era latente porque el worker pedía credenciales con `approval_id: None`, así que ninguna R3 salía nunca. Peor: un rol que declarara una credencial R3 quedaba `blocked` con `credential_denied` en el primer wake, antes de que el agente pudiera pedir nada.
- **D2.** Una aprobación valía en cada wake hasta `use_by`, y dentro de un wake para cualquier cantidad de llamadas con el mismo hash.
- **D3.** `pep.json` se armaba al empezar el wake: una aprobación que vencía a mitad de corrida seguía valiendo hasta el final.
- **D5** (barato): `policy.decided` decía `status: requested` antes de que existiera la fila en `approvals`, y aunque la corrida no terminara bien.

## Decisión

### 1. Usar = entregar a una corrida (D2)
- Estado nuevo `consumed` (`approved → consumed`, terminal) con `consumed_at` y `consumed_run_id` (único). La migración del enum va sola (`20261020110000`) y las funciones en `20261020110100`.
- `claim_approval_for_run(run)` (SECURITY DEFINER, concedida a la app) toma la aprobación `approved` del issue de la corrida, si sigue dentro de `use_by` y la decisión es anterior al arranque de la corrida, la pasa a `consumed` atada a esa corrida y emite `approval.consumed` (kind ya reservado por `approval.*`). Solo puede gastar una aprobación en una corrida viva de su issue: no la crea, no la alarga, no la mueve a otro issue. La guarda de `approvals` exige lo mismo también al dueño (L-067).
- El worker la llama justo después de `start_run`, antes de compilar el contexto (L2 dice qué se aprobó), de pedir credenciales y de escribir `pep.json`. Todo eso sale de lo reclamado, no de `usable_for_issue`.
- No se consume leyendo el log del PEP al terminar: ese log lo escribe el uid del agente (ADR-0045) y borrar la línea evitaría el consumo. Consumir al entregar es conservador: si la corrida muere antes de actuar, hace falta otra aprobación humana. Va con la invariante 6.
- Dentro de la corrida, el PEP relee su log (`ak_policy::pep::used_approvals`, tope de 8 MiB) y no acepta una aprobación que ya aparece en una línea `allow`. Un log ilegible o demasiado grande deja sin efecto toda aprobación (falla cerrado). La segunda llamada idéntica vuelve a ser `approval_required` (`approval_unusable: "used"`), termina la corrida y el worker pide una aprobación nueva. La consumida no se reemplaza ni revive.
- Auditoría en el host: cada línea con `approval_id` de `policy.decided` lleva `approval_use` (`first`, `repeated` o `unknown` si el id no es el entregado). No controla nada: el bloqueo ya lo hizo el PEP.

### 2. La credencial R3 se ata a la aprobación consumida, al hash y al motivo (D1)
- `credential_approval_is_valid(approval, run)`: `consumed` por esa misma corrida, mismo tenant e issue, corrida viva y arrancada después de la decisión, y antes de `use_by`.
- `credentials_issued.approval_hash` y firma nueva `issue_credential(..., p_approval_id, p_approval_hash)` (la vieja se borra). La guarda de `credentials_issued` (desde la versión de `20261019130000`, con las ramas de merge y de verificación intactas) exige para una R3: aprobación válida, `approval_hash` igual al `artifact_hash` aprobado, `reason` del catálogo igual al `risk_reason` aprobado (una aprobación IAM no abre una credencial de secretos) y `expires_at ≤ use_by`. Una credencial que no es R3 no puede llevar aprobación; `issue_credential` la descarta.
- `ak_broker::IssueRequest::approval` lleva el par `(approval_id, artifact_hash)` que el worker escribió en `pep.json`, y el broker lo usa solo si la credencial es R3.
- **Lo que la base no puede probar**: que la acción que usa la credencial sea la aprobada. La credencial se inyecta como variable de entorno al lanzar y la acción llega después. Ese tramo lo cierra el PEP: solo el wake que consumió la aprobación la recibe en `pep.json`, solo pasa ese hash, una vez y antes de `use_by`. Por eso una credencial R3 solo se pide con `AK_SANDBOX=docker`: en `host` no hay PEP y no se pide.
- **Credencial R3 en un wake sin aprobación (decisión nueva, a revisar):** el worker no la pide (`Broker::r3_reason` lee el riesgo y el motivo del catálogo) y la corrida sigue sin ella. Si el agente intenta la acción, el PEP pide la aprobación y el wake aprobado recibe la credencial. Antes ese rol quedaba bloqueado con `credential_denied` en todos sus wakes, así que una credencial R3 no se podía usar nunca.
- Si el rol declara varias credenciales R3 del mismo motivo, el wake aprobado las recibe todas. Las R3 de otro motivo tampoco se piden en ese wake (la base las negaría y la corrida aprobada quedaría `blocked`, QA de H21). Una credencial por acción aprobada queda para cuando el catálogo pueda decir qué credencial necesita cada herramienta.

### 3. El vencimiento se revisa en cada llamada (D3)
- `ApprovedArtifact` (en `pep.json`) lleva `use_by_epoch_secs` (redondeado hacia abajo). El PEP compara con el reloj en cada llamada (`decide_hook_at`, puro, con el reloj como parámetro). Una aprobación vencida a mitad de corrida vuelve a pedir (`approval_unusable: "expired"`). El reloj del contenedor es el del host y el agente no lo puede mover sin `CAP_SYS_TIME`.
- La credencial R3 vence a más tardar en `use_by` (`issue_credential` lo acota; la guarda lo exige).
- `PepConfig` sigue con `deny_unknown_fields`: un `ak-pep` viejo rechaza el `pep.json` nuevo y bloquea todo. Hay que reconstruir la imagen base (`just sandbox-build`).

### 4. `policy.decided` no dice `requested` (D5)
El pedido revalidado en el host queda como `status: "revalidated"`. La fila de `approvals` y el evento `approval.requested` los crea el cierre de la corrida si termina bien, y son la fuente de verdad.

### 5. Superficie
- API: `ApprovalState` gana `consumed`; `Approval` gana `consumed_at` y `consumed_run_id` (`docs/openapi.json`). `akctl approvals --state consumed` y `akctl approval show` muestran la corrida que la usó.
- Avisos: `approval.consumed` va al digest aunque `approval.` sea de tiempo real (es contabilidad; el humano ya vio `approval.granted`). La tarjeta de Slack de una aprobación consumida se muestra como aprobada.
- Dominio: `ApprovalState::Consumed`, `ApprovalEvent::Consume`, `Approval::consume`; `Approval::authorizes` exige `Consumed` (aprobada sin entregar no autoriza credenciales). ARCHITECTURE §6 actualizada.
- Falso: `FAKE_TOOL_REPEAT=N` en el escenario `pep` repite la misma llamada N veces.

## Consecuencias
- Criterio 2 de E6-S3 (plan cambiado): la aprobación anterior ya no pasa a `superseded` en el flujo normal, porque el wake aprobado la consumió al empezar. Queda `consumed` por esa corrida y el pedido nuevo nace sin reemplazar nada. `superseded` sigue para una aprobación no entregada (por ejemplo, un pedido nuevo antes de que un wake la reclame).
- Una aprobación consumida por un wake que no llegó a usarla (falla del proveedor, cuota, credencial denegada) exige una aprobación nueva.
- Residual: dentro de la corrida que la consumió, el agente puede borrar su log y repetir la acción aprobada con el mismo hash. Es la acción que el humano aprobó, durante su ventana de uso, en la única corrida que la recibió. Cerrarlo del todo necesita un estado del PEP que el uid del agente no pueda escribir.
- Residual (QA de H21): dos llamadas idénticas en el mismo mensaje lanzan dos `ak-pep` en paralelo; los dos releen el log antes de que el otro escriba y los dos dejan pasar la aprobación. No hace falta tocar el log ni mala intención. Misma familia que el anterior; candidato: lock exclusivo del log en `ak-pep` entre `used_approvals` y `append`.
- Residual: durante el wake aprobado la credencial R3 está en el entorno del proceso. Un comando que el clasificador no reconoce como R3 (un intérprete, un script) la puede usar con otro fin (ADR-0045, "el PEP clasifica texto"). Lo acota el TTL ≤ `use_by` y la revocación al terminar. Candidato: en una corrida con credencial R3, que el PEP niegue todo R2 `unknown`.
- Tests: `crates/broker/tests/broker.rs` (`r3_credential_is_bound_to_the_consumed_approval`, `r3_credential_needs_the_same_reason_and_a_live_window`, `approval_consumption_is_guarded_even_for_the_owner`, estructural de `issue_credential` con `v_use_by`), `crates/scheduler/tests/approvals.rs` (`the_same_hash_after_use_needs_a_new_approval`), `crates/policy/src/pep.rs` (uso único y vencimiento por llamada) y, con Docker y el PEP real, `an_approval_is_single_use_inside_and_across_wakes` y `an_r3_credential_reaches_only_the_approved_wake`.

## Pendiente de revisión humana
- Que el worker no pida (en vez de negar) una credencial R3 en un wake sin aprobación (§2).
- Consumir al entregar, no al usar (§1): una corrida que falla antes de actuar gasta la aprobación.
- Todas las R3 del mismo motivo en el wake aprobado (§2).
- `policies/` no cambió. El test de credencial R3 usa una copia temporal de `credentials.cedar` que le da `vault-admin` al rol de prueba.
