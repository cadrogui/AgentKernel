# ADR-0070 · Enriquecimiento de incidentes: paquete acotado, sin LLM, armado en el primer wake

Estado: propuesta · Fecha: 2026-10-20 · Historia: E12-S2 · Extiende ADR-0023 (ingress de alertas), ADR-0025 (L1/L2 y datos cercados), ADR-0026 (cliente de Prometheus acotado), ADR-0067 (modelo del mundo)

## Contexto
Cuando una alerta crea un issue de SRE, el agente gasta sus primeros turnos en buscar lo mismo cada vez: qué se deployó, qué cambió, qué dicen las métricas y los logs, si ya pasó antes y dónde está el runbook. E12-S2 pide que la plataforma lo junte en código (Content Enricher, invariante 1) en un `IncidentPackage` (ARCHITECTURE §8.5) de ≤ 4.000 tokens, en < 10 s y sin asientos en el ledger.

La decisión de diseño que pesa es **cuándo** se arma. Un consumidor del bus que lo arme al llegar `alert.firing` compite con el router y el worker: una alerta `critical` (clase `urgent`, sin ventana) se arrienda en la misma vuelta y `compile_context` podría correr antes de que el consumidor confirme. Esperar al paquete en `job_dispatchable` cambiaría el predicado de despacho (L-340) y demoraría todas las alertas cuando el enriquecedor no corre.

## Decisión

### 1. Se arma en el primer wake y se guarda por issue
- El worker, en `compile_context`, si el rol tiene `[context] incident = true` y el evento de origen del issue es `alert.firing` de `alertmanager` o `grafana`, busca el paquete en `incident_packages` (clave `issue_id`); si no hay, lo arma con `ak_enricher::build` y lo guarda (`ON CONFLICT DO NOTHING`: si dos workers compiten, gana el primero y el otro relee). Los wakes siguientes reusan el guardado: una sola ronda de llamadas externas por issue y el mismo dato en cada corrida.
- Así el paquete está siempre presente en el primer wake, sin carrera y sin tocar el predicado de despacho. El costo es que la primera corrida espera al armado, acotado a 10 s por código.
- Se guarda aunque una fuente haya fallado (con el motivo): reintentar en cada wake multiplicaría las llamadas externas. No hay kind nuevo: el paquete no es un evento y no despierta a nadie (invariante 2).
- Va en L2 como sección `incident` (`dato:incidente`, prioridad 140, entre el handoff y el modelo del mundo, recortable) con un encabezado que dice qué es. L0 no cambia (invariante 4): la regla base ya dice que lo cercado es dato.
- El código vive en un crate nuevo, `crates/enricher` (`ak-enricher`), del plano de control en `lint-arch` (BACKLOG lo ubicaba en `crates/rules`; el router no hace E/S externa y el paquete lo consume el worker). Depende de `ak-store`, `ak-worldmodel`, `ak-scheduler` (cliente de Prometheus) y `ak-context` (estimador de tokens); nunca de `ak-drivers`.

### 2. Contenido y fuentes
| Parte | Fuente | Tope |
|---|---|---|
| `alert` | el evento de origen: nombre, severidad, fingerprint, servicio, entorno, desde, etiquetas, `summary`/`description` | 12 etiquetas, 300 caracteres por texto |
| `runbook_ref` | anotación `runbook_url`/`runbook`/`runbook_link`; si no, procedimientos del servicio en el modelo del mundo | 3 |
| `recent_deploys` | modelo del mundo: último deploy sano y los más recientes del servicio | 5 |
| `commits_since_last_healthy` | eventos `push` (`source = github`) del repo del servicio (aristas `built_from` o `subject.repo`) posteriores al último deploy sano (o a las 24 h previas a la alerta si no hay) | 10 |
| `related_incidents` | otros incidentes del servicio en el modelo del mundo (30 días) e issues anteriores con la misma huella | 5 + 5 |
| `metrics_snapshot` | Prometheus `query_range` de la expresión de la alerta (`g0.expr` del `generatorURL`, ≤ 1.000 caracteres), desde 30 min antes de la alerta (ventana máx. 3 h, ≤ 30 puntos); se resume por serie: primero, mínimo, máximo, último | 5 series |
| `log_errors_deduped` | Loki `query_range` con `AK_ENRICH_LOKI_QUERY` (por defecto `{service="{service}"} \|~ "(?i)(error\|exception\|panic\|fatal)"`), mismas horas, 500 líneas; se normalizan (números, hex, uuids) y se agrupan con contador | 50 |

- Todo determinista: mismo log, misma proyección y mismas respuestas dan el mismo paquete. Cada línea lleva procedencia: `ev:<event_id>` para lo que sale del log o del modelo del mundo, `prometheus`/`loki` con la consulta para lo externo. Una fuente que no está configurada o falló aparece como omitida con su motivo (`no_configurado`, `timeout`, `error`, `sin_expresion`), nunca en silencio.
- CloudWatch queda fuera de v1: Loki es la única fuente de logs. Los KR por servicio de métricas fijas tampoco entran: la métrica clave es la de la propia alerta.

### 3. Topes en código
- Cada llamada externa tiene timeout propio (`AK_ENRICH_CALL_TIMEOUT_MS`, por defecto 4.000) y el conjunto un plazo total (`AK_ENRICH_DEADLINE_MS`, por defecto 8.000, máx. 9.500); las dos fuentes van en paralelo y sin transacción abierta. Como mucho una consulta a Prometheus y una a Loki por paquete. Cuerpo ≤ 1 MiB, sin redirecciones, errores sin URL (igual que ADR-0026). Las plantillas solo reciben valores que pasan `valid_key` (sin comillas ni barras invertidas).
- Tamaño: el texto se mide con `HeuristicEstimator` y, si pasa de 4.000 tokens, se recortan en orden logs, series, commits e incidentes hasta entrar; el JSON guardado tiene un CHECK de 64 KiB.
- Datos de terceros (mensajes de commit, líneas de log, anotaciones, etiquetas): primero se redactan (patrones de credenciales + el redactor del entorno de la corrida, que el worker pasa como función), después se recortan (L-710) y al final van cercados en L2 (`Section::fenced`).

### 4. Configuración del worker
`AK_PROMETHEUS_URL` (la misma de objetivos), `AK_LOKI_URL`, `AK_ENRICH_LOKI_QUERY`, `AK_ENRICH_CALL_TIMEOUT_MS`, `AK_ENRICH_DEADLINE_MS`. Sin Prometheus ni Loki el paquete se arma igual con lo del log y el modelo del mundo.

## Consecuencias
- Las reglas `incident-critical` e `incident` de las dos tablas de ruteo usaban `body = "{payload.summary}"`, campo que el ingress de Alertmanager nunca escribe (el resumen va en `payload.annotations.summary`): una plantilla con un campo ausente hace que la regla no aplique, así que ninguna alerta real creaba issue. Se quitó el `body` y los `summary` apuntan a `payload.annotations.summary` (`policies/routing.toml` queda como borrador para revisión humana). Test: `real_alertmanager_alerts_create_issues`.
- Migración `20261021020000_incident_packages` (la app tiene SELECT e INSERT; nadie la actualiza).
- El rol `sre` necesita `[context] incident = true` para recibirlo: es un cambio en `roles/` y queda para revisión humana (invariante 7). El costo en tokens se medirá como experimento (E13-S2).
- Sin worker no hay paquete; sin `ak-server` el modelo del mundo no avanza y el paquete trae menos deploys.
- Si `fit` no pudiera bajar de 4.000 tokens (hoy imposible: la parte fija de la alerta está acotada muy por debajo), el CHECK de `incident_packages.tokens` rechazaría el guardado y la corrida seguiría sin paquete, con el error en el log.
- Limitaciones: el resumen de métricas es del momento del primer wake; el agente que quiera más actual consulta él. La normalización de logs es heurística.
