# Status · Sprint 0 (Fase 0 · Fundaciones y baseline)

- Ventana: lunes 2026-10-05 → viernes 2026-10-16 (dos semanas, `docs/ROADMAP.md:3`).
- Compromiso: 22 puntos (E0-S1 3 + E0-S2 3 + E0-S3 5 + E0-S4 3 + E0-S5 5 + E0-S6 3), igual a `docs/ROADMAP.md:11`.
- Salida de fase: `docs/evals/baseline.md` con el baseline documentado (`docs/ROADMAP.md:13`).
- Mantiene este archivo: agente PM. Fuente de las historias: `docs/BACKLOG.md:38-110`.
- Última actualización del tablero: 2026-10-06 (mañana), sobre main en `5dcbee2`.

## Resumen

| Historia | Título | Pts | Depende de | Estado | Responsable |
|---|---|---|---|---|---|
| E0-S1 | Workspace, CI y guardas de arquitectura | 3 | — | cerrado | coder |
| E0-S2 | Postgres, migraciones y entorno de desarrollo | 3 | E0-S1 | cerrado | coder |
| E0-S3 | Dominio y máquinas de estado | 5 | E0-S1 | cerrado | coder |
| E0-S4 | Observabilidad base | 3 | E0-S2 | cerrado | coder |
| E0-S5 | Baseline de tokens con Paperclip + RTK | 5 | — (manual) | pendiente (sin empezar) | humano (+ coder para el script) |
| E0-S6 | Imagen base del sandbox | 3 | E0-S1 | cerrado | coder |

Puntos: **17/22 cerrados** · 0 en curso · 5 pendientes (E0-S5, del usuario). Todas las historias de código de S0 pasaron QA y están en main.

Además se adelantaron 7 historias de fase 1 (36 pts) en forma de esqueleto vertical; ver "Adelantadas (esqueleto vertical)".

Números al cierre de la noche del 2026-10-06:
- Tests: 182 en verde en main (registro de la bitácora; el repo tiene 186 atributos de test). Pasan las 5 recetas (`lint`, `lint-arch`, `lint-arch-selftest`, `test`, `demo`).
- QA: 16 rondas para 8 entregas. E0-S2, E0-S3 y E0-S4 pasaron a la primera. E0-S1, E0-S6 y ledger/drivers necesitaron 2 rondas; la integración del esqueleto, 3; store/scheduler, 4.
- ADR nuevos: 0014 (Issue vs Job), 0015 (imagen del sandbox), 0016 (Postgres de tests con compose), 0017 (telemetría compartida), 0018 (esqueleto vertical).

Estados válidos: `pendiente` · `en curso` · `en QA` · `cerrado` · `bloqueado`.

## Tablero por historia

### E0-S1 · Workspace, CI y guardas de arquitectura
- Puntos: 3 · Estado: **cerrado** (commits `8fad199`, `11b3001`, `48b438f`) · QA: 2 rondas
- Criterios de aceptación:
  - [x] `just test` en clon limpio. CI escrito (`.github/workflows/`), **verificado solo de forma estática**: sin remoto no corre en vivo (P1, decisión del usuario).
  - [x] `just lint-arch` falla con crate y línea; también falla si `cargo tree` falla y compara hosts sin distinguir mayúsculas.
  - [x] CODEOWNERS cubre `policies/`, `roles/`, `infra/versions.toml`, lint-arch, `.github/workflows/` y `justfile`. Verificado de forma estática.
- Pendientes no bloqueantes: confirmar el handle de GitHub para CODEOWNERS; decidir si `ak-server` y `gateway` cuentan como plano de control en lint-arch (R1).

### E0-S2 · Postgres, migraciones y entorno de desarrollo
- Puntos: 3 · Estado: **cerrado** (`b7d057d`, ADR-0016) · QA: 1 ronda
- Criterios de aceptación:
  - [x] `just migrate` dos veces: la segunda no aplica nada y sale 0.
  - [x] `#[sqlx::test]` sobre el Postgres efímero de compose (ADR-0016 resuelve R4).
  - [x] `/health` responde 200. Medido entre 17 y 63 s desde un clon limpio; el caso de 63 s fue con pull de imagen y la máquina cargada.
- Deuda baja: `name` fijo en el compose, `postgres:16-alpine` sin digest, un rechazo de conexión aparece como "pool timed out".

### E0-S3 · Dominio y máquinas de estado
- Puntos: 5 · Estado: **cerrado** (`ff6abc3`, ADR-0014) · QA: 1 ronda
- Criterios de aceptación:
  - [x] `Issue` en `done` + `lease()` → `Err(InvalidTransition)`.
  - [x] Proptest de secuencias válidas.
  - [x] `Approval` con hash distinto → `superseded`.
- Deuda de tests: `authorizes(otro_hash)` desde `approved` sin `evaluate` (la mutación sobrevive); serde sin fijar en `Usage`, `Approval` y `Job`.

### E0-S4 · Observabilidad base
- Puntos: 3 · Estado: **cerrado** (`d88d6d2`, ADR-0017) · QA: 1 ronda
- Criterios de aceptación:
  - [x] Spans `ingress`, `rules`, `scheduler` bajo el mismo `correlation_id`, sobre un pipeline stub (R10). La propagación a columnas de la base pasa a E1-S2.
  - [x] `/metrics` con `wakes_idle_total` y `cache_hit_ratio` (serie `role="none"`, R11).
- Deuda baja: `runs_without_progress` sin sufijo `_total`; un `OTEL_EXPORTER_OTLP_ENDPOINT` mal escrito impide arrancar; shutdown de 5 s con un collector colgado; `https://` falla sin mensaje claro.

### E0-S5 · Baseline de tokens con Paperclip + RTK
- Puntos: 5 · Estado: **pendiente, sin empezar** · Responsable: **humano** (+ coder para el script de `crates/evals`)
- Criterios de aceptación:
  - [ ] `docs/evals/baseline.md` con metodología, tokens ponderados por issue entregado y tasa de éxito; datos crudos en `evals/baseline/` (`BACKLOG.md:96`).
  - [ ] Cálculo reproducible con un script en `crates/evals` (`BACKLOG.md:97`).
- Decisiones ya tomadas: "entregado" = PR mergeado + CI verde + sin revert en 48 h (P3); tabla de precios congelada en `evals/baseline/prices.toml` (P4).
- Estado real: el directorio `evals/` todavía no existe (ni `evals/issues/` ni `evals/baseline/prices.toml`). La corrida tenía que arrancar el **jueves 2026-10-08** para cerrar en S0. Ver "Qué tiene que hacer el usuario y cuándo".

### E0-S6 · Imagen base del sandbox
- Puntos: 3 · Estado: **cerrado** (`6f31189`, `50bb2a5`, ADR-0015) · QA: 2 rondas
- Criterios de aceptación:
  - [x] Builds reproducibles: sha256 por binario contra `infra/versions.toml` y base fijada por digest (R12).
  - [x] Escaneo de secretos (gitleaks) limpio.
  - [x] Filtro de Terraform conserva `destroy`/`replace` y el resumen. Con rtk 0.46.0 no se pueden combinar `keep_lines_matching` y `tail_lines` (L-010); queda en D1.
- Diferido por el usuario: kubectl fuera de la imagen (D2) y Terraform vs OpenTofu más la doc de `tail_lines` (D1).

## Adelantadas (esqueleto vertical)

A pedido del usuario se adelantó el circuito mínimo de punta a punta: `akctl issue create` → scheduler → lease → corrida del driver de Claude Code → asiento en el ledger → verificador mínimo → issue `done`. Está en main (`a341880`) con ADR-0018. Todo se probó con un `claude` falso: **el modelo real no se ejecutó nunca**. `just demo` corre el circuito y `akctl status` muestra el resultado (issue `done`, 2 asientos, 15.533 tokens ponderados).

Estas historias siguen en `pendiente` en el roadmap porque no cumplen todos sus criterios. El estado real de cada una:

| Historia | Pts | Sprint en roadmap | Criterios cubiertos | Qué falta para cerrarla completa |
|---|---|---|---|---|
| E1-S1 · Event log append-only | 5 | S1 | 3/3 (dedupe, UPDATE rechazado, 10.000 appends sin huecos) | Nada de sus criterios. Se puede cerrar con un QA formal. La propagación de `correlation_id` a columnas es de E1-S2. |
| E2-S3 · Cola con leases | 8 | S2a | 4/4 con tests (20 workers × 1.000 jobs, lease vencido, `max_attempts` → `failed` + `job.failed`, heartbeat de 2 h con reloj simulado) | Depende de E1-S5 (outbox), que no existe: los eventos se escriben directo. Cerrar cuando exista el outbox, o aceptar la dependencia como cumplida. |
| E2-S5 · Cero wakes sin trabajo | 3 | S2a | 2/3 (issue sin cambios no crea job; `runs_without_progress{role}`) | **Soak real de 24 h** sin eventos. Hoy se prueba con reloj simulado (`a_day_without_events_creates_no_runs`). |
| E4-S1 · Puerto, Bridge y fábrica | 5 | S2b | 3/3 (`subscription + own_loop` falla nombrando el perfil, tenant no interno rechazado, sin `cache_ttl_1h` → `false`) | Ningún criterio pendiente. Falta un rol real en `roles/` para usar la fábrica en serio. |
| E4-S2 · Arnés Claude Code CLI | 8 | S2b | 1/4, y solo con el `claude` falso (uso por turno = totales del `result`, ambos en el ledger) | (a) **Prefijo del primer turno ≤ 15k**: requiere la primera corrida real. (b) **Hook de RTK**: requiere E3-S3. (c) **Handoff al llegar a `max_turns`**: hoy cierra `finished/max_turns` sin handoff, que llega con E4-S4. (d) Corre en el host sin sandbox, cuando la historia depende de E3-S1. |
| E4-S5 · Proveedor suscripción | 2 | S2b | 1/2 (sin login, el health check falla con motivo claro) | La pausa por `subscription_quota` vive **en memoria** y la "notificación" es el evento `role.paused`. Faltan la pausa persistida (E5-S2) y la notificación por canal (E7-S3). Además, el mensaje de límite de la CLI real no se probó. |
| E5-S1 · Uso canónico y tokens ponderados | 5 | S3a | 3/3 (fórmula = 40.000, `price_version` congelado, local con costo 0) | `policies/prices.toml` sigue como **BORRADOR**. Se cierra cuando el usuario lo revise (D3, invariante 7). |

Total adelantado: 36 puntos. Dos historias ya cumplen todos sus criterios (E1-S1, E4-S1) y una más los cumple salvo la revisión humana (E5-S1). Las otras cuatro dependen de trabajo de fase 1 (E1-S5, E3-S1, E3-S3, E4-S4, E5-S2, E7-S3) o de la primera corrida real.

Riesgos aceptados mientras no exista el sandbox (E3), según ADR-0018: el agente corre con el mismo uid que el worker, así que puede leer fuera de su `cwd` y `HOME`, vaciar su spool (asentaría 0) o escribir un `pgid` falso. La recuperación no confía en el spool: toma el máximo contra el stream y no toca corridas vivas. Deuda R2, barata: guardar el pgid en `runs` y el uso medido en vivo en la base.

## Orden de ejecución

S0 terminó la parte de código el 2026-10-06, diez días antes del cierre de la ventana. Queda:

1. **E0-S5** (usuario). Es la única historia abierta de S0 y la salida de fase depende de ella.
2. **Primera corrida real** del esqueleto, cuando el usuario decida dónde corre la CLI. Desbloquea el criterio de prefijo ≤ 15k de E4-S2 y valida `--setting-sources=` vacío y las flags ocultas en 2.1.285.
3. **Revisiones humanas diferidas**: D3 (`prices.toml`), D2 (`versions.toml`), D1 (Terraform), el rol real en `roles/`.
4. Planificar S1 descontando lo adelantado (E1-S1 ya cumple sus criterios).

### E0-S5 · Qué tiene que hacer el usuario y cuándo

La corrida dura una semana dentro de un sprint de dos (`docs/ROADMAP.md:11`). Para cerrar en S0 tiene que empezar el **jueves 2026-10-08**, terminar el **jueves 2026-10-15** y dejar el viernes 16 para el informe. Al 2026-10-06 no hay nada preparado, así que el margen son dos días.

1. **Martes 6 – miércoles 7: elegir el set.** 20 a 30 issues reales de tus repos, variados (bugs, features chicas, infra). Sanitizarlos (sin secretos, datos de clientes ni nombres internos sensibles) y guardarlos en `evals/issues/`, uno por archivo. El mismo set se usa en E9-S3 y E13.
2. **Miércoles 7: montar Paperclip.** Fijar el commit de `paperclipai/paperclip`, activar `skipTimerWhenNoActionableWork` y los topes diarios de corridas y costo (`docs/reference/paperclip.md:21`). RTK `0.46.0` y Claude Code `2.1.285`, las mismas versiones de `infra/versions.toml`. Copiar la tabla de precios a `evals/baseline/prices.toml`.
3. **Jueves 8 – jueves 15: correr una semana sin tocar la configuración.** Exportar a diario el uso por corrida (input, cache write 5 min y 1 h por separado, cache read, output, modelo) a `evals/baseline/`. Anotar los wakes ociosos.
4. **Viernes 16: informe** en `docs/evals/baseline.md`. El coder agrega el script de recálculo en `crates/evals`.

Si no arranca el jueves 8, S0 cierra con 17/22 y E0-S5 pasa a correr en paralelo con S1. No bloquea código, pero sí el gate del MVP (E9-S3).

## Riesgos y preguntas abiertas

Ordenadas por urgencia. "P" = pregunta que necesita decisión humana; "R" = riesgo o inconsistencia que el coder puede resolver con un criterio explícito.

### Estado al 2026-10-06 (mañana)

Abiertos, en orden de urgencia:

| Id | Tema | Quién | Fecha límite |
|---|---|---|---|
| Corrida real | Dónde corre la CLI (host con `HOME` aislado, ya implementado, o sandbox E3) y los pasos de la bitácora del 2026-10-06 | usuario | antes del 2026-10-15 (Haiku 4.5) |
| E0-S5 | Baseline: set de issues, Paperclip, una semana de corrida | usuario | arranque el 2026-10-08 |
| D3 | Revisar `policies/prices.toml` (BORRADOR) | usuario | antes de la corrida real |
| Rol real | Primer `roles/*.toml` revisado (formato en `roles/demo.toml.example`) | usuario | antes de la corrida real |
| Haiku 4.5 | Se retira "not sooner than 2026-10-15"; la CLI lo usa en llamadas auxiliares y está en `prices.toml` | usuario + coder | 2026-10-15 |
| D2 | Confirmar `infra/versions.toml` PROVISIONAL (digest, sha256, kubectl) | usuario | antes de E3-S1 (S2b) |
| D1 | Terraform vs OpenTofu, filtro de RTK y `tail_lines` (R14, R15) | usuario | antes de E3-S3 (S2b) |
| Flags ocultas | `--system-prompt-file`, `--append-system-prompt-file` y `--max-turns` no salen en `--help` de 2.1.285 (`docs/reference/claude-code-headless.md:41-52`, L-054) | coder | revisar con `strings` en cada bump de la CLI |
| Mismo uid | Sin sandbox el agente puede leer fuera de su `cwd`/`HOME`, vaciar el spool o falsear el `pgid` (ADR-0018) | coder | hasta E3-S1 |
| P1 | Sin remoto: CI y CODEOWNERS verificados solo de forma estática | usuario | cuando haya remoto |
| R1 | ¿`ak-server` y `gateway` cuentan como plano de control en lint-arch? | usuario | sin urgencia |

Resueltos: P2 (provisional, sigue como D2), P3, P4, R4 (ADR-0016), R7 (ADR-0014), R10 y R11 (ADR-0017), R12 (ADR-0015). R2, R3, R5, R6, R8, R9, R13 y R16 se resolvieron en la implementación o quedaron como deuda baja registrada en la bitácora.

El análisis original del 2026-10-05 sigue abajo como referencia.

### Bloqueantes de esta semana (análisis del 2026-10-05)

- **P1 · Sin remoto ni proveedor de CI.** `README.md:25` dice "Repo git local, sin remoto" y `git remote -v` está vacío. Los criterios `BACKLOG.md:49` (CI < 10 min) y `BACKLOG.md:51` (CODEOWNERS exige revisión) no se pueden verificar sin un remoto con CI y branch protection. Falta decidir GitHub o GitLab (GitLab entra recién en E12-S1). Decisión de infraestructura, va como ADR antes de que E0-S1 cierre. Mientras tanto E0-S1 puede llegar a `en QA` con CI escrito pero no ejecutado, y quedar `bloqueado` en esos dos criterios.
- **P2 · `infra/versions.toml` no existe y ninguna herramienta tiene versión fijada.** Lo exigen `CLAUDE.md:12`, `docs/reference/herramientas-externas.md:3`, `LEARNINGS.md:24` (L-001) y `BACKLOG.md:102,107`. Hay que fijar: Claude Code CLI, RTK, gh, kubectl, terraform, imagen base (por digest), y para fases futuras Graphify y Limceron. Valores locales de hoy como punto de partida: `claude 2.1.285`, `rtk 0.46.0`, `gh 2.100.0`, `terraform 1.5.7`, `psql 16.13`; `kubectl` no está instalado. Además Paperclip (para E0-S5) tampoco tiene versión anotada en ningún lado. Como el archivo cae bajo CODEOWNERS (`BACKLOG.md:51`), el primer valor lo tiene que aprobar un humano.
- **P3 · Qué es "issue entregado" en el baseline.** `BACKLOG.md:94,96` pide tasa de éxito, pero los verificadores (E8) no existen y Paperclip no la mide. El gate del MVP compara contra este número "con tasa de éxito igual o mayor" (`BACKLOG.md:633`), así que la definición tiene que ser la misma que usarán los verificadores después. Propuesta: PR mergeado con CI verde y sin revert en 48 h. Decisión humana antes del jueves 8.
- **P4 · Tabla de precios para el baseline.** La fórmula necesita `r_out` de una tabla versionada (`docs/adr/0010-tokens-ponderados.md:9`, `ARCHITECTURE.md:286-287`), pero `policies/prices.toml` llega recién con E5-S1 (`BACKLOG.md:382`). También necesita separar cache write de 5 min y de 1 h; hay que comprobar que los datos de uso que exporta Paperclip/la CLI traen ese desglose. Propuesta: el baseline congela su propia tabla en `evals/baseline/prices.toml` y E5-S1 la adopta. Va por PR humano (invariante 7, `CLAUDE.md:22`).

### Ambigüedades en criterios de E0 (resolver antes de implementar cada historia)

- **R1 · Alcance de `lint-arch` (E0-S1).** `BACKLOG.md:50` dice "una dependencia o un string" sin aclarar si son dependencias directas o transitivas. Según ADR-0013 (`docs/adr/0013-monolito-modular.md:9`), `ak-server` incluye `gateway`, que por diseño reenvía a proveedores (`ARCHITECTURE.md:137`). Si el check mira transitivas desde los binarios, falla siempre. Criterio propuesto: solo los 8 crates de `CLAUDE.md:16`, dependencias directas de su `Cargo.toml` más strings en `src/`, con `gateway`, `drivers` y los binarios fuera de la lista.
- **R2 · Composición de los binarios, contradictoria.** `ARCHITECTURE.md:407-408` pone en `ak-server` "api + ingress + rules + scheduler + policy" y en `ak-worker` "supervisor + drivers + context + verifiers". ADR-0013 (`0013-monolito-modular.md:9`) agrega `broker`, `ledger` y `gateway` al server y `procedures` al worker. Manda el ADR; hay que corregir `ARCHITECTURE.md §11`.
- **R3 · Crates vacíos de fases futuras (E0-S1).** `BACKLOG.md:47` pide todos los crates de §11, incluidos `gateway` (fase 3) y `wasm-host` (fase 4, ADR-0012 los difiere). Choca con "sin features especulativos" de `CLAUDE.md`. Costo bajo pero son crates que CI compila en cada commit sin aportar nada. Además "vacíos salvo `lib.rs`" no aplica a `ak-server`/`ak-worker`, que necesitan `main.rs`. Para el coder: crear los binarios con `main.rs` y decidir si `wasm-host` entra ahora.
- **R4 · `#[sqlx::test]` no levanta contenedores (E0-S2).** `BACKLOG.md:62` pide que use "un contenedor efímero", pero `#[sqlx::test]` crea una base nueva en el servidor de `DATABASE_URL`; no arranca contenedores. Las opciones son un service container de Postgres en CI (y `#[sqlx::test]` aísla por base) o `testcontainers` sin `#[sqlx::test]`. El alcance (`BACKLOG.md:59`) menciona ambos. Hay que elegir una. Si se usan las macros `query!`, también hace falta `SQLX_OFFLINE`/`.sqlx` en CI. Además `sqlx-cli` no está instalado localmente.
- **R5 · `/health` sin dueño (E0-S2).** `BACKLOG.md:63` exige `GET /health` en el 8080, pero el crate `api` (axum) entra en E9-S1. E0-S2 tiene que levantar un axum mínimo en `ak-server`; conviene dejarlo explícito para no adelantar E9-S1.
- **R6 · Qué tablas crea la primera migración (E0-S2).** El alcance no lo dice. El modelo completo está en `ARCHITECTURE.md:242-262` y el event log es de E1-S1. Propuesta: una migración inicial mínima (extensiones, esquema) para probar `just migrate` idempotente, sin adelantar tablas de fase 1.
- **R7 · `lease()` sobre `Issue` vs leases en `jobs` (E0-S3).** `BACKLOG.md:73` llama `lease()` sobre `Issue`, pero el modelo de datos pone `lease_until` y `worker_id` en `jobs` (`ARCHITECTURE.md:252`). El diagrama de `ARCHITECTURE.md:211-226` no dice a qué entidad pertenece, y `Job` no tiene máquina de estados definida en ningún lado aunque está en el alcance (`BACKLOG.md:71`). Hay que decidir si el diagrama es del `Issue` (y `Job` replica `queued/leased`) o al revés. Es un cambio de contrato: ADR corto o nota en §6 antes de implementar.
- **R8 · "Nunca dos estados terminales consecutivos" no está definido (E0-S3).** `BACKLOG.md:74`. Si terminal es "sin transiciones salientes", la propiedad se cumple trivialmente. Además `blocked` vuelve a `queued` (`ARCHITECTURE.md:225`), así que no es terminal, y `paused` tampoco. Falta listar qué estados son terminales por entidad (Issue: `done`, `failed`; Run: `finished`, `failed`, `aborted_budget`; Approval: `approved`, `rejected`, `expired`, `superseded`?) y reescribir la propiedad para que pruebe algo, por ejemplo "ninguna transición sale de un terminal".
- **R9 · `superseded` desde qué estados (E0-S3).** `BACKLOG.md:75` no dice si un `Approval` ya `approved` puede pasar a `superseded` cuando cambia el hash. Por el invariante 6 (aprobación atada al hash) debería poder, y la credencial R3 no debería emitirse. Tampoco está clara la diferencia entre `expired` (`ARCHITECTURE.md:240`) y "el timeout rechaza" (invariante 6, `ARCHITECTURE.md:219`).
- **R10 · E0-S4 pide spans de componentes que no existen.** `BACKLOG.md:85` exige spans `ingress`, `rules`, `scheduler` desde un webhook, pero esos crates se implementan en E1 y E2 (S1, S2a). En S0 solo se pueden emitir spans de un pipeline stub. Propuesta: aceptar spans con esos nombres sobre un handler de prueba y dejar el test real para E1-S2. El objetivo (`BACKLOG.md:82`) habla de llegar "hasta el asiento del ledger", que es de E5.
- **R11 · `cache_hit_ratio{role}` sin roles (E0-S4).** `ARCHITECTURE.md:428` define la métrica con etiqueta `role`. Un gauge con etiqueta no aparece en `/metrics` hasta que existe un valor de etiqueta, y `roles/` todavía no existe. Para cumplir `BACKLOG.md:86` hay que registrar una serie inicial (por ejemplo `role="none"`) o exponerla sin etiqueta por ahora. Tampoco está definido a dónde exporta OTLP en dev: no hay collector en el alcance de E0-S2.
- **R12 · "Digest" de herramientas vs `--version` (E0-S6).** `BACKLOG.md:107` habla de digest pero da como ejemplo la salida de `--version`, que no prueba reproducibilidad del binario. Propuesta: comparar sha256 de los binarios instalados más la salida de `--version`, con la imagen base fijada por digest.
- **R13 · `rtk init` vs settings explícitos (E0-S6 vs E3-S3/E4-S2).** `BACKLOG.md:105` pide `rtk init` para el usuario del contenedor, pero el arnés corre con `--setting-sources ""` y settings por archivo (`BACKLOG.md:283,332`; `docs/reference/claude-code-headless.md:23`). `rtk init` global escribe hook y un `RTK.md` en la config del usuario. Con settings ignorados no sirve, y si se cargan por error agranda L0 (L-001, `LEARNINGS.md:21-26`). Hay que definir qué modo de `rtk init` se usa, o que E0-S6 solo instale el binario y los filtros y deje el hook a E3-S3.
- **R14 · Resumen final del plan de Terraform (E0-S6).** `BACKLOG.md:109` dice "el resumen final" y E3-S3 dice "las últimas 15 líneas" (`BACKLOG.md:287`). Usar 15 en ambos. Además hay que verificar que la versión fijada de RTK soporta `keep_lines_matching` y `tail_lines` en filtros TOML (`herramientas-externas.md:13`, L-003).
- **R15 · Herramientas de la imagen sin decidir (E0-S6).** No está definido el método de instalación de Claude Code CLI (npm, que arrastra Node, o instalador nativo), ni qué escáner de secretos se usa (gitleaks, trufflehog), ni si va Terraform (licencia BSL desde 1.6; la 1.5.7 local es la última MPL) u OpenTofu. Las tres son decisiones que conviene dejar en `versions.toml` o en un ADR corto.
- **R16 · Script de E0-S5 depende de E0-S1.** `BACKLOG.md:90` dice "Depende de: nada", pero el criterio `BACKLOG.md:97` necesita `crates/evals`, que crea E0-S1. No bloquea la corrida, solo el cierre.

### Decisiones que piden ADR antes de implementar (`CLAUDE.md:30`)

| Tema | Bloquea | Origen |
|---|---|---|
| Hosting del repo y proveedor de CI (GitHub/GitLab) | cierre de E0-S1 | P1 |
| Entidad dueña de la máquina de estados `queued/leased` (Issue vs Job) | E0-S3 | R7 |
| Estrategia de tests de integración (service container vs testcontainers) | E0-S2 | R4 |
| Definición de "issue entregado" (compartida por baseline, E8 y E9-S3) | E0-S5 | P3 |
| Terraform vs OpenTofu en el sandbox | E0-S6 | R15 |

## Bitácora

### 2026-10-05
- Apertura del sprint 0. Tablero creado con las seis historias de `docs/BACKLOG.md:42-110` (22 pts, igual a `docs/ROADMAP.md:11`).
- E0-S1 `en curso` (coder): ya hay `Cargo.toml` de workspace y los directorios de los 22 crates; faltan `justfile`, CI, pre-commit, CODEOWNERS y `lint-arch`. El resto `pendiente`.
- E0-S5 tiene que arrancar la corrida a más tardar el 2026-10-08 para cerrar dentro del sprint. Antes, el usuario tiene que responder P3 (qué es "entregado") y P4 (tabla de precios del baseline).
- Riesgo principal del sprint: sin remoto (P1) ni `infra/versions.toml` (P2), E0-S1 y E0-S6 no pueden cerrar todos sus criterios.
- Se registraron 4 preguntas para el humano y 16 riesgos o ambigüedades con cita a archivo y línea. `docs/ROADMAP.md` sigue marcando S0 como `pendiente`; el coordinador debería pasarlo a `en curso`.

### 2026-10-05 (decisiones del usuario)
- E0-S1 en QA (commit `8fad199`).
- P3 resuelta: "issue entregado" = PR mergeado + CI verde + sin revert en 48 h (`docs/evals/README.md`).
- P4 resuelta: tabla de precios congelada en `evals/baseline/prices.toml`.
- P2 resuelta en forma provisional: `infra/versions.toml` con las versiones observadas (claude 2.1.285, rtk 0.46.0, gh 2.100.0, terraform 1.5.7). kubectl sigue pendiente. E0-S6 las fija con digest.
- R7 resuelta: ADR-0014 (el Issue tiene la máquina de §6; el Job, el ciclo del lease).
- P1 (remoto): repo solo local por decisión del usuario. CI y CODEOWNERS se verifican estáticamente; la verificación en vivo queda pendiente hasta que haya remoto.
- R15 (Terraform vs OpenTofu) sigue abierta; no bloquea porque terraform 1.5.7 es MPL.

### 2026-10-05 (decisiones diferidas por el usuario, "para el final")
- **D1 · Terraform:** queda para el final del plan todo lo relativo a Terraform: el filtro de RTK de E0-S6 (rtk 0.46.0 no combina `keep_lines_matching` con `tail_lines`; el filtro actual conserva destroy/replace y el resumen, ver L-010 en la rama de E0-S6), si E3-S3 lo acepta y la elección Terraform vs OpenTofu (R15). Mientras tanto, E0-S6 se mergea con el filtro tal como está.
- **D2 · `infra/versions.toml`:** queda para el final la revisión humana (invariante 7) de los campos nuevos `[sandbox] base-image` (digest) y `[sha256.*]`, y la confirmación de las versiones provisionales. Se mergea marcado PROVISIONAL.

### 2026-10-05 (QA de E0-S6)
- QA devolvió E0-S6. Pasan los tres criterios (reproducibilidad, sin secretos, filtro de Terraform), pero hay defectos. Se devuelven al coder: D1 (el agente puede reemplazar el filtro de RTK y desactivarlo), D5 (falsos descartes de gitleaks), D6 (frontend del Dockerfile sin digest) y D7 (cabos sueltos).
- Se suman a las diferidas: kubectl fuera de la imagen (va con D2, versiones); docs de `tail_lines` en `BACKLOG.md:287`/R14 y variantes `terraform -chdir`/`terraform show` sin filtro (van con D1, Terraform).

### 2026-10-05 (E0-S6 cerrada)
- E0-S6 **cerrada** y mergeada a main. Pendientes diferidos por el usuario: kubectl (D2) y la doc de `tail_lines` en `BACKLOG.md:287` (D1).
- **Riesgo para E3-S3 (de QA):** con `HOME=`, `XDG_CONFIG_HOME=`, `XDG_DATA_HOME=`, `RTK_NO_TOML` o `RTK_TRUST_PROJECT_FILTERS` en el propio comando, RTK vuelve a su filtro de serie y pierde destroy/replace. El hook de E3-S3 tiene que rechazar esas asignaciones, o la seguridad R3 no debe depender de RTK (que la política lea `terraform show -json`).

### 2026-10-06 (QA de E0-S1, E0-S2 y E0-S3)
- E0-S1: QA la devolvió por un defecto (lint-arch daba OK si `cargo tree` fallaba). Lo corrigió el coordinador: la guarda ahora falla si `cargo tree` falla, compara hosts sin distinguir mayúsculas, y CODEOWNERS cubre lint-arch, `.github/workflows/` y `justfile`. Pendientes no bloqueantes: confirmar el handle de GitHub (el email de los commits es `cadrogui@gmail.com`) y decidir si `ak-server`/`gateway` cuentan como plano de control en lint-arch. **Cerrada.**
- E0-S3: **cerrada**. Deuda de tests: `authorizes(otro_hash)` desde `approved` sin `evaluate` (la mutación sobrevive) y serde sin fijar en `Usage`, `Approval` y `Job`. Preguntas abiertas para E2-S3, anotadas en ADR-0014: cancelación humana → `blocked` en vez de `queued`; `aborted_budget` → `paused`; falla de infraestructura = lease vencido.
- E0-S2: **cerrada**. `/health` responde en 17–63 s desde un clon limpio (63 s con el pull de la imagen y la máquina cargada). Bajos: el compose tiene `name` fijo, `postgres:16-alpine` sin digest, y un rechazo de conexión aparece como "pool timed out".

### 2026-10-06 (merges y siguiente tanda)
- En main: E0-S1 (con el fix de lint-arch), E0-S3, E0-S2 y E0-S6. ADR de compose renumerado a 0016; entradas de LEARNINGS renumeradas (S3 → L-016..018, S2 → L-019..021). 35 tests en verde.
- Coders en curso, cada uno en su worktree: (a) E1-S1 + E2-S3 + E2-S5 (store/scheduler); (b) E5-S1 + E4-S1 + E4-S2 + E4-S5 (ledger/drivers, `claude` falso, sin llamar al modelo); (c) E0-S4.
- Siguiente: integración del worker (lease → corrida → asiento → transición) y CLI mínima para crear issues; test de punta a punta con `claude` falso.
- **Decisión del usuario pendiente para la primera corrida real:** dónde corre la CLI (host aislado o sandbox Docker con credenciales de suscripción). El clasificador de permisos bloqueó ejecutarla sin supervisión en el host.

### 2026-10-06 (E0-S4 cerrada)
- E0-S4 **cerrada** y mergeada (QA ok). Deuda baja: `runs_without_progress` sin sufijo `_total` (promtool lo marca; conviene renombrarlo en BACKLOG/ARCHITECTURE antes de que haya dashboards); un `OTEL_EXPORTER_OTLP_ENDPOINT` mal escrito impide arrancar; el shutdown espera 5 s con un collector colgado; `https://` falla sin mensaje claro (no hay TLS); la serie `role="none"` queda para siempre. La propagación del `correlation_id` a columnas de la base se difiere a E1-S2 (ADR-0017).
- **S0: todas las historias de código cerradas.** Solo falta E0-S5 (baseline manual, usuario).

### 2026-10-06 (QA de store/scheduler)
- QA devolvió E1-S1/E2-S3/E2-S5. Los criterios pasan en la letra, pero hay dos defectos altos: (1) el rol de la app se aplica con SET ROLE sobre una sesión del dueño, así que se pueden reescribir `events` y crear huecos en `seq`; (2) `wakes_idle_total` no puede subir nunca (cuenta un caso imposible), y verifying→queued no tiene tope. Además, medios: falta el índice único de jobs activos por issue, falta el test de la rama `queued` y se pierden eventos que llegan durante un lease. Devuelto al coder.
- El selftest de lint-arch estaba en rojo en main desde el merge de E0-S3 (esperaba un número de línea fijo). Lo corrigió el coordinador (48b438f, L-044).

### 2026-10-06 (ledger/drivers entregado)
- El coder entregó E5-S1, E4-S1, E4-S2 y E4-S5 (rama `worktree-agent-a4cdc91c5ec34efbc`). Está en QA. No se invocó el modelo real; todo se probó con el `claude` falso.
- Pendientes de integración: las dos ramas del esqueleto crean una migración con el mismo timestamp `20261006120000` (sqlx usa el timestamp como versión); al mergear se renombra la de ledger. Falta además la FK `ledger_entries.run_id → runs.id`, que entra en una migración posterior.
- **D3 (revisión humana, invariante 7):** `policies/prices.toml` entra como BORRADOR, con los precios oficiales consultados el 2026-10-06. Lo revisa el usuario.

### 2026-10-06 (QA de ledger/drivers)
- QA devolvió E5-S1/E4-S1/E4-S2/E4-S5. Los criterios verificables pasan y los precios coinciden con la página oficial. Defectos devueltos al coder:
  - D1: la suscripción deja pasar variables de otros proveedores (podría facturar por token con `cost_micros = 0` en el ledger). Se cambia a lista blanca.
  - D2: un modelo sin precio no deja asiento (invariante 3). Se agrega un asiento de respaldo `unpriced`.
  - D3: `run()` sin timeout.
  - D4: textos de stdout sin redactar.
  - D5: el deduplicado puede contar de menos.
  - D6: clasificación de límites.
- **No verificables sin el modelo real:** prefijo del primer turno ≤ 15k tokens; que `--setting-sources=` vacío funcione en 2.1.285. Se verifican en la primera corrida real.
- **Riesgo:** Claude Haiku 4.5 se retira "not sooner than 2026-10-15". La CLI lo usa en llamadas auxiliares y está en la tabla de precios. Revisar antes de esa fecha.

### 2026-10-06 (ledger/drivers mergeado; store en tercera ronda)
- **Mergeado a main:** E5-S1, E4-S1, E4-S2 y E4-S5 (ledger y drivers), aprobados por QA después de dos rondas. Main en verde: lint, lint-arch, selftest y 112 tests.
- **Riesgos que quedan:**
  - un nieto que escapa del grupo de procesos (`setpgrp`) sobrevive al timeout y lo tiene que cubrir el sandbox (E3-S1);
  - en el contenedor, el login de la suscripción tendrá que llegar por `CLAUDE_CODE_OAUTH_TOKEN` o por el archivo de credenciales;
  - la migración del ledger se renombró a `20261006130000`, así que una base local que ya había aplicado `20261006120000` necesita `down -v`.
- **Store/scheduler, tercera ronda (devuelto):**
  - un eco que llega tarde reinicia el contador de reentradas y el bucle no termina (bloquea el cierre);
  - la app puede bajar sus propios topes, así que hacen falta grants por columna;
  - se le suma la integración con el ledger: FK `run_id` y GRANT de solo SELECT/INSERT.

### 2026-10-06 (store/scheduler mergeado; esqueleto completo en piezas)
- Mergeado E1-S1, E2-S3 y E2-S5, tras 4 rondas de QA: usuario de la app con LOGIN, event log solo por `append_event` SECURITY DEFINER, `wakes_idle_total` medido sobre los datos, tope de attempts y de reentradas impuesto en la base, guardas de INSERT y UPDATE en `issues`, y ledger con FK y append-only para la app. Main en verde: 151 tests y las 4 recetas.
- Siguiente: integración del worker (lease → corrida del driver con timeout → asiento → transición del issue → verificación simple) y una CLI mínima para crear issues; e2e con el `claude` falso.

### 2026-10-06 (QA de la integración del esqueleto)
- QA devolvió la integración del worker. Funcionan el circuito, `just demo`, los 169 tests y las salvaguardas de arranque. Defectos:
  - D1: un INSERT del ledger que falla pierde el uso y el gasto se paga dos veces.
  - D2: con `kill -9` del worker, la CLI huérfana sigue gastando y la corrida queda sin asiento.
  - D3: la CLI recibe el `HOME` del usuario, y el health check rechazaría el login por `oauth_token`.
  - D4: un pánico del hilo del driver no deja asiento.
  - D5: carrera en el tope diario.
  - D6: `verify_cmd` se acepta de cualquier origen.
  - D7: menores.
- Arreglos pedidos: spool local del stream y del uso, recuperación al arrancar, pgid y kill de huérfanos, `HOME` aislado por corrida con `CLAUDE_CODE_OAUTH_TOKEN` y tope diario con lock transaccional.
- **Requisito confirmado para la corrida real:** el login va por `claude setup-token` → `CLAUDE_CODE_OAUTH_TOKEN` (`authMethod` = `oauth_token`) con un `HOME` aislado.

### 2026-10-06 (esqueleto vertical mergeado)
- **Mergeado:** esqueleto vertical integrado (worker, verificador mínimo, `akctl` y `just demo`), tras 3 rondas de QA. Main en verde: 182 tests, las 5 recetas y el demo (issue `done`, 2 asientos, 15.533 tokens ponderados, todo con el `claude` falso).
- **Riesgos aceptados hasta E3** (el agente corre con el mismo uid que el worker): puede vaciar su spool y asentar 0, y puede escribir un `pgid` falso. Deuda R2 (barata): guardar el pgid en `runs` y no leerlo del archivo; guardar en la base el uso medido en vivo.
- **Para la primera corrida real** (decisión del usuario):
  1. Rol real en `roles/` (formato en `roles/demo.toml.example`).
  2. `claude setup-token` → `CLAUDE_CODE_OAUTH_TOKEN` en `AK_AGENT_ENV`.
  3. Revisar `policies/prices.toml` (D3).
  4. Decidir host con HOME aislado (ya implementado) o sandbox E3.
  5. `AK_CLAUDE_BIN=<ruta absoluta>`, `AK_MAX_RUNS_PER_DAY=1`, `ak-worker --until-idle`.

### 2026-10-06 (mañana, status para el usuario)
- Tablero actualizado al estado real. S0 tiene 17/22 pts cerrados: E0-S1, E0-S2, E0-S3, E0-S4 y E0-S6. E0-S5 sigue pendiente y **sin empezar** (no existe `evals/`).
- Nueva sección "Adelantadas (esqueleto vertical)" con 7 historias de fase 1 (36 pts). E1-S1 y E4-S1 cumplen todos sus criterios; a E5-S1 solo le falta la revisión de D3. E2-S3, E2-S5, E4-S2 y E4-S5 dependen de otras historias o de la corrida real.
- Números: 182 tests en verde, 16 rondas de QA en 8 entregas, ADR-0014 a ADR-0018.
- Resumen para el usuario en `docs/status/2026-10-06-resumen.md`.
- Pendientes de decisión humana, por urgencia: primera corrida real, E0-S5 (arranque el 2026-10-08), D3, rol real, Haiku 4.5 (2026-10-15), D2, D1.

### 2026-10-06 (tanda 3, trabajo continuo)
- El usuario corrigió al coordinador por dejar la tanda ociosa (L-076). Se lanzan 4 coders en paralelo sobre historias con dependencias en main:
  - (A) E3-S1 sandbox Docker + E3-S5 trazas + deuda R2 (pgid y contenedor en `runs`) · ADR-0019 · L-080+ · migraciones 2026100710xxxx.
  - (B) E1-S5 outbox + E2-S1 router (+ E2-S2 coalescing) · ADR-0020 · L-090+ · migraciones 2026100711xxxx.
  - (C) E9-S1 API OpenAPI con API keys · ADR-0021 · L-100+ · migraciones 2026100712xxxx.
  - (D) E5-S2 presupuestos + E5-S3 breaker (+ E6-S1 riesgo) · ADR-0022 · L-110+ · migraciones 2026100713xxxx.
- Los dos QA reciben cada rama al terminar; merge a main cuando aprueban. Sin modelo real hasta que lo apruebe el usuario.
- Próxima tanda prevista: E9-S2 akctl completo (tras E9-S1), E2-S4 prioridad y bulkheads, E1-S2 ingress de GitHub, E6-S2 Cedar (tras E6-S1), E4-S3 decoradores.

### 2026-10-06 (E9-S1 mergeada)
- E9-S1 mergeada (QA ok): 200 tests, las 5 recetas y el demo en verde. Defecto medio de diseño: la app puede crear API keys `approve` arbitrarias con `create_api_key`. Queda como criterio de aceptación de E6-S3 (BACKLOG) y se arregla ya en E9-S2 (rol administrativo). Los bajos (Authorization duplicado, `/v1/` con barra final, esquema `bearer` en minúsculas, `key_id` en `issue.reopened`) también pasan a E9-S2.

### 2026-10-06 (tanda 3, segunda parte)
- **Entregadas, en QA:** E5-S2/E5-S3/E6-S1 (presupuestos, breaker y riesgo; QA-2) y E1-S5/E2-S1/E2-S2 (outbox, router y coalescing; QA). Las dos tocan las guardas de `issues`, `jobs` y el scheduler: la segunda en mergear hace `git merge main` en su rama.
- **Coordinación:**
  - un solo rol humano en la base, `agentkernel_operator` + `AK_OPERATOR_DATABASE_URL`, para presupuestos, breaker y API keys (E9-S2 lo adopta);
  - contrato del actor propio: `payload.actor = "self"` (lo marca E1-S2);
  - E1-S2 no cambia la firma de `append_event`.
- **Decisiones humanas nuevas (invariante 7):** `policies/routing.toml` (la tabla está en `crates/rules/fixtures/routing.toml` hasta el PR humano) y `policies/risk.toml` + `risk_cases.toml` (borradores).
- **En curso:** E3-S1 sandbox, E1-S2/E1-S4 ingress, E9-S2 akctl + rol operador, E10-S1 compilador por capas (ADR-0025, L-140+, 2026100716xxxx) y E8-S3 objetivos/KRs (ADR-0026, L-150+, 2026100717xxxx).

### 2026-10-06 (E3-S1 entregada; QA de presupuestos)
- E3-S1 (sandbox Docker por corrida + deuda R2) entregada; en QA-3. E3-S5 (trazas) no se hizo y queda para la próxima tanda.
- QA devolvió E5-S2/E5-S3/E6-S1: el clasificador deja 37 comandos R3 por debajo (código en línea, `rm` fuera del cwd, `bash -lc`, alias/funciones, ssh, SQL por archivo o pipe), y el reset del breaker está concedido a la app. Devuelto con la regla "ante la duda, hacia arriba".
- Lanzado E7-S1/E7-S3 (Slack con Socket Mode contra un servidor falso; ADR-0027, L-160+, 2026100718xxxx).

### 2026-10-06 (QA de outbox/router)
- QA devolvió E1-S5/E2-S1/E2-S2. Pasan los criterios y el estrés del invariante 2, pero hay defectos:
  - (1) alto: issues duplicados por huella cuando se enruta en paralelo; se corrige con un índice único parcial y ON CONFLICT merge;
  - (2) el actor propio se podía falsificar con `payload.actor`;
  - (3) la app puede silenciar eventos vía `event_consumptions`/`issue_events`.
- **Contrato nuevo del actor propio:** `subject.self_actor = true`, puesto solo por el ingress tras verificar al emisor, y respetado solo para fuentes `github` e `internal`. Comunicado a los agentes de router y de E1-S2.

### 2026-10-06 (merges E3-S1 e ingress; QA de E9-S2)
- **Mergeadas:**
  - E3-S1, sandbox Docker por corrida y deuda R2 (QA ok). Residuales: sin cuota de disco en `/workspace` y binarios setuid en la imagen base, neutralizados por `cap-drop`.
  - E1-S2/E1-S3/E1-S4, ingress de webhooks (QA ok). Riesgos: no se validan instalaciones ni repos de la GitHub App (H8); `performed_via_github_app` marca también acciones humanas hechas a través de la app; sin largo mínimo de los secretos.
- Main: 256 tests y las 5 recetas en verde. Se corrigió un test intermitente de cancelación (L-062).
- **E9-S2:** QA cierra con un defecto medio. La app puede fabricar reaperturas a nombre de otro usando un `key_id` sin el secreto. Se arregla en el mismo PR verificando el secreto en la base.
- **Presupuestos/clasificador:** corregidos, en re-QA. 34 de 37 casos dan R3; 3 de git local quedan en R2 para decisión humana (D5).
- **E10-S1, compilador de contexto:** entregado, en QA.

### 2026-10-06 (corte por límite de uso)
- Se cortó la sesión por el límite de uso. Estado de las ramas abiertas en la memoria del proyecto (`project_estado_sprint0.md`). Retomar con re-QA del router y de presupuestos, el fix de E9-S2 y las correcciones de E10-S1.

### 2026-10-06 (retomado tras el límite de uso)
- E9-S2 mergeada: `akctl` completo, rol `agentkernel_admin` para las keys y `reopen_issue_with_key`, que verifica el secreto en la base. Main: 276 tests y las 5 recetas en verde. `just demo-docker` quedó unificado por el coder, pero sin correr: se verifica en la próxima QA del sandbox.
- QA devolvió Slack (D1: inyección de mrkdwn y links; D2: bind de threads sin validar el canal; D3: `reply_broadcast`).
- Se reanudaron los 7 agentes cortados por el límite: E10-S1, Slack, E3-S5/E3-S3, E4-S3, re-QA del router, re-QA de presupuestos y QA de E8-S3.

### 2026-10-06 (incidente de QA y estado)
- **Incidente:** QA-2 ejecutó por accidente casos de ataque en el host, porque un here-doc se cerró antes de tiempo. Sin daño verificado. Regla nueva en CLAUDE.md (L-078) y aviso a todos los agentes. Queda en `revision-humana.md` (H0).
- **Clasificador E6-S1:** devuelto por C1–C5 (`awk system`, `sed e`, `git config core.sshCommand`, `docker run`, `kubectl exec --`). D4/D6/D7 corregidos.
- **E8-S3:** QA cierra con defectos menores (timestamps adelantables por la app, tope del cuerpo de Prometheus, redirects, 500 por largo de descripción). El coder los corrige junto con el merge de main.

### 2026-10-06 (router mergeado)
- **Mergeadas** E1-S5, E2-S1 y E2-S2 (outbox, router y coalescing), tras 2 rondas de QA. Main: 316 tests, las 5 recetas y el demo en verde. Riesgo 3a (la app puede declarar un consumo falso) aceptado en ADR-0020, con el reconciliador como deuda.
- **Lanzado:** E2-S4 (prioridad y bulkheads) + reconciliador del router (ADR-0031, L-190+, migraciones 2026100721xxxx).
- **En curso:** E10-S1 (correcciones), Slack (correcciones), E3-S5/E3-S3, E4-S3, E6-S1 (C1–C5) y E8-S3 (merge con main y defectos menores).

### 2026-10-06 (E8-S3 mergeada; integraciones pendientes)
- **Mergeada** E8-S3 (objetivos y KRs). Main: 337 tests y las 5 recetas en verde.
- **QA cerró, pendiente del merge:**
  - Slack: el coder integra main y corrige R1/R2.
  - E10-S1: el coder integra el router; `CoveredEvents` pasa a usar `issue_events`.
  
  Los dos merges se abortaron por conflictos de código (L-079).
- **Presupuestos/clasificador:** clasificador OK (ninguna evasión real en R0/R1). Devuelto por D1: `akctl budget` falla con el rol operador.
- **En QA:** E3-S5/E3-S3 (QA-4) y E4-S3 decoradores (QA-3).
- **En curso:** E2-S4 + reconciliador, E12-S4 hooks salientes.

### 2026-10-06 (Slack y E10-S1 mergeadas)
- **Mergeadas:** E7-S1/E7-S3 (Slack) y E10-S1 (compilador de contexto). Main: 389 tests y las 5 recetas en verde.
- **E5-S2/E5-S3/E6-S1:** QA cierra. El merge se abortó por conflictos de código; el coder integra main. Cambio de comportamiento: una pausa `budget_hard` se reanuda sola solo si existe un presupuesto que la cubre y no está agotado; si no, la levanta un humano con `reset_issue_breaker`.
- **E3-S5/E3-S3:** QA devolvió con dos defectos altos:
  - D1: un `rtk_bytes_saved` enorme impide el asiento para siempre (invariante 3);
  - D3: el agente puede inyectar líneas de uso en el stream escribiendo en `/proc/1/fd/1` del contenedor.
- **En QA:** E2-S4 + reconciliador (QA-1).
- **En curso:** E4-S3 (backoff tras 529 + merge de main) y E12-S4 (hooks salientes).

### 2026-10-06 (pausa pedida por el usuario)
- Todos los agentes quedan detenidos hasta el OK del usuario. El estado de cada rama y qué estaba haciendo cada agente está en la memoria del proyecto (`project_estado_sprint0.md`).

### 2026-10-10 (media marcha; uso semanal 57 %)
- QA de E2-S4 + reconciliador: **E2-S4 pasa**. Se devuelve por el reconciliador:
  - D1: compara la etiqueta de la decisión y no su efecto; se esquiva copiando la decisión correcta;
  - D2: la alarma se silencia por adelantado con su dedupe;
  - D3: `bus.consumed` se puede falsificar por adelantado.
  
  Arreglo previsto: verificar el efecto de cada decisión y que `append_event` rechace a la app los kinds y dedupe reservados (`bus.*`, `router.*`). Para ahorrar uso, el arreglo queda **en cola hasta el reinicio semanal** (martes 7:00); la rama no se mergea antes.

### 2026-10-10 (E4-S3 mergeada; uso semanal 58 %)
- **Mergeada** E4-S3 (decoradores del puerto de ejecución + backoff tras 529, `provider_unavailable`). Main: 411 tests y las 5 recetas en verde.
- **E12-S4 (hooks salientes):** QA cierra. El merge se abortó por conflictos en `akctl`; el coder integra main y corrige D2/D3.
- **Presupuestos/breaker/E6-S1:** reanudado para integrar main y conectar `BudgetGate`.
- **Uso:** 58 %, con aviso de que a este ritmo se agota el lunes por la tarde. Se mantiene la media marcha, sin historias nuevas hasta el reinicio del martes.

### 2026-10-10 (E12-S4 mergeada)
- **Mergeada** E12-S4 (hooks salientes). Main: 437 tests y las 5 recetas en verde. Único agente activo: el coder de presupuestos, que integra main y conecta `BudgetGate`.

### 2026-10-10 (presupuestos, breaker y clasificador mergeados)
- **Mergeadas** E5-S2 (presupuestos), E5-S3 (circuit breaker) y E6-S1 (clasificador de riesgo), tras 4 rondas de QA. `BudgetGate` es real: corta las corridas en vuelo al final del turno. Main en verde: las 5 recetas y el demo.
- **Test intermitente:** `channels-slack::updates_of_an_issue_with_a_thread_go_to_the_thread` falló 1 de 3 corridas (404 del hilo). Deuda para el coder de Slack.
- **No hay agentes activos.** En cola hasta el reinicio semanal (martes 7:00):
  - arreglo del reconciliador y merge de E2-S4;
  - E3-S5/E3-S3 (D1 y D3);
  - siguiente tanda: E6-S2 Cedar, E8-S1 verificadores, E11-S1 loop propio, E2-S6 agrupación por TTL.

### 2026-10-10 (E2-S4 mergeada; medición de consumo)
- **Mergeada** E2-S4 (prioridad y bulkheads) + reconciliador del router, tras 2 rondas de QA. Main: 479 tests y las 5 recetas en verde.
- **Medición pedida por el usuario:** 60 % → 61 % (coder: merge de main + 3 defectos) → 62 % (re-QA corta + merge). La historia completa costó ~2 puntos del límite semanal, en ~30 min.
- **Deuda baja:** el filtro de kinds reservados distingue mayúsculas; D6 (`issue_events` con severidad alta insertada por la app) a anotar en ADR-0031.

### 2026-10-10 (uso 63 %)
- Mergeado el fix del test intermitente de Slack (carrera en el test; el adaptador estaba bien).
- Lanzado E6-S2 (políticas Cedar; ADR-0033, L-210+, migraciones 2026100810xxxx). En curso: E3-S5/E3-S3 (D1/D3). Al llegar al 70 % no se abren historias nuevas.

### 2026-10-10 (E3-S5/E3-S3 mergeadas)
- **Mergeadas** E3-S5 (trazas) y E3-S3 (RTK en el sandbox, sin la parte de Terraform). D1 y D2 cerrados (el asiento no depende de RTK). D3 cerrado para `/proc/1/fd/1`: un relay como root baja a `agent` y la CLI escribe por socketpairs. El residual `ptrace`/`pidfd_getfd` pasa a la historia nueva **E3-S7 · Seccomp del sandbox** (BACKLOG), que QA no pudo probar activamente.
- Deuda baja: un proceso de `agent` que sobreviva al `kill -1` del relay deja la corrida esperando el timeout; el tag de la imagen de test choca entre clones llamados igual.

### 2026-10-10 (E3-S6 mergeada)
- **Mergeada** E3-S6: perfil seccomp aplicado a corridas y sondas, segundo barrido de `kill` en el relay y tag de la imagen de test por ruta. Falta el test negativo (un filtro de seguridad cortó al agente que lo escribía). Queda como H11 en revision-humana. Main en verde.
- **E6-S2 (Cedar):** en QA.

### 2026-10-10 (E6-S2 mergeada; uso 66 %)
- **Mergeada** E6-S2: motor de políticas Cedar, tras 2 rondas de QA. Main: 515 tests y las 5 recetas en verde. Las políticas siguen en BORRADOR para revisión humana (D5 de revisión).
- **En curso (última tarea antes del umbral):** residuos R1–R4 del clasificador de tools (symlinks, `/proc/*/environ`, `.git/config`, patrones de secretos), requisito antes de habilitar el PEP (E6-S5).
- **Tests posiblemente intermitentes, para revisar:** `priority::empty_checkout_releases_the_advisory_lock` y `e2e::exhausted_budget_stops_the_worker_without_idle_wakes` (1 fallo cada uno en corridas de los agentes; no se reprodujeron).

### 2026-10-10 (cierre de la tanda; uso 67 %)
- **Mergeados** los residuos de E6-S2 (symlinks con realpath, `/proc/*/environ`, `.git/config`, patrones de secretos). Corregido el test intermitente de `pg_locks` (L-250). Main: 516 tests y las 5 recetas en verde.
- **Uso:** 67 %. No se lanza nada nuevo: la próxima historia (E2-S6, E8-S1 o E11-S1) pasaría el 70 %. Sin agentes activos.
- **Próxima tanda, tras el reinicio del martes 7:00:** leer primero los ADR-0033..0037 del usuario y replanificar; candidatos E2-S6 (agrupación por TTL), E8-S1 (verificadores), E11-S1 (loop propio), E4-S4 (handoff).

### 2026-10-15 (nueva semana; uso 4 %)
- El usuario pide avanzar con lo que queda de la fase 1, monitoreando el uso porque tiene otros agentes corriendo (umbral 70 %).
- **Tanda 4 lanzada:**
  - E5-S5 retiro de modelos (L-260+, migraciones 2026101510xxxx);
  - E4-S6 cuota proactiva (ADR-0040 si hace falta, L-270+, 2026101511xxxx);
  - E2-S6 agrupación por TTL (ADR-0041, L-280+, 2026101512xxxx);
  - E8-S1 verificadores (ADR-0042, L-290+, 2026101513xxxx).
- **Siguiente tanda:** E6-S4 broker, E6-S5 PEP, E7-S5 estado visible, E3-S6 guardas del sandbox.

### 2026-10-15 (tanda 4 en curso; uso ~10 %)
- **Mergeada** E5-S5 (retiro de modelos; QA ok + fixes de notify y fetch). Main: 527 tests y el demo en verde.
- **Incidente:** la base compartida (5433) quedó contaminada por agentes que corrieron sin su propio Postgres. Se recreó, y el justfile ahora exige las 3 URLs en un worktree (L-251).
- **QA cerró, falta un fix chico antes del merge:** E2-S6 (D1: publicación de políticas concurrente; D2: un worker sin política borra las de los demás).
- **En QA:** E4-S6 (QA-2), E8-S1 (QA-3), E6-S4 (QA).
- **En desarrollo:** E7-S5, E6-S5 y E3-S6.

### 2026-10-15 (pausa por cuota; se retoma a las 16:20 en tandas chicas)
- **Mergeadas hoy:** E5-S5 y E2-S6. Main en verde (534 tests).
- **E4-S6:** el merge se revirtió (`e3bd0d9`), porque combinado con E2-S6 fallan 3 tests de cuota (`quota.rs`: `weekly_at_92…`, `five_hour_at_85…`, `usage_limit_hold_expires…`). Probablemente es la interacción con `job_dispatchable` o la retención por TTL. Vuelve al coder para integrar main.
- **Listas, a falta de QA o validación:**
  - E7-S5 (estado visible): validado con un Postgres nativo, sin QA;
  - E3-S6 (guardas del sandbox): validado, sin QA;
  - E6-S5 (PEP): falta la validación completa y QA;
  - E8-S1 (verificadores): QA incompleta por la caída de Docker; D1 (diff engañable) pendiente;
  - E6-S4 (broker): devuelta por D1 (riesgo y atributos declarados por quien llama; mover el catálogo a la base).
- **Disco:** los `target/` de los worktrees llenaron 1 TB y tumbaron Docker. Se limpió (316 GB libres) y queda la regla L-252.

### 2026-10-16 (se retoman los 6 pendientes; uso 20 %)
- **Tanda 5 lanzada (5 agentes):**
  - E4-S6: el coder repone el merge (revert del revert `e3bd0d9`) y corrige el choque con E2-S6 en `job_dispatchable` (L-340+, migraciones 2026101610xxxx, Postgres 5441);
  - E6-S4: el coder corrige D1 con el catálogo de credenciales en la base (L-350+, 2026101611xxxx, 5442);
  - E8-S1: el coder corrige D1 del verificador diff (L-360+, 2026101612xxxx, 5443);
  - QA de E7-S5 (L-370+, 5444) y QA de E3-S6 (L-380+, 5445).
- **E6-S5 (PEP)** espera a que entre E3-S6, porque las dos tocan `infra/sandbox/`.
- Merges de a uno; después de cada merge, las ramas restantes integran main (L-079).
- GPG estaba bloqueado al lanzar; se le pidió al usuario que lo desbloquee.
- **Mergeada E4-S6** (`2a809bc`): se repuso el merge revertido y se agregó la migración `20261016100000` que combina en `job_dispatchable` los holds de cuota y la agrupación por TTL (causa: E2-S6 redefinía la función completa y pisaba la de E4-S6; L-340). El coder dejó 553 tests en verde, más lint, lint-arch y demo. Se avisó a las otras 4 ramas que integren main. Uso antes del merge: semana 21 %, sesión 13 %.
- **Mergeada E3-S6** (`d631eaf`): QA aprobó con un fix (la verificación de la red no veía contenedores detenidos, L-380). Hubo 567 tests y los 13 de sandbox en verde, más `sandbox-verify`. Las observaciones de diseño quedan en H15 de revisión humana: el token de la suscripción se puede leer en `/proc/self/environ`, y la guarda de lecturas no es una barrera. Uso antes del merge: semana 23 %, sesión 20 %.
- Se lanza E6-S5 (PEP): integra main con E3-S6, que toca los mismos hooks del sandbox, y corre la validación completa; después pasa por QA.
- **E8-S1:** el coder corrigió D1. La base se fija antes de la corrida y git corre con un GIT_DIR propio, con atributos e ignorados tomados de la base. Hay 579 tests y los de sandbox en verde. Pasó a QA (L-363+, 5448). Queda una decisión para revisión humana, H16: quién provee el repo de la corrida.
- **E6-S4:** el coder corrigió D1 con el catálogo `credential_catalog` en la base, escrito solo por admin, y `akctl credentials sync`. Hay 565 tests en verde. Pasó a QA (L-390+, 5446).
- **E7-S5:** QA aprobó, pero el merge chocó con E3-S6. Se abortó y QA está reintegrando main.
- **E6-S5:** el coder integra main con E3-S6 y agrega ak-pep a la imagen (L-400+, 5447).
- **Mergeada E7-S5** (`a05d786`): QA aprobó con D1 (la pregunta needs_human vieja ya no vuelve a L2) y D2 (`waiting{quota}` usa los holds de E4-S6), sobre el árbol integrado con E3-S6. 601 tests en verde. Uso antes del merge: semana 23 %, sesión 24 %.
- **Mergeada E6-S4** (`2cbdc6d`): QA aprobó con un fix. `append_event` volvía a dejar escribir `agent.*`, porque E6-S4 partía de una versión vieja; la migración `20261016150000` combina las reservas (L-390, el segundo caso del patrón L-340). 613 tests en verde. Los borradores de `policies/credentials.*` quedan en D12 de revisión humana. Uso: semana 24 %, sesión 28 %.
- **Mergeada E8-S1** (`024123b`): QA aprobó con fixes:
  - el secreto en nombres de archivo ahora se redacta en el veredicto;
  - el tope de 48 KiB del veredicto evita que un issue quede trabado en `verifying`;
  - el worker ya no se bloquea con sus propios `ak-verify-*` huérfanos.
  
  641 tests y 15 de sandbox en verde. Los hallazgos de diseño pasan a la historia nueva **E8-S7** (endurecimiento de verificadores, requisito antes de usar `diff` en R2). Uso: semana 24 %, sesión 30 %.
- **E6-S5:** el coder integró main hasta `795b1e4`, metió `ak-pep` en la imagen real y agregó la guarda `proc_environ` (H15). Hay 649 tests y 22 de sandbox en verde, y `sandbox-verify` da ok. Pasó a QA (L-410+, 5449). Hay un borrador en `versions.toml` (D13).
- **Mergeada E6-S5** (`9bd0040`): QA aprobó con un fix. El worker abría el log del PEP aunque el agente lo hubiera cambiado por un FIFO o un symlink: con un FIFO se colgaba y con un symlink leía un archivo del host (L-410). Hay 650 tests y 22 de sandbox en verde, y `sandbox-verify` da ok. Los bypasses que encontró QA pasan a H17. Uso: semana 25 %, sesión 37 %.
- **Las 6 pendientes de la fase 1 quedaron en main** (E4-S6, E3-S6, E7-S5, E6-S4, E8-S1, E6-S5). Hay que reconstruir `ak-sandbox:dev` (`just sandbox-build`) para que traiga `ak-pep` y el hook de E3-S6.
- Patrón repetido: dos ramas redefinían la misma función SQL (`job_dispatchable` y `append_event`; L-340 y L-390). La versión nueva siempre parte de la última migración de main, y la lista de condiciones o reservas queda cubierta por un test estructural.

### 2026-10-16 (tanda 6; el usuario pide avanzar hasta el 70 % semanal)
- El usuario dejó decisiones en revisión humana: H0 guardrails, D2 versiones latest, D3 y D4 aprobados, D5 duda, D6 roles en la base, D1 sacar Terraform de RTK. Su edición había partido de una copia vieja y se restauraron las filas que faltaban, conservando sus decisiones.
- **Tanda 6 lanzada (4 agentes):**
  - E6-S3+E7-S2, saga de aprobación R3 y tarjetas en Slack (ADR-0047, L-420+, 2026101710xxxx, 5450);
  - E3-S2, credenciales en el sandbox, más los riesgos de D12 y `AK_ENV` obligatoria (ADR-0048, L-430+, 5451);
  - E8-S7, endurecimiento de verificadores (L-440+, 5452);
  - decisiones D2/D3/D4/D11/D13/H0 (L-450+, 5453).
- **Mergeada E3-S2** (`b138b46`): QA aprobó y corrigió 3 fugas de credenciales:
  - un secreto de menos de 8 bytes, o con caracteres escapados, no se redactaba; ahora se niega;
  - el comando con el secreto quedaba en `policy.decided` y en el log del PEP;
  - la evidencia de los verificadores salía sin redactar.
  
  666 tests y 24 de sandbox en verde. La renovación en caliente (criterio 2) queda pendiente de la decisión H18. Uso: semana 33 %, sesión 46 %.
- **Mergeadas las decisiones del usuario** (`eb96ec6`, QA ok): D3, D4, D11, D2/D13 (como borrador) y H0, con la guarda lista pero sin activar. QA cerró varios bypasses de H0 y dejó los huecos de la lista negra en revisión humana. 673 tests y 24 de sandbox en verde, `sandbox-verify` ok. Hay que reconstruir `ak-sandbox:dev`. Uso: semana 35 %, sesión 58 %.
- **Mergeada E8-S7** (`6e00099`, renumerada desde E8-S6): QA aprobó con 3 fixes:
  - el contenedor del verificador quedaba huérfano si el tope llegaba antes de crearlo (era la causa del test intermitente);
  - se aceptaban rutas prohibidas degeneradas;
  - un gitlink reemplazado por un symlink no se detectaba.
  
  25 tests de sandbox en verde. Los hallazgos de diseño pasan a la nueva **E8-S8** (verificar lo publicado). Tests de rendimiento intermitentes bajo carga: `loading_and_deciding_takes_well_under_100ms` y `hostile_prometheus_answers_are_bounded`. Uso: semana 38 %, sesión 76 % (ventana de 5 h); no se lanzan agentes nuevos hasta que baje la sesión.
- **E6-S3 + E7-S2:** el coder terminó (rama `e6s3-e7s2`, HEAD `ba297dd`, ADR-0047). Validó 719 tests y 27 de sandbox; los únicos fallos fueron tests de tiempo que fallan bajo carga. Falta la QA. **La sesión de 5 h llegó al 88 %** (se reinicia a las 22:10): la QA se lanza después del reinicio. Siguen en curso E4-S4 y E8-S5. Uso semanal: 40 %.
- **E8-S5** (rama `e8s5`, ADR-0052) y **E4-S4** (rama `e4s4`, ADR-0051): los coders terminaron, con 704 y 717 tests en verde. Falta la QA de las dos y de E6-S3+E7-S2, que se lanzan después del reinicio de la sesión de 5 h (22:10). Choque de numeración: las dos ramas agregaron una H19 en revisión humana; se renumera la de E4-S4 a H20 al mergear. Sin agentes activos.

### 2026-10-16 (noche; sesión de 5 h reiniciada; uso semanal 40 %, sesión 1 %)
- Se lanzan las QA de E6-S3+E7-S2 (5459), E8-S5 (5460) y E4-S4 (5461).
- Coders nuevos: E7-S7 checkpoints y estado final (ADR-0053, L-540+, 2026101721xxxx, 5462) y E8-S4 planificación por objetivo (ADR-0054, L-550+, 2026101722xxxx, 5463).
- **Mergeada E4-S4** (`ed9d370`): QA aprobó con un fix (la guarda de `workspace_run_id` también en INSERT). Notas de diseño en H20.
- **Mergeada E8-S5** (`ce164a8`): QA aprobó con 5 fixes:
  - los renombres esquivaban la revisión humana;
  - el agente podía cerrar su propio issue mergeando por fuera de la plataforma;
  - `AK_GITHUB_SELF_LOGINS` pasa a ser obligatorio;
  - quedaban issues trabados en `merging`;
  - se corrigió `**/CODEOWNERS`.
  
  Los conflictos de docs con E4-S4 se resolvieron conservando los dos lados, y `just test` sobre el árbol combinado dio rc=0. Hallazgos de diseño en H19 y ADR-0052.
- **E6-S3+E7-S2:** QA aprobó con 3 fixes; el más grave es que el humano no veía el comando compuesto entero que aprobaba. El merge chocó en código con E4-S4 y E8-S5, se abortó y QA está reintegrando. Uso: semana 44 %, sesión 23 %.
- **Mergeada E6-S3+E7-S2** (`14d8edb`): QA aprobó, reintegró con E4-S4 y E8-S5, y dejó 770 tests y 27 de sandbox en verde. Hallazgos de diseño en H21. Uso: semana 46 %, sesión 38 %.
- **E7-S7** (rama `e7s7`, ADR-0053, 788 tests) y **E8-S4** (rama `e8s4`, ADR-0054, 789 tests): los coders terminaron. Las dos están en QA (5466, 5467).
- **Incidente menor (L-554):** el coder de E8-S4 intentó `commit --amend --no-verify` para agregar un trailer. La guarda lo rechazó y no se reintentó, así que dos merges de la rama quedan sin `Co-Authored-By`. En las reglas para agentes se agregó: nunca `--amend` ni `--no-verify` para arreglar un trailer.
- **Mergeada E7-S7** (`45e6717`): QA aprobó con 2 fixes:
  - la espera de 10 s por los checkpoints ocurría antes de matar el sandbox y revocar las credenciales;
  - los caracteres bidi y U+2028 llegaban crudos a `events`.
  
  27 tests de sandbox en verde. ~~Pendiente de diseño: `run.concerns` y `run.agent_blocked` en tiempo real no tienen clave de fatiga.~~ (hecho 2026-10-20, deuda-1020: misma fatiga que `failed`). Uso: semana 51 %, sesión 64 %.
- `ak-sandbox:dev` tiene 11 días y no trae `ak-sandbox-hook` ni `ak-pep`. Los QA usan imágenes propias. Hay que reconstruirla con `just sandbox-build`.
- **Mergeada E8-S4** (`e8s4`): QA aprobó con 4 fixes:
  - sin cupo no se planifica;
  - se sanean controles y bidi en el plan;
  - se detecta la entrada cortada;
  - `brief` deja de llevar instrucciones (invariante 1).
  
  810 tests en verde. Hallazgos de diseño en H22. Uso: semana 52 %, sesión 72 %.
- **E5-S4 devuelta por QA:** un issue que llega a `done` después de medianoche (por ejemplo, por un merge confirmado tarde) no cuenta en ningún digest, y el digest es idempotente, así que la cifra queda mal para siempre. El coder lo corrige con `issues.done_at`, y también los tiempos de `runs_without_progress`.
- **Mergeada E8-S8** (`e8s8`): QA aprobó con 2 fixes en el tope de bytes:
  - un typechange daba `diff_unavailable`;
  - un NUL después del byte 8000 esquivaba el tope en el awk de BSD.
  
  832 tests y 28 de sandbox en verde. Riesgos en ADR-0042: la subida de clase por el PEP lee un log que el agente puede borrar; en R2 hay que declarar `diff` con `repo` y también `github_checks`; `AK_GITHUB_SELF_APP_IDS` tiene que estar en el server y en el worker. Uso: semana 53 %, sesión 81 %: no se lanza nada nuevo hasta el reinicio de las 3:30.
- **Mergeada E5-S4**: QA la había devuelto y aprobó la corrección (`issues.done_at` y `runs.progressed_at` por trigger; `role_efficiency` bajó de 1 s a 5–20 ms con 300k filas). Los conflictos de docs con E8-S8 se resolvieron conservando los dos lados. `just test` sobre el árbol combinado: 848 pasados, 0 fallidos. El `ignore` de `efficiency.*` en `policies/routing.toml` queda como borrador.
- **Resumen del 16–17/10:** entraron a main E4-S6, E3-S6, E7-S5, E6-S4, E8-S1, E6-S5, E3-S2, E8-S7, las decisiones del usuario, E4-S4, E8-S5, E6-S3+E7-S2, E7-S7, E8-S4, E8-S8 y E5-S4. Fase 1 restante: E3-S4, E8-S2, E4-S7, E7-S4, E7-S6, E9-S3 (y E3-S2b si se ratifica H18). Sin agentes activos.

### 2026-10-17 (madrugada; sesión reiniciada; uso semanal 54 %, sesión 2 %)
- **Tanda 8 lanzada:**
  - E3-S4, herramientas largas (ADR-0057, L-620+, 2026101805xxxx, 5470);
  - E8-S2, canary y rollback (ADR-0058, L-630+, 2026101806xxxx, 5471);
  - E4-S7, failover a la API, apagado por defecto (ADR-0059, L-640+, 2026101807xxxx, 5472).
- **Incidente:** los coders de E3-S4 y E8-S2 se cortaron tres veces cada uno por el watchdog del stream (600 s sin progreso). Se detienen. E8-S2 dejó sin commitear `migrations/20261018060000_canary_credentials.sql` en su worktree; E3-S4 no dejó cambios. Se retoman más tarde, de a uno.
- **Causa de los cortes:** E4-S7 terminó con "Your computer went to sleep mid-response". El Mac se durmió de madrugada y los watchdogs de E3-S4 y E8-S2 fueron el mismo efecto. Las tres historias quedan sin terminar y sin cambios relevantes. Para dejar agentes corriendo de noche hay que impedir que el Mac duerma (por ejemplo, `caffeinate -dimsu` en una terminal mientras dure el trabajo).

### 2026-10-19 (se retoma el punto 1: lo que falta de la fase 1; uso semanal 59 %, sesión 4 %)
- El usuario quiere ver cuánto consume. Primera ola de 3 historias:
  - E4-S7, reintento en el worktree limpio (5472);
  - E7-S4 comandos y texto libre (ADR-0060, L-650+, 2026101908xxxx, 5473);
  - E7-S6 Telegram (ADR-0061, L-660+, 2026101909xxxx, 5474).
- E3-S4 y E8-S2 van después, según cómo dé el consumo. El techo es 70 % semanal.
- **Ola 1:** se commitearon E4-S7 (`eff3f06`), E7-S6 (`aacc0b8`) y E7-S4 (`2d2476c`) cuando el usuario desbloqueó GPG. Se lanzaron sus QA (5475, 5476 y 5477). Consumo de los 3 coders: semana del 59 % al 62 %, sesión del 4 % al 25 %. Disco: 331 GB libres.
- **Mergeada E7-S4** (QA ok, sin defectos; 862 tests). Hallazgos de diseño en H23. Uso: semana 64 %, sesión 33 %.
- **Mergeada E4-S7** (QA ok, 877 tests). QA cerró dos caminos por los que se facturaba por la API sin pasar por el failover: el perfil API como principal o como fallback, y el reintento tras un 529. Defecto de diseño anotado en H13: el tope se renueva en cada sonda. Uso: semana 64 %, sesión 37 %.
- **Mergeada E7-S6** (QA ok, 890 tests). Hallazgos de diseño anotados en H11. **Consumo de la ola 1, con 3 coders y 3 QA:** la semana pasó del 59 % al 65 %, unos 2 puntos por historia completa. Quedan de la fase 1 E3-S4, E8-S2 y E9-S3.
- **Ola 2 (opción b del usuario):** se relanzan E3-S4 (5470, 2026101912xxxx) y E8-S2 (5471, 2026101913xxxx) sobre sus worktrees. Se espera terminar cerca del 71 % semanal.
- **Mergeada E8-S2** (QA ok, 913 tests y 29 de sandbox). QA corrigió:
  - un resume que reusaba una revisión renumerada;
  - el `kuberc` del agente, que podía agregar `--dry-run` al rollback;
  - un deployment con 0 réplicas que contaba como sano;
  - un token que llegaba a `deploy.*` por un error de serde.
  
  QA también probó el camino en Docker. Los hallazgos de diseño quedan en H24. **Uso semanal: 71 %** (sesión 26 %); solo falta cerrar E3-S4 y su QA, y no se lanza nada más.
- **Mergeada E3-S4** (QA ok, 938 tests, 30 de sandbox): QA corrigió la redacción, que ahora se hace antes de recortar el resumen y el log. Decisiones y hallazgos en H25.
- **Fase 1 terminada salvo E9-S3**, que depende del usuario (baseline E0-S5, primera corrida real H3, rol real D6, `approvers.toml` D10). **Uso semanal: 73 %**, sesión 38 %; se reinicia el martes a las 7:00. Sin agentes activos. Hay que reconstruir `ak-sandbox:dev` (`just sandbox-build`).

## Semana del 2026-10-20 (tope asignado por el usuario: 40 % semanal)

### 2026-10-20 (uso semanal 0 %, sesión 2 %)
- **Tanda 9 (4 agentes):**
  - deuda chica de QA: tests de tiempo, H21-D6, H20, fatiga de E7-S7, `AK_WORKER_ID` y estados en BACKLOG (L-720+, 5480);
  - endurecimiento de aprobaciones R3, H21 D1–D3 (ADR-0062, L-730+, 5481);
  - E13-S1 harness de evals (ADR-0063, L-740+, 5482);
  - E10-S4 diagnóstico de cache (ADR-0064, L-750+, 5483).
- **Mergeada E13-S1** (QA ok, 955 tests, `just evals fake-host`: 6/8 entregados y dispersión 0 %). QA reservó flags peligrosas del perfil (`AK_DOCKER_BIN`, `AK_CREDENTIALS_DIR`, tokens y URLs). Pendientes en H27. Uso: semana 7 %, sesión 39 %.
- **Tanda 10 (coders de la fase 2):**
  - E10-S2 skills progresivas (ADR-0065, L-790+, 5487);
  - E10-S3 tools diferidas (ADR-0066, L-800+, 5488);
  - E12-S5 modelo del mundo v1 (ADR-0067, L-810+, 5489).
- **Mergeada E10-S4** (QA ok y un fix: la corrida anterior tiene que haber llegado al modelo). Pendientes en H26: retención de `context_prefixes` y `role_cache_warm`. Uso: semana 9 %, sesión 53 %.
- **Mergeado H21** (aprobaciones R3; QA ok y un fix: el wake aprobado solo pide la R3 del motivo aprobado). Residuales en H21. Uso: semana 12 %, sesión 72 %.
- **Mergeada la deuda chica** (QA ok, 994 tests y 33 de sandbox). QA pasó los scopes de los canales a una lista de permitidos. H20, H21-D6 y H25(4) quedaron hechos.
- **E10-S2 (skills progresivas):** el coder terminó (rama `e10s2`, unos 995 tests; ahorro estimado del 53 % en 10 turnos con 2 skills leídas). La QA se lanza tras el reinicio de la sesión de las 14:00. Uso: semana 14 %, sesión 81 %.
- **Mergeada E10-S3** (QA ok y 2 fixes; `just test` sobre el árbol combinado: 1004 pasados, 0 fallidos). Pendientes en H28.
- **E12-S5 (modelo del mundo v1):** el coder terminó (rama `e12s5`, 1021 tests; ADR-0067). Las QA de E12-S5 y E10-S2 se lanzan tras el reinicio de la sesión de las 14:00. Sin agentes activos.

### 2026-10-20 (tarde; la sesión se reinició a las 14:00; uso semanal 15 %)
- Se lanzan las QA de E12-S5 (5492) y E10-S2 (5493).
- Coders nuevos:
  - deuda de cache y prefijo, H26/H28 (L-860+, 2026102019xxxx, 5494);
  - E10-S5 memoria sin LLM (ADR-0068, L-870+, 2026102020xxxx, 5495).
- **Mergeada E12-S5** (QA ok, 1023 tests, 2 fixes: cupo reservado para lo observado frente a lo afirmado, y caracteres invisibles en títulos y cercas de L2). Pendientes en H29. Uso: semana 17 %, sesión 11 %.
- **Mergeada E12-S5** (`760bc84`; el merge quedó trabado por GPG hasta que el usuario lo desbloqueó). Pendientes en H29.
- **Mergeada E10-S2** (QA ok, reintegrada con E12-S5; 1044 tests y 34 de sandbox). La adopción de la herramienta `Skill` de la CLI la decide el humano en la primera corrida real (ADR-0065 §8).
- **Tanda 12:**
  - E11-S1 loop propio (ADR-0069, L-900+, 2026102101xxxx, 5498; API de Anthropic siempre falsa en tests);
  - E12-S2 enriquecimiento de incidentes (ADR-0070, L-910+, 2026102102xxxx, 5499).
- **Mergeada la deuda de cache** (H26/H28; QA ok con un fix de una carrera en la retención; 1047 tests). Uso: semana 22 %, sesión 40 %.
- **Mergeada E10-S5** (QA ok, 1069 tests y 35 de sandbox; la base verifica procedencia y slot, y hay una lista única de invisibles). Pendientes en H30.
- **Mergeada E12-S2** (QA ok, 1085 tests; QA agregó el timeout del lado de Prometheus). Se arregló el ruteo de alertas reales, que no creaba issues. Decisiones en H32. Uso: semana 27 %, sesión 23 %.
- **Mergeado E11-S1 loop propio** (QA ok, 1110 tests y 36 de sandbox). QA hizo 7 fixes, entre ellos asentar el uso de llamadas cortadas (invariante 3) y poner topes a `Read` y al SSE. Se mantiene apagado (`policies/own_loop.toml.example`). Hay que ratificar H31. Uso: semana 28 %, sesión 32 %.
- **Tanda 13:**
  - E11-S2 router de modelos (ADR-0072, L-960+, 2026102107xxxx, 5504);
  - E13-S2 experimentos A/B (ADR-0073, L-970+, 2026102108xxxx, 5505).
  - Con el tope de 40 % semanal, después de esta tanda no se lanzan coders nuevos.
- **Mergeada E12-S1 GitLab** (QA ok y 1137 tests; QA corrigió que un pipeline hijo rojo daba verde). Pendientes en H33.
- **Mergeada E13-S2** (QA ok, 1161 tests, 3 fixes: el brazo no puede dar más que el rol, la recuperación usa el brazo, y no hay ganador falso con control sin entregas). Faltan datos reales (decisión del usuario). Uso: semana 32 %, sesión 56 %.
- **Mergeado E11-S2 router de modelos** (`7502fc3`; QA ok y 1183 tests; fixes: el piso de riesgo ya no se puede saltar, un retiro tentativo no retira, y la unión con los experimentos). Pendientes en H34.
- **Cierre del día (2026-10-20):**
  - entraron 16 entregas: E13-S1, E10-S4, H21, la deuda chica, E10-S3, E12-S5, E10-S2, la deuda de cache, E10-S5, E12-S2, E11-S1, E12-S1, E13-S2 y E11-S2;
  - uso semanal 33 % de un tope de 40 %;
  - sin agentes activos;
  - intermitente anotado: `timeout_revokes_credentials` falló una vez bajo carga.

## Reanudación del 2026-12-17 (plan `docs/status/plan-2026-12-17.md`)

### 2026-12-17
- El proyecto estuvo parado desde el 2026-10-20. El usuario pidió un plan hasta el gate del MVP y que la implementación la haga un agente Gemini 4 Neon de esfuerzo medio, con validación del coordinador y su visto bueno después de cada tarea.
- `docs/status/revision-humana.md` se resolvió por delegación (commit `bdcf720`): 3 ítems cerrados, 38 decididos y 8 que solo puede hacer el usuario; tareas derivadas `RH-01` a `RH-30`.
- **C-01 hecha:** `just test` sobre `main` da 1183 pasados, 0 fallidos y 37 ignorados; `just lint` y `just lint-arch` en verde. Es la línea base para validar las entregas.
- **C-02 hecha:** `ak-sandbox:dev` reconstruida (891 MB), red `ak-sandbox` con el proxy de egress arriba, `just sandbox-verify` en verde y `just test-sandbox` con 36 pasados. Dos arreglos de herramientas en el camino: el patrón del separador en `scripts/sandbox-verify.sh` (L-1002) y `AK_ADMIN_DATABASE_URL` en la receta `test-sandbox` (L-1003).
- **Corrección del usuario:** cada tarea del plan la desarrolla un subagente Gemini 4 Neon (esfuerzo medio) y el coordinador solo valida, también las tareas `C-nn` y los arreglos que aparezcan al validar (L-1004). Los dos arreglos de C-02 los había hecho el coordinador (`5b14d9b`).
- **C-03 hecha (Gemini, validada):** quitados 56 worktrees y 60 ramas, todas contenidas en `main` (comprobado contra una foto previa de las 63 ramas; sin `--force` ni `-D`). Quedan `e10s3` y `e5s4` con su worktree: cada una tiene un commit de merge de `main` hacia la rama que `main` no contiene.

### 2026-12-18
- **C-04 hecha (Gemini, dos rondas, validada; merge `d217d4d`):** `docs/adr/0074-ciclo-de-vida-del-repo.md`, estado aceptada. La ronda 1 dejó seis preguntas abiertas al contrastar el plan con el código; el usuario las decidió y la ronda 2 las incorporó:
  - verificación en dos fases (locales → escaneo → `push` y PR → CI sobre el commit publicado, registrado en `runs`);
  - credencial de publicación con función propia del broker, declarada en `repos.toml` y prohibida en el rol;
  - tabla de huellas adicionales por issue (`issues.fingerprint` no se toca);
  - `ak-server` carga `AK_REPOS_FILE` (sin archivo, un pedido con `repo` da 422);
  - al cerrar toda corrida la plataforma guarda la rama con una foto del árbol de trabajo como commit, leyendo `HEAD` del clon como dato;
  - un repo sin credencial de publicación nunca se publica.
- **Plan ajustado en el mismo merge:** T-09, T-16, T-17 y T-18 se partieron en `a`/`b`; T-06, T-14 y T-30 cambiaron de alcance; "Quién hace qué" recoge la corrección del 2026-12-17. La etapa 3 queda con tres tareas más y la etapa 2 con una más.
- Validación: se contrastaron con el código las citas nuevas (`checks.rs`, `issue.rs`, `tool_jobs.sql`, broker, router, API y CLI) y todas coinciden. Entrega solo de documentos: no se corrió `just test`.
- **Para los encargos que vienen** (detalles que el ADR deja a la implementación):
  - T-14: decir si el escaneo corre también en un repo sin credencial de publicación;
  - T-16b y T-17b: la credencial vence en 10 min y se revoca al usarse, así que hay que decir si una emisión cubre `push` y PR o son dos;
  - T-16b: qué pasa si el lease de verificación se pierde a mitad del `push`;
  - T-14, T-16b y T-09b cambian la máquina de estados (`verifying → blocked` y `awaiting_tool → blocked`): código, tabla del test y `ARCHITECTURE.md §6` a la vez.
- La rama `plan/c-04` queda sin borrar (borrar ramas pide confirmación). Etapa 0 cerrada; sigue T-01.
- **T-01 hecha (Gemini, una ronda, validada; merge `08f7261`):** `AK_SANDBOX` es obligatoria en el worker (`ConfigError::Missing`), sin caer a `host`. Cierra RH-09.
  - `just demo` fija `host` y `demo-docker` ya fijaba `docker`. `just dev` no fija nada a propósito: quien lo corre con `AK_CLAUDE_BIN` define las obligatorias, igual que `AK_ENV`.
  - Los perfiles de evals también la exigen en `[flags]` (`Profile::parse`): un perfil con la CLI real ya no puede caer a `host` por omisión.
  - Validación del coordinador: diff completo leído, `just lint` y `just lint-arch` en verde, `just test` con 1186 pasados, 0 fallidos y 37 ignorados (3 tests nuevos). No se corrió `just test-sandbox`: los lanzadores de docker ya fijaban la variable y la entrega no los toca.
  - Queda para T-02: el README trae tres versiones solapadas del párrafo "Variables del worker" (líneas 136 a 138: 27, 38 y 51 variables, 26 en común; ya estaba así antes de T-01). Hay que unirlas en una sola lista sin perder ninguna variable, junto con la sección de la CLI real.
- **T-02 hecha (Gemini, una ronda, validada; merge `b43d5b3`):** `scripts/preflight-real-run.sh` + `just preflight-real-run` y la guía del README. Cierra RH-01 salvo el arranque real, que se ve en C-05.
  - El script revisa Docker e imagen, red y proxy, un rol real, el token en el llavero (comprueba que existe sin `-w` ni `-g`: nunca lo lee) y la versión de precios sin cambios sin commitear. Nombra todo lo que falta, no solo lo primero.
  - README: el comando de la corrida real suma `AK_ENV` y `AK_APP_DATABASE_URL`; se corrigieron tres frases viejas (precios "en borrador", "el PEP llega después", "el verificador corre en el host") y el default de `AK_TRACES_DIR`; lista de lo que hay que anotar de la primera corrida; un solo párrafo de variables del worker (58 antes, 60 después, ninguna perdida).
  - Validación del coordinador: script y test leídos enteros, comparación de variables rehecha con un script propio, `just lint` y `just lint-arch` en verde, `just test` con 1197 pasados, 0 fallidos y 37 ignorados (11 tests nuevos).
  - `just preflight-real-run` en esta máquina: imagen, red, proxy y precios ok; faltan el rol real (T-03) y el token (M-01).
  - Sin verificar: el caso "token presente" contra el llavero real y el comando del README contra el worker; los dos se ven en C-05.
- **T-03 entregada, sin mergear (Gemini, ronda 1; rama `plan/t-03`, commit `f6dbb43`):** `roles/dev.toml`, protegido, espera la revisión del usuario (M-02).
  - Contenido: `make test`, `claude-sonnet-5-5`, 30 turnos, 1800 s, las seis herramientas; sin credenciales, merge, verificadores extra, `needs_human`, memoria, mundo, incidente ni skills. El charter es idéntico al del borrador (comprobado leyendo los dos TOML).
  - Validación parcial del coordinador: diff leído, `just lint` y `just lint-arch` en verde, los tres tests del rol pasan, `akctl policy check` da `allow` en `dev` (código 0) y `deny` en `prod` (código 4). `just test` entero se corre antes del merge.
  - Dato para la corrida: `make test` se clasifica `R2 unknown`. En `dev` lo permite `allow-r2-nonprod` sin obligaciones; un comando que el clasificador no conoce pasa igual en `dev`.
  - Hallazgo para la ronda 2 (después de la revisión del usuario, junto con la línea "Revisión humana" de la cabecera): el test `worker_role_loading_accepts_real_dev_role` quedó dentro del módulo `pep_log_tests` de `crates/ak-worker/src/lib.rs`; va en un módulo de tests propio.
  - Fuera de T-03: quitar el comentario "Decisiones a revisar" de `policies/risk_cases.toml` (RH-02), que espera la ratificación de D5.
- **T-03 hecha (Gemini, dos rondas, validada; merge `47dade7`):** el usuario aprobó `roles/dev.toml` sin cambios (M-02 hecha). La ronda 2 anotó la revisión en la cabecera y movió el test de carga a `mod role_loading_tests`. Validación final: `just lint` y `just lint-arch` en verde, `just test` con 1199 pasados, 0 fallidos y 37 ignorados. `just preflight-real-run` ya solo pide el token (M-01).
- **Etapa 1, lo que queda:** M-01 (token en el llavero, del usuario) y C-05 (corrida de humo, con su visto bueno; gasta suscripción).
- **M-01 hecha, con un cambio:** el usuario dejó el token en un `.env` en la raíz del repo (`CLAUDE_TOKEN`), no en el llavero. Estaba partido en dos líneas (79 + 29 caracteres) y con permisos `0644`. Con su ok se unió en una línea y se movió a `~/.config/agentkernel/claude.env` (`0600`, directorio `0700`), fuera del checkout donde trabajan los agentes de otro proveedor. Nunca se leyó ni se mostró el valor: todo por estructura.
- **T-02b hecha (Gemini, una ronda, validada; merge de `plan/t-02b`):** `scripts/preflight-real-run.sh` acepta el token en ese archivo (`AK_CLAUDE_TOKEN_FILE`) o en el llavero. El archivo vale solo si es regular, está fuera del repo, no da permisos a grupo ni a otros y trae una sola línea `CLAUDE_TOKEN=<valor>`; un token partido se detecta. El README recomienda el archivo y el comando lo carga con `sed`, sin argv ni historial.
  - Validación del coordinador: diff del script, del README y del arnés de tests leído; `just lint` y `just lint-arch` en verde; `just test` con 1207 pasados, 0 fallidos y 37 ignorados (8 tests nuevos); `just preflight-real-run` sale con 0 y las seis líneas en `ok`.
  - Sin verificar: la rama de Linux de `stat` (solo se corrió en macOS).
- **C-05, primera corrida con el modelo real (2026-12-18, con el visto bueno del usuario):** el issue de humo ("crear `hola.txt`") quedó en `done` con una corrida de 2 turnos y 3,7 s. Detalle en `docs/evals/primera-corrida.md`.
  - Cómo: imagen `ak-sandbox:dev` reconstruida desde `main` (la anterior era del 2026-10-20), Postgres propio `ak-smoke` en el puerto 5544 (sigue arriba), comando del README más `AK_TRACES_DIR`, `AK_MAX_RUNS_PER_DAY=1`.
  - Medido: prefijo de 6.095 tokens (tope 15.000), 14.075 tokens ponderados, cuota de 7 días al 5 %, PEP y verificación dentro del contenedor, token ausente de log, spool, traza y directorio de trabajo.
  - Diferencias con el falso, cada una una tarea para Gemini: (1) la utilización de la cuota viene en `rate_limit_info.unifiedWindows.<ventana>.utilization` y el parser no la lee (`provider_quota.utilization` vacío); (2) el aviso "la suma por turno no coincide" sale en toda corrida real porque los `assistant` traen la salida parcial.
  - **Segunda corrida (mismo día, con el visto bueno del usuario):** tarea con `Bash`, `done` en 2 turnos. El primer turno leyó 5.395 tokens del cache de la primera corrida, 11 minutos después (H20 confirmado): 4.171 tokens ponderados contra 14.075. El PEP decidió sobre `Bash` (`R2` desconocido, `allow`). El TTL de 300 s de la primera corrida era el valor inicial; la segunda usó 3.600 s.
  - Sin medir: RTK con la CLI real (el agente encadenó todo en un comando con redirecciones, que el hook no reescribe), subagentes (H28) y modelo auxiliar en una corrida larga. Se ven en la auditoría de Limceron.
- **C-05 cerrada.**
- **T-C05a hecha (Gemini, dos rondas, validada; merge `cfbebb0`):** el parser lee la utilización y el reinicio de `rate_limit_info.unifiedWindows.<rateLimitType>` cuando no vienen en el nivel superior (formato heredado, que sigue soportado). Las otras ventanas del mapa no generan muestras y un `unifiedWindows` mal formado no hace perder la muestra ni el `rejected`.
  - Los cinco fixtures de cuota con utilización pasaron al formato real, con los campos de overage. Test nuevo del worker: `quota_utilization_from_unified_windows_is_persisted_in_provider_quota`. Documentado en `docs/reference/claude-code-headless.md`, `CLAUDE.md` y L-1005.
  - Ronda 2: el README decía "puntos verificados" sobre una lista con dos puntos sin medir; se corrigió la frase.
  - Validación del coordinador: diff completo leído; `just lint` y `just lint-arch` en verde; `just test` con 1214 pasados, 0 fallidos y 37 ignorados (7 tests nuevos). La ronda 2 cambió una línea del README y no se repitió la suite.
  - Sin verificar: una corrida real con el parser nuevo (se ve en la próxima), el formato real de un evento `rejected` (nunca se observó uno; el fixture lo supone igual al `allowed`) y `just test-sandbox`.
- **T-C05b hecha (Gemini, una ronda, validada; merge `931a8ca`):** `RunUsage::matches_reported` trata la salida por turno como cota inferior (la CLI real la informa a medias) y el log "corrida terminada" usa el total informado. La traza real de la primera corrida entró como fixture (`real_2_1_292_hola.jsonl`, idéntica a las seis primeras líneas de la traza; comprobado con `cmp`, sin token ni rutas del host) con un test del parser que cubre uso, asiento y cuota.
  - Validación del coordinador: diff completo leído; `just lint` y `just lint-arch` en verde; `just test` con 1216 pasados, 0 fallidos y 37 ignorados (2 tests nuevos).
  - Queda abierto y anotado como H35 en `revision-humana.md`: la guarda de presupuesto cuenta la salida de menos durante la corrida (32–34 % en las dos corridas reales). No se cambió; el ledger es exacto.
  - Sin verificar: el texto del log en un test y una corrida real con los dos cambios.
- **Etapa 1 cerrada.** Sigue la etapa 2 con T-04 (compilador de C en la imagen).
- **T-04 hecha (Gemini, una ronda, validada; merge `68ee2c9`):** la etapa final de `infra/sandbox/Dockerfile` instala `make`, `gcc` y `libc6-dev` del snapshot fijado. `scripts/sandbox-verify.sh` suma `make` y `cc` a la huella de reproducibilidad y una comprobación 5: como `agent` y sin red, un programa C con `-lm -lpthread` compila, enlaza y corre. Documentado en `CLAUDE.md`, `README.md` y ADR-0015. Cierra RH-03.
  - Validación del coordinador: diff leído; `sandbox-verify` repetido con prefijo propio (dos builds idénticos; gitleaks con 3 hallazgos en cabeceras de paquetes Debian intactos, descartados por la regla que ya existía); `just lint` y `just lint-arch` en verde; `just test` con 1216 pasados, 0 fallidos y 37 ignorados. Tras el merge se reconstruyó `ak-sandbox:dev` (891 MB → 1,15 GB), la aceptación literal sale con 0 y `just preflight-real-run` sigue en `ok`. Se borró la imagen `ak-sandbox:t-04`.
  - **Hallazgo fuera de T-04:** `make test` de Limceron no pasa dentro de la imagen. Limceron no compila en Linux con GCC 14 (unos 52 errores en 7 archivos: funciones POSIX ocultas con `-std=c99` y avisos de GCC tratados como error). No es la imagen. Anotado como H36 en `revision-humana.md`, decisión del usuario.
  - Sin verificar: build para `amd64` (el daemon es `arm64`) y `just test-sandbox` con la imagen nueva.
- **T-05 hecha (Gemini, dos rondas, validada; aprobada por el usuario el 2026-12-18, M-03 parcial):** registro de repos en `ak_policy::repos` (`RepoRegistry::parse`, puro), cargado por el worker desde `AK_REPOS_FILE` (`WorkerConfig::repos`). `origin` es ruta local absoluta o `https` sin credenciales; un origen local inexistente o un archivo inválido impiden arrancar; si el `publish_credential` de un repo aparece en `credentials` de un rol, el worker no arranca. `is_safe_project_field` pasó a `ak-domain` y `ak-context` la reexporta. Borrador protegido `policies/repos.toml.example`; el archivo real `policies/repos.toml` queda en `.gitignore`.
  - Ronda 2: el test de carga estaba dentro de `mod quota_policy_tests`; pasó a `mod repos_tests`.
  - Validación del coordinador: diff completo leído; sobre la ronda 1, `just lint` y `just lint-arch` en verde y `just test` con 1228 pasados, 0 fallidos y 37 ignorados (12 tests nuevos); tras la ronda 2, `just lint` y los tests unitarios del worker (40 pasados).
  - Nota de diseño: la regla de nombres de credencial se copió en `ak-policy` (misma expresión que el catálogo y los roles) porque `ak-policy` no puede depender de `ak-broker` ni de `ak-drivers`. Son tres copias de la misma regla.
  - El worker todavía no usa el registro: lo usan T-06 a T-08.
- **T-06 hecha (Gemini, una ronda, validada; merge de `plan/t-06`):** cargador único `RepoRegistry::load` en `ak_policy::repos`, usado por el worker (envoltura fina) y por `ak-server`, que no arranca con un archivo inválido. `POST /v1/issues` y `akctl issue create --repo` aceptan `repo` solo si es una clave exacta del registro; si no, HTTP 422 y `akctl` código 2. El repo queda en `subject.repo` del evento de origen `issue.requested`. Sin migración. `docs/openapi.json` al día.
  - Validación del coordinador: diff completo leído; `just lint` y `just lint-arch` en verde; `just test` con 1232 pasados, 0 fallidos y 37 ignorados (4 tests nuevos).
  - Para T-08: el worker todavía no mira `subject.repo`. Server y worker cargan cada uno su archivo, así que T-08 tiene que decir qué pasa si el issue trae un repo que el registro del worker no conoce. Además, con `subject.repo` puesto, la sección de proyecto de L1 cambia entre repos distintos (prefijo distinto por repo; esperado).
  - Sin verificar: los 37 tests de Docker.
- **T-07 hecha (Gemini, tres rondas, validada; merge de `plan/t-07` el 2026-12-18):** módulo `ak_worker::repo` con `ensure_mirror`: una copia bare de cada repo del registro en `<AK_REPOS_DIR>/<dueño>/<repo>.git`, con git endurecido (entorno limpio, sin configuración del usuario, hooks ni ayudante de credenciales, protocolo restringido al del origen), candado por repo entre procesos y un plazo total por llamada (`AK_REPO_GIT_TIMEOUT_SECS`, 300 s). `AK_REPOS_DIR` no tiene valor por defecto, es obligatoria si el registro tiene repos y no puede solaparse con `AK_WORKSPACES_DIR`.
  - Ajuste sobre ADR-0074 §2 (nota fechada en el ADR): `git init --bare` + `fetch --atomic --prune` con refspecs explícitos, sin remoto configurado, en vez de `clone --mirror`. El espacio `refs/heads/ak` y `refs/heads/ak/*` queda reservado a la plataforma: no se trae del origen ni se poda. Motivo: con el refspec de espejo completo, cada actualización borraría las ramas `ak/issue-<id>` que T-09 va a guardar. Requiere git ≥ 2.36.
  - Ronda 2, cuatro hallazgos del coordinador reproducidos con git 2.54: `git -C` sobre un directorio que no es repo operaba sobre un repo de un directorio padre (ahora `--git-dir`, L-1006); una rama `ak` en el origen rompía el `fetch` y dejaba el espejo a medias (refspec `^refs/heads/ak` y `--atomic`); un directorio de espejo sin inicializar no se reparaba (se decide por la falta de `HEAD`); la documentación decía "plazo por operación".
  - Ronda 3, un hallazgo que nació de la corrección que pidió el coordinador en la ronda 2: la limpieza tras una falla se decidía por la falta de `HEAD` y podía borrar un espejo poblado. Ahora solo se borra lo que la llamada creó o encontró vacío (L-1007).
  - Validación del coordinador: diff completo de las tres rondas leído; sobre el commit final `ce0303c`, `just lint` y `just lint-arch` en verde y `just test` con 1251 pasados, 0 fallidos y 37 ignorados (19 tests nuevos: 4 de configuración y 15 del espejo).
  - Alcance recortado respecto del plan: T-07 entrega el módulo y su configuración; nadie lo llama todavía. "La corrida no se lanza si el origen está caído" pasa a T-08, que es donde el worker empieza a leer `subject.repo`. T-08 tiene que decidir qué le pasa al issue en ese caso (bloquear con motivo propio o reintentar con espera, como `ProviderUnavailable`): decisión del usuario antes de lanzarla.
  - Sin verificar: un origen `https` real (ningún test sale a la red), git anterior a 2.54, Linux, y los 37 tests de Docker. Limitación conocida: el `fetch` no hereda variables de proxy del host.
- **T-08 hecha (Gemini, una ronda, validada; merge de `plan/t-08` el 2026-12-18, `945f57e`):** en un wake nuevo de un issue cuyo `subject.repo` está en el registro del worker, `run_job` llama a `ak_worker::repo::prepare_run_workspace` (en `spawn_blocking`, con el latido del lease ya corriendo): sincroniza el espejo y deja `<workspaces_dir>/<run_id>` como repo autocontenido en la rama `ak/issue-<id>` (desde esa rama del espejo si existe, si no desde la rama por defecto), con la ref local de la rama por defecto, sin remoto, sin `alternates` ni hardlinks, bajo el mismo candado y el mismo plazo total que el espejo. Un repo fuera del registro o ausente deja el directorio vacío como antes (con aviso en el log si el registro no está vacío); un wake que reanuda no sincroniza ni clona. En Docker se ajustan los permisos del árbol para el usuario `agent` y los tres tipos de contenedor (`ak-run-*`, `ak-verify-*`, `ak-tool-*`) reciben `safe.directory=/workspace` por variables de entorno. El verificador `diff` con base simbólica `main` ya fija la base.
  - H37 (decisión de Mikel, opción (a)): si sincronizar o clonar falla, el agente no se lanza y el job vuelve con `JobOutcome::RepoUnavailable` y la misma curva de espera que el proveedor (`ak_drivers::retry_backoff`); no cuenta para el breaker y, agotados los intentos, el issue queda `blocked` con `repo_unavailable` (migración `20261218100000`, `docs/openapi.json` al día). Sin kinds de evento nuevos.
  - Validación del coordinador: diff completo leído, sin hallazgos que pidieran otra ronda; sobre `06340b1`, `just lint` y `just lint-arch` en verde, `just test` con 1262 pasados, 0 fallidos y 38 ignorados (11 tests nuevos más 1 de Docker) y `just test-sandbox` con 37 pasados y 0 fallidos (primera corrida completa de los tests de Docker desde T-01). Comprobación propia en un contenedor desechable de `ak-sandbox:dev` (git 2.47.3): un repo de otro dueño da código 128 sin las variables y 0 con ellas; el test de Docker en macOS no puede mostrar ese rechazo.
  - Residuales anotados, sin corregir: (1) `.home` vive dentro del directorio de la corrida: en modo host git lo ve como archivos sin seguimiento (sesión de la CLI) y en Linux con Docker `git status` avisará que no puede abrirlo; un repo que traiga una ruta `.home` rastreada hace fallar la preparación. El encargo de T-09a tiene que excluir `.home` de la foto del árbol y del `diff`. (2) Una aprobación R3 se consume al empezar la corrida, antes de preparar el repo: si el origen está caído en ese wake, la aprobación se pierde (mismo patrón que las demás corridas que no llegan a lanzarse). (3) Cada reintento por origen caído crea una corrida sin tokens que cuenta para `AK_MAX_RUNS_PER_DAY`. (4) El worker hace una consulta más por corrida nueva (el evento de origen) aunque el registro esté vacío. (5) Identidad de commits del agente sin configurar (`user.name`/`user.email`): `git commit` dentro del sandbox falla hasta que el agente la ponga; decisión pendiente antes de publicar (T-16).
  - Sin verificar: un origen `https` real, Linux como host, git anterior a 2.54 en el host.
- **2026-12-19, decisiones delegadas:** Mikel pidió al coordinador revisar `revision-humana.md` y decidir lo que pudiera. Las diez decisiones «a ratificar» quedaron firmes (H3, H15, D5, D6, H21 c, H27, H35, H36, H38, H39) y H5, H37 y H38 pasaron a `CERRADO`. Decisión nueva H40: la plataforma fija la identidad de los commits del agente por variables de entorno; tarea nueva **T-09c** (tamaño S), antes de C-07. Sigue siendo de Mikel: la sección 1 de ese documento, activar la guarda del host, borrar ramas, los PR protegidos y el OK de cada corrida real.
- **T-09a hecha (Gemini, dos rondas, validada; merge de `plan/t-09a` el 2026-12-19, `109feb5`):** módulo `ak_worker::repo_save` (`save_run_branch`), que lleva al espejo lo que el agente dejó en el directorio de la corrida como `refs/heads/ak/issue-<id>`, tratando ese directorio como entrada hostil. Nadie lo llama todavía.
  - Camino: (1) valida `<workdir>/.git` sin seguir enlaces y lee `HEAD` y su ref como archivos planos; nunca corre `git` sobre el `.git` del clon. (2) Pasa los objetos nuevos a un repo de cuarentena temporal con `push` desde un repo vacío que solo tiene el almacén del clon como alterno; el receptor recalcula hashes (`receive.fsckObjects`) y tiene tope de 256 MiB. (3) Decide el avance solo sobre objetos ya verificados, con los cuatro casos de H39. (4) Arma la foto del árbol con las reglas de `DiffCheck` (atributos y `.gitignore` raíz de la base, sin `.home`, enlaces como enlaces, repos anidados rechazados). (5) Empuja al espejo sin forzar. No toca la red ni modifica el directorio de la corrida; ante un error, las refs del espejo quedan iguales y no queda ningún temporal.
  - Alcance recortado respecto del plan: la columna en `runs`, el motivo `repo_save_failed`, el evento `repo.save_failed` y la integración en el cierre de cada corrida pasan a T-09b. Motivo: el evento necesita una línea `ignore` en `policies/routing.toml` (protegido) y la base va con quien llama.
  - Ronda 2 (tres hallazgos menores del coordinador, commit `b6750c3`): test que afirma que el receptor de la cuarentena y el del espejo no ven el almacén del clon; `core.useReplaceRefs=false` explícito en el receptor, porque git le quita `GIT_NO_REPLACE_OBJECTS` del entorno; y una ruta del espejo con `:` deja de rechazarse como culpa del clon (`UnsupportedMirrorPath` solo para rutas relativas o con saltos de línea).
  - Validación del coordinador: diff completo leído en las dos rondas; sobre `b6750c3`, `just lint` y `just lint-arch` en verde y `just test` con 1292 pasados, 0 fallidos y 38 ignorados (30 tests nuevos). Comprobación propia con git 2.54 en repos temporales: el `receive-pack` de un `push` local no hereda `GIT_ALTERNATE_OBJECT_DIRECTORIES` ni `GIT_NO_REPLACE_OBJECTS`, y los objetos quedan físicamente en el destino.
  - Residuales para el encargo de T-09b, sin corregir: (1) la foto no tiene tope de tamaño: un archivo enorme sin commitear y fuera del `.gitignore` raíz de la base queda para siempre en el espejo; hay que decidir tope y qué pasa al superarlo. (2) Solo cuenta el `.gitignore` raíz de la base; lo que ignoran los `.gitignore` de subdirectorios entra en la foto (misma regla que `DiffCheck`). (3) Un archivo ilegible para el worker (modo `000`) o una lista de archivos sin seguimiento de más de 16 MiB hacen fallar el guardado; falla cerrado, pero con T-09b eso bloquea el issue. (4) Si el worker muere a mitad de un guardado queda `<AK_REPOS_DIR>/<dueño>/.save-<repo>-<run_id>/`, que solo limpia un reintento de la misma corrida; conviene barrerlos al arrancar. (5) El espejo acumula objetos sueltos (los `push` van con `gc.auto=0`); falta una tarea de mantenimiento. (6) `SavedBranch` no dice qué caso de avance se aplicó; T-09b puede necesitarlo para el evento.
  - Sin verificar: Linux como host (archivos del contenedor con otro dueño), git anterior a 2.54 y un repo real grande.
- **T-09b, alcance decidido por el coordinador (2026-12-19, con el ok de Mikel a la regla de ruteo y al tope de 512 MiB):** T-09b se queda con el guardado al cierre de toda corrida en `run_job`; el guardado tras una herramienta larga (con la transición `awaiting_tool -> blocked`) pasa a una tarea propia, **T-09d**. Motivo: son dos caminos de cierre distintos y el de la herramienta larga no está en el camino de C-06 ni de C-07 (hoy no hay tabla de herramientas largas activa). Decisiones del encargo:
  - Dos columnas de escritura única en `runs`: `workspace_repo` (de qué repo registrado clonó la plataforma el directorio; así un `Resume` sabe que el directorio es un clon sin inferirlo de `.git`) y `saved_commit`.
  - Cualquier falla al guardar bloquea el issue con `repo_save_failed`, gane lo que gane la corrida (también si iba a pedir aprobación, delegar una herramienta o reintentar por el proveedor). El evento `repo.save_failed` lleva un código estable por tipo de error y nunca texto de `git` ni del agente; lo emite el scheduler en la transacción que bloquea. No se reserva en `append_event`: es auditoría, la regla lo ignora por `source = "internal"` y el bloqueo lo decide la base.
  - No se guarda si el agente no llegó a lanzarse, si el lease se perdió (otro worker puede estar ya en un wake nuevo del issue) o si el sandbox no se pudo confirmar muerto.
  - El guardado corre después de vaciar el outbox de memoria (si no, las notas volverían en el clon del wake siguiente) y con un latido propio del lease (el lease dura 60 s y el guardado puede tardar hasta `AK_REPO_GIT_TIMEOUT_SECS`).
  - Tope de la foto: 512 MiB de contenido nuevo o modificado respecto de `HEAD`; al superarlo, el guardado falla.
  - Quedan fuera y anotados: barrido de temporales `.save-*` y mantenimiento del espejo (tarea de mantenimiento, sin número todavía), mostrar el commit guardado por la API y `akctl`, y el guardado del trabajo de una corrida que muere con el worker (hoy se pierde).
- **T-09b hecha (Gemini, dos rondas, validada; merge de `plan/t-09b` el 2026-12-19, `d41ecea`):** el worker guarda la rama del issue en el espejo al cierre de toda corrida. Con esto el trabajo de una corrida ya no se pierde al cerrar el contenedor y el wake siguiente clona desde lo guardado.
  - Qué quedó: columnas de escritura única `runs.workspace_repo` y `runs.saved_commit` (migraciones `20261218110000` y `20261218110100`); motivo de bloqueo `repo_save_failed`; `Scheduler::finish_repo_save_failed`, que en una transacción bloquea el issue y emite `repo.save_failed` con un código estable por tipo de error; tope de la foto de 512 MiB (`SnapshotTooLarge`); `RunReport::saved_commit`. Un único punto de guardado en `run_job`, después del outbox de memoria y antes de cualquier cierre, con latido propio del lease.
  - Archivos protegidos tocados, con el texto que aprobó Mikel: regla `repo-save` en `policies/routing.toml` (y su copia de tests) y el comentario de `policies/risk_cases.toml`, que ya no dice «Decisiones a revisar» (D5 firme). Anotado en `revision-humana.md` como H41.
  - Ronda 2 (dos hallazgos menores del coordinador, commits `c53fcd0` y `84ac0ac`): el `claude` falso corría `git` destructivo sin comprobar que estaba en la raíz de un clon (ahora exige `./.git` real, fija `--git-dir`/`--work-tree` y tiene test con un repo padre); y `finish_repo_save_failed` devolvía una correlación nueva si el issue no aparecía (ahora falla con `NotFound`).
  - Validación del coordinador: diff completo leído en las dos rondas; sobre `84ac0ac`, `just lint` y `just lint-arch` en verde, `just test` con 1311 pasados, 0 fallidos y 39 ignorados, y `just test-sandbox` con 38 pasados y 0 fallidos.
  - Probado: cambios sin commitear (foto), commits del agente (sin foto), segundo wake nuevo y segundo wake reanudado que parten de lo guardado, guardado tras falla del agente, `max_turns`, `needs_human`, corte por presupuesto y reintento del proveedor, historia sin relación con la base (bloquea, no verifica, se puede reabrir), falla de guardado que gana sobre un reintento, agente no lanzado, lease perdido, y un caso en Docker con el archivo escrito como `agent`.
  - Sin cubrir por tests (pasan por el mismo punto de guardado): corrida que pide aprobación R3 o delega una herramienta larga (en modo host no hay PEP), los códigos `save_panicked` y `record_failed`, y un wake reanudado cuyo agente no llega a lanzarse.
  - Residuales, sin corregir: (1) el guardado tras una herramienta larga es T-09d; hasta entonces lo que la herramienta deje en el directorio no llega al espejo. (2) Si el worker muere o pierde el lease, el trabajo de esa corrida no se guarda. (3) La comprobación del tope lista los dos árboles con `ls-tree`; una lista de más de 16 MiB (repos de más de unos 100.000 archivos) hace fallar el guardado. (4) Si el guardado falla en una corrida que había pedido aprobación R3, el handoff sigue diciendo que hay una acción pendiente de aprobación. (5) La foto incluye todo lo que no ignore el `.gitignore` raíz de la base, también artefactos de compilación: revisarlo en Limceron antes de C-07. (6) Barrido de temporales `.save-*`, mantenimiento del espejo y mostrar `saved_commit` por la API y `akctl` siguen pendientes (H42). Sin verificar: Linux como host.
- **T-09c hecha (Gemini, una ronda, validada sin hallazgos; merge de `plan/t-09c` el 2026-12-19, `1a04ba5`):** la plataforma fija la identidad de los commits del agente (H40). Sin esto `git commit` fallaba dentro del sandbox y, en modo host sobre una Mac, `git` podía autodetectar una identidad con datos de la persona.
  - Qué quedó: `ak_drivers::GitIdentity` (`for_role`: `AgentKernel (<rol>)` y `<rol>@agents.agentkernel.local`; `None` si el rol no cumple `^[a-z0-9][a-z0-9_-]{0,62}$`, con un aviso por rol al arrancar el worker) y `RunRequest::git_identity`. Los dos arneses (`claude_cli` y `own_loop`) ponen `GIT_AUTHOR_*` y `GIT_COMMITTER_*` después del filtro del proveedor y de las credenciales, así que pisan cualquier variable homónima.
  - Decisiones del coordinador al preparar el encargo: (1) la identidad no viaja en `RunRequest::env`, porque el proveedor filtra ese entorno con una lista blanca y el redactor tapa todo valor de 8 o más caracteres (el nombre y el correo saldrían como `***` en trazas, handoffs y `git log`); (2) vale para toda corrida del agente: host y Docker, con o sin repo registrado, wake nuevo y reanudado; (3) verificadores y herramientas largas no la reciben.
  - Validación del coordinador: diff completo leído; sobre `63d20fa`, `just lint` y `just lint-arch` en verde, `just test` con 1320 pasados, 0 fallidos y 40 ignorados, y `just test-sandbox` con 39 pasados y 0 fallidos.
  - Probado: formato y rechazo de nombres de rol; el proceso ve las cuatro variables y la identidad pisa una variable del entorno y una credencial con el mismo nombre; sin identidad las variables no están; el texto con el nombre y el correo queda literal en la traza y en el handoff (arnés y worker); `Bash` del loop propio la ve; el commit del agente llega al espejo con autor y committer del rol en un wake nuevo, en uno reanudado y en Docker como `agent`.
  - Cambio en el `claude` falso: `FAKE_GIT_IDENTITY=inherit` (commitea con la identidad heredada) y, en `declared`, el texto final se puede leer de `$FAKE_CLAUDE_RECORD/result_text` (un valor puesto en el entorno lo taparía el redactor, L-531). L-1009: en los tests de Docker `FAKE_CLAUDE_RECORD` cae en `/workspace/.record` y ensucia el árbol.
  - Residuales, sin corregir: (1) no es una barrera, el agente puede commitear con otro autor; (2) verificadores y herramientas largas corren sin identidad: una suite de tests que haga commits propios fallaría ahí; (3) con qué cuenta atribuye la forja esos commits se decide en T-16 (H6). Sin verificar: la CLI real commiteando con esta identidad (se verá en C-07).
- **T-10 partida por el coordinador (2026-12-19):** T-10a es el verificador del entregable de la auditoría (solo código) y T-10b es `roles/auditor.toml` con sus cinco skills (archivos protegidos que revisa Mikel antes del merge, M-03). Motivo: lo primero se valida y mergea como cualquier tarea; lo segundo necesita la revisión de Mikel y depende de lo primero.
- **T-10a hecha (Gemini, una ronda, validada sin hallazgos; merge de `plan/t-10a` el 2026-12-19, `b76d14f`):** verificador nuevo `kind = "findings"` (ADR-0042). Comprueba con datos el entregable de la auditoría: que `hallazgos.json` cumpla el formato y que cada archivo y línea citados existan en el repo.
  - Qué quedó: `VerifierSpec::Findings` (`file` por defecto `hallazgos.json`, `report` opcional, `min_findings` 1, `max_findings` 100 con techo 200), `FindingsCheck` en `crates/verifiers/src/findings.rs` y el motivo `FailReason::InvalidFindings`. El archivo se lee dentro del sandbox, la estructura se valida en el worker y las referencias se comprueban en un único script del sandbox, por índice y sin imprimir nombres.
  - Formato versión 1 de `hallazgos.json` (decisión del coordinador, H43): `version` y `findings[]` con `id`, `title`, `severity` (`critical|high|medium|low`), `category` (`correctness|security|tests|tech_debt|architecture`), `file`, `line`, `evidence` y `proposed_issue` (`title`, `body`, `verify_cmd` opcional). Los campos desconocidos se toleran.
  - Regla de ruta segura (`is_safe_path`): solo `[A-Za-z0-9._/-]`, relativa, sin `..`, sin componentes que empiecen con `-`, fuera de `.git` y `.home`. Una ruta que no la cumple se rechaza antes de armar cualquier script, así un valor de `file` no puede inyectar un comando.
  - Validación del coordinador: diff completo leído; sobre `17f3aee`, `just lint` y `just lint-arch` en verde, `just test` con 1331 pasados, 0 fallidos y 41 ignorados, y `just test-sandbox` con 40 pasados y 0 fallidos.
  - Probado: entregable válido; archivo ausente, enlace, vacío o demasiado grande; JSON y versión inválidos; cada campo obligatorio ausente; enums, líneas, ids y largos inválidos; rutas inseguras con un intento de inyección que no llega a ejecutarse; archivo citado inexistente o enlace; línea fuera de rango; última línea sin salto final; topes de cantidad; informe ausente, vacío o enlace; evidencia acotada a 20 problemas y sin texto libre del archivo. En el worker: entregable válido → `done`; referencia rota → `invalid_findings`, el issue vuelve a la cola y el wake siguiente recibe el veredicto en L2. Un caso en Docker.
  - Cambio en el `claude` falso: `FAKE_COPY_DIR` (copia al directorio de la corrida los archivos regulares de un directorio).
  - Residuales, sin corregir: (1) el verificador comprueba que la cita exista, no que el hallazgo sea cierto: eso lo decide quien revise la auditoría (C-07); (2) una ruta con espacios o caracteres fuera de la regla no se puede citar; (3) no se comprueba que `proposed_issue.verify_cmd` sea un comando válido.
- **T-10b hecha (Gemini, dos rondas, validada; revisada y aprobada por Mikel el 2026-12-19, M-03; merge de `plan/t-10b` el 2026-12-19, `51bef00`):** rol real `auditor` y cinco skills de ingeniería. Con esto la plataforma tiene lo necesario para la auditoría de Limceron (C-06).
  - Qué quedó: `roles/auditor.toml` (herramientas `Read`, `Grep`, `Glob`, `Bash`, `Write`, sin `Edit`; perfil de suscripción con `claude-sonnet-5-5`, 60 turnos y 3600 s) y `roles/skills/{code-review,tech-debt,test-strategy,security-review,architecture-review}/SKILL.md`, todas bajo demanda, texto propio y con una sección para C. L0 del rol: 2631 tokens estimados de 4000, sin recortes.
  - Entregables del rol: `AUDITORIA.md` y `hallazgos.json` en la raíz del clon. Dos verificadores: `hallazgos` (`findings`, de 1 a 60 hallazgos, con informe) y `solo-entregables` (`diff` contra `main` con `max_files = 2`), que falla si el auditor cambia cualquier otro archivo.
  - Ronda 2 (commit `086b86f`, tres retoques aprobados por Mikel, solo en `roles/auditor.toml`): cabecera con la revisión humana; `critical` decía «caída segura» y pasó a «caída reproducible»; y un punto nuevo para el segundo intento: si un intento anterior dejó otros archivos en la rama hay que quitarlos (la foto de la plataforma los guarda y el charter prohibía borrar).
  - Validación del coordinador: rol y skills leídos enteros; sobre `086b86f`, `just lint` y `just lint-arch` en verde, `just test` con 1338 pasados, 0 fallidos y 42 ignorados, y `just test-sandbox` con 41 pasados y 0 fallidos.
  - Probado con copias de los archivos reales: el worker arranca con el rol solo y junto con `roles/dev.toml`; la corrida escribe las cinco skills en `input/skills/`; entregables válidos → `done` y los dos archivos quedan en `runs.saved_commit`; un tercer archivo → falla `solo-entregables` y el issue vuelve a la cola; una línea inexistente → `invalid_findings`; y un caso en Docker.
  - Residuales, sin corregir: (1) en modo host `DiffCheck` cuenta los archivos de `<workdir>/.home/` (L-1010), así que `solo-entregables` fallaría en host con un repo real; en Docker no pasa y las corridas reales van en Docker; los tests de host lo esquivan ignorando `.home/` en el repo de prueba (H44). (2) `base = "main"` supone que la rama por defecto del repo auditado es `main`. (3) El charter sugiere compilar bajo `/tmp`: falta comprobar en la primera corrida real que el agente puede escribir ahí dentro del contenedor. (4) Calidad real de las skills y del charter: se mide en C-06.
- **C-06, preparación del operativo (coordinador, 2026-12-20, sin corridas reales):**
  - Registro de repos fuera del repo: `~/.config/agentkernel/repos.toml` (`0600`), con `limceron-lang/limceron` → ruta local del clon de Mikel, rama `main`, sin `publish_credential`. Se usa con `AK_REPOS_FILE`. No se creó `policies/repos.toml`: un registro no vacío obliga a definir `AK_REPOS_DIR`, y `just demo` y `just dev` dejarían de arrancar. Espejos en `AK_REPOS_DIR=~/ak-repos`.
  - Imagen `ak-sandbox:dev` reconstruida desde `main` (`7386542`) y binarios recompilados. Base de las corridas reales (`ak-smoke`, puerto 5544) migrada (3 migraciones nuevas) y `ak-server` arriba en `127.0.0.1:18591` con el registro cargado. `just preflight-real-run` sale con 0.
  - Comprobado en un contenedor desechable sin red: el usuario `agent` puede escribir bajo `/tmp`; la imagen trae `cc` 14.2, `make` 4.4.1 y `git` 2.47.3, y no trae `python3`.
  - **Hallazgo que bloquea parte de la auditoría (H46):** con `policies/base.cedar` de hoy el rol `auditor` solo tiene R0 y R1. Consultado el PDP local (`akctl policy check --role auditor --env dev --cwd /workspace`): puede leer, buscar, compilar con `cc`, copiar el repo a `/tmp`, escribir sus dos entregables y commitear; se le niega (`no_permit`, R2 `unknown`) `make`, `make test`, ejecutar un binario compilado, cualquier `cd … && make … | tail` y `Write` fuera de `/workspace`. `rm` simple es R2 `data_destruction` (denegado) y `rm -rf` es R3: cortaría la corrida a la espera de aprobación. El rol `dev` sí tiene R2 fuera de prod. Los tests de T-10b no lo vieron porque el `claude` falso no pasa por el PEP en esos escenarios.
  - Propuesta: tarea chica protegida T-10c (un `permit` nuevo en `policies/base.cedar` para `auditor`, R2 con motivo `unknown` fuera de prod, más casos en `policies/tests/base.toml`). Espera el OK de Mikel.
  - Plan de áreas (cinco issues, uno por vez): tests y build; compilador, análisis; compilador, generación de código; runtime; seguridad. El compilador se parte en dos porque `src/` tiene 40.000 líneas y una corrida son 60 turnos; `runtime/sqlite3.c` (260.000 líneas, de terceros) queda fuera de todas. Los cuerpos de los issues piden no usar `rm`.
- **Forma de trabajo desde el 2026-12-20 (Mikel):** "avancemos con tus recomendaciones, sé autónomo de ahora en adelante; si tienes dudas de algo, usa a Gemini Carbon para tener otra mirada del problema, concilias y aplicas". El coordinador ya no espera el OK entre tareas y deja el resumen de cada una como nota de estado. Lectura del coordinador, avisada a Mikel y vetable: incluye lanzar las corridas reales de C-06 de a una, con tope diario explícito y mirando el consumo después de cada una; los cambios en archivos protegidos que salen de una opción que Mikel aprobó se mergean tras la validación y el diff se le muestra en el resumen. Siguen siendo solo de él: push y remotos, borrar ramas, identidades y secretos externos, activar la guarda del host.
- **T-10c, la política le da al `auditor` el R2 desconocido fuera de prod (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `ace94cc`, merge `585532e`.
  - Mikel aprobó la opción (a) de H46. Política nueva `allow-r2-unknown-auditor-nonprod` en `policies/base.cedar`: solo el rol `auditor`, solo R2 con motivo `unknown`, solo fuera de prod. Diez casos nuevos en `policies/tests/base.toml`. Sin cambios en código, en el esquema ni en el clasificador.
  - Por qué no alcanza a los R2 de motivo conocido: en un comando compuesto, a igual clase gana el motivo conocido sobre `unknown` (`Classification::max`), así que `make test && rm /tmp/t` llega a Cedar como `data_destruction` y se niega.
  - Tabla del `auditor` en `dev` tras el cambio (PDP local): allow para `make`, `make test`, `make -C /tmp/lim test`, ejecutar un binario bajo `/tmp`, `cd /tmp/lim && make test 2>&1 | tail -40`, `make clean`, `python3 -c …` y `Write` bajo `/tmp`; deny para `rm /tmp/t`; `approval_required` para `rm -rf /tmp/lim`; en `prod`, `make test` sigue denegado.
  - Dato del clasificador que apareció al validar: `rm build/out.o` (ruta relativa dentro del directorio de trabajo) es R1 `reversible`; `rm` de una ruta absoluta fuera es R2 `data_destruction`.
  - Validación del coordinador: lint y lint-arch en verde, `just test` 1338 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados. Igual que la línea base.
  - Un solo tropiezo: Gemini no pudo commitear porque `gpg-agent` estaba bloqueado; dejó los cambios en staging sin reintentar sin firma y el commit se hizo cuando Mikel desbloqueó la firma.
  - Lección L-1011: al agregar o cambiar un rol, consultar con `akctl policy check --cwd /workspace` los comandos que su charter y sus skills le piden, y dejar los casos en `policies/tests/*.toml`.
  - Comprobado después, sin usar el modelo: `ak-worker --until-idle` con `AK_MAX_RUNS_PER_DAY=0` arranca con la configuración de C-06 (registro de repos, `AK_REPOS_DIR`, dos roles reales, cinco skills del `auditor`) y termina sin tomar trabajo; el token no aparece en el log.
  - No verificado: la regla nueva con el PEP real dentro del contenedor (lo dirá la primera corrida de C-06).
- **C-06, primera corrida real del `auditor` (área tests y build; 2026-12-20):** corrida `8c55dcb2`, 74 s, 12 turnos, 160.164 tokens ponderados, cuota semanal 16 %. Registro completo en `docs/evals/auditoria-limceron.md`.
  - Lo que funcionó con el sistema real: espejo y clon de Limceron, la regla de T-10c (ocho `allow` de R2 `unknown`), compilar y correr la suite bajo `/tmp`, lectura de la utilización de la cuota, RTK (51,5 % de ahorro), pedido de aprobación R3 y guardado de la rama.
  - El agente encontró que `make test` no compila en Linux con GCC 14.2 (el hallazgo esperado) y armó doce hallazgos.
  - Se cortó antes de entregar: quiso escribir `hallazgos.json` con un here-doc por `Bash` y un hallazgo citaba un borrado recursivo de los tests de Limceron; el clasificador trata el cuerpo de un here-doc como texto opaco y lo marcó R3 `data_destruction`. Es el comportamiento diseñado. El issue quedó en `waiting_approval`; el coordinador no aprueba ni rechaza (R3 es de Mikel y su key es `read,operate`), así que se dejó vencer.
  - Otras diferencias: leyó las skills con `cat` (solo una parte, y `run_skill_loads` quedó en 0) y no usó `Read`, `Grep` ni `Glob` (H48).
- **T-10d, el charter del `auditor` pide `Write` para los entregables (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `e6c6773`, merge `68aa696`.
  - `roles/auditor.toml` (protegido): viñeta nueva que pide escribir `AUDITORIA.md` y `hallazgos.json` con `Write` y nunca con `Bash`; la viñeta de compilación ya no ofrece "limpiar todo artefacto" (pide trabajar sobre una copia bajo `/tmp`, sin borrar); las skills se cargan completas con `Read`.
  - Cinco casos nuevos en `policies/tests/base.toml` (protegido): `Write` de los dos entregables es R1 `allow`, también con una cita destructiva en el contenido; un here-doc por `Bash` con esa cita es R3 `approval_required`; un here-doc inocuo es R2 `unknown` `allow`.
  - Sin cambios en código ni en el clasificador. Lección L-1012.
  - Validación del coordinador: lint y lint-arch en verde, `just test` 1338 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados. Igual que la línea base.
  - Cambio protegido mergeado bajo la forma de trabajo autónoma; el diff se le mostró a Mikel en el resumen y puede pedir que se revierta (H47).
  - Los cuerpos de los issues de C-06 piden lo mismo (`Write` para los entregables, skills con `Read`).
- **C-06, segunda corrida del área tests y build (2026-12-20):** corrida `ff7da7c4`, 11 s, 75.452 tokens ponderados, cuota semanal 17 %. Con el charter de T-10d el agente cargó las skills con `Read` (quedaron en `run_skill_loads`) y la guarda de lectura intervino bien, pero se cortó otra vez por R3: copió el repo a `/tmp` y en el mismo comando borró de forma recursiva el `.git` de la copia, encadenado con `make`. El borrado de una ruta relativa solo es R1; subió a R3 porque `make` es `unknown` y entonces el clasificador revisa el texto entero contra `R3_PATTERNS`. Conclusión: la instrucción en el prompt no es una barrera. Aparecieron dos huecos de la plataforma: el comentario de una reapertura sin pregunta previa no llega a L2 (H49) y el handoff de un corte R3 sigue diciendo "si un humano la aprueba…" después del vencimiento (H50).
- **Segunda mirada de Gemini Carbon (2026-12-20), primera consulta con la forma de trabajo nueva:** opciones comparadas: bajar en el clasificador el borrado recursivo bajo `/tmp`; `deny` directo de R3 para el `auditor` en Cedar; solo prompt; un mecanismo general por rol en Rust. Carbon coincidió con la segunda, verificó en el código que un `deny` del PEP no corta la corrida, no cuenta para el breaker ni sube el riesgo de la suite, y corrigió la causa de la segunda corrida (la del punto anterior), con lo que la opción del clasificador no habría evitado ninguno de los dos cortes.
- **T-10e, para el `auditor` todo R3 es `deny` directo (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `3545bc4`, merge `9299fad`.
  - `policies/base.cedar` (protegido): `r3-requires-approval` excluye al `auditor` y hay un forbid nuevo `r3-denied-auditor` (`@reason("r3_not_allowed")`) que le niega todo R3, con o sin `approval_id`. Es más estricto que antes: ni con aprobación ejecuta R3. Sin cambios en el clasificador, el PDP ni el schema.
  - `policies/tests/base.toml` (protegido): dos casos existentes pasan de `approval_required` a `deny` y hay una sección nueva con los casos de T-10e (incluido el comando compuesto real de la segunda corrida y la no regresión para `dev` y `sre`).
  - Tests nuevos en Rust que comprueban el motivo y la política (`crates/policy/tests/pdp.rs`) y que el hook devuelve código 2 sin `continue: false` (`crates/policy/src/pep.rs`).
  - Enmienda en ADR-0007 y lección L-1013: un rol de solo lectura lleva en la política un forbid propio para R3.
  - Validación del coordinador: lint y lint-arch en verde, `just test` 1340 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados.
  - Efecto a favor: una lectura de `.env` o de una clave durante la auditoría de seguridad (R3 `secrets`) ya no corta la corrida; el agente recibe la denegación y sigue.
  - El charter todavía dice que una cita destructiva "corta la corrida a la espera de una aprobación humana"; para el `auditor` ya no es cierto, pero se deja como disuasión y para no cambiar el `l0_hash` otra vez.
  - Cambio protegido mergeado bajo la forma de trabajo autónoma; el diff se le mostró a Mikel en el resumen y puede pedir que se revierta (H51).
- **C-06 cerrada, auditoría real de Limceron (2026-12-20; operó el coordinador):** las cinco áreas quedaron en `done`, cada una en su rama `ak/issue-<id>` del espejo local, con los verificadores `hallazgos` y `solo-entregables` en verde. Registro completo y tabla de hallazgos en `docs/evals/auditoria-limceron.md`.
  - 110 hallazgos: 4 `critical`, 30 `high`, 59 `medium`, 17 `low`; 48 traen `verify_cmd`. Por área: tests y build 13, análisis del compilador 21, generación de código 19, runtime 35, seguridad 22.
  - Siete corridas (dos del área de tests se perdieron por los cortes R3 anteriores a T-10e): 3.577.778 tokens ponderados; la cuota semanal pasó de 16 % a 19 %.
  - Después de T-10e, cinco corridas seguidas terminaron en `done` sin intervención y sin ningún R3. Los commits del agente salen con la identidad `AgentKernel (auditor)`.
  - Los críticos: recursión sin límite en el parser JSON del runtime (reproducido), desborde de heap al registrar rutas en `httpd.c`, salto de la política de binarios en `lcn_exec_checked` e inyección de comandos al instalar paquetes.
  - Evidencia desigual: dos áreas compilaron y reprodujeron; generación de código y seguridad son solo lectura. C-07 parte de los que traen `verify_cmd` y de los reproducidos.
- **T-10f, el comentario de una reapertura llega al agente y el handoff de un R3 no aprobado deja de pedir que se repita (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `f7f398a`, merge `4b2ea6b`.
  - H49: en un wake por `Reopen` con comentario, el texto entra a L2 como `dato:comentario_reapertura` (campo nuevo `WakeContext::reopen_comment`), aunque no hubiera pregunta `AK-NEEDS-HUMAN`. Con pregunta previa sigue el intercambio de siempre, sin duplicar. Un wake que no es por reapertura no lo muestra.
  - H50: en un wake `fresh` posterior a una corrida que pidió aprobación R3 y cuya solicitud terminó rechazada o vencida, el `next_step` del handoff que va a L2 dice que la acción no fue aprobada y que no hay que repetirla. `runs.handoff` no se reescribe; el ajuste se hace al armar el contexto (`handoff_for_l2`) y se vuelve a acotar a 2.000 tokens.
  - Sin migraciones: `approvals::state_for_run` y `PreviousRunRecord::outcome` leen columnas que ya existían. L0 y L1 no cambian.
  - Dos casos nuevos en `policies/tests/base.toml` (protegido) con el comando real de la segunda corrida de C-06 (borrado relativo tras `cd`, encadenado con `make`): R3 `deny` para `auditor` y `approval_required` para `dev`.
  - Cinco tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1345 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados.
  - Lección L-1014: se había probado cada mecanismo en su camino feliz y no en el vecino.
  - Observación de Gemini, sin tocar: en modo host una corrida que pidió aprobación podría reanudar la sesión (`Resume`) tras un rechazo y no recibir el handoff ajustado; en docker el wake es siempre `fresh`.
- **C-07a, primer lote de casos de Limceron para el set del baseline (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `690c62f`, merge `287b4b9`.
  - Set nuevo `evals/issues-limceron/` (`_set.toml` y diez casos del rol `dev`): TB-001, TB-002, TB-008, CF-001, CF-002, CF-003, CF-013, CF-015, RT-001 y SG-001 de la propuesta de `docs/evals/c07-seleccion.md`. Sin reemplazos: los diez hallazgos se confirmaron sobre el commit base `ca60296`.
  - Cada `verify_cmd` es autocontenido (escribe su programa de prueba bajo `/tmp`, lo compila con `cc` y banderas explícitas, con sanitizadores donde hay desbordes), corre con `/bin/sh` como el verificador real y no depende del build por defecto, que en la base no compila. El más largo mide 1.741 bytes; no hay un límite propio de tamaño (techo práctico: 128 KiB por argumento).
  - `scripts/evals-limceron-check.sh <árbol base> [id]`: corre cada verificación en un contenedor desechable sin red de `ak-sandbox:dev` y exige que falle sobre la base. Los diez fallan. Con un arreglo mínimo en una copia temporal, cuatro de distinto tipo pasan (TB-002, CF-013, RT-001, SG-001).
  - Comprobación extra del coordinador: de los seis sin prueba con arreglo, los cuatro que usan programa de prueba fallan por su defecto y no por un error de compilación (CF-001 desborde de pila bajo ASan, CF-002 desbordamiento de pila del parser, CF-003 `fatal: string intern table full`, CF-015 código 4 de truncamiento).
  - Dato que apareció: UBSan sin `-fno-sanitize-recover=all` imprime el error y sale con código 0.
  - Un test nuevo carga el set. Validación del coordinador: lint y lint-arch en verde, `just test` 1346 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados.
  - Pendiente de Mikel: confirmar la licencia de los casos (`MIT OR Apache-2.0`, las del árbol de Limceron) y la selección de los veinte restantes.
- **C-07b, segundo lote de casos de Limceron (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `95f9a3e`, merge `5eb0314`.
  - Diez casos nuevos, sin reemplazos: TB-012, TB-013, CF-005, CF-006, CF-008, CF-010, CF-021, RT-009, RT-027 y SG-002. El set queda en veinte y los veinte fallan sobre el commit base.
  - Cinco probados con arreglo mínimo en una copia temporal y los cinco pasan (TB-012, CF-010, CF-021, RT-027, SG-002). Los otros cinco los corrió el coordinador en modo detallado: fallan por su defecto (mensaje `FAIL` del programa de prueba o desborde detectado por ASan), no por un error de compilación.
  - Decisiones de Gemini que valen para los lotes siguientes: CF-021 usa un patrón con doce `*` contra 45 caracteres bajo `timeout 10` (minutos en la base, menos de un milisegundo con un algoritmo correcto); RT-009 y SG-002 llevan stubs del transporte HTTP para no depender de `runtime/http.c` ni de red; CF-010 prueba el binario del LSP por entrada y salida estándar, sin atarse a la firma de una función.
  - El script de comprobación imprime el código de salida de cada caso con `AK_CHECK_VERBOSE=1`.
  - Validación del coordinador: lint y lint-arch en verde, `just test` 1346 pasados, 0 fallados, 42 ignorados (el test del set pasó de diez a veinte casos); `just test-sandbox` 41 pasados, 0 fallados.
- **C-07c, tercer lote de casos de Limceron, y cierre de C-07 (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `04a1208`, merge `9159149`.
  - Los diez candidatos dudosos se confirmaron con una reproducción en un contenedor desechable antes de escribir su caso: CB-001, CB-008, CB-012, CB-017, RT-016, RT-017, SG-004, SG-005, SG-006 y SG-019. Ninguno quedó afuera. Los cuatro de generación de código, que la auditoría había sacado solo de leer, resultaron reales.
  - Siete probados con arreglo mínimo y los siete pasan. Los otros tres (CB-012, SG-005, SG-019) los corrió el coordinador en modo detallado: fallan con el mensaje `FAIL` de su programa de prueba, por el defecto.
  - Cómo se verificaron los difíciles: RT-016 con `-Wl,--wrap=realloc` y LeakSanitizer; RT-017 con un trigger de SQLite que aborta el `INSERT`; SG-005 con un `limceron.toml` cuyos campos llevan metacaracteres de shell y comandos que solo crean un archivo marcador bajo `/tmp`; SG-019 con enlaces simbólicos precreados; CB-008 contando accesos directos al marco en el ensamblador emitido.
  - Observación de Gemini fuera de alcance: `cmd_build` de Limceron también usa un archivo intermedio predecible en `/tmp`.
  - Validación del coordinador: lint y lint-arch en verde, `just test` 1346 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados.
- **C-07 cerrada (2026-12-20):** el set `evals/issues-limceron/` tiene 30 casos del rol `dev` (4 `critical`, 12 `high`, 11 `medium`, 3 `low`; 5 de tests y build, 10 de análisis, 4 de generación de código, 5 de runtime, 6 de seguridad), los 30 con un `verify_cmd` que falla sobre el commit base `ca60296` de Limceron, y 16 comprobados además con un arreglo mínimo. Se comprueba con `scripts/evals-limceron-check.sh`. Es el set del baseline (H1) y de los experimentos de la etapa 5. Queda de Mikel confirmar la licencia de los casos (H52).
- **T-09e, `DiffCheck` deja de contar `.home/` y el commit guardado se ve en la API y en `akctl` (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `a4a675b`, merge `2850699`.
  - H44: el verificador `diff` descarta lo que esté bajo `.home/` en la raíz del directorio de trabajo, en el árbol de trabajo, en `HEAD` y en los commits publicados. Un `.home` que es un enlace simbólico, un archivo o un repo anidado sí se cuenta; también `sub/.home/` y `.homework`. `forbidden_paths` rechaza al cargar el rol una regla bajo `.home`, que quedaría sin efecto.
  - Se quitó el rodeo de los tests de host del rol `auditor` (el `.gitignore` con `.home/`).
  - H42, punto 4: `saved_commit` y `workspace_repo` salen en `GET /v1/runs` y `GET /v1/runs/{id}` y en `akctl runs` (commit abreviado a 12 caracteres; completos con `--json`). OpenAPI regenerado. Sin migraciones.
  - Cinco tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1351 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados.
  - Límite que queda anotado (H53): lo que un agente commitee bajo `.home/` no lo cuenta el verificador `diff`. En Docker ese directorio queda vacío, pero antes de publicar ramas (etapa 3) el paso de publicación tiene que rechazar un árbol con `.home/`.
- **T-09f, el worker limpia los temporales de un guardado interrumpido y mantiene el espejo al arrancar (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `023ca95`, merge `b853d9e`.
  - Barrido: tras `recover(true)`, por cada repo del registro y con su candado tomado, se borran los directorios `.save-<repo>-<uuid>` cuya corrida terminó o no existe en la base. Una corrida abierta o un error de base conservan el temporal. El nombre se compara literal y con el uuid canónico al final, así que el repo `a` no toca temporales de `a-b`. El borrado nunca sigue enlaces simbólicos.
  - Por qué es seguro con dos workers: el guardado mantiene el candado del repo desde antes de crear su temporal hasta después de borrarlo, así que quien barre solo puede ver temporales de guardados que ya no corren.
  - Mantenimiento: si `git count-objects -v` informa 512 objetos sueltos o más, o 32 paquetes o más, corre `git repack -A -d -q` con el mismo endurecimiento que el resto de las operaciones sobre el espejo. No poda objetos inalcanzables, no usa `gc` (no deja `gc.pid`) y una interrupción deja el espejo válido.
  - Solo al arrancar, nunca durante una corrida. Un candado ocupado, un error o un plazo vencido se registran y el worker arranca igual.
  - Diez tests nuevos, incluido uno de punta a punta que arranca con un temporal huérfano. Validación del coordinador: lint y lint-arch en verde, `just test` 1361 pasados, 0 fallados, 42 ignorados; `just test-sandbox` 41 pasados, 0 fallados.
  - Antes de que este código corra contra el espejo real, el coordinador respaldó `main` y las cinco ramas de la auditoría en `~/ak-entregas-c06/auditoria-ramas.bundle`.
  - Para tener en cuenta al operar: si otro worker tiene tomado el candado de un repo, el arranque espera hasta `AK_REPO_GIT_TIMEOUT_SECS` (300 s por defecto) por ese repo antes de seguir.
- **T-09d, la rama del issue se guarda también después de una herramienta larga (Gemini 4 Neon medio; validó el coordinador; 2026-12-20):** commit `dd1609c`, merge `37f60ed`.
  - Cuando una herramienta larga termina, con su contenedor confirmado muerto y antes de cerrar el `tool_job`, el worker guarda la rama en el espejo si la corrida dueña del directorio tiene `runs.workspace_repo`. El commit queda en la columna nueva `tool_jobs.saved_commit` (escritura única). El wake `tool_completed` siguiente parte de lo guardado.
  - Si guardar falla (o no se puede confirmar que el contenedor murió), el `tool_job` se cierra con su resultado real y el issue pasa de `awaiting_tool` a `blocked` con `repo_save_failed`, en una sola transacción (`complete_tool_job_save_failed`), sin reencolar. No cuenta para el breaker: la corrida dueña ya había cerrado y el issue no vuelve a despertar.
  - Transición nueva `awaiting_tool -> blocked` en el dominio, en la tabla del test, en `ARCHITECTURE.md §6` y en `issue_state_edge_allowed` (migración `20261218120000_tool_jobs_repo_save.sql`, que parte de la última versión vigente de la función). La app no puede bloquear por fuera de la función.
  - Si el worker muere entre la herramienta y el guardado, el arranque siguiente cierra el `tool_job` como perdido y reencola el issue; lo que la herramienta dejó sin guardar se pierde (aceptado, igual que H42 punto 2).
  - Seis tests nuevos y uno de Docker. Validación del coordinador: lint y lint-arch en verde, `just test` 1367 pasados, 0 fallados, 43 ignorados; `just test-sandbox` 42 pasados, 0 fallados.
- **Etapa 2 cerrada (2026-12-20):** repos en el flujo (registro, espejo, clon por corrida, guardado en todo cierre y tras herramienta larga, mantenimiento), rol `auditor` con sus tres ajustes de política y de charter, auditoría real de Limceron en cinco áreas (110 hallazgos) y set del baseline de 30 casos. H42 queda cerrado; de la etapa quedan de Mikel la licencia de los casos (H52) y, si quiere, la revisión de los tres cambios protegidos (H46, H47, H51).
- **C-08, ADR-0075 de la parada de emergencia (Gemini 4 Neon medio en dos rondas; validó el coordinador con una segunda revisión de Gemini 4 Carbon; 2026-12-20):** commits `48ab436` y `86d2e89`, merge `528047a`. Estado `aceptada`.
  - Qué decide: la parada es un estado por tenant en la tabla append-only `platform_halts`, que solo escriben funciones concedidas a `agentkernel_operator` (por la API con la key personal `operate` probada en la base, o directo a la base con `--direct` si el server está caído). El despacho la respeta por `job_dispatchable`; el worker la sondea cada 2 s y corta corridas, verificadores y herramientas largas. Lo cortado vuelve a la cola sin intento ni breaker. Reanudar es solo de un humano y no vence nunca.
  - Sigue andando lo que registra o cierra estado: ingress, router, planificador (sus issues quedan en cola), temporizadores, avisos y hooks salientes.
  - La primera versión volvió con 19 hallazgos. Los de más peso: un job de failover cortado chocaba con la unicidad de `quota_failovers.job_id` al reanudar (se quita esa unicidad; es además un defecto previo para todo job de failover que se reencola); una corrida cortada se excluye de todo lo que hoy excluye `usage_limit` (breaker, router de modelos, tope diario, eficiencia, estancamiento de objetivos); la denegación del broker por parada devuelve el issue a la cola en vez de bloquearlo, y la credencial de verificación queda exceptuada para que el canary pueda revertir; el arranque rechaza una conexión de aplicación que sea miembro de `agentkernel_operator`.
  - T-13 quedó partida en T-13a (cortar corridas) y T-13b (verificadores, herramientas largas, merges). El plan está actualizado.
  - Para operar: la parada no se usa en corridas reales hasta que cierre T-13b. Entre T-11 y T-13a una denegación del broker por parada todavía bloquearía el issue con `credential_denied`.
  - Decisiones anotadas en H54 de `revision-humana.md` por si Mikel quiere vetar alguna.
- **T-11, la parada de emergencia en la base (Gemini 4 Neon medio; validó el coordinador; 2026-12-21):** commits `b8f8710`, `e315377` y `1aa3618`, merge `796994c`.
  - Tabla append-only `platform_halts` y cuatro funciones para parar y reanudar, concedidas solo a `agentkernel_operator`: dos prueban en la base el secreto de una key `operate` y dos son el camino directo. Idempotentes, serializadas por tenant, emiten `platform.halted` y `platform.resumed` (kind reservado).
  - Con la parada puesta, `job_dispatchable` no entrega ningún job (ni crítico, ni con mención humana, ni por failover) y el broker niega credenciales de corrida y de merge con un código propio (`platform_halted`). La credencial de verificación sigue saliendo, para que el canary pueda revertir.
  - Frontera del operador: server y worker no arrancan si su usuario de base es miembro de `agentkernel_operator`, y el worker tampoco si ve `AK_OPERATOR_DATABASE_URL` en su entorno (`just dev` y `just demo` se la quitan).
  - Cada función SQL redefinida parte de su última versión (comprobado con un diff contra la anterior). Dos desvíos del ADR, aceptados: `platform_halts.tenant_id` no lleva clave foránea porque el esquema no tiene tabla `tenants`, y el rol de operador tiene `SELECT` sobre la tabla.
  - Archivo protegido: una regla `ignore` para `platform.*` en `policies/routing.toml`, en commit propio (`e315377`). Anotado en H55.
  - La validación destapó un test inestable de T-09f (el test tomaba el candado del repo en un solo intento). Causa confirmada con una sonda: al lanzar un proceso, el hijo hereda por un instante el descriptor del candado y lo mantiene tomado hasta su `exec`. En producción no falla, porque el candado se toma con reintentos; a lo sumo suma una espera de 25 ms. Arreglados los cuatro tests con ese patrón (L-1015).
  - Ocho tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1375 pasados, 0 fallados, 43 ignorados; `just test-sandbox` 42 pasados, 0 fallados.
  - Para operar: todavía no hay `akctl halt` (T-12) y el worker no corta lo que corre (T-13a, T-13b). La parada no se usa en corridas reales hasta cerrar T-13b. Antes de la próxima corrida real hay que aplicar las migraciones a la base de las corridas (puerto 5544).
- **T-12, la parada de emergencia por la API y `akctl` (Gemini 4 Neon medio en dos rondas; validó el coordinador; 2026-12-21):** commits `03cb83e` y `b300e02`, merge `529ea39`.
  - `akctl halt --reason <motivo>` y `akctl resume-all` por la API (`POST /v1/platform/halt` y `/resume`, scope `operate`, key probada en la base). Las dos son idempotentes: repetirlas responde bien y dice que ya estaba en ese estado.
  - Con el server caído: `akctl halt --reason <motivo> --direct --actor <humano>` (y lo mismo con `resume-all`) va directo a la base con `AK_OPERATOR_DATABASE_URL`.
  - `akctl status` abre con `PLATAFORMA PARADA desde <fecha> por <humano>: <motivo>` cuando corresponde; el motivo se imprime saneado. `GET /v1/stats` trae `platform_halt`.
  - Usuario de operador: `just db-up` crea `agentkernel_op` (miembro de `agentkernel_operator`) con la contraseña de `AK_OPERATOR_DATABASE_URL`. El `justfile` le pasa esa URL a `ak-server` y a los tests, nunca al worker.
  - Avisos: `platform.halted` y `platform.resumed` salen en tiempo real por el notificador, solo si el evento es interno. Métrica `platform_halted{tenant}` en `/metrics`.
  - Hallazgos de la validación, corregidos en la segunda ronda: el preflight de corridas reales pasaba la URL del operador como argumento de `psql` (ahora va por variables de entorno y un test mira los argumentos), y el 401 o 403 de parar y reanudar dependía del texto de un mensaje SQL (ahora hay un test contra el SQL real).
  - Diferencia con el ADR, aceptada: `key_prefix` es opcional en la respuesta de parar, porque una parada puesta con `--direct` no tiene key.
  - Once tests nuevos entre las dos rondas. Validación del coordinador: lint y lint-arch en verde, `just test` 1386 pasados, 0 fallados, 43 ignorados; `just test-sandbox` 42 pasados, 0 fallados.
  - Para operar: el preflight de corridas reales ahora exige `AK_OPERATOR_DATABASE_URL` y `psql` en el host. La variable va para `ak-server`, `akctl` y el preflight; el worker se lanza sin ella. La base de las corridas reales (puerto 5544) todavía no tiene las migraciones nuevas ni el usuario `agentkernel_op`. La parada sigue sin usarse en corridas reales hasta cerrar T-13b.
  - Queda anotado para una tarea chica: `reopen_issue` y `purge_memory` responden 500 si la key deja de valer entre la autenticación y la llamada.
- **T-13a, el worker corta las corridas vivas con la parada puesta (Gemini 4 Neon medio; validó el coordinador; 2026-12-21):** commit `93fd7ff`, merge `2da5c71`.
  - Detección: junto a cada corrida viva, el worker consulta la parada cada 2 s (`AK_HALT_POLL_INTERVAL_MS`), empezando antes de la primera espera. Al verla, corta el proceso del agente.
  - Antes de lanzar hay dos comprobaciones más: al empezar la corrida (antes de asignar brazo y de reclamar una aprobación R3) y justo antes de lanzar el agente (revoca las credenciales ya emitidas y descarta el directorio solo si lo creó esa corrida). Una denegación del broker por parada cierra igual, no bloquea el issue.
  - Cierre: la corrida queda `cancelled` con `driver_outcome = platform_halted`; job e issue vuelven a `queued` sin sumar intento ni contar para el breaker. Lo consumido queda en el ledger. El handoff avisa que lo no guardado pudo perderse. La rama se guarda de mejor esfuerzo con tope de 30 s y un error ahí no bloquea nada.
  - Con parada no se pide aprobación, no se encola herramienta larga, no se procesa `needs_human` ni el estado declarado, y no se escribe memoria del rol.
  - La corrida cortada no cuenta para el tope diario, el breaker, las fallas del router de modelos, `runs_without_progress` de la eficiencia ni el estancamiento de objetivos.
  - `quota_failovers.job_id` deja de ser único: un job de failover que vuelve a la cola se puede despachar otra vez bajo el mismo hold (antes fallaba con `23505`, también por lease vencido o cuota diferida). `audit_failover` no emite `quota.failover_denied` con el tenant parado.
  - Nueve tests nuevos; los del corte disparan la parada desde un hito del `claude` falso, no por temporizador. Validación del coordinador: lint y lint-arch en verde, `just test` 1395 pasados, 0 fallados, 43 ignorados; `just test-sandbox` 42 pasados, 0 fallados; el binario `platform_halt` del worker, 25 vueltas sin fallas (20 solo y 5 con otro binario pesado corriendo a la vez).
  - Observaciones que quedan anotadas, previas a esta tarea: (1) una corrida que no llega a lanzarse (parada antes de lanzar, repo no disponible, proveedor caído) deja un handoff casi vacío que tapa el de la corrida anterior en el wake siguiente; (2) `role_efficiency` cuenta como sin progreso las corridas cortadas por cuota (`usage_limit`), que el breaker sí excluye.
  - Para operar: la parada ya corta corridas, pero no verificadores, herramientas largas ni merges (T-13b). Sigue sin usarse en corridas reales hasta cerrar T-13b.
- **T-13b, la parada corta también verificadores y herramientas largas y frena los merges (Gemini 4 Neon medio; validó el coordinador; 2026-12-21):** commit `b14e328`, merge `df7b175`.
  - Verificación: el mismo sondeo de parada corre junto a los verificadores y los corta. El worker no escribe veredicto ni memoria; el issue pasa de `verifying` a `queued` con `requeue_reason = platform_halted`, sin sumar intento ni contar para el breaker. Sale solo por la función `abort_verification_for_halt`, que exige una parada real; un trigger nuevo le impide a la aplicación hacerlo por fuera. El canary sigue revirtiendo al cancelarse.
  - Al reanudar, el agente vuelve a despertar para que se repita la verificación; en modo host puede retomar su sesión.
  - Herramientas largas: las de la cola no arrancan y conservan su comando; las que corren se cortan como `lost` (no `timed_out`). La rama se guarda de mejor esfuerzo y un error ahí no bloquea el issue. Una parada más larga que el plazo de cola las vence, como estaba aceptado.
  - Merges: con el tenant parado, `merge_step` no evalúa ni pide merges nuevos; los que ya se pidieron a la forja siguen confirmándose. Una denegación del broker por parada es un reintento.
  - Con el tenant parado no se emite `worker.missing`; `worker.back` sigue saliendo.
  - Diferencia con el ADR: la arista `verifying → queued` ya existía en la base, así que no hizo falta redefinir `issue_state_edge_allowed`.
  - Once tests de host nuevos y tres de Docker (corrida, verificador y herramienta cortados, sin contenedores al terminar). Validación del coordinador: lint y lint-arch en verde, `just test` 1406 pasados, 0 fallados, 46 ignorados; `just test-sandbox` 45 pasados, 0 fallados; además, 10 vueltas de cada binario de host del corte y 5 de los tests de Docker, sin fallas y sin contenedores restantes.
  - Observación anotada: `Worker::tick` deduce que hubo una verificación cortada a partir de una combinación de campos de `RunReport`; hoy es inequívoca, pero conviene un campo explícito la próxima vez que se toque ese informe.
- **Parada de emergencia completa (2026-12-21):** ADR-0075 implementado entero (T-11, T-12, T-13a, T-13b). `akctl halt --reason <motivo>` frena el despacho, corta corridas, verificadores y herramientas largas, y frena los merges nuevos; `akctl resume-all` reanuda; con el server caído, los dos con `--direct --actor <humano>`. Falta probarla en una corrida real: se hace el primer día de la corrida sostenida (C-10), y antes hay que aplicar las migraciones y crear el usuario de operador en la base de las corridas reales (puerto 5544).
- **T-14, escaneo de secretos antes de publicar (Gemini 4 Neon medio en dos rondas; validó el coordinador; 2026-12-21):** commits `d6b2cbb`, `f3c17f3` y `2b645bb`, merge `3e0b792`.
  - Qué es: el paso que corre antes de cualquier publicación de una rama. Todavía no se publica nada (el `push` llega en T-16b), así que hoy queda inerte: solo corre si el repo del issue declara `publish_credential`, y ningún repo lo declara.
  - Qué mira, siempre en el espejo del repo y nunca en el directorio del agente: todo lo que la rama `ak/issue-<id>` agrega sobre la rama por defecto, commit por commit (un secreto agregado y después borrado sigue contando), los mensajes de todos los commits, el nombre y el correo de autor y committer, los nombres de archivo (también los que git entrecomilla) y una entrada `.home` en la raíz (H53). Busca los patrones de `find_secret` y los valores secretos de la corrida.
  - Con un hallazgo: no se publica y el issue pasa de `verifying` a `blocked` con el motivo nuevo `secret_detected`, en una sola transacción que deja el veredicto y emite `repo.secret_detected`. Ningún hallazgo lleva el texto del secreto, solo la clase y la ubicación. No cuenta para el breaker.
  - Si no se puede escanear (binario, línea de más de 64 KiB, cabecera de commit rara, tope superado, plazo vencido, error de git): falla cerrado, nunca se toma como limpio. Cierra como verificación fallida, recuperable.
  - El resultado dice qué commit escaneó y contra qué base; T-16b tiene que publicar exactamente ese commit.
  - Hallazgos de la validación, corregidos en la segunda ronda: no se escaneaban los nombres de archivo que git entrecomilla ni la identidad de los commits, y el resultado limpio no decía qué commit había escaneado.
  - Archivo protegido: regla `ignore` para `repo.secret_detected` en `policies/routing.toml`, en commit propio (`d6b2cbb`). Anotado en H56. Las limitaciones del escaneo quedaron en H57.
  - 26 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1432 pasados, 0 fallados, 46 ignorados; `just test-sandbox` 45 pasados, 0 fallados.
  - Anotado para una tarea futura: que una falla de infraestructura del escaneo (plazo, candado, error de git) no le consuma intentos al issue, y una forma de descartar la rama de un issue cuando quedó un secreto en su historia.
- **T-15, lista negra de variables y duración de las credenciales (Gemini 4 Neon medio en una ronda; validó el coordinador; 2026-12-21):** commit `9d2566c`, merge `e244c6b`. Cierra RH-06.
  - Lista negra: once nombres más que una credencial no puede ocupar como variable de entorno (`GLIBC_TUNABLES`, `OPENSSL_CONF`, `SSLKEYLOGFILE`, `AWS_CA_BUNDLE`, `AWS_ENDPOINT_URL`, `LESSOPEN`, `HOSTALIASES`, `RES_OPTIONS`, `RUSTC_WRAPPER`, `PIP_INDEX_URL`, `KUBECONFIG`). Quedaron como nombres exactos en Rust (44 en total) y en SQL (migración `20261222110000`, que parte de la única versión anterior de la función; el diff es solo los once nombres). Se rechazan al cargar el catálogo con `akctl`, en la base y en el broker al emitir.
  - Duración: el worker no arranca si un rol o un brazo de experimento declara una credencial (en `credentials` o como `api_key_credential` de un perfil) que dura menos que el tope de tiempo de su corrida. Si el tope de la corrida supera los 60 minutos que el broker puede emitir, tampoco arranca y el mensaje dice que hay que bajar el tope. El error nombra el rol, la credencial y los dos números.
  - Quedan fuera de la regla las credenciales de merge, del canary y de publicación, que tienen su propio tope. Una credencial que no está en el catálogo sigue como antes: el worker arranca y el broker la niega al emitir.
  - La comprobación es solo al arrancar: si el catálogo cambia con el worker andando, el cambio rige al emitir.
  - Ningún rol real ni fixture tuvo que cambiar: hoy ningún rol de `roles/` declara credenciales. La consecuencia para el catálogo real (T-20) quedó en H58.
  - Sin cambios en archivos protegidos.
  - 7 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1439 pasados, 0 fallados, 46 ignorados; `just test-sandbox` 45 pasados, 0 fallados.
- **T-16a, credencial de publicación en el broker (Gemini 4 Neon medio en una ronda; validó el coordinador; 2026-12-21):** commit `ed13182`, merge `a261d86`.
  - Qué es: la emisión y la revocación del token con el que la plataforma va a publicar una rama. Nadie la llama todavía: el `push` es T-16b.
  - Qué exige la base para emitirla (función `issue_publish_credential` y la guarda de `credentials_issued`): la verificación de esa corrida en curso (lease vivo e issue en `verifying`), que la corrida sea de un repo clonado por la plataforma (`runs.workspace_repo`), nunca R3, vida de 10 minutos como máximo, plataforma sin parar y hasta 6 emisiones por verificación.
  - Revocación: `Broker::revoke_publish` al terminar de usarla (`publish_done`); si queda alguna vigente cuando se cierra la verificación, la base la revoca en la misma transacción.
  - Durante la corrida no se puede pedir: el worker no arranca si un rol o un brazo de experimento la declara (en `credentials` o como `api_key_credential`), y `Broker::issue` la rechaza aunque Cedar se la conceda al rol.
  - La guarda se redefinió desde su última versión; el diff contra ella es solo la rama nueva de publicación. Sin cambios en archivos protegidos.
  - Pendiente que pasa a T-16b: que el broker ate la credencial al repo de la corrida (hoy emite por el camino de publicación cualquier credencial que Cedar le conceda al rol) y que arme el broker aunque ningún rol declare credenciales.
  - Observación sin tarea: nada impide hoy que un rol declare en `credentials` la credencial de su `[merge]` o la del canary; convendría el mismo rechazo que para la de publicación. Para T-20: decidir si la política Cedar distingue el propósito de una credencial.
  - 11 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1450 pasados, 0 fallados, 46 ignorados; `just test-sandbox` 45 pasados, 0 fallados.
- **T-16b, `push` de la rama del issue desde el espejo (Gemini 4 Neon medio en dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-21):** commits `79a5f7f`, `a1ce8a6` y `3996192`, merge `215236d`.
  - Qué es: el paso que publica. Tras los verificadores en verde y el escaneo limpio, si el repo declara `publish_credential`, el worker pide la credencial al broker, empuja desde el espejo el commit exacto que guardó y escaneó esa corrida a `ak/issue-<id>` del origen (nunca forzado), revoca la credencial y registra el commit en `runs.published_commit`. Sin `publish_credential` no cambia nada.
  - El token: con origen `https://` viaja solo en el entorno del proceso `git push`, que lo entrega por un ejecutable temporal de contenido fijo que responde únicamente a los dos pedidos de git para el host registrado. Con origen local no se le entrega a ningún proceso. Nunca queda en argumentos, archivos, configuración de git, logs, trazas, eventos ni veredictos.
  - Si no se puede publicar (falla permanente, reintentos agotados o credencial denegada): issue `blocked` con el motivo nuevo `push_failed`, veredicto con el código de la falla y evento `repo.push_failed`. No cuenta para el breaker. Una falla pasajera de la base no bloquea.
  - Parada de emergencia durante el `push`: se corta por el camino de verificación cortada; al reanudar se vuelve a publicar el mismo commit sin efecto.
  - Hallazgos de la validación, corregidos en la segunda ronda (diez; tres del coordinador y siete de la segunda mirada): con origen local el token quedaba en el entorno de los hooks del repo destino (comprobado con una sonda); el ejecutable entregaba el token ante cualquier pedido; git podía autenticar con el `~/.netrc` del usuario del host por faltar `HOME` en el entorno limpio; el `config` del espejo podía redirigir el `push`; no se comprobaba que lo publicado fuera lo guardado por la corrida; el broker emitía la credencial de publicación por los caminos de verificación y de merge; fallas pasajeras de la base bloqueaban el issue o dejaban un `push` sin registrar; el registro del commit no exigía el lease vivo; y dos menores (ubicación del temporal y orden de clasificación de errores).
  - Archivo protegido: regla `ignore` para `repo.push_failed` en `policies/routing.toml`, en commit propio (`79a5f7f`). Anotado en H59. Los límites y decisiones de la publicación quedaron en H60.
  - `LEARNINGS.md`: L-1016 (un `-c` no llega al lado receptor de un `push` local) y L-1017 (un entorno limpio sin `HOME` no impide que libcurl lea `~/.netrc`).
  - 27 tests nuevos entre las dos rondas, más uno de Docker. Validación del coordinador: lint y lint-arch en verde, `just test` 1477 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; los binarios de publicación en bucle sin fallas.
  - Lo que falta para publicar de verdad: el PR (T-17b), que el CI lea el commit publicado (T-18), la identidad de la plataforma en GitHub (M-04) y la credencial real en el catálogo (T-20). Hasta entonces ningún repo declara `publish_credential`.
- **T-17a, huellas adicionales por issue (Gemini 4 Neon medio en dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-21):** commits `941fb66`, `a452a67` y `a7f1b25`, merge `0428771`.
  - Qué es: un issue puede responder a más de una huella sin tocar `issues.fingerprint`. Sirve para que los eventos del PR que abra la plataforma vuelvan al issue que lo originó. Nadie vincula huellas todavía: eso es T-17b.
  - Unicidad: en un tenant, una huella identifica a lo sumo a un issue activo, contando la huella propia y las adicionales. La garantiza una tabla de reclamos con clave primaria, mantenida por un trigger sobre `issues` y por la función de vinculación; al cerrarse el issue la huella queda libre y el histórico no se borra.
  - Única vía de escritura: `link_issue_fingerprint(corrida, worker, huella, disparador)`. Exige la verificación de esa corrida en curso (lease vivo de ese worker e issue en `verifying`), y solo acepta la huella de un PR (`github:pr:<repo>#<n>` o la de GitLab) cuyo repo es el de la corrida. Tope de 8 por issue. Emite el kind reservado `issue.fingerprint_linked`.
  - El router busca en las dos fuentes; si pierde una carrera contra una vinculación, se suma al issue ganador sin romper su transacción.
  - Hallazgos de la segunda mirada, corregidos en la segunda ronda: la función aceptaba cualquier huella para cualquier issue activo (permitía apropiarse de los eventos de un PR ajeno o tapar la huella de un plan); el disparador era texto libre dentro de un evento reservado; el envoltorio dejaba rota la transacción del llamador ante un error esperable; faltaban guardas frente al dueño (`TRUNCATE`, inserción directa sin reclamo, cambio de `id` o `tenant_id` de un issue).
  - Archivo protegido: regla `ignore` para `issue.fingerprint_linked` en `policies/routing.toml`, en commit propio (`941fb66`). Anotado en H61.
  - `LEARNINGS.md`: L-1018.
  - 12 tests nuevos entre las dos rondas. Validación del coordinador: lint y lint-arch en verde, `just test` 1489 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; los binarios con carreras en bucle sin fallas.
  - Para T-17b: `issues::link_fingerprint` toma el contador de eventos, así que es la última operación con candados de su transacción o va en una propia; y el nombre del repo en el registro tiene que ser el mismo que manda la forja en sus eventos.
- **T-17b, abrir el PR y vincularlo (Gemini 4 Neon medio en dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-21):** commits `38f548b` y `740aef8`, merge `d7cc06f`.
  - Qué es: después del `push`, y con la misma credencial de publicación, el worker busca el PR abierto de `ak/issue-<id>` contra la rama por defecto; si no hay, lo crea; si hay uno, lo reutiliza; si hay más de uno, falla cerrado. Después vincula la huella `github:pr:<repo>#<n>` al issue, así los eventos de ese PR vuelven al issue que lo originó.
  - Solo con origen `https://` (GitHub). Con origen local se publica la rama y no se abre PR; el veredicto lo dice. Limceron hoy está registrado con origen local, así que no abre PR hasta que tenga su identidad en GitHub (M-04).
  - El commit publicado se registra apenas termina el `push`, antes del PR. Una falla del PR bloquea el issue con `push_failed` y un motivo `pr_*`; el PR ya creado se reutiliza en el intento siguiente.
  - Título del PR: el del issue, saneado y escaneado; ante cualquier duda, uno fijo con el id del issue. Cuerpo: plantilla fija, sin texto del agente ni del issue.
  - Hallazgos de la segunda mirada, corregidos en la segunda ronda: el cliente de la forja aceptaba `http://` hacia cualquier host y respetaba un proxy del entorno; el token se mandaba a la API configurada aunque el origen fuera de otra forja; se podía adoptar un PR ajeno (rama homónima desde un fork borrado); el saneado del título dejaba pasar un secreto partido por un carácter de control o con caracteres invisibles; el límite de frecuencia que GitHub responde con 403 bloqueaba al primer intento; la función SQL admitía un motivo de PR sin commit publicado.
  - Sin archivos protegidos. Migraciones `20261222170000` y `20261222180000`. `LEARNINGS.md`: L-1019.
  - 31 tests nuevos entre las dos rondas. Validación del coordinador: lint y lint-arch en verde, `just test` 1520 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; los binarios con carreras en bucle sin fallas.
  - Decisiones y límites anotados en H62. Hueco de diseño encontrado en la validación (el issue se cierra antes de conocer el desenlace de su PR): H63, tarea nueva T-18c.
  - Observación para una tarea futura: el error de arranque por `AK_GITHUB_API_URL` inválida imprime el valor (va en T-18a); el merge autónomo manda su credencial a la misma API sin la comprobación de hosts que ahora tiene la publicación.
- **T-18a, verificación en dos fases (Gemini 4 Neon medio, en dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-21):** commits `7e4c771`, `a6b07be`, `c5237e7`, `9ef2eb8`, `d31f2d3` y `ac0500c`, merge `982d521`.
  - Qué es: la verificación ahora corre en este orden: verificadores locales → escaneo de secretos → `push` y PR → CI de la forja → cierre. Antes el CI se consultaba antes de publicar, lo que no sirve para un repo que publica la plataforma.
  - Si un verificador local falla, no se escanea, no se pide credencial, no se publica y el CI no se consulta. Un verificador de CI que no alcanza para la clase de riesgo del cambio falla en la fase local, antes de publicar.
  - Todo el flujo corre bajo el mismo lease de verificación y la misma vigilancia de parada. Una parada o un lease perdido durante la espera del CI cortan por los caminos de siempre; el commit publicado y el PR quedan y el intento siguiente los reutiliza.
  - La segunda mirada (CI primero, `diff` después) corre una sola vez, al final de la última fase.
  - Cambio de comportamiento aceptado: con un local fallido ya no hay evidencia del CI en el veredicto.
  - Arrastre de T-17b: el error de arranque por `AK_GITHUB_API_URL` inválida ya no imprime el valor.
  - Límite hasta T-18b: en un repo gestionado, el CI todavía busca el webhook del `push` dentro de la ventana de la corrida.
  - Sin archivos protegidos ni migraciones.
  - Hallazgos de la segunda mirada, corregidos en la segunda ronda: la suite de verificadores podía devolver un veredicto en verde estando cortada (ahora falla cerrado por sí sola, sin depender de que el worker revise la bandera); tres errores de arranque imprimían una URL rechazada (origen de un repo, URL del loop propio, servidor del canary); los clientes de GitLab y de checks de GitHub no validaban su URL ni ignoraban el proxy del entorno; los tests de corte durante la espera del CI no probaban la espera cancelable y uno podía colgarse; faltaba el test de CI en rojo después de publicar; el tope del veredicto no contaba la envoltura del JSON.
  - Regla nueva al cargar roles: un `canary` declarado después de un verificador de CI se rechaza (el canary corre antes de publicar y solo observa deploys hechos durante la corrida). Ningún rol real la usa.
  - `LEARNINGS.md`: L-1020. Decisiones anotadas en H64.
  - Observaciones sin tarea: los clientes de Prometheus y de Loki siguen sin validar su URL ni ignorar el proxy; la segunda mirada depende de que cada verificador declare aparte que la necesita (`needs_recheck`), y uno futuro que lo olvide la perdería en silencio.
  - 25 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1545 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; cinco binarios con carreras en bucle sin fallas.
- **T-18b, el CI verifica el commit publicado (Gemini 4 Neon medio en dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `69a3475`, `cefed97`, `0e84d7c` y `09d0385`, merge `f9825ce`.
  - Qué es: en un repo que publica la plataforma, el CI de la forja verifica exactamente `runs.published_commit` de la corrida, sin depender de ventanas ni de avisos de `push`. Si la corrida no publicó nada, el CI falla enseguida (`not_published`) en vez de esperar su tope.
  - Un `push` de la plataforma ya no cuenta como push del agente: ni vuelve ambiguo el CI de una corrida vecina ni rompe la segunda mirada del `diff`. La exención vale solo en el repo donde se publicó. Los pushes que haga el agente con una credencial propia se siguen comparando.
  - Los nombres `dueño/repo` se comparan sin distinguir mayúsculas, y el worker rechaza al arrancar un rol cuyo verificador nombra un repo del registro con otra capitalización.
  - Merge autónomo: el pedido nace atado al PR que abrió la plataforma, y el merger solo considera PR cuya cabeza está en el mismo repo (un PR desde un fork con el mismo commit ya no lo confunde ni lo bloquea). Probado de punta a punta sobre un repo gestionado.
  - Hallazgos de la validación, corregidos en la segunda ronda: la exención era por tenant y no por repo; una diferencia de mayúsculas desactivaba la regla nueva sin avisar; el merger podía adoptar un PR ajeno con la misma cabeza; pocos reintentos al registrar el commit publicado; un test que no probaba lo que decía.
  - Sin archivos protegidos ni migraciones. `LEARNINGS.md`: L-1021. Decisiones y bordes anotados en H65.
  - 16 tests nuevos entre las dos rondas. Validación del coordinador: lint y lint-arch en verde, `just test` 1561 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; cinco binarios con carreras en bucle sin fallas.
  - Observación sin tarea: falta un índice sobre el commit publicado en `runs`; con el volumen actual no hace falta.
- **T-18c, diseño: el issue espera el desenlace de su PR (ADR-0077; Gemini 4 Neon medio en dos rondas; decidió el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `e08334c` y `93f4e51`, merge `83cf899`. Solo documento.
  - Decisión: estado propio del issue, `awaiting_pr`, con una tabla chica (`pr_watches`) que observa el cierre del PR. Se descartó reutilizar la maquinaria del merge autónomo para no tocar sus guardas.
  - Cierre: PR mergeado por una persona → `done`; cerrado sin mergear → `blocked` (reabrible); cerrado, reabierto y mergeado → `done` sin correr nada.
  - Wake: una revisión con cambios pedidos, un comentario o un CI fallido devuelven el issue a la cola, sobre la misma rama y el mismo PR. Solo despiertan los autores de confianza del repo (dueño, miembro o colaborador, y que no sea bot); el resto se anota.
  - Los comentarios sobre líneas del diff entran al contexto del agente desde el primer día (hoy se descartan).
  - Topes: 5 vueltas de revisión por issue; 5 minutos de agrupación antes de cada wake; aviso único de PR sin atender a los 3 días; nunca se bloquea solo por tiempo.
  - Cambios pedidos por la revisión e incorporados: quién puede despertar; guardas en la base para que un issue no se cierre con el merge de otro PR ni se salte el tope; detectar el merge antes de lanzar y antes de publicar, para no abrir un segundo PR; estados "vivos" de la planificación; intervalo medido desde el primer comentario de cada tanda.
  - Plan de implementación en cuatro tareas: T-18c-1 (dominio, migraciones y contratos), T-18c-2 (ingress y reglas de ruteo, archivo protegido), T-18c-3 (store y scheduler), T-18c-4 (enganche en el worker).
  - Requisito de despliegue y valores ajustables anotados en H66.
- **T-19, repos permitidos en el ingress (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `9c2c816`, `c9183bc` y `c7a3b1b`, merge `e9eb96f`. Cierra RH-11 (H8).
  - Qué es: el ingress de GitHub y de GitLab exige una lista explícita de repos (`AK_GITHUB_ALLOWED_REPOS`, `AK_GITLAB_ALLOWED_REPOS`). Con el secreto o el token configurado y la lista ausente o vacía, el server no arranca.
  - Un webhook bien firmado de un repo que no está en la lista, o sin repo, no crea ningún evento: responde 200, suma una métrica (`ingress_rejected_total`) y deja un log sin el cuerpo. El filtro corre después de verificar la firma y antes de tocar la base.
  - El nombre del repo se escribe siempre con la grafía de la lista, sin importar cómo lo mande la forja: huellas, ruteo y verificadores ven un único nombre por repo. Una diferencia de mayúsculas entre la lista y el registro de repos impide arrancar.
  - Sin archivos protegidos ni migraciones.
  - Ronda 2, por tres hallazgos de la segunda mirada: los webhooks reales de grupo y de sistema de GitLab (traen `event_name`, no `object_kind`) respondían 400 en vez de descartarse con 200, y GitLab desactiva un webhook que acumula errores; ahora el filtro lee un sobre mínimo en las dos forjas. Un evento de CI podía traer el número de un PR o MR de otro repo (CI de un fork): ahora solo se conserva el PR o MR cuyo repo base o proyecto destino es el del webhook. La métrica de rechazos existe desde el arranque y quedó fijado el reenvío de una entrega tras agregar el repo a la lista.
  - De paso (commit aparte): el test `each_run_records_the_arm_of_its_issue` de experimentos fallaba por azar; ahora crea issues hasta cubrir los tres brazos. Regla nueva L-1022 (un test de webhook usa un cuerpo real de la forja).
  - 13 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1574 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados.
  - Para Mikel (H6): al configurar el webhook de Limceron hay que definir también `AK_GITHUB_ALLOWED_REPOS=limceron-lang/limceron`.
- **T-18c-1, el issue espera su PR: estado, tablas y guardas (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `2bddc18` y `4b40741`, merge `d44de13`. Primera de las cuatro tareas de ADR-0077.
  - Qué es: el estado nuevo del issue (`awaiting_pr`), la tabla que observa el cierre del PR (`pr_watches`) con sus guardas en la base, la función que cierra un issue cuando su PR se mergea o se cierra fuera de la espera (`settle_pr_closure_for_issue`) y los contratos de API, `akctl` y avisos.
  - No cambia nada de lo que hoy corre: ningún camino del worker lleva todavía un issue a `awaiting_pr`.
  - Tres migraciones: `20261222190000` (enums), `20261222190100` (tabla, guardas, función) y `20261222190200` (correcciones de la ronda 2). Sin archivos protegidos.
  - Ronda 2, por siete hallazgos de la segunda mirada (uno también del coordinador):
    - Un issue podía cerrarse en `done` con una confirmación de merge vieja. Ahora la confirmación y el cierre van en la misma transacción, y `leased → done` y `blocked → done` solo los hace la función de cierre.
    - La corrida que se corta cuando una persona mergea o cierra el PR contaba contra el agente (tope diario, breaker, eficiencia, experimentos). Ahora lleva `driver_outcome = 'pr_settled'` y se excluye igual que las cortadas por cuota o por parada de emergencia.
    - La función de cierre tomaba los candados en orden inverso al resto de la plataforma (riesgo de interbloqueo). Quedó: jobs → issue → corridas → `pr_watches` → eventos.
    - Con dos PR vinculados, el cierre del viejo podía cortar el trabajo sobre el nuevo. En `leased` y `verifying` solo vale el último PR vinculado.
    - Dos tests no probaban lo que decían; un índice nuevo que las guardas no podían usar; restricciones y casos negativos que faltaban.
  - 14 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1588 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; el binario con la carrera de candados, 10 de 10.
  - Reglas nuevas L-1023 y L-1024. Decisiones anotadas en H67.
- **T-18c-2, quién puede despertar al agente desde un PR (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `ae9c101`, `a16a09e`, `19c5ca8` y `fc0105e`, merge `b2abef7`. Segunda de las cuatro tareas de ADR-0077.
  - Qué es: el ingress de GitHub marca si el autor de una revisión o de un comentario de PR es de confianza (cuenta de persona, no bot, con asociación de dueño, miembro o colaborador), y las reglas de ruteo dejan de despertar al agente por el resto: se anota y nada más.
  - Los comentarios sobre líneas del diff ahora se leen (antes caían sin regla), con topes de tamaño, y despiertan al agente si el autor es de confianza.
  - Falla cerrado: si el evento no trae el dato de confianza, una regla de respaldo lo anota. Una revisión que solo comenta y no trae texto general se anota (sus comentarios por línea despiertan aparte).
  - Cambia comportamiento en ejecución. **Archivo protegido tocado: `policies/routing.toml`** (dos commits propios, `a16a09e` y `19c5ca8`): detalle y cómo revertir en H68.
  - Ronda 2, por la segunda mirada (nada grave): "persona" pasa a lista blanca (tipo de cuenta `User`; si falta el dato, no es de confianza); el estado de la revisión se normaliza a minúsculas; tests que faltaban.
  - De paso (arrastre): los eventos internos de presupuesto y breaker no tenían regla y generaban un evento "sin regla" cada uno; ahora se ignoran.
  - Sin migraciones. 13 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1601 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados.
  - Reglas nuevas L-1025 (una comprobación de confianza se escribe como lista blanca) y L-1026 (un kind nuevo se suma a la lista de cobertura en la misma tarea).
- **T-18c-3, lógica de las esperas de PR en el scheduler (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `26d1c3e` y `3025bbf`, merge `2eb6db3`. Tercera de las cuatro tareas de ADR-0077.
  - Qué es: lo que abre una espera al cerrar la verificación de un rol sin `[merge]` que publicó un PR, la avanza en cada vuelta y la cierra. Todavía nadie lo llama desde el worker (eso es T-18c-4), así que sigue sin cambiar lo que hoy corre.
  - Cada paso sigue una precedencia fija: primero el cierre del PR (mergeado por una persona → `done`; cerrado sin mergear → bloqueado; mergeado por la identidad propia → bloqueado), después la parada de emergencia, después el trabajo pendiente (con 5 minutos de agrupación y tope de 5 vueltas) y al final el aviso único de PR sin atender. La decisión es una función sin efectos con su tabla de tests.
  - Los cierres que ocurren fuera de la espera (issue arrendado, verificando o bloqueado por PR cerrado) los valida y ejecuta la función de la base; Rust solo elige el evento y la corrida.
  - Ronda 2, por siete hallazgos de la segunda mirada (el primero también del coordinador):
    - La lista de issues bloqueados por PR cerrado devolvía siempre los más viejos: con muchos abandonados, un merge tardío sobre uno nuevo no cerraba nunca su issue. Ahora trae solo los que tienen un merge humano pendiente de asentar.
    - Carreras normales (dos workers sobre el mismo cierre, una reapertura en el medio) terminaban en error, y un comentario que llegaba justo al asentar el cierre podía interbloquear con el router. Ahora se toman los candados en el orden del resto de la plataforma (job arrendado → issue → job en cola) y la carrera esperable devuelve "no había nada que hacer".
    - Con dos PR en un issue, el merge tardío del primero quedaba atribuido a la corrida y al commit del segundo.
    - La corrida cortada por el cierre del PR se tomaba como "la anterior" al reabrir (se perdía el handoff de la última corrida real) y quedaba días como candidata a recuperación.
    - Tests que faltaban y dos sumas de fecha que podían entrar en pánico con valores extremos.
  - Sin migraciones ni archivos protegidos. 27 tests nuevos. Validación del coordinador: lint y lint-arch en verde, `just test` 1628 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; el binario de las esperas (con cuatro carreras), 20 de 20.
  - La ronda 2 no tuvo otra pasada de la segunda mirada: sigue el diseño que ella misma propuso, y la integración en el worker (T-18c-4) se revisa entera.
  - Reglas nuevas L-1027 (una lista de trabajo con tope sobre filas que pueden quedarse para siempre filtra por "tiene algo que hacer") y L-1028 (el llamador toma sus candados en el orden del sistema antes de llamar a una función que toma los suyos; una carrera esperable devuelve un resultado, no un error).
  - Pendiente menor, sin tarea: `pr_watches` no tiene índice por issue para las esperas terminadas; hoy la tabla es chica.
- **T-18c-4, el worker usa las esperas de PR (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `1147d53` y `1d45be9`, merge `3e6fb2d`. Última de las cuatro tareas de ADR-0077: **es la que activa todo y cambia comportamiento en ejecución** (detalle y cómo revertir en H69).
  - Qué cambia: en un rol sin `[merge]` que abrió o reutilizó un PR en GitHub, el issue ya no cierra como hecho al pasar la verificación. Queda esperando (`awaiting_pr`) hasta que una persona mergee el PR (hecho) o lo cierre (bloqueado), y vuelve a la cola cuando un autor de confianza pide cambios. Deja de contarse como entregado un trabajo que nadie revisó.
  - Sin cambios: roles con `[merge]`, repos de origen local (Limceron hoy), repos sin credencial de publicación e issues sin repo.
  - Si el PR se mergea o se cierra mientras el issue está en cola o corriendo, la corrida se corta sin lanzar al agente (antes de asignar brazo de experimento o gastar una aprobación R3) o sin publicar, y no abre un segundo PR.
  - El tope de 8 PR por issue se comprueba antes de crear el PR, así no queda un PR huérfano en GitHub.
  - Con la plataforma parada, los cierres siguen funcionando; lo que se retiene es despertar al agente.
  - Dos variables nuevas: `AK_PR_REVIEW_MIN_INTERVAL_SECS` (300) y `AK_PR_STALE_NOTIFY_SECS` (3 días; 0 apaga el aviso). El README explica el requisito de identidad propia para publicar, la regla de *Update branch* para quien revisa y cómo se destraba cada bloqueo.
  - Ronda 2, por la segunda mirada (sin bloqueantes): la lógica de las esperas salía por error sin cerrar la transacción, y como la vuelta del worker ahora tolera el error y sigue, una espera rota podía dejar tomada la fila del issue y frenar al router; además se reintentaba cada segundo. Ahora cierra la transacción en todo camino de error y reprograma la espera que falló.
  - Sin migraciones ni archivos protegidos. 13 tests nuevos y 15 existentes que pasan de esperar "hecho" a esperar "esperando el PR" (todos de la fila de la tabla del ADR que cambia). Validación del coordinador: lint y lint-arch en verde, `just test` 1641 pasados, 0 fallados, 47 ignorados; `just test-sandbox` 46 pasados, 0 fallados; los tres binarios con carreras, 10 de 10 cada uno.
  - La ronda 2 no tuvo otra pasada de la segunda mirada: el cambio de candados es mecánico y el coordinador lo comparó línea por línea contra la versión anterior.
  - Regla nueva L-1029 (al enganchar un bucle que tolera errores por ítem, revisar que lo que llama cierre sus transacciones).
  - **Deuda con nombre, T-18d:** el verificador `diff` toma como base la punta de la rama principal y no el punto donde nació la rama del issue. En una vuelta de revisión con la principal ya avanzada rechazaría el trabajo contando cambios ajenos (falla hacia el lado seguro). Hoy ningún rol que publica PR usa ese verificador; hay que arreglarlo antes de dárselo a uno. Toca seguridad de la verificación: va con segunda mirada.
  - Pendientes menores, sin tarea: casos punta a punta que solo cubren los tests del scheduler (merge por la identidad propia, tope de vueltas, CI en rojo que despierta, aviso de PR sin atender); un issue cuya vuelta de revisión agota intentos queda fallado aunque su PR se haya mergeado; el camino "llegó trabajo durante la verificación" quedó copiado del cierre común.
- **T-21a, diseño: el token de la suscripción fuera del alcance de las herramientas (ADR-0078; Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `25f0e0d` y `7c59b9f`, merge `530e0f2`. Solo documentos: el ADR, la referencia de la CLI y dos reglas. T-20 quedó salteada porque depende de M-04.
  - El problema (H15): la CLI recibe el token por una variable de entorno y sus herramientas corren con el mismo usuario.
  - Decisión, parte 1: el token llega a la CLI por un socket heredado en el descriptor 3, sin variable de entorno. Comprobado en el binario de la CLI fijada (2.1.292), sin ejecutar el modelo ni usar el token: acepta el token por descriptor y, solo si es un socket, lo cierra y borra la variable después de leer.
  - Decisión, parte 2 (salió al conciliar): el binario de la CLI en la imagen queda ejecutable pero no legible por el usuario del agente. Sin eso, el token seguiría en la memoria de un proceso que cualquier herramienta puede leer por `/proc/<pid>/mem`: el perfil seccomp no lo impide y el Docker de la máquina de desarrollo no tiene el módulo del kernel que lo impediría. Con el binario no legible, el kernel niega a las herramientas la memoria, el entorno y los descriptores de la CLI. Probado en contenedores desechables, sin red y con un valor inventado, con su control positivo.
  - No se agregan denegaciones al PEP para `env`, `printenv`, `set` y `export -p`: romperían builds normales y, sin el token en el entorno, no aportan.
  - Dato nuevo sobre H15: según el binario, esta versión de la CLI ya quita el token del entorno de sus herramientas, así que `env` probablemente no lo muestra hoy. No es un contrato y la variable sigue en el entorno del proceso de la CLI; por eso se saca igual.
  - Ronda 2, por la segunda mirada y el coordinador: el tope del valor podía colgar el modo host en macOS (baja a 4096 bytes con escritura que falla en vez de esperar); el token se perdía en silencio si se lo sacaba después del filtro del entorno; el orden de las tareas dejaba roto el modo Docker a mitad de camino; la afirmación sobre seccomp y la memoria era falsa.
  - Queda afuera, anotado como requisito nuevo (RH-31): la clave de la API del failover tiene el mismo problema y hoy está más expuesta que el token.
  - Lo que solo se puede ver con la CLI real quedó en una lista de seis comprobaciones para la primera corrida real (la más importante: que una sesión completa funcione con el binario no legible).
  - Reglas nuevas L-1030 (descriptores heredados en Perl) y L-1031 (para cada vía de acceso, nombrar la operación exacta que la niega y probarla con un control positivo).
- **T-21b, plomería del token por descriptor en los lanzadores (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `0a90cdd` y `bf5c3df`, merge `1be99d5`. Primera de las cuatro tareas que implementan ADR-0078. **No activa nada:** el campo nuevo va siempre vacío en las corridas reales.
  - Qué queda listo: un campo opaco para el token en la invocación (no se puede imprimir ni convertir a texto); en modo host, un trampolín en Perl que valida el valor, arma el socket, lo deja en el descriptor 3, limpia el entorno y ejecuta el programa; en Docker, la variable interna pasada solo por nombre y las sondas envueltas con el mismo trampolín.
  - Único cambio de comportamiento: todo contenedor arranca con los volcados de memoria deshabilitados (`--ulimit core=0`).
  - Verificadores y herramientas largas nunca reciben el token, aunque el campo viniera cargado por error; la garantía está en los dos lanzadores.
  - Ronda 2, por la segunda mirada (sin bloqueantes): el trampolín tiene dos ramas según en qué descriptor cae el socket y los tests solo ejecutaban una (la otra es la que va a correr siempre en el relay); ningún test comprobaba que lo que llega sea un socket; un binario que existe pero no se puede ejecutar cambiaba de clasificación con token.
  - Sin migraciones ni archivos protegidos. 15 tests nuevos y uno con Docker. Validación del coordinador: lint y lint-arch en verde, `just test` 1656 pasados, 0 fallados, 48 ignorados; `just test-sandbox` 47 pasados, 0 fallados; los tests del lanzador, 10 de 10.
  - La ronda 2 no tuvo otra pasada de la segunda mirada: son los cambios que ella pidió, y el coordinador leyó el código que no es de test entero.
  - Regla nueva L-1032 (una rama que depende de qué descriptor devuelve el sistema hay que forzarla en el test; y un test de "llegó el valor" tiene que comprobar también el tipo de descriptor).
- **T-21c, el relay del contenedor entrega el token por descriptor (Gemini 4 Neon medio, una ronda; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `e31e438` (solo el relay) y `5fe85de` (tests y documentación), merge `a8e522c`. Segunda de las cuatro tareas de ADR-0078. **No activa nada:** el relay solo actúa si le llega la variable interna, y nadie se la manda todavía.
  - **Archivo protegido tocado: `infra/sandbox/ak-run-relay.pl`** (corre como root dentro del contenedor): 39 líneas agregadas, ninguna quitada, en un commit propio. Detalle y cómo revertir en H71.
  - Qué hace con la variable: la saca del entorno junto con la del token antes de lanzar ningún proceso, valida el valor (1 a 4096 bytes, sin caracteres de control), arma el socket, lo deja en el descriptor 3 de la CLI y sale con 126 sin lanzar la CLI ante cualquier falla. Sin la variable ejecuta exactamente lo mismo que antes.
  - Comprobado con tests: la CLI recibe solo los descriptores 0 a 3; el barrido final y los `rtk gain` no ven ni las variables ni el descriptor; el valor no llega a la salida que parsea el worker; dentro de un contenedor real el programa corre como `agent` y no puede leer el entorno del proceso 1.
  - La segunda mirada revisó el relay entero línea por línea y no encontró nada que arreglar.
  - Sin migraciones. 5 tests nuevos y uno con Docker. Validación del coordinador: lint y lint-arch en verde, `just test` 1661 pasados, 0 fallados, 49 ignorados; `just test-sandbox` 48 pasados, 0 fallados (los 47 que ya corrían bajo el relay, sin tocarlos); los tests del relay, 10 de 10.
  - Pendiente menor, sin tarea: en modo host, ni el lanzador ni el relay cierran descriptores que el worker les hubiera dejado abiertos sin querer; en Docker no ocurre (el contenedor arranca solo con 0, 1 y 2).
- **T-21d, el token de la suscripción deja de viajar por el entorno (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `5758ead` y `66ea2e9`, merge `94d81f0`. Tercera de las cuatro tareas de ADR-0078 y **la que activa el cambio**, en modo host y en Docker a la vez. Sin archivos protegidos ni migraciones.
  - Qué cambia en ejecución: el arnés saca `CLAUDE_CODE_OAUTH_TOKEN` del entorno antes de filtrarlo y lo entrega a la CLI por un socket en el descriptor 3 (trampolín de Perl en modo host y en las sondas; relay en las corridas de Docker). La variable ya no está en el entorno de la CLI ni de sus herramientas. Quien opera no cambia nada: sigue declarando `AK_AGENT_ENV=CLAUDE_CODE_OAUTH_TOKEN`.
  - Condiciones nuevas para arrancar (detalle en H72): el token tiene que ser redactable y de no más de 4096 bytes, y en modo host hace falta `/usr/bin/perl`.
  - Quién no lo recibe, comprobado en el código y con tests: verificadores, herramientas largas, el servidor de herramientas del loop propio, un perfil de la CLI con la API, la sonda `--version` y el `git` del espejo, del guardado, del escaneo y de la publicación.
  - Falla cerrada: si la entrega por descriptor falla, la corrida termina sin resultado (código 126) o sin sesión; nunca se vuelve a la variable de entorno. El redactor, la memoria del rol y el escaneo antes de publicar siguen conociendo el valor.
  - Ronda 2 (seis arreglos, uno importante): el caso del loop propio buscaba el valor en un texto que ya había pasado por el redactor y no podía fallar; ahora lee un volcado crudo del entorno de la herramienta. El `claude` falso exige socket también en la corrida; dos mensajes de la sonda de arranque pasan por el redactor; el paso de escaneo del test de host pasa de verdad por el worker. L-1033.
  - Validación del coordinador sobre `66ea2e9`: lint y lint-arch en verde, `just test` 1670 pasados, 0 fallados, 53 ignorados; `just test-sandbox` 52 pasados, 0 fallados; `ak-drivers --test claude_cli` y `ak-worker --test oauth_token`, 10 de 10.
  - **Lo que todavía queda abierto hasta T-21e:** en Docker, una herramienta del agente puede leer la memoria del proceso de la CLI (`/proc/<pid>/mem`), donde el token sigue. Se cierra con el binario no legible.
  - Anotado para T-21e: `policies_git_sha` lanza `git` sin limpiar el entorno y hereda el del worker (anterior a esta tarea; corre sobre el directorio de políticas).
  - Sin comprobar con la CLI real: una sesión completa con el token por descriptor (las seis comprobaciones del final de ADR-0078, tras T-21e).
- **T-21e, binario de la CLI no legible y comprobaciones (Gemini 4 Neon medio, dos rondas; validó el coordinador con una segunda mirada de Gemini 4 Carbon; 2026-12-22):** commits `4b1afaf` (solo el `Dockerfile`), `86eead1`, `770e3fd` y `97fe3a1`, merge `df1c69e`. Cuarta y última tarea de ADR-0078: **T-21 queda implementada**; falta comprobarla con la CLI real.
  - **Archivo protegido tocado: `infra/sandbox/Dockerfile`**, una línea quitada y una agregada, en un commit propio: `/usr/local/bin/claude` pasa a `0711 root:root` (ejecutable por `agent`, no legible). Detalle y cómo revertir en H73.
  - Qué cierra: con ese binario y `fs.suid_dumpable = 0`, el kernel marca el proceso de la CLI como no volcable y les niega a los demás procesos de `agent` su memoria, su entorno y sus descriptores. Era la vía que quedaba abierta después de T-21d.
  - Al arrancar el worker en Docker se comprueba, en un contenedor desechable sin red y sobre el binario que se va a lanzar: permisos, `fs.suid_dumpable` y una prueba negativa real contra una CLI viva. Si falla: en `prod` y `staging` (y en cualquier entorno que no sea `dev`) el worker no arranca; en `dev` avisa una vez y sigue.
  - `just sandbox-verify` suma una sección: contrato del descriptor (positivo y negativo), permisos, prueba negativa real con control positivo, y que la CLI no carga `bunfig.toml` ni `.env` del directorio de trabajo. `scripts/preflight-real-run.sh` ahora falla si la imagen de la corrida tiene el binario legible.
  - Hallazgo de la segunda mirada, descartado con una sonda del coordinador: un ejecutable de Bun puede cargar `bunfig.toml` (código dentro del proceso) o `.env` del directorio de trabajo, que el agente controla. La CLI 2.1.292 no carga ninguno; queda como comprobación de la imagen para cada cambio de versión. L-1034.
  - De paso: el `git` que lee el commit de las políticas al arrancar (worker y server) corre con el entorno limpio; antes heredaba todo el entorno del proceso.
  - Validación del coordinador sobre `97fe3a1`, con una imagen construida desde la rama: lint y lint-arch en verde, `just test` 1677 pasados, 0 fallados, 56 ignorados; `just sandbox-verify` ok; `just test-sandbox` 55 pasados, 0 fallados; los cuatro tests de Docker nuevos o cambiados, 10 de 10 (sobre `770e3fd`). Comprobado en la imagen: una sola copia del binario, `agent` lo ejecuta y no lo lee ni lo copia.
  - `ak-sandbox:dev` reconstruida y verificada después del merge.
  - Sin comprobar con la CLI real: una sesión completa con el binario no legible y el token por descriptor (las seis comprobaciones del final de ADR-0078, más que `Grep` y `Glob` de la CLI funcionen). Pendiente menor, sin tarea: las sondas de `DockerLauncher` no tienen plazo propio si el daemon de Docker se cuelga.
- **T-23, test negativo del perfil seccomp (Gemini 4 Neon medio, una ronda; validó el coordinador; 2026-12-22):** commit `e05b67c`, merge `6edcc8d`. Cierra RH-10 (H14). Solo tests: sin código de producción nuevo y con `infra/` intacto.
  - Qué cierra: hasta hoy ningún test ejecutaba dentro de un contenedor las llamadas que el perfil dice negar. De esa regla dependen ADR-0029 y ADR-0078 (una herramienta del agente no puede leer la memoria de otro proceso por esas vías).
  - Sonda en C (`crates/supervisor/tests/fixtures/seccomp_probe.c`), compilada dentro del contenedor, sin red y como `agent`; solo opera sobre su propio proceso.
  - Test de Docker con los argumentos reales de `DockerLauncher`, en las cuatro formas de lanzar (corrida del agente, verificador, herramienta larga y sonda): `ptrace`, `process_vm_readv`, `process_vm_writev` y `pidfd_getfd` dan `EPERM`, y `/proc/self/status` muestra `Seccomp: 2`. Sin huecos.
  - Control positivo: con el perfil por defecto de Docker, `ptrace` y las dos `process_vm_*` funcionan y `pidfd_getfd` ya da `EPERM` (Docker la niega sin `CAP_SYS_PTRACE`); sin perfil (`seccomp=unconfined`) las cuatro funcionan. Es decir: para `pidfd_getfd` nuestra regla repite lo que Docker ya hace, y el test lo dice.
  - Test unitario: las cuatro formas de lanzar y la sonda de `check_cli_non_dumpable` pasan el perfil propio y ninguna usa `unconfined`.
  - Gemini comprobó a mano que el test falla si la regla del perfil se cambia a permitir, y revirtió el cambio.
  - Validación del coordinador: lint y lint-arch en verde, `just test` 1678 pasados, 0 fallados, 58 ignorados; `just test-sandbox` 57 pasados, 0 fallados; los dos tests de Docker nuevos, 10 de 10. Sin segunda mirada de Carbon: es una entrega de tests con control positivo.
  - Incidente menor: la firma GPG se bloqueó durante la tarea; Gemini dejó los cambios en staging sin commitear (lo correcto) y el coordinador los commiteó firmados cuando Mikel la desbloqueó.
- **T-22, denegaciones fijas del PEP (Gemini 4 Neon medio, cuatro rondas; validó el coordinador con tres segundas miradas de Gemini 4 Carbon; 2026-12-22):** doce commits, de `2bed210` a `cc8c5a7`, merge `ccffc25`. Cumple RH-08 (a) y (b), decisión H17.
  - **Archivo protegido tocado: `policies/risk_cases.toml`**, solo casos agregados (de 160 a 240), en cuatro commits propios (`62eb19e`, `86c4f6a`, `bb75160`, `4646f27`). Ningún caso anterior cambió. Detalle y cómo revertir en H74.
  - Guarda fija `nested_cli` (`ak_policy::guards`, antes de Cedar, solo `Bash`): niega lanzar una sesión hija de la CLI de Claude Code, que arrancaría sin hooks (sin RTK, sin guarda de `Read`, sin PEP) con las credenciales de la corrida. Ninguna política ni aprobación la abre. Cubre el programa directo, envoltorios y lanzadores, shells y código en línea, `rtk`, una expansión en el nombre del programa, rutas al binario fuera del directorio de trabajo y la distribución de npm. Presupuesto de bytes que falla cerrado.
  - Clasificador: una expansión del shell en una posición que decide la clase sube al peor caso (`aws` servicio y operación, `gcloud` hasta el verbo, `kubectl`/`oc` verbo y tipo).
  - **Hueco que ya estaba en `main` y se cerró acá:** `rtk` figuraba como programa de solo lectura, así que cualquier comando precedido de `rtk` salía R0 (`rtk proxy aws iam create-user …`, `rtk git push --force origin main`). Ahora se clasifica lo que `rtk` ejecuta. L-1035.
  - También: `kubectl get pod/a secret/db -o yaml` y `kubectl get secret db -oyaml` salían R0 sin ninguna expansión; `git -calias.x=…` y `git --config-env=…` no se reconocían; `tar` con `--checkpoint-action=exec=…` no clasificaba el comando; costo cuadrático en el análisis de scripts de `sed`.
  - Por qué cuatro rondas: la ronda 1 dejó evasiones baratas y dos reglas demasiado amplias que pidió el encargo (negaban `ls src/providers/claude` o `cargo test claude`); la ronda 2, al arreglar el costo, bajó de R3 a R2 dos comandos que `main` clasificaba bien; la ronda 3 sumó lanzadores de proceso que, sin comando, quedaban R0. L-1036 a L-1038.
  - **Método que quedó (L-1037):** comparar `main` contra la rama con los dos binarios, clasificando como texto un conjunto grande de comandos. Las afirmaciones de regresión de la segunda mirada se confirmaron así, y dos de ellas resultaron no ser ciertas. El test `crates/policy/tests/no_regression_vs_main.rs` fija la clase de `main` de 159 comandos y exige "igual o mayor".
  - Validación del coordinador sobre `cc8c5a7`, con imagen propia: lint y lint-arch en verde, `just test` 1688 pasados, 0 fallados, 59 ignorados; `just test-sandbox` 58 pasados, 0 fallados. Comparación de `main` contra la rama sobre 2015 comandos: 1679 iguales, 336 suben, **0 bajan**; ningún cambio en 130 comandos de un día normal de trabajo.
  - `ak-sandbox:dev` reconstruida después del merge (el PEP se compila dentro de la imagen).
  - Límites que siguen, con tarea propia: **T-22b** (opciones con valor de `env`/`exec`/`xargs`/`timeout`/`sudo`; `env -S'…'`; un envoltorio que queda vacío da R0; `export` delante de variables que se ejecutan; `LESSOPEN`; `if`/`while`/`until`/`function`: `env -S'aws iam delete-user …'`, `exec -a ls aws iam …` y `</bin/true aws iam …` salen hoy R0) y **T-22c** (parser: continuación de línea, `$'…'`, redirecciones, comodines y llaves en el programa, tuberías y here-doc hacia un shell, y el tope de profundidad que falta en sustituciones y `eval` anidados). Un script escrito con `Write` y corrido después no lo cierra el análisis de texto.
- **T-22b, envoltorios, variables que ejecutan y palabras clave del clasificador (Gemini 4 Neon medio, cinco rondas; validó el coordinador con cinco segundas miradas de Gemini 4 Carbon; 2026-12-22):** catorce commits, de `f902730` a `87fbc25`, merge `b72a39e`. Sale de la revisión de T-22 (H17, H74): huecos del clasificador que ya estaban en `main`.
  - **Archivo protegido tocado: `policies/risk_cases.toml`**, solo casos agregados (de 240 a 360), en cuatro commits propios (`02844cb`, `4962f36`, `ec7f2a3`, `2948ef9`). Ningún caso anterior cambió. Detalle y cómo revertir en H75.
  - Qué cierra. Salían **R0** y ahora salen R3: `env -S'aws iam delete-user …'`, `exec -a ls aws iam create-user …`, `export GIT_SSH_COMMAND='…' && git fetch`, `LESSOPEN='|… #' less README.md`, `/usr/bin/env kubectl delete ns prod`. Bajaba a R2 y ahora es R3: `if aws s3 rb s3://prod --force; then :; fi` (también `while`, `until`, `function`, `coproc`).
  - Además: opciones con valor de cada envoltorio (`sudo`, `xargs`, `timeout`, `nice`, `stdbuf`, `env`, `exec`, `time`), con la distinción entre argumento obligatorio, opcional y pegado; un envoltorio que no envuelve nada ya no es R0 (`sudo -i`, `exec`, `nohup`); variables que ejecutan o cargan código (`LESSOPEN`, `MANPAGER`, `NODE_OPTIONS` con `--require`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS` con agente, `GIT_CONFIG_*` con claves ejecutables, `RUSTC_WRAPPER`); `rg --pre` y `sort --compress-program`; expansiones en `az`, `gsutil`, `helm` y `terraform`; código en línea por intérprete (`php -B/-R/-E`, `ruby -K`, `perl -x`); `Claude` con mayúsculas en modo host.
  - **`env -S` con dos lecturas (L-1042):** fue la causa de una bajada en cuatro rondas seguidas, porque cada intento de imitar cómo `env` parte su texto dejaba una diferencia con el `env` real. Quedó así: se evalúan la lectura literal (la de antes) y la normalizada, y vale la peor, en el clasificador, en `nested_cli` y en la guarda del host. Al agotar el tope de pasadas, falla cerrado.
  - **Guarda del host** (`ak_policy::host_guard`, todavía sin activar): comparte el clasificador y se tocó por `env -S`. Ahora bloquea formas que antes dejaba pasar (`env -S'aws s3 ls'`, `/usr/bin/env -S '…'`, `bash -c "env -S '…'"`), y tiene tope de profundidad que falla cerrado.
  - Costo: tres recorridos cuadráticos cerrados y 16 tests de costo (`crates/policy/tests/nested_cli_cost.rs`). Una entrada de 985 KiB que en `main` tardaba 13 s tarda 0,5 s.
  - **Criterio de cierre que quedó escrito:** "ninguna bajada real", no "idéntico a `main`". Siete comandos dan menos que antes (por ejemplo `env -S "-iu" -u ls kubectl delete ns prod`, R3 → R2): lo que ejecutan de verdad es `ls`, y `main` los subía por leer mal las opciones. Están como excepciones con motivo en `no_regression_vs_main.toml` (el test ahora exige el motivo para toda bajada).
  - Por qué cinco rondas: cada una cerró lo pedido y la segunda mirada encontró algo más en lo recién escrito (opciones con argumento opcional, `env -S`, costo). La comparación automática del coordinador (hasta 6840 comandos y 265 casos de la guarda del host contra los binarios de `main`) detecta las regresiones masivas; la lectura de Carbon, las de semántica fina. De sus afirmaciones, el coordinador confirmó con los binarios la mayoría y descartó cinco. L-1039 a L-1043.
  - Validación del coordinador sobre `87fbc25`, con imagen propia: lint y lint-arch en verde, `just test` 1701 pasados, 0 fallados, 59 ignorados; `just test-sandbox` 58 pasados, 0 fallados. Comparación contra `main` (`6b0c898`) sobre 6840 comandos: 12 bajadas, todas aceptadas con motivo (cinco falsos positivos retirados y siete lecturas erróneas de `main`); en el día normal cambia un comando (`RUSTC_WRAPPER=sccache cargo build`, R1 → R2, decidido). Guarda del host: nada de lo que `main` bloquea pasa, salvo tres líneas del mismo tipo aceptado.
  - `ak-sandbox:dev` reconstruida después del merge.
  - Queda para T-22c, verificado con los binarios: **`env --uns ls kubectl delete ns prod` y `xargs --arg ls kubectl delete ns prod` salen R0** (opciones largas abreviadas; en `main` también), `env --split="…"`, el parser de shell, y lo anotado en H75.
- **T-22c-1, opciones largas abreviadas del clasificador, presupuesto de trabajo y tope de profundidad (Gemini 4 Neon medio, cinco rondas; validó el coordinador con cuatro segundas miradas de Gemini 4 Carbon; 2026-12-23):** ocho commits, de `2ee80ca` a `78ef46e`, merge `1b4ce29`. Primera entrega de T-22c (H17, H74, H75).
  - **Archivo protegido tocado: `policies/risk_cases.toml`**, solo casos agregados (de 360 a 414), en tres commits propios (`0904183`, `8eada32`, `e1b2cf7`; el segundo quita dos casos que había agregado el primero). Ningún caso de `main` cambió. Detalle y cómo revertir en H76.
  - Qué cierra. Salían **R0** y ahora salen R3: `env --uns ls kubectl delete ns prod` y `xargs --arg ls kubectl delete ns prod` (`env` y `xargs` aceptan `--uns` y `--arg` como abreviaturas de `--unset` y `--arg-file`; el clasificador tomaba `ls` por el programa). Lo mismo en `timeout`, `nice`, `stdbuf`, `sudo`, `time` y los envoltorios de util-linux, y con `claude -p` detrás (pasa de R0 a negado). También las abreviaturas de opciones que llevan un comando: `env --s '…'`, `sort --co=…`, `tar --use=…` / `--us=…` / `--to-c=…` / `--checkpoint-a=exec=…`, `make --ev='…'`; y `make --eval` ahora clasifica el texto de la receta.
  - Cómo: dos lecturas del comando (la abreviatura consume la palabra siguiente o no) y vale la peor, en el clasificador, en `nested_cli` y en la guarda del host. La lectura de `main` se conserva siempre (L-1042): en la ronda 1 se había reemplazado y `env --uns -S "kubectl delete ns prod"` bajó de R3 a R2; en el `env` de macOS ese comando se ejecuta (comprobado con `echo`).
  - **Costo, defecto que ya estaba en `main`:** dos lecturas más recursión (`rtk <cmd>`, `eval`) es exponencial. `env -S rtk ` repetido 20 veces (222 bytes) tardaba 9,5 s **en `main`** (entró con T-22b y no se vio), y una cadena de 5000 `rtk` (19 KiB) abortaba el proceso por desborde de pila. Ahora el clasificador tiene memoización de restos, un presupuesto de trabajo compartido y un tope de profundidad (32) que fallan cerrado (`R3 unknown`); la guarda del host comparte ese contexto y bloquea al agotarlo. Esas entradas terminan en 0,03 s; las cadenas de 100 000, en 0,2 a 0,4 s.
  - **`nested_cli`:** al llegar a su tope de profundidad (6) ya no corta sin negar: niega si lo que queda menciona `claude`. En `main`, `eval` repetido siete veces delante de `claude -p hi` pasaba.
  - Por qué cinco rondas. Ronda 1: el costo exponencial (lo vio Carbon) y la bajada de `env --uns -S` (la vio el coordinador al probar el `env` real). Ronda 2: el arreglo del costo trajo un atajo de `eval` que fallaba abierto, un presupuesto por comando en la guarda del host y falsos R3 en entradas lineales de comandos cortos. Rondas 3 y 4: dos optimizaciones que el implementador agregó en la guarda sin que se pidieran (una caché sin el ámbito de asignaciones en la clave y un atajo sobre el argumento de `-c`) dejaban pasar comandos que `main` niega. Las cuatro veces lo encontró la lectura de Carbon y el coordinador lo confirmó con los binarios antes de devolverlo; la comparación automática no vio ninguno. Quedó un test que compara el resultado con las cachés y atajos encendidos y apagados sobre 1230 comandos y 3062 pares. L-1044 a L-1049.
  - Una premisa del encargo resultó falsa y se revirtió: el `env` de BSD no ejecuta un texto de `-S` con `\c` o una secuencia desconocida entre comillas dobles; lo rechaza, igual que GNU (comprobado en macOS).
  - Validación del coordinador sobre `78ef46e`, con imagen propia: lint y lint-arch en verde, `just test` 1714 pasados, 0 fallados, 59 ignorados; `just test-sandbox` 58 pasados, 0 fallados. Comparación contra `main` (`bbe4552`) con los dos binarios: 7004 comandos del corpus (6937 iguales, 67 suben, 0 bajan, día normal sin cambios) y 1168 casos de sondas nuevas sin ninguna fila por debajo de `main`. Guarda del host: 977 casos, nada de lo que `main` bloquea pasa.
  - `ak-sandbox:dev` reconstruida después del merge.
  - Queda para T-22c-2, verificado con los binarios (está igual en `main`): la lectura de BSD de las opciones de `env` (`env --S"aws s3 ls"` y `env --unset aws s3 ls` pasan la guarda del host en la Mac), tablas de `nsenter`/`unshare`/`ionice`/`chrt`/`taskset`, abreviaturas de `flock`, `watch -n 5 <cmd>`, `tar --info-script`, asignaciones que no cruzan a `rtk`/`flock`/`find -exec`, y el parser de shell.
- **T-22c-2a, lexer de shell nuevo con red de seguridad (Gemini 4 Neon medio, cinco rondas; validó el coordinador con cinco segundas miradas de Gemini 4 Carbon, una de diseño; 2026-12-23):** once commits, de `be43c5b` a `8558303`, merge `a1f208c`. Segunda entrega de T-22c (H17, H74, H75, H76).
  - **Archivo protegido tocado: `policies/risk_cases.toml`**, solo casos agregados (de 414 a 479), en cuatro commits propios (`45c1f78`, `b698f5e`, `4e47191`, `3178c7d`). Ningún caso de `main` cambió. Detalle y cómo revertir en H77.
  - Qué hace. El lexer (`crates/policy/src/shell.rs`) separa las redirecciones y los here-docs de los argumentos, y entiende la continuación de línea, `$'…'`, los comentarios `#`, `((…))` y `[[ … ]]`. Con eso se cierran huecos que estaban en `main`: `gcloud iam service-accounts create bot > info` y `az role assignment create … > show` salían **R0** porque el destino de la redirección se leía como subcomando; `</bin/true aws iam create-user …` también. Y bajan de R2 a R1 o R0 los comandos corrientes con `2>&1`, `>&2` o `diff <(…) <(…)`, que `main` tomaba por programas desconocidos.
  - **Cambio de enfoque en la ronda 4 (decisión del coordinador, conciliada con Carbon): red de seguridad.** En tres rondas seguidas la suite y 341 plantillas ejecutadas en shells reales pasaban, y la lectura atenta encontraba más casos donde el lexer nuevo leía menos que el viejo (tres lecturas distintas de una `'` dentro de `"${…}"` según `bash`, `zsh` o `dash`; `case` detrás de `coproc` o `function`). En vez de emular dialectos, el lexer de `main` se conserva como segunda lectura: cada motor (clasificador, `nested_cli`, guarda del host) evalúa con el nuevo y, si no dio R3, negación o bloqueo, también con el heredado; el heredado veta solo si da R3, negación o bloqueo. Así nada de lo que `main` rechaza queda por debajo, por construcción, y se conservan las mejoras de R2 hacia abajo.
  - Costo de la red: se conservan a propósito los falsos positivos R3 de `main` (`rm -rf build 2> /dev/null`, un comentario que menciona `claude` detrás de un programa que puede lanzar binarios, un comando con `2>&1` y una palabra de los patrones R3). Quitarlos es trabajo de T-22c-2b.
  - Ronda 5: dos puntos que encontró Carbon sobre la red. El atajo que evita la segunda lectura en textos simples se salteaba con una palabra clave partida con comillas (`f""or x do …`: `main` negaba y la rama permitía); ahora cualquier comilla desactiva el atajo. Y el texto que tipea el aprobador de una destrucción de datos omitía los recursos que solo veía la lectura heredada; ahora parte de lo que pedía `main` y suma lo que agrega la lectura nueva.
  - El lexer tiene tope de anidación (32) y presupuesto propios que fallan cerrado en los tres motores. Un comando con here-doc queda como mínimo en R2.
  - Validación del coordinador sobre `8558303`, con imagen propia: lint y lint-arch en verde, `just test` 1729 pasados, 0 fallados, 60 ignorados; `just test-sandbox` 59 pasados, 0 fallados. Criterio único contra `main` (`3dac712`) con los dos binarios: ninguna fila donde `main` dé R3, negación o bloqueo y la rama dé menos, en el corpus (8213 comandos: 8170 iguales, 34 suben, 9 bajan, todas de R2 a R1 o R0; día normal sin cambios), en todas las sondas, en la guarda del host (977 casos), en 361 plantillas ejecutadas con `touch hit` en cuatro shells (`bash` 3.2 y `zsh` en el host; `bash` 5.2 y `dash` en un contenedor sin red) y en la comparación al azar (unos 28 000 textos en tres modos). L-1050 a L-1059.
  - Herramienta nueva del coordinador: `t22c2a-fuzz.py` (comparación al azar de los dos binarios). Su primera versión no encontró el hallazgo del atajo porque su vocabulario no armaba palabras clave partidas con comillas; se le agregaron dos modos que generan textos dentro de la región del atajo, y el mismo generador quedó como test de propiedad en la suite.
  - `ak-sandbox:dev` reconstruida después del merge.
  - Queda para T-22c-2b (está igual en `main`): datos que llegan a un shell por la entrada estándar (`sh <<< '…'`, `echo '…' | sh`), escrituras por redirección a rutas sensibles (`echo x > ~/.ssh/authorized_keys` es R0), comodines y llaves en el nombre del programa, quitar del veto los falsos positivos de `main`, y los restos de H76.
- **T-22c-2b-1, datos que llegan a un shell por tubería (Gemini 4 Neon medio, nueve rondas; validó el coordinador con diez segundas miradas de Gemini 4 Carbon, una de diseño; 2026-12-23 y 24):** commits `eeb3e12`, `042d1ba`, `544b670`, `79576f9`, `6ce1017`, `18c41be`, `c314bda`, `fdfd757` y `3bc926c`, merge `7760801`. Tercera entrega de T-22c (H17, H77).
  - **Archivo protegido tocado: `policies/risk_cases.toml`**, solo casos agregados (de 479 a 606), en commits propios (`042d1ba`, `6ce1017`, `fdfd757`). Ningún caso de `main` cambió. Detalle y cómo revertir en H78.
  - Qué hace. Los tres motores (clasificador, `nested_cli`, guarda del host) suman una tercera lectura del comando, entre la del lexer nuevo y el veto del lexer heredado: cuando un productor literal (`echo`, `printf`, `cat` con here-string o here-doc) alimenta una tubería, su texto se adjunta al comando que lo recibe y, si ese comando es un shell, un envoltorio que arranca un shell (`sudo -s`, `unshare`, `nsenter`), un intérprete que lee su programa de la entrada estándar o `ssh`, se evalúa como código. Con eso suben a R3 (o a negación de `nested_cli`, o a bloqueo de la guarda) `echo 'kubectl delete ns prod' | sh`, `sh <<< '…'`, `printf '%s\n' '…' | sudo -s`, `{ echo '…'; } | sh`, `echo '…' | tee f | sh` y sus variantes, que en `main` eran R2. Un cliente SQL evalúa todas sus fuentes (`sqlite3 prod.db 'DROP TABLE users' <<< 'SELECT 1'` era R0).
  - No cambia nada del día normal: de 8388 comandos del corpus, 8289 dan igual, 99 suben (todos de la familia) y ninguno baja. Los datos que van a un filtro (`| tee`, `| sort`, `| python3 -m json.tool`, `| xargs`) no se leen como código.
  - **Por qué nueve rondas.** Las cuatro primeras fueron de alcance (una bajada en clientes SQL, falsos positivos con intérpretes y envoltorios, `printf`). De la quinta a la novena, de costo: adjuntar datos a los comandos creó un producto nuevo (evaluaciones × tamaño de las redirecciones) que los presupuestos de T-22c-1, pensados para palabras, no cubrían. Cada ronda tapó un sitio y la revisión siguiente encontró otro (hasta 20 s en una entrada de 555 KB). La ronda 9 lo cerró con una regla general. Dos errores del coordinador en los encargos, anotados en LEARNINGS: prescribir que el `\n` de `printf` se cambie por un espacio (junta dos comandos en uno) y un tope de sintéticos que negaba tuberías largas corrientes.
  - Reglas de costo que quedaron (decisiones del coordinador, vetables, en H78): los topes de lo que se adjunta **no niegan**: al pasarlos, esa tubería queda como en `main`; la tercera lectura lleva un presupuesto para recorrer redirecciones y, si se agota, se descarta entera (queda el resultado de `main`); el tope de redirecciones heredadas sí falla cerrado, porque es de memoria.
  - De paso arregla un defecto de memoria que ya estaba en `main` desde T-22c-2a y se le pasó al coordinador al validar esa tarea: `eval '<50 000 comandos>' <<< '<20 KB>'` (120 KB) usaba 1,1 GB y 26 s; ahora falla cerrado en 0,04 s.
  - Validación del coordinador sobre el árbol final, con imagen propia: lint y lint-arch en verde, `just test` 1754 pasados, 0 fallados, 60 ignorados; `just test-sandbox` 59 pasados, 0 fallados. Contra `main` (`a136ed5`) con los dos binarios: ninguna bajada en el corpus, en las sondas, en la guarda del host ni en las plantillas ejecutadas en shells reales; comparación al azar limpia en sus cuatro modos; scripts corrientes por here-doc iguales a `main`; en release, ninguna entrada de las sondas de costo por encima de 1 s.
  - `ak-sandbox:dev` reconstruida después del merge.
  - Queda para T-22c-2b-2: que el lexer describa la estructura exacta de las tuberías (hoy los grupos se siguen de forma aproximada: `( echo '…'; ) | sh | cat` y las subshells anidadas quedan como en `main`), `echo '…' | { true; sh; }`, `printf` con formato entre comillas dobles y varias líneas, `echo -e`, `xargs`, productores detrás de `sudo` o `env`, y el resto de H77 (escrituras por redirección a rutas sensibles, comodines en el nombre del programa, quitar del veto los falsos positivos de `main`).
- **T-18d y T-18e, el verificador `diff` mide lo que el PR le haría a la rama principal y comprueba que eso es lo que se publica (Gemini 4 Neon medio, cinco rondas entre las dos; validó el coordinador con seis segundas miradas de Gemini 4 Carbon, tres de diseño; 2026-12-24):** commits `ecb5aee` y `345eafe`, merge `f463132`. No toca archivos protegidos. Van juntas porque se desarrollaron sobre el mismo árbol sin commitear (la firma estuvo bloqueada).
  - El problema del plan (T-18d): en una vuelta de revisión (ADR-0077) el clon nuevo trae la punta actual de la principal, la base del `diff` pasa a ser esa punta y todo lo que la principal avanzó desde que nació la rama del issue se contaba como cambio del agente (rechazo falso por tamaño o por ruta prohibida).
  - Qué hace ahora. La base se fija como siempre, antes del agente. Al verificar, para el árbol de trabajo, `HEAD` y cada commit publicado se calcula el ancestro común con la base: si no hay uno solo, falla cerrado (`no_merge_base`, `merge_base_ambiguous`). Si el ancestro es la base, compara como antes. Si no, calcula el resultado real del merge (`git merge-tree`) y evalúa los topes y las rutas prohibidas sobre la diferencia entre la principal y ese resultado; un conflicto falla cerrado (`merge_conflict`). `pin_bases` y la base de datos no cambian.
  - **El diseño cambió dos veces por la segunda mirada.** La primera propuesta del coordinador (heredar la base de la primera vuelta) dejaba esconder un `git merge -s ours main`. La segunda (comparar contra el ancestro común) dejaba pasar un cambio que el merge propaga por un renombre hacia una ruta prohibida. Las dos se descartaron antes de escribir código. Anotado en LEARNINGS (L-1068).
  - **T-18e: lo medido es lo publicado.** El `diff` emite el identificador del árbol de trabajo que midió y el worker lo compara, antes de publicar, con el del commit que la plataforma guardó en el espejo. Si difieren, o si el commit guardado falta o la rama del espejo se movió, la verificación falla cerrado (`snapshot_mismatch`) y no se publica. Vale también cuando el repo no publica.
  - Divergencias que ya estaban en `main` y quedaron cerradas (todas con test que fallaba antes): el `diff` armaba el árbol de trabajo desde la base y el guardado desde `HEAD` (un archivo ignorado por la base, agregado con `git add -f` y agrandado sin commitear se publicaba entero y se contaban 14 bytes de más de 20 KB); un verificador de comando declarado antes del `diff` ensuciaba el directorio antes de medir (ahora los `diff` de raíz corren primero, sin cambiar el orden del veredicto); `.home` commiteado por el agente entraba en lo medido y no en lo guardado; y macOS y el contenedor trataban distinto los nombres con mayúsculas o Unicode descompuesto. No había exposición: solo `auditor` usa `diff` y no publica.
  - **Límite comprobado con git real: el método `rebase`.** El `diff` mide un merge, que coincide con *merge commit* y *squash*. Un rebase reaplica los commits de a uno y, con un renombre de por medio, puede revertir un cambio de la principal en una ruta prohibida sin que el `diff` lo cuente. Un rol con `diff` y `[merge] method = "rebase"` ya no carga. Queda una acción manual para cuando un rol con `diff` publique PR: deshabilitar *Rebase and merge* en el repo (H79).
  - Validación del coordinador sobre el árbol final, con imagen propia: lint y lint-arch en verde, `just test` 1772 pasados, 0 fallados, 60 ignorados; `just test-sandbox` 59 pasados, 0 fallados. Treinta y cuatro tests nuevos, entre ellos varios punta a punta en el worker (dos vueltas con la principal avanzada, una que pasa y una que rechaza una ruta prohibida; árbol guardado igual al medido con y sin publicación; rama del espejo borrada entre el guardado y la verificación). Cuatro tests existentes se ajustaron porque armaban su repo de prueba con un comando declarado antes del `diff`; conservan lo que probaban.
- **T-24, avisos por Telegram resistentes (Gemini 4 Neon medio, tres rondas; validó el coordinador; 2026-12-24):** commits `f17ba17` y `fdda384`, merge `b982f6f`. Cierra RH-12. No toca archivos protegidos.
  - Qué cambia en `ak-telegram`. Ante un 429, el adaptador recuerda una hora "no antes de" (lo que pide Telegram, con techo de una hora) y no le manda nada hasta que pase; antes reintentaba en cada vuelta del sondeo o dormía hasta 25 minutos adentro. Un chat que falla ya no frena a los demás: el resto recibe el aviso, y tras cinco intentos fallidos ese chat se da por perdido para ese aviso y el adaptador sigue con los eventos siguientes. Vale para el envío, para la edición de un mensaje (checkpoints) y para el digest.
  - Ningún bloqueo del sondeo pasa del minuto: cada vuelta deja de tomar eventos a los 30 s, cada envío deja de empezar pedidos a los 15 s y cada pedido tiene tope de 10 s (peor caso, 55 s). El apagado y el digest se atienden dentro de ese margen.
  - Las tres rondas: la primera cubrió solo el envío; la revisión del coordinador encontró que con veinte chats lentos un solo aviso bloqueaba más de 200 s (ronda 2) y que la edición de mensajes seguía trabando el cursor ante un 5xx persistente (ronda 3). El encargo original describía solo el envío: anotado en LEARNINGS (L-1069).
  - Validación del coordinador sobre el árbol final: lint y lint-arch en verde, `just test` 1753 pasados, 0 fallados, 60 ignorados; los 30 tests del crate cinco veces seguidas sin fallos (son de tiempo, con reloj inyectado). Todo con el Telegram falso local.
  - Sigue siendo de Mikel crear el bot y dar el token y los ids de chat (M-05, H11).
- **T-22c-2b-2, el lexer describe tuberías y grupos y la tercera lectura los usa (Gemini 4 Neon medio, dos partes y once rondas; validó el coordinador con diez miradas de Gemini 4 Carbon, dos de diseño; 2026-12-24 y 25):** commits `eaef14c`, `adabec1` y `0d50433`, merge `05bffe0`.
  - **Archivo protegido tocado: `policies/risk_cases.toml`**, solo casos agregados (de 606 a 671), en un commit propio (`adabec1`). Ningún caso de `main` cambió. Detalle y cómo revertir en H80.
  - Qué hace. **Parte a:** el lexer nuevo emite, además de la lista de comandos, la estructura: qué grupos hay (`{ …; }`, `( … )`, `if`, bucles, `case`, funciones), a qué tubería y a qué etapa pertenece cada comando. **Parte b:** la tercera lectura (la que lee como comando los datos que llegan a un shell por tubería) corre dos pasadas: la de T-22c-2b-1 tal cual y, después, una exacta sobre esa estructura que **solo agrega**. Pasan a pedir aprobación (o a negarse, si lanzan la CLI anidada) formas que T-22c-2b-1 dejaba en R2: `( echo '…'; ) | sh | cat`, subshells anidadas, `echo '…' | { true; sh; }`, `if …; then echo '…'; fi | sh`, `while`/`for`/`case … | sh`, `echo '…' | while read l; do sh; done`, `coproc X { echo '…'; } | sh`, y un grupo con muchas tuberías internas. En la guarda del host, además, `if true; then curl …; fi | sh`.
  - No cambia nada del día normal: de 8506 comandos del corpus, 30 suben (todos casos nuevos de la familia) y ninguno baja. En la comparación de tres árboles (`main` de antes de T-22c-2b-1, `main` de hoy y la entrega) sobre 24 954 casos: 436 suben, ninguno baja.
  - **Por qué once rondas.** La parte a (cuatro) prometía no cambiar resultados y los cambiaba: reemplazó la pila que decide el flujo del lexer y ninguna herramienta de comparación generaba las entradas que lo mostraban (L-1085); después, costo y errores del grafo. La parte b (siete) empezó reemplazando la propagación de T-22c-2b-1 por la exacta, y cada construcción que el lexer modela distinto que el shell (un `case` o un `[[` que quedan abiertos, formas de zsh) dejaba de detectarse. Se cambió el enfoque: la exacta se suma, no reemplaza (L-1091). Las tres rondas siguientes cerraron los caminos por los que lo agregado podía perjudicar a lo que ya se detectaba: presupuestos compartidos que al agotarse no fallan cerrado, y una condición que daba menos al recibir más información. Las dos últimas fueron de costo y de tests: la pasada exacta solo corre cuando el comando tiene estructura que la otra no ve, y las mediciones de los tests de costo dejaron de superponerse.
  - Reglas que quedaron (decisiones del coordinador, vetables, en H80): la pasada exacta nunca quita ni reordena lo que pone la de T-22c-2b-1 y lleva su propia contabilidad; si la exacta trabajó y el trabajo de la pasada base quedó limitado o se agotó el recorrido de redirecciones, la tercera lectura se repite como la hacía `main` y vale el resultado más alto; los falsos positivos de T-22c-2b-1 se conservan (`f() { echo '…'; } | sh` sigue pidiendo aprobación aunque definir una función no ejecute nada).
  - De paso arregla dos cosas que ya estaban en `main`. Un costo cuadrático del lexer con muchas palabras clave seguidas en un mismo comando (40 KB de `{ ` tardaban 12 s en depuración; la guarda y el PEP cortaban por su plazo de 5 s y bloqueaban): ahora es lineal (L-1086). Y un test de costo sin margen (`t22c2b1_piped_stdin_cost_and_cap_stay_bounded`, la guarda al 95 % de un tope de 2 s) que en `main` falló una de cuatro corridas del coordinador: el tope de las mediciones de la guarda pasó a ser su plazo real, más una comprobación de crecimiento lineal (L-1092; decisión vetable en H80). Además, los 44 tests de costo medían tiempo en paralelo y se robaban CPU entre ellos (el binario fallaba de forma intermitente, también en `main`): ahora cada medición toma un candado y corren de a una, sin cambiar topes. Costo: ese binario pasa de unos 155 s a unos 550 s, así que `just test` tarda unos seis minutos y medio más. Queda poco margen en algunos: de a uno, la medición más alta está al 95 % de su tope (`290k etapas |sh`, 1,91 s de 2 s; en `main` 1,78 s) y tres tests anteriores a esta tarea al 88–90 % de 5 s.
  - Validación del coordinador sobre el árbol final, con imagen propia: lint y lint-arch en verde, `just test` 1792 pasados, 0 fallados, 60 ignorados; `just test-sandbox` 59 pasados, 0 fallados. Contra `main` con los binarios: ninguna bajada en el corpus, en las sondas (incluidas seis nuevas de esta tarea), en la guarda del host, en las plantillas ejecutadas en shells reales ni en la comparación al azar. En release, nada por encima de 0,58 s con entradas de hasta 1 MiB. La pasada de T-22c-2b-1 se comparó función por función con la de `main`: idéntica salvo nombres.
  - Después del merge (`5a125ff`), sin otra suite corriendo: lint y lint-arch en verde, `just test` 1841 pasados, 0 fallados, 60 ignorados; `ak-sandbox:dev` reconstruida (su `ak-pep` tiene el mismo sha256 que el de la imagen de validación) y `just test-sandbox` 59 pasados, 0 fallados.
  - Queda para T-22c-2b-3: lo que ya estaba anotado (`printf` con formato entre comillas dobles y varias líneas, `echo -e`, `xargs`, productores detrás de `sudo` o `env`, escrituras por redirección, quitar del veto los falsos positivos de `main`, restos de H76 y H77) y lo que sale de esta tarea: quitar los falsos positivos de T-22c-2b-1 que la estructura ya permite distinguir (cuerpos de función, comandos de una lista dentro de un grupo, etapas vacías); que la anotación no se pierda tras un `case` o un `[[` que el lexer deja abiertos; las formas de zsh que se ejecutan en el acto (`function { … }`, `repeat`, `foreach`, `always`); y ampliar el test de monotonía a un comando por vez sobre el comando completo.
- **T-22c-2b-3a, el test de monotonía de la tercera lectura puede fallar por lo que dice cubrir (Gemini 4 Neon medio, dos rondas; validó el coordinador; 2026-12-25):** commits `ca495cf` y `7bb3715`, merge `661ee67`. Solo tests: un módulo `#[cfg(test)]` de `crates/policy/src/lib.rs`. No cambia código de producción, archivos protegidos ni la imagen del sandbox.
  - Qué hace. La regla de seguridad de T-22c-2b-2 es que darle a un comando el texto que le llega por una tubería nunca puede bajar el resultado. El test que la vigila adjuntaba ese texto a todos los comandos a la vez. Ahora lo adjunta a un comando por vez sobre el comando completo, también sobre lo que deja la pasada base, con un texto que cambia estado, con textos sacados del propio comando (hasta 4 por comando) y con cinco controles armados a mano. Son 1539 comandos, 6674 posiciones y 104 142 comparaciones en los tres motores, en unos 8 s.
  - No encontró ninguna violación en el código tal como está.
  - Por qué dos rondas. La primera cumplía el encargo y no podía fallar: quité a mano cuatro protecciones del modo `exact_only` y el test siguió en verde. La comprobación que yo había pedido era una mutación que el test viejo ya detectaba (L-1097). En la segunda, cada protección tiene su mutación: no escribir `safe_simple`, `simple_cache` ni `nested_cache` en ese modo y restaurar el modo en la guarda del host hacen fallar el test al quitarlas. La quinta (restaurar `left_cwd` y `saw_claude` en `nested_cli`) no puede bajar un resultado: los dos indicadores solo pasan de falso a verdadero y solo endurecen la decisión; esa protección existe por el costo, no por el resultado.
  - De paso, Gemini corrigió una idea mía equivocada: en modo `exact_only` el análisis anidado corre las dos pasadas cobrando sobre el contador de la exacta; lo que da menos es agotar ese contador, no la falta de la pasada base. Los controles llevan un relleno que lo agota.
  - Validación del coordinador: las cinco mutaciones repetidas con `diff-clasificador/t22c2b3a-mut.py` (cuatro fallan, una no, como informó Gemini), lint y lint-arch en verde, `just test` 1841 pasados, 0 fallados, 60 ignorados. Sin sandbox: `ak-pep` no cambia.
  - Queda de T-22c-2b-3: la misma comprobación dentro de `sh -c '…'` anidado, y todo lo demás de la lista de H80.
- **T-26a, el egress del sandbox se puede comprobar y el proxy viejo ya no queda vivo en silencio (Gemini 4 Neon medio, dos rondas; diseño con una mirada de Gemini 4 Carbon; validó el coordinador; 2026-12-25):** commits `a9c485a` (archivos protegidos), `3fbf64b` y `e3190e9`, merge `ca776d6`.
  - **Cambio de alcance (decisión del coordinador, vetable, H81).** El plan decía sumar los registros de crates, npm y PyPI a la lista de salida. No se hizo: la imagen no trae `cargo`, `npm` ni `pip`, Limceron no los necesita, y el proxy solo ve el dominio, no si se lee o se escribe (`registry.npmjs.org` atiende también `npm publish`). La lista queda en `api.anthropic.com`. El diseño para cuando un repositorio necesite paquetes va en ADR-0076 (C-09, en curso).
  - **Archivos protegidos tocados**, con cambios mínimos y en un commit propio: `infra/egress/tinyproxy.conf` (`FilterCaseSensitive Off` explícito y el comentario inicial corregido), `.github/CODEOWNERS` (`/infra/egress/`, ya decidido en D8) y `justfile` (receta `egress-verify`). Detalle y cómo revertir en H81.
  - Qué hace. `just egress-verify` arma una topología propia sin salida a Internet (dos redes internas, un servidor falso, una sonda sin privilegios) y prueba el proxy de `infra/egress/`: nueve comprobaciones obligatorias (host permitido con túnel y TLS completos; host no listado, variantes del host, IP literal, otros puertos, cabecera `Host` falsa, conexión sin proxy y DNS, todos cerrados; formato de la lista) y tres de estado conocido que informa sin fallar. `scripts/sandbox-net.sh up` recrea el proxy si su configuración ya no es la de la imagen actual, salvo que haya otros contenedores en la red (una corrida viva): ahí no toca nada y sale con error. El proxy lleva tope de logs. `just preflight-real-run` avisa si el proxy corre con otra configuración.
  - **Lo que midió sobre el proxy actual** (antes era suposición): un pedido HTTP sin TLS a un host permitido pasa, en el puerto 80 y en el 8443; tras `CONNECT` a un host permitido, un TLS que pide otro nombre (SNI) llega al destino tal cual; una cabecera `Host` falsa en HTTP plano no sirve porque el proxy la reescribe. Los dos primeros son huecos del egress de hoy, independientes de los paquetes. No están probados contra el CDN real. Su cierre es T-26b, según ADR-0076.
  - Por qué dos rondas. La primera comparaba el identificador de la imagen del proxy con el de la etiqueta. En esta Mac (Docker con almacén de containerd) reconstruir la misma imagen sin cambios da otro identificador cada vez, así que `just sandbox-net up`, que reconstruye antes, habría visto siempre "imagen distinta" y habría fallado con una corrida viva. Lo encontré al mirar por qué el identificador de `ak-egress:dev` había cambiado entre dos pasos de mi validación (L-1101). La segunda compara por contenido: la huella de `tinyproxy.conf` y `allowlist` dentro del contenedor y de la imagen (`scripts/egress-image-fingerprint.sh`); lo que no se puede comprobar cuenta como distinto.
  - Validación del coordinador: `egress-verify` tres veces en verde y `--strict` en rojo; ocho mutaciones del directorio de egress (las seis del encargo, más alternancia en la lista y `FilterURLs On`) hacen fallar la prueba que corresponde; la secuencia de `sandbox-net.sh` con reconstrucción entre pasos (igual: no toca; igual con vecino: no toca y sale 0; distinta con vecino: no toca y sale 1; distinta sin vecino: recrea; imagen inexistente: error); el preflight dice "actual" y "distinta" cuando corresponde; el test con Docker `egress_only_through_the_allowlisted_proxy` pasa; Docker quedó igual que antes. **Corrección (2026-12-25):** acá decía "No toca Rust: `just test` no cambia". Era falso: `crates/ak-worker/tests/preflight.rs` corre el script del preflight con un `docker` falso que no conocía la comprobación nueva, y `main` quedó con 4 tests fallados desde este merge hasta T-26a-fix (`3446ff4`). No corrí `just test` antes de mergear (L-1102).
  - Queda: C-09 (ADR-0076) y T-26b (proxy que rechace HTTP plano y verifique el SNI; verificadores y herramientas largas sin red). De Mikel: autorizar o no una prueba manual de solo lectura contra la red real para saber si el CDN de `api.anthropic.com` enruta hacia otros sitios.
- **C-09, ADR-0076: egress del sandbox (Gemini 4 Neon medio, tres rondas; dos miradas de Gemini 4 Carbon, una de diseño y una del borrador; validó el coordinador; 2026-12-25):** merge `8782fed`. Un solo archivo: `docs/adr/0076-egress-del-sandbox.md`.
  - Qué decide. (1) La lista de salida no se amplía: queda `api.anthropic.com`, y nunca se abren por `CONNECT` directo los hosts que también aceptan escrituras (`crates.io`, `registry.npmjs.org`, `upload.pypi.org`, GitHub). (2) Los paquetes, cuando un repositorio los necesite, entran por un perfil de egress propio de ese repositorio, con su red y su proxy; npm y PyPI solo por una pasarela de lectura. (3) Antes de sumar un gestor de paquetes a la imagen: subcomandos de publicación a R3 y caché fuera de `/workspace`. (4) Verificadores, herramientas largas y sondas de arranque corren sin red; la única excepción es `canary`. (5) El proxy pasa a ser uno propio, chico, en Rust: solo `CONNECT`, solo 443, host exacto, lee el inicio del TLS sin terminarlo y corta si el nombre no es el del `CONNECT`, rechaza destinos que resuelven a direcciones no públicas, registra solo metadatos con bytes, con topes en el código. (6) El riesgo que queda, escrito. (7) GitHub nunca se abre desde el sandbox. (8) T-26b va antes de la corrida sostenida y no bloquea la primera corrida real.
  - Lo que cambió entre rondas. La primera mandaba probar antes un proxy existente; la revisión mostró que Squid comprueba que el nombre esté en la lista, no que sea el del pedido, y se eligió el propio. Decía "fallar ante un inicio de TLS partido": habría roto a la CLI real, que lo manda en más de un segmento; ahora se reensambla hasta 32 KiB y 5 s. Faltaba la red de las sondas, la escucha solo en la red interna y los topes. Y en la tercera, un hueco que encontré al validar: la guarda de direcciones rechazaría las IP privadas de la propia red de pruebas, así que la aceptación era incumplible; quedó una lista de redes permitidas vacía por defecto, que se define solo en las pruebas y que el preflight delata si aparece en el proxy real.
  - Decisiones del coordinador al conciliar, vetables (H82): proxy propio sin prueba previa de otra pieza; el proxy mira solo el primer inicio de TLS; TLS 1.2 permitido; 900 s de inactividad y 256 MiB enviados por conexión (la revisión proponía 300 s y 16 a 32 MiB; una corrida larga reenvía la conversación en cada turno por la misma conexión), con alerta por corrida para la contención fina.
  - Riesgo que el ADR deja declarado: con una clave de API ajena traída en un texto inyectado, un comando del sandbox puede mandar contenido del repositorio a la cuenta del atacante por el propio `api.anthropic.com`. Ningún proxy lo distingue mientras el sandbox pueda hablar con la API. La mitigación que entra es registro y alerta de bytes enviados por corrida.
  - Validación del coordinador: lectura completa de las tres versiones y muestreo de 25 referencias de código contra `main`. Es un documento: no hay suite que correr.
  - Queda: T-26b. De Mikel: autorizar o no la prueba manual con red real (H81, H82).
- **T-26a-fix, `main` vuelve a verde (Gemini 4 Neon medio, una ronda; validó el coordinador; 2026-12-25):** commit `9f47a3f`, merge `3446ff4`. Solo `crates/ak-worker/tests/preflight.rs`.
  - Qué pasó. T-26a cambió `scripts/preflight-real-run.sh` para comparar la configuración del proxy. Un test de Rust corre ese script con un `docker` falso que no conocía las llamadas nuevas: 4 tests fallaban en `main` desde el merge de T-26a. El script real funcionaba (lo había corrido contra Docker real); lo roto era el test. Lo detectó Gemini 4 Carbon leyendo, mientras revisaba el ADR-0076. Error del coordinador: mergeó sin correr `just test` porque "no se tocaba Rust" (L-1102).
  - Qué hace. El `docker` falso atiende la huella de la imagen esperada y la del contenedor. Cinco tests nuevos cubren los estados que T-26a agregó y que ningún test miraba: configuración igual, configuración distinta, imagen esperada ausente, y contenedor ilegible por error o por salida mal formada. Los cuatro últimos salen con error y nunca dicen "ok". Dos mutaciones del script (tratar como igual lo distinto; tratar como igual lo que no se pudo comprobar) hacen fallar los tests que corresponden.
  - Validación del coordinador: lint y lint-arch en verde, `just test` completo 1846 pasados, 0 fallados, 60 ignorados (línea base nueva; eran 1841 antes de los cinco tests), y el binario del preflight otra vez sobre `main` ya mergeado. Sin sandbox: no cambia nada que corra en Docker.
- **T-26b-1, solo la corrida del agente lleva red (Gemini 4 Neon medio, una ronda; validó el coordinador; 2026-12-26):** commit `6782bfe`, merge `0d79149`. Implementa el §4 del ADR-0076. No toca archivos protegidos ni scripts.
  - Qué hace. `Invocation` tiene un campo de red explícito (`SandboxNetwork::{Disabled, Sandbox}`), sin valor por omisión: cada lugar que lanza algo lo escribe. Con red: la corrida del agente por la CLI y el servidor de herramientas del loop propio. Sin red (`--network none` y ninguna de las cinco variables de proxy): los verificadores, las herramientas largas y las sondas de arranque. La única excepción es `canary`, que la pide con `SandboxExec::with_network()` sobre una copia, así los demás verificadores de su suite siguen sin red.
  - Por qué importa. El verificador ejecuta archivos que escribió el agente (un `Makefile`, un test) antes del escaneo de secretos y sin pasar por el PEP. Hasta ahora lo hacía con la misma red y el mismo proxy que la corrida.
  - Tests nuevos: los argumentos de cada forma de lanzar (red y cada una de las cinco variables), una suite mixta con `canary` y `command`, y con Docker real un verificador que no tiene interfaz de red ni llega al proxy mientras la corrida sí llega (control positivo).
  - Validación del coordinador: cinco mutaciones (verificador con red, herramienta con red, sonda con proxy, la excepción alcanzando a toda la suite, `NO_PROXY` sin red), todas atrapadas por el test que corresponde; lint y lint-arch en verde; `just test` 1850 pasados, 0 fallados, 61 ignorados en una corrida limpia (línea base nueva). Tests con Docker: 60 pasados, 0 fallados (línea base nueva; uno más que antes).
  - Cómo se llegó a los 60. La primera corrida de `just test-sandbox` dio 15 fallados y otra con cuatro hilos dio 5, todos por tiempo agotado, con la carga de la máquina entre 120 y 147 por otra sesión que corría tests de otro proyecto. Eso no era evidencia de nada. Esperé a que la carga bajara de 12 tres minutos seguidos (`diff-clasificador/t26b1-wait-cold.sh`) y repetí el binario con el paralelismo normal: 42 de 42 en 103 s. Los otros tres binarios habían pasado ya; el último lo corrí aparte porque la receta se corta en el primer binario que falla (L-1090).
  - Queda de T-26b: el proxy propio en Rust (§5), en dos mitades: T-26b-2a (el crate y sus tests) y T-26b-2b (la imagen, la lista exacta, los scripts y la prueba con la CLI real).
- **T-26b-2a, el proxy de egress propio en Rust, como crate y con sus tests (Gemini 4 Neon medio, dos rondas; una revisión de seguridad de Gemini 4 Carbon; validó el coordinador; 2026-12-26):** commits `8f61807`, `7ef75c6`, `7dfadf1` y `f9742aa`, merge `b19eb07`. Solo Rust: no cambia nada de lo que hoy corre (la imagen del proxy sigue siendo `tinyproxy` hasta T-26b-2b). No toca archivos protegidos. `Cargo.lock` sin dependencias externas nuevas.
  - Qué hace. Dos crates nuevos. `ak-net-guard`: la guarda de direcciones que tenían los hooks salientes, extraída a un crate liviano. `ak-egress-proxy` (biblioteca y binario): acepta solo `CONNECT` al puerto 443 hacia un nombre exacto de una lista en archivo; resuelve y pasa todas las direcciones por la guarda; responde `200`; lee el inicio del TLS completo, reensamblando lo que llegue partido hasta 32 KiB y 5 s, y exige un único nombre igual al pedido, sin ECH y con ALPN de HTTP si viene; recién entonces conecta a una dirección ya verificada, sin volver a resolver; copia en los dos sentidos contando bytes; corta por inactividad, duración y bytes enviados; y registra una línea de metadatos por conexión, nunca contenido.
  - Por qué dos rondas. La primera cumplía el encargo y pasaba su suite. Leyendo el código encontré cinco cosas y la revisión de Carbon confirmó cuatro y sumó otras: los topes de inactividad y de duración no cortaban si un extremo dejaba de leer (la escritura esperaba fuera de los temporizadores); el runtime creaba un hilo por núcleo y uno por resolución de nombres, contra un contenedor limitado a 64; el campo del host del registro podía llevar rutas, parámetros o credenciales de un pedido mal formado, y el test que lo cubría pasaba porque se registraba `"http"`; no se validaba la versión declarada ni las extensiones repetidas; se creaba la tarea antes de tomar el permiso de conexión; el plazo de conexión no se repartía entre direcciones; se aceptaba escuchar en `0.0.0.0`; y la guarda dejaba pasar rangos IPv6 que no son públicos. Todo corregido en la segunda, con 17 tests más.
  - Decisiones del coordinador, vetables (H82). (1) No se aplicó un hallazgo de la revisión: rechazar los bytes que lleguen pegados después del inicio del TLS. El proxy inspecciona solo ese primer mensaje; lo que sigue es túnel, llegue en la misma lectura o después, así que rechazarlo no agrega seguridad y puede romper a un cliente real. Quedó un test que lo fija y una nota en el README del crate. (2) La guarda endurecida (IPv6 solo `2000::/3`, y fuera `3fff::/20`) alcanza también a los hooks salientes: un destino IPv6 fuera de ese rango ahora se rechaza. (3) Segunda forma de configurar la escucha, por puerto, con la dirección descubierta dentro de la red de clientes: la imagen la va a necesitar.
  - Limitación conocida, a mirar en la prueba con la CLI real: el túnel copia los dos sentidos en un mismo bucle; mientras espera una escritura en un sentido no lee el otro. Con pedido y respuesta en flujo no debería notarse, y si se trabara lo corta el tope de inactividad.
  - Validación del coordinador: lectura completa del lector de TLS, del pedido `CONNECT` y del flujo de la conexión en las dos rondas; quince mutaciones propias (nombre sin comparar, guarda sin consultar, ECH permitido, puerto libre, cabecera `Host` libre, lista sin consultar, tope de bytes apagado, origen sin comprobar, topes de conexiones apagados, bytes sobrantes en el registro, ALPN libre, varias entradas de nombre, escritura sin temporizadores, tipo de registro libre), todas atrapadas; lint y lint-arch en verde; `just test` 1907 pasados, 0 fallados, 61 ignorados en una corrida limpia (línea base nueva). Sin sandbox: nada de lo que corre en Docker cambia. Gemini informó además sus diecinueve mutaciones; la única que no se puede observar desde un test (tomar el permiso después de crear la tarea) queda garantizada por tipos.
  - Queda: T-26b-2b (el proxy en la imagen con las imágenes ya fijadas, la lista de nombres exactos, la huella con el binario, los scripts, `egress-verify --strict` con las dos configuraciones de la guarda, el preflight y la prueba hermética con la CLI real).
- **Etapa 3, lo que sigue:** primera corrida real con las comprobaciones de ADR-0078, a la espera del visto bueno de Mikel (antes: migrar la base de corridas reales, crear su usuario de operador y recompilar; una corrida, con tope diario explícito). Después: T-22c-2b-3 (restos del clasificador anotados en H76, H77, H78 y H80), T-25, C-09/T-26 y C-10. De Mikel: M-04 (identidad propia en GitHub; destraba T-20), M-05 (bot de Telegram) y qué hacer con el remoto `origin` agregado el 2026-12-22 (nada publicado).
