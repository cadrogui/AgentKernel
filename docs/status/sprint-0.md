# Status · Sprint 0 (Fase 0 · Fundaciones y baseline)

- Ventana: lunes 2026-10-05 → viernes 2026-10-16 (dos semanas, `docs/ROADMAP.md:3`).
- Compromiso: 22 puntos (E0-S1 3 + E0-S2 3 + E0-S3 5 + E0-S4 3 + E0-S5 5 + E0-S6 3), igual a `docs/ROADMAP.md:11`.
- Salida de fase: `docs/evals/baseline.md` con el baseline documentado (`docs/ROADMAP.md:13`).
- Mantiene este archivo: agente PM. Fuente de las historias: `docs/BACKLOG.md:38-110`.

## Resumen

| Historia | Título | Pts | Depende de | Estado | Responsable |
|---|---|---|---|---|---|
| E0-S1 | Workspace, CI y guardas de arquitectura | 3 | — | en curso | coder |
| E0-S2 | Postgres, migraciones y entorno de desarrollo | 3 | E0-S1 | pendiente | coder |
| E0-S3 | Dominio y máquinas de estado | 5 | E0-S1 | pendiente | coder |
| E0-S4 | Observabilidad base | 3 | E0-S2 | pendiente | coder |
| E0-S5 | Baseline de tokens con Paperclip + RTK | 5 | — (manual) | pendiente | humano (+ coder para el script) |
| E0-S6 | Imagen base del sandbox | 3 | E0-S1 | pendiente | coder |

Puntos: 0/22 cerrados · 3 en curso · 19 pendientes. QA valida cada historia contra su checklist antes de pasar a `cerrado`.

Estados válidos: `pendiente` · `en curso` · `en QA` · `cerrado` · `bloqueado`.

## Tablero por historia

### E0-S1 · Workspace, CI y guardas de arquitectura
- Puntos: 3 · Depende de: nada · Estado: **en curso** · Responsable: coder → qa
- Fuente: `docs/BACKLOG.md:42-52`
- Avance observado (2026-10-05, solo lectura): existen `Cargo.toml` raíz y los 22 directorios de `crates/` de `docs/ARCHITECTURE.md:404-408`. Falta todavía `justfile`, CI, pre-commit, CODEOWNERS y `lint-arch`.
- Criterios de aceptación:
  - [ ] Clon limpio + `just test` compila y pasa en menos de 10 min en CI (`BACKLOG.md:49`).
  - [ ] `just lint-arch` falla con crate y línea si un crate del plano de control (`domain`, `store`, `ingress`, `rules`, `scheduler`, `policy`, `broker`, `ledger`) contiene en una dependencia o string `api.anthropic.com`, `api.openai.com`, `bedrock-runtime` o `/v1/messages` (`BACKLOG.md:50`).
  - [ ] Un PR que toca `policies/`, `roles/` o `infra/versions.toml` exige revisión humana por CODEOWNERS (`BACKLOG.md:51`).
- Alcance a verificar además (`BACKLOG.md:47`): `justfile` con `dev`, `test`, `lint`, `migrate`, `evals`; CI con build, clippy, fmt, tests; pre-commit con fmt y clippy; `#![forbid(unsafe_code)]` en todos los crates salvo `supervisor`, que lo justifica.
- Bloqueo latente: los criterios 1 y 3 necesitan un remoto con CI y branch protection, y el repo no tiene remoto (`README.md:25`, `git remote -v` vacío). Ver P1.

### E0-S2 · Postgres, migraciones y entorno de desarrollo
- Puntos: 3 · Depende de: E0-S1 · Estado: pendiente · Responsable: coder → qa
- Fuente: `docs/BACKLOG.md:54-64`
- Criterios de aceptación:
  - [ ] Postgres vacío + `just migrate` dos veces: la segunda no aplica nada y sale 0 (`BACKLOG.md:61`).
  - [ ] Un test `#[sqlx::test]` en CI usa un contenedor efímero y no depende de estado local (`BACKLOG.md:62`).
  - [ ] Tras `just dev`, `curl localhost:8080/health` responde 200 en menos de 60 s (`BACKLOG.md:63`).
- Alcance: sqlx con migraciones en `migrations/`, pool por variables de entorno, `infra/docker-compose.yml` con Postgres 16, `testcontainers`, `just dev` levanta Postgres + server + worker.

### E0-S3 · Dominio y máquinas de estado
- Puntos: 5 · Depende de: E0-S1 · Estado: pendiente · Responsable: coder → qa
- Fuente: `docs/BACKLOG.md:66-76`, diagramas en `docs/ARCHITECTURE.md:209-240`, contratos en `docs/ARCHITECTURE.md:266-290`
- Criterios de aceptación:
  - [ ] `Issue` en `done` + `lease()` → `Err(InvalidTransition)` y el estado no cambia (`BACKLOG.md:73`).
  - [ ] Proptest: cualquier secuencia de transiciones válidas termina en un estado alcanzable según el diagrama y nunca hay dos estados terminales consecutivos (`BACKLOG.md:74`).
  - [ ] `Approval` cuyo `artifact_hash` cambia pasa a `superseded` al evaluarse (`BACKLOG.md:75`).
- Alcance: `Issue`, `Job`, `Run`, `Approval`, `Procedure`, `CanonicalEvent`, `Usage`, `RiskClass`; newtypes para IDs; serde estable.

### E0-S4 · Observabilidad base
- Puntos: 3 · Depende de: E0-S2 · Estado: pendiente · Responsable: coder → qa
- Fuente: `docs/BACKLOG.md:78-87`, métricas en `docs/ARCHITECTURE.md:425-429`
- Criterios de aceptación:
  - [ ] Un webhook de prueba genera una traza con spans `ingress`, `rules`, `scheduler` bajo el mismo `correlation_id` (`BACKLOG.md:85`).
  - [ ] Con el server recién levantado, `/metrics` expone `wakes_idle_total` y `cache_hit_ratio` con valor inicial (`BACKLOG.md:86`).
- Alcance: `tracing` + exporter OTLP, `correlation_id` en headers y columnas, `/metrics` Prometheus con las 7 métricas de `ARCHITECTURE.md:428` registradas aunque valgan 0.

### E0-S5 · Baseline de tokens con Paperclip + RTK
- Puntos: 5 · Depende de: nada (manual) · Estado: pendiente · Responsable: **humano** (operación) + coder (script de recálculo)
- Fuente: `docs/BACKLOG.md:89-98`, contexto en `docs/reference/paperclip.md:17-24`, fórmula en `docs/adr/0010-tokens-ponderados.md:9`
- Criterios de aceptación:
  - [ ] Al terminar la semana, `docs/evals/baseline.md` tiene metodología, tokens ponderados por issue entregado y tasa de éxito, con datos crudos en `evals/baseline/` (`BACKLOG.md:96`).
  - [ ] El cálculo se reproduce desde los datos crudos con un script en `crates/evals` (`BACKLOG.md:97`).
- Ver "Qué tiene que hacer el usuario" más abajo.

### E0-S6 · Imagen base del sandbox
- Puntos: 3 · Depende de: E0-S1 · Estado: pendiente · Responsable: coder → qa
- Fuente: `docs/BACKLOG.md:100-110`, `docs/ARCHITECTURE.md:391-393`, `docs/reference/herramientas-externas.md:5-16`, `docs/adr/0009-rtk-en-sandbox.md`
- Criterios de aceptación:
  - [ ] Con `infra/versions.toml`, dos builds de la imagen dan el mismo digest de las herramientas instaladas (`claude --version`, `rtk --version`) (`BACKLOG.md:107`).
  - [ ] Un escaneo de secretos sobre la imagen no encuentra ninguno (`BACKLOG.md:108`).
  - [ ] Un `terraform plan` de prueba con 300 líneas y un `destroy`, pasado por RTK, conserva todas las líneas con `destroy`/`replace` y el resumen final (`BACKLOG.md:109`).
- Alcance: Claude Code CLI, RTK, git, gh, kubectl, terraform; usuario sin privilegios; sin credenciales; `rtk init` para el usuario del contenedor; filtro `infra/sandbox/rtk/terraform-plan.toml`.

## Orden de ejecución propuesto

```text
Semana 1                                   Semana 2
E0-S1 ──┬── E0-S2 ──────── E0-S4
        ├── E0-S3
        └── E0-S6
E0-S5 (humano): preparar ─ correr Paperclip 7 días ─────────── informe + script (necesita E0-S1)
```

1. **E0-S1** (en curso). Desbloquea todo lo demás. Cerrarlo pronto importa más que pulirlo: tres historias esperan el workspace.
2. **E0-S2, E0-S3 y E0-S6 en paralelo** apenas E0-S1 pase QA. No comparten archivos: `crates/store` + `infra/docker-compose.yml` + `migrations/`; `crates/domain`; `infra/sandbox/` + `infra/versions.toml`. Si hay un solo coder, el orden sugerido es E0-S2 (es el camino crítico hacia E0-S4), luego E0-S3 (la más grande, 5 pts) y luego E0-S6.
3. **E0-S4** al cerrar E0-S2. Es la última del camino crítico (E0-S1 → E0-S2 → E0-S4, 9 pts).
4. **E0-S5** corre en paralelo desde el día 1, sin depender de nada salvo el script final, que necesita el crate `crates/evals` de E0-S1.

### E0-S5 · Qué tiene que hacer el usuario y cuándo

El roadmap pide una semana de corrida (`docs/ROADMAP.md:11`) dentro de un sprint de dos. Para que entre en S0, la corrida tiene que empezar a más tardar el **jueves 2026-10-08**, terminar el **jueves 2026-10-15** y dejar el viernes 16 para el informe. Cada día de atraso en el arranque corre el cierre de la fase.

Pasos para el usuario:

1. **Lunes 5 – martes 6: elegir el set.** 20 a 30 issues reales de tus repos, variados (bugs, features chicas, infra). Sanitizar (sin secretos, sin datos de clientes, sin nombres internos sensibles) y guardarlos en `evals/issues/`, uno por archivo. Este set se reutiliza en E9-S3 y E13, así que conviene elegirlo con cuidado.
2. **Martes 6 – miércoles 7: montar Paperclip.** Instalar una versión concreta de `paperclipai/paperclip` y anotar el commit. Activar `skipTimerWhenNoActionableWork` y los topes diarios de corridas y costo (`docs/reference/paperclip.md:21`). Instalar RTK en la misma versión que irá a `infra/versions.toml` (hoy en tu máquina: `rtk 0.46.0`) y la CLI de Claude Code en una versión fija (hoy: `2.1.285`).
3. **Antes de arrancar: definir qué cuenta como "entregado"** (ver P3). Sin eso no hay tasa de éxito.
4. **Jueves 8 – jueves 15: correr una semana sin tocar la configuración.** Exportar a diario los datos crudos de uso por corrida (input, cache write, cache read, output, modelo) a `evals/baseline/`. Anotar wakes ociosos.
5. **Viernes 16: informe.** Redactar `docs/evals/baseline.md` con metodología y cifras. El coder agrega el script de recálculo en `crates/evals` (requiere E0-S1 cerrado).

## Riesgos y preguntas abiertas

Ordenadas por urgencia. "P" = pregunta que necesita decisión humana; "R" = riesgo o inconsistencia que el coder puede resolver con un criterio explícito.

### Bloqueantes de esta semana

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
