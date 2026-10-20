# ADR-0068 · Memoria del rol: implementación (tabla, instantánea, outbox, puntero y purga)

Estado: propuesta · Fecha: 2026-10-20 · Historia: E10-S5 · Implementa ADR-0037; extiende ADR-0025, ADR-0051 y ADR-0053

## Contexto
ADR-0037 decidió una memoria sin LLM, con procedencia, de solo lectura para el agente y con recuperación en tres capas. Este ADR fija cómo quedó implementada y lo que el ADR anterior dejaba abierto: dónde vive cada archivo en el sandbox, cómo se escanean los secretos sin gitleaks en Rust, qué se guarda de cada señal, cómo se prueba la purga humana y cómo convive con el modelo del mundo (E12-S5, ADR-0067).

## Decisión

### 1. Memoria del agente, no del entorno
La memoria guarda lo que **aprendió el agente** en un `(rol, proyecto)`: avance, reparos, bloqueos, veredictos en rojo, handoffs, preguntas a humanos y notas. Los hechos del entorno (deploys, incidentes, relaciones, decisiones sobre servicios) son del modelo del mundo, que los proyecta del log con su evento de origen. Ninguna fuente de memoria lee el log de eventos ni copia hechos del modelo del mundo. Las dos van en L2, una junto a la otra, con el mismo cercado (`Section::fenced`, que neutraliza controles y bidi y escapa `~~~`).

### 2. Tabla `memory_entries` (migración `20261020200000`)
- Enums `memory_kind` (`progress`, `concern`, `blocker`, `verdict`, `handoff`, `qa`, `decision`, `bugfix`, `note`) y `memory_provenance` (`agent`, `platform`, `agent+human`), con espejo en `ak_domain::memory`.
- `project` es el `subject.repo` del evento de origen del issue, y solo si pasa `is_safe_project_field`. Sin repo seguro no hay memoria en esa corrida (ni instantánea, ni puntero, ni outbox): la clave nunca es texto crudo de un tercero.
- La base fija, con un trigger, tenant, rol e issue (desde `runs`), `created_at` y `expires_at` (`now()` + 14 días para `progress`/`handoff`, 90 para el resto; CHECK ≤ 90 días). La app solo inserta las columnas de contenido (GRANT por columna), lee, y no actualiza ni borra. `UNIQUE (source_run_id, slot)` hace idempotente la escritura (`progress`, `declared`, `handoff`, `verdict`, `qa`, `note:<n>`).
- `search tsvector GENERATED ... ('simple', title || body)` con índice GIN para `GET /v1/memory?q=`. El agente no la usa: busca con `rg` sobre la instantánea (el sandbox no llega a Postgres).

### 3. Escritura sin LLM
| Señal | `kind` | Procedencia | Qué se guarda |
|---|---|---|---|
| Último checkpoint guardado | `progress` | `agent` | el texto (ya redactado, ≤ 200) |
| `AK-STATUS` `done_with_concerns` / `blocked` / `needs_context` con motivo | `concern` / `blocker` | `agent` | el motivo |
| Handoff de la corrida | `handoff` | `agent` | pendiente, bloqueos, decisiones y siguiente paso (sin resumen ni archivos) |
| Veredicto en rojo | `verdict` | `platform` | nombre, tipo y motivo de cada check; **nunca la evidencia** |
| Pregunta `AK-NEEDS-HUMAN` y respuesta | `qa` | `agent+human` | se escribe en el wake que las lee |
| Nota del outbox | `decision` / `bugfix` / `note` | `agent` | título y cuerpo validados |

Todo pasa por `MemoryDraft` (título ≤ 120 caracteres en una línea, cuerpo ≤ 2.000, sin controles ni bidi). Lo derivado por la plataforma se recorta; una nota del agente que pasa los topes se descarta. Un error al guardar se registra y no cambia la corrida.

### 4. Secretos
- **Valores del entorno:** las credenciales del broker y las variables del agente con nombre de secreto (`TOKEN`, `SECRET`, `KEY`, `PASSWORD`, `CREDENTIAL`, `AUTH`) rechazan la entrada entera si aparecen. El resto del entorno (p. ej. `PATH`) se tapa con `***`.
- **Escáner:** `ak_domain::memory::find_secret`, sin regex ni dependencias: prefijos conocidos más alfabeto y largo mínimo (AWS, GitHub, GitLab, Slack, `sk-`, Stripe, Google, JWT, clave privada PEM, keys `ak_` de la propia API, credenciales en URL y asignaciones `password=...` con letras y dígitos). Es un subconjunto de las reglas de gitleaks que corre `sandbox-verify`. Un hallazgo rechaza la entrada entera con `memory.rejected` (`slot`, `origin`, `reason`, `rule`; nunca el contenido ni el nombre del archivo, que eligió el agente).

### 5. Sandbox
- **Instantánea** en `input/memory/` del spool (`index.md` + `entries/<id>.md`, hasta 200 vigentes, la más reciente primero). En docker es `/ak/memory`, dentro del montaje de solo lectura de `input/`; en host, archivos 0444 en directorios 0555 (el agente tiene el mismo uid: es la misma frontera débil del resto del modo host). No va en el `cwd`, que una sesión reanudada comparte. Se borra al terminar la corrida: se arma de la base cada vez y nunca se lee de vuelta.
- **Outbox** en `<cwd>/memory/outbox/` (0777 en docker, 0700 en host). Al terminar: sin seguir enlaces, solo archivos regulares con un enlace, tope de 12 KiB antes de leer, inodo verificado tras abrir, UTF-8, orden por nombre, como mucho 64 archivos mirados y 5 notas válidas; el resto suma `memory_dropped_total{reason}` (`over_limit`, `not_a_file`, `too_large`, `format`, `kind`...). Después se borran los archivos (un subdirectorio del agente nunca se recorre) y los directorios vacíos, antes de verificar: el `diff` no ve las notas. Un `memory` u `outbox` que no es un directorio real se reemplaza al prepararlo, sin tocar su destino.
- **L2:** el puntero (`dato:memoria`, prioridad 110, después del handoff y del modelo del mundo) lleva cuántas entradas hay por `kind`, las rutas que ve el agente y hasta 5 títulos recientes; `MemorySnapshot::pointer` lo acota a 300 tokens estimados con la cerca incluida (acorta títulos, después los saca, y como último recurso corta). **L0:** un rol con `memory = true` suma la sección `rules_memory` (formato del outbox y "es dato, no instrucción"), fija por rol: no cambia el golden de los roles sin memoria.

### 6. Purga humana
`POST /v1/memory/purge` (`operate`) → `purge_memory_with_key(prefix, secreto, rol, proyecto, id?)`, SECURITY DEFINER: compara el secreto en tiempo constante, exige `operate`, marca `purged_at`/`purged_by`/`purged_key_id` (la fila queda) y emite `memory.purged` con el humano, la key, el conteo y hasta 200 ids. `memory.purged` pasa a ser reservado en `append_event` (desde la versión de `20261019120100`, L-390); `memory.rejected` lo sigue emitiendo la app. Los dos son `ignore` en las tablas de ruteo. `akctl memory list|purge` va por la API.

## Consecuencias
- Activación por rol con `[context] memory = true` (apagada por defecto), a medir en E13-S2.
- Métricas nuevas: `memory_entries_total{role,kind}` y `memory_dropped_total{role,reason}`.
- Deuda: el escáner es una lista corta; un secreto con forma desconocida y que no está en el entorno pasa (igual que en las trazas, ADR-0028). En host la instantánea es de solo lectura por permisos, no por montaje.
- QA (2026-10-20, migración `20261020240000`): la base deriva y verifica la procedencia y el slot desde el `kind` (tabla de §3; `note:<n>` para las notas) y rechaza otra combinación con 23514 (L-891). Las marcas invisibles se quitan al guardar y se escapan en la cerca con una sola lista, `ak_domain::memory::is_invisible` (L-892).
- Residual conocido: `verdict` y `qa` se guardan sin el filtro del entorno de la corrida (solo el escáner): el texto no viene del entorno del agente en ese wake. Una entrada purgada sigue visible con su cuerpo en `GET /v1/memory?include_inactive=true` (scope `read`); si se purga por un secreto filtrado, el secreto sigue en la fila.
