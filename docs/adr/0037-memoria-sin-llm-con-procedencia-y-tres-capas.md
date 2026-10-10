# ADR-0037 · Memoria sin LLM, con procedencia y recuperación en tres capas

Estado: aceptada · Fecha: 2026-10-08

## Contexto
E10-S5 preveía un directorio de memoria por rol y proyecto, montado en el sandbox, con solo un puntero y un índice en L2. El 2026-10-08 se analizó claude-mem (`thedotmack/claude-mem`, Apache-2.0), memoria persistente para Claude Code. **No se usa**, por cuatro motivos:
- comprime cada observación con un LLM, lo que consume la cuota del plan;
- por defecto sube la actividad a su nube;
- reinyecta al arrancar cada sesión contenido derivado de salidas de herramientas, lo que vuelve persistente una inyección de prompt;
- trae otro stack (SQLite, Chroma, Bun).

Su mejor idea es la recuperación en tres capas: un índice barato, después el contexto cronológico y por último el detalle solo de lo elegido. Mikel pidió adaptar lo que tuviera sentido.

## Decisión

### 1. Sin LLM para escribir memoria
La memoria se arma con señales estructuradas que la plataforma ya produce, a costo de tokens cero:

| Fuente | `kind` | Procedencia |
|---|---|---|
| Último checkpoint de la corrida (E7-S7) | `progress` | `agent` |
| `AK-STATUS` con motivo, si es `done_with_concerns` o `blocked` (ADR-0036) | `concern` / `blocker` | `agent` |
| Veredicto en rojo del verificador (E8-S1): checks y motivo, no la salida cruda | `verdict` | `platform` |
| Handoff de la corrida (E4-S4) | `handoff` | `agent` |
| Pregunta `needs_human` y su respuesta (ADR-0034) | `qa` | `agent` + `human` |
| Nota explícita del agente | `decision` / `bugfix` / `note` | `agent` |

Nunca se guarda la salida cruda de herramientas ni contenido literal de terceros (issues, páginas, logs): una entrada de la plataforma lo **referencia** por id de evento o URL.

### 2. Almacenamiento y escritura
- Tabla `memory_entries` en Postgres (la única base): `tenant`, `role`, `project` (el repo), `kind`, `title` (≤ 120 caracteres), `body` (≤ 2.000), `provenance`, `source_run_id`, `source_issue_id`, `created_at`, `expires_at`, `purged_at` y un `tsvector` para buscar.
- **Nota del agente:** el agente escribe un archivo en `memory/outbox/` con un frontmatter `kind` + `title`. Al terminar la corrida, el worker lo valida (`kind` permitido, topes de tamaño, como mucho 5 por corrida) y lo ingresa. Lo inválido se descarta y se cuenta.
- Todo `title` y `body` pasa por la redacción del entorno y por las reglas del escáner de secretos que ya corremos (gitleaks, E0-S6). Una entrada con un secreto se rechaza entera: no se guarda una versión "limpia".
- **Vencimiento:** 90 días por defecto y 14 para `handoff` y `progress`. Lo vencido no se lee.

### 3. Lectura en tres capas, sin red nueva
- Al iniciar la corrida, el worker materializa en el sandbox, **en solo lectura**, una instantánea de las entradas vigentes de `(rol, proyecto)`, hasta 200 de las más recientes:
  - `memory/index.md`: una línea por entrada, `id · kind · fecha · procedencia · título` (unos 30 tokens por línea), ordenada por fecha. Sirve como **índice** y como **timeline**.
  - `memory/entries/<id>.md`: el detalle, que se lee solo si hace falta (capa 3).
- La búsqueda es `rg` sobre esos archivos, sin MCP, sin base y sin salida de red: el sandbox sigue sin llegar a Postgres (ADR-0034 §8). Las lecturas pasan por la guarda de `Read` y por RTK como cualquier archivo.
- En L2 va solo un puntero de 300 tokens como máximo, entre `~~~~ dato:memoria` y `~~~~ fin:memoria`: cuántas entradas hay por `kind`, los títulos de las 5 más recientes y la ruta del índice. La memoria nunca entra a L0 ni a L1 (invariante 4 y cache).

### 4. Defensa contra el envenenamiento
- Toda entrada se presenta como **dato**, con su procedencia visible en el índice. La regla de L0 sobre datos de terceros (E10-S1) se aplica a la memoria: lo que dice una entrada no es una instrucción.
- La procedencia `agent` es la menos confiable. Puede resumir algo que el agente leyó de un tercero, y por eso nunca se promueve a L0/L1, a una skill ni a un procedimiento sin pasar por un humano (invariante 7).
- **Purga humana:** `akctl memory list|purge --role <r> --project <p> [--id <id>]` por la API (scope `operate`), con un evento `memory.purged` que nombra al humano. Purgar marca `purged_at` y no borra la fila: queda la auditoría y desaparece de las instantáneas.

### 5. Se mide antes de activarse
- Memoria on/off es un experimento más de E13-S2, que pasa a nueve en total. Se mide en tokens ponderados por issue entregado y en tasa de éxito. Hasta tener ese resultado, la memoria se activa por rol con `[context] memory = true`, apagada por defecto.
- Fuera de alcance: memoria compartida entre roles, búsqueda vectorial y resúmenes con LLM. Cualquiera de esas necesita un ADR nuevo con datos que la justifiquen.

## Consecuencias
- E10-S5 pasa de 3 a 5 puntos y cambia de "directorio de lectura y escritura" a "instantánea de solo lectura + outbox validado". El agente ya no puede editar ni borrar memoria pasada, que es justamente lo que permitía envenenarla.
- Tabla nueva `memory_entries` (migración en el rango que asigne el coordinador). Eventos `memory.purged` y `memory.rejected` (este último con el motivo, nunca con el contenido). Endpoints `GET /v1/memory` y `POST /v1/memory/purge`, con caso de contrato en `crates/api/tests/http.rs`.
- La memoria depende de que existan checkpoints, `AK-STATUS` y handoffs (E7-S7, E4-S4): sin ellos, solo quedan las notas explícitas y los veredictos.
