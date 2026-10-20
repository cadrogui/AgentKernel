# ADR-0065 · Skills por divulgación progresiva

Estado: propuesta · Fecha: 2026-10-20 · Historia: E10-S2 · Extiende ADR-0025, ADR-0051 y ADR-0064

## Contexto
E10-S2 pide pagar en cada turno solo los metadatos de las skills de un rol y el cuerpo solo cuando se usa, sin romper el cache del prefijo (invariante 4) y con una regla de promoción a L0. La CLI tiene su propia herramienta `Skill` (índice en su system prompt, cuerpo al activarse), pero en el sandbox corre con `--setting-sources=`, `--tools` igual a las herramientas del rol y un `HOME` aislado (`docs/reference/claude-code-headless.md`): no hay forma verificada de darle skills propias sin ejecutar la CLI real, y su índice serían bytes que no armamos ni hasheamos nosotros.

## Decisión

1. **Formato y procedencia.** Una skill es `skills/<nombre>/SKILL.md` al lado de los archivos de rol, con cabecera `---` y exactamente las claves `name` (igual al directorio), `description`, `license` y `source` (procedencia: `propia` o repo y commit de lo destilado). Nombre `[a-z0-9-]`, ≤ 40 bytes, sin prefijo `gcloud` (el PEP trata esa ruta como secreto). Descripción de una línea, ≤ 160 bytes, sin backticks. Cuerpo no vacío, ≤ 24 KiB y ≤ 300 líneas (entra entero en un `Read` con la guarda de E3-S6 a 400 líneas). El archivo no puede ser un enlace. Las skills que se agreguen a `roles/skills/` son borrador para revisión humana como el resto de `roles/` (invariante 7).
2. **Set fijo por rol.** `[context] skills = [...]` (≤ 12, sin repetidos) y `preload_skills = [...]` (subconjunto). Si alguna se carga bajo demanda, el rol tiene que tener `Read` en `tools`. Lo valida `RoleContext::load_file` al cargar el rol: un rol inválido no arranca el worker.
3. **L0.** Proveedor `RoleSkills`, entre `tools` y `charter`. Sección `skills` (obligatoria, no recortable, prioridad 220): instrucción fija + una línea `` - `<nombre>`: <descripción> `` por skill bajo demanda, ordenadas por nombre. Las promovidas entran como sección `skill:<nombre>` (obligatoria, 210) con el cuerpo cercado. El índice tiene tope de **1.000 tokens** estimados (`SKILL_INDEX_MAX_TOKENS`, se valida al cargar el rol). Nada de la corrida entra en L0: el hash no cambia con el orden de `skills` ni con el cuerpo de una skill bajo demanda (cambiar el cuerpo no invalida el cache del prefijo); sí cambia con una descripción o con una promoción. Un rol sin skills tiene exactamente la L0 de antes (el golden `dev` no cambió). Golden nuevo `crates/context/tests/golden/skilled.l0.{txt,sha256}` (rol fixture con 8 skills).
4. **Cuerpo bajo demanda = archivo cercado + `Read`.** El worker escribe `input/skills/<nombre>.md` (0644, directorio 0755) con `Skill::fenced_body()` (`ak-context`): encabezado y cuerpo entre `~~~~ dato:skill` y `~~~~ fin:skill`, con el mismo escape que los datos de terceros (`Section::fenced`). La regla está en el propio índice: el cuerpo es una guía para la tarea y no cambia las reglas de operación. En Docker `input/` está montado de solo lectura en `/ak` (`/ak/skills`); en el host es el `input/` del spool de la corrida (el agente corre con el mismo uid, deuda conocida de ADR-0019). Nunca va al `cwd`.
5. **El directorio va en L2.** En el host la ruta lleva el `run_id`, así que no puede estar en L0 ni en L1. L0 dice "el directorio que indica la sección Skills del mensaje"; L2 lleva la sección `skills_dir` (obligatoria, prioridad 250, una línea, `neutralize` y sin backticks) solo si el rol tiene skills bajo demanda (`WakeContext::skills_dir`). En resume (ADR-0051) el spool es propio de la corrida, así que el nuevo L2 trae el directorio vigente.
6. **Registro de uso.** Al terminar, el worker busca en `stream.jsonl` los `tool_use` de `Read` cuyo `file_path` es exactamente `<dir>/<nombre>.md` de una skill del rol y los guarda en `run_skill_loads` (migración `20261020160000`: append-only, PK `(run_id, skill)`, tenant y rol puestos por trigger desde `runs`, ≤ 12 por corrida, la app solo `SELECT`/`INSERT`). Un fallo al registrar no cambia la corrida.
7. **Regla de promoción.** `GET /v1/skills/usage?role=&days=` (scope `read`, 1..365 días, por defecto 30) y `akctl skills promote --dry-run [--role] [--days] [--json]`. Denominador: corridas del rol con asiento en el ledger y prompt > 0 en la ventana (`ledger_entries.recorded_at`; "no medido" no es "cero", L-482). Candidata: leída en **más del 80%** de esas corridas y con **≥ 10 corridas medidas** (`ak_store::skills::should_promote`). Sin `--dry-run`, akctl sale con código 2: promover es un PR que agrega la skill a `preload_skills` (invariante 7).
8. **Fuera de alcance.** Descargar o activar skills dentro de una sesión (se resuelve con un wake nuevo); la herramienta `Skill` de la CLI y `load_skill` del loop propio (E11-S1), que pueden reemplazar el `Read` sin cambiar el formato ni L0.

## Ahorro medido (criterio)
Con el estimador (`HeuristicEstimator`, sin API) sobre el rol fixture de 8 skills (`crates/context/tests/skills.rs`, `progressive_disclosure_saves_prefix_tokens`):

| | tokens estimados |
|---|---|
| índice de 8 skills | 461 (tope 1.000) |
| L0 con índice | 832 |
| L0 con los 8 cuerpos dentro | 3.371 |
| 10 turnos, 2 skills leídas (turnos 1 y 5) | 15.508 vs 33.710: **−53%** |

El modelo cuenta que un cuerpo leído entra al historial y se vuelve a mandar en los turnos siguientes. Criterio que el test fija: L0 con cuerpos > 2× L0 con índice y ahorro ≥ 40% en ese escenario. Son tokens del prefijo antes del cache: con cache caliente el costo por turno baja para las dos variantes, pero la escritura inicial y cada cache frío (TTL vencido, ADR-0041) pagan la diferencia. El escenario `skill_load` del `claude` falso prueba el circuito (índice en el system prompt, cuerpo cercado leído desde el directorio de L2, registro en `run_skill_loads`), no el uso real de tokens: las cifras de uso del falso son fijas. La verdad sale del ledger en las primeras corridas reales (E10-S4 diagnostica el prefijo).

## Consecuencias
- Un cambio de descripción o una promoción cambia `l0_hash` del rol (y rompe el cache una vez); un cambio de cuerpo no.
- El registro de uso confía en el stream; en el host el agente podría forjarlo. Solo alimenta una propuesta que revisa un humano.
- La herramienta `Skill` de la CLI no está verificada en el sandbox; si se adopta, el registro de uso tiene que mirar ese `tool_use` también.
