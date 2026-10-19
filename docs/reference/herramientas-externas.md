# Referencia: RTK, Graphify y Limceron

Versiones fijadas en `infra/versions.toml`. Las tres se usan como CLIs externos; ninguna se enlaza como librería.

## RTK (`rtk-ai/rtk`, Rust, Apache 2.0)

- Qué hace: intercepta comandos de shell del agente (hook PreToolUse) y comprime la salida antes de que llegue al contexto. Comandos nativos para git, tests, kubectl, AWS, Docker; más de 60 filtros TOML (incluidos Terraform y Helm).
- Qué resuelve: la salida de Bash, que se acumula en el historial y se relee en cada turno. No toca prefijo, wakes ociosos ni ruteo.
- Cómo se usa aquí: instalado en la imagen del sandbox (ADR-0015) con `rtk init -g --hook-only --auto-patch --trust-filters` para el usuario `agent`: hook en `~/.claude/settings.json`, sin `RTK.md`. El arnés ignora esos settings (`--setting-sources ""`) y pasa el hook por settings explícitos (E3-S3, ADR-0029): `/ak/rtk-hook.sh` (de `infra/sandbox/rtk/ak-rtk-hook.sh`), que rechaza `HOME=`, `XDG_*`, `RTK_*` y `env -i` y delega en `rtk hook claude`. `rtk gain --format json` (tokens estimados como caracteres/4, en `summary.total_*`) lo emite el epílogo del contenedor al terminar la CLI y va a `ledger_entries.rtk_bytes_saved` (× 4).
- Cuidados:
  - Solo actúa sobre Bash. Read, Grep y Glob lo esquivan. Para roles que exploran, la exploración va por Bash.
  - `cat` se reescribe a `rtk read`, que por defecto entrega el contenido completo.
  - El filtro de Terraform incluido corta a 80 líneas conservando el inicio: usar el propio (`infra/sandbox/rtk/terraform-plan.toml`). En 0.46.0 `tail_lines` se aplica después de `keep_lines_matching` y recorta lo conservado, así que el filtro propio usa solo `keep_lines_matching` (destroy/replace, una línea por recurso y el resumen final por patrón). Ver L-010.
  - Los filtros globales (`~/.config/rtk/filters.toml`) solo se aplican si están confiados (`--trust-filters` o `rtk trust`); si el archivo cambia, pierde la confianza. Ver L-011.
  - Guarda salidas crudas para `rtk recall`: pueden contener secretos, así que viven en el sandbox de la corrida. La base va a `RTK_RECALL_DB` (en la imagen, `~/.cache/rtk/recall.db`: el directorio de datos por defecto es de root y RTK dejaba de guardar sin avisar, L-620). Solo guarda lo que falló (`tee_on_success = false`) y lo hace `rtk test`, no `rtk pipe -f cargo-test` (L-621). Las herramientas largas (E3-S4, ADR-0057) dejan su base en `/ak-tool/recall.db` y el wake siguiente la ve montada en la ruta por defecto.
  - Su cifra de "90%" es reducción de bytes de salida de bash (bytes/4), no de la factura. El ahorro real se mide con el harness (E13).
  - Antes de 1.0 y con mucho churn: fijar versión.

## Graphify (`Graphify-Labs/graphify`, Python, Apache 2.0 / MIT)

- Qué hace: convierte un repo en un grafo de conocimiento consultable. El código se parsea en local con tree-sitter, sin LLM; docs, PDFs e imágenes sí usan un modelo (no se usan aquí).
- Qué resuelve: la exploración, es decir, los turnos que el agente gasta buscando dónde está cada cosa.
- Cómo se usa aquí: solo modo código, como CLI en el sandbox, para roles que navegan código, con `graphify query "<título>" --budget 1500` en la compilación de L2 (E10-S6). Reconstrucción al evento de merge.
- Cuidados:
  - Su benchmark mide precisión, no tokens. Entra como experimento A/B (E13-S2).
  - Tras un `pull` hay que reconstruir; se detecta por `commit_sha`.
  - Lo inferido (aristas marcadas `inferred`) hay que verificarlo leyendo.
  - Churn alto: fijar versión.

## Limceron (`limceron-lang/limceron`, C99 + Limceron, Apache 2.0 / MIT)

- Qué hace: lenguaje compilado para agentes donde capacidades, `budget`, `entropy_budget`, `taint` y `secret` son parte de la sintaxis y el compilador no produce binario sin ellos. Compila a nativo vía C99 (~1,2 MB, sin runtime). Markdown (`.lceron.md`) compila al mismo binario. Stage 1 self-hosted con bootstrap a punto fijo.
- Qué resuelve aquí: es el destino de la cristalización (ADR-0011). Los procedimientos promovidos corren sin agente; `endpoint: "local"` permite modelos ONNX a cero tokens; `entropy_budget` es la desoptimización automática.
- Cómo se usa: `limceron build`, `limceron audit` y `limceron run` en el sandbox (E14-S2, E14-S4). `ask()` apunta al gateway de la plataforma (E14-S5), que habla el formato de OpenAI que el runtime espera.
- Brechas conocidas (según su ROADMAP, abril–septiembre 2026):
  - `ask()` solo habla el formato de OpenAI, con endpoint configurable: suficiente con el gateway.
  - La confianza por entropía necesita logprobs; la API de Claude no los entrega. Para decisiones inciertas, clasificador local.
  - Pendientes antes de correr solo: bypass en llamadas estáticas (su P1), fence en el despacho MCP, `ask()` ignora el parámetro de política.
  - Deterministic replay está solo parseado; E14-S6 lo necesita y conviene priorizarlo en el proyecto Limceron.
  - Supervisors, mesh e inference router están parciales, pero no hacen falta: la orquestación la pone el kernel.
