# ADR-0066 · Tools diferidas: plan de herramientas por rol y capacidad del perfil

Estado: propuesta · Fecha: 2026-10-20 · Historia: E10-S3 · Extiende ADR-0025, ADR-0045 y ADR-0064

## Contexto
Un rol declara en `tools` todo lo que puede usar, y hasta E10-S3 todo viajaba de inicio: `--tools` y `--allowedTools` llevaban la lista entera. Con 30 herramientas (muchas de MCP) se paga cada definición en cada prompt aunque el agente use 4. Hay que achicar lo que viaja sin romper dos cosas: el cache del prefijo (en la API las definiciones de herramientas van antes del system prompt, así que cambiar la lista invalida todo) y el PEP (toda herramienta que se use pasa por el PDP, ADR-0045).

La CLI fijada sí tiene búsqueda de herramientas propia. En el binario 2.1.287 (búsqueda de texto, sin ejecutar nada): variable `ENABLE_TOOL_SEARCH` (`true`, `auto`, `auto:N`), herramienta `ToolSearch`, `shouldDefer: true` en algunas herramientas de la CLI (p. ej. `WebFetch`, `NotebookEdit`), MCP diferido por defecto cuando la búsqueda está activa (`alwaysLoad` por servidor, equivalente a `defer_loading: false` en la API) y búsqueda apagada con un `ANTHROPIC_BASE_URL` que no es de Anthropic. Nada de eso se probó con la CLI real (no se ejecuta `claude -p`).

## Decisión
1. **El rol declara el plan** en `[context.tools]` (lo valida `ak-context`; `ak-drivers` ya acepta `[context]` entera):
   - `loaded`: cargadas de inicio cuando el perfil tiene búsqueda, hasta `MAX_LOADED_TOOLS` = 5.
   - `subset`: lo único que existe en un perfil sin búsqueda; por defecto `loaded`. `loaded ⊆ subset ⊆ tools`.
   - `max_definition_tokens`: tope de tokens de las definiciones que viajan de inicio (por defecto 4000, entre 1 y 15000). Se aplica a todo rol: sin tabla cuenta `tools` entera, con tabla cuenta `subset`. Un rol que no entra no carga (el worker no arranca). Con la estimación plana, un rol de 30 herramientas sin `[context.tools]` no carga: el criterio de "≤ 5 cargadas" no depende de que alguien se acuerde de declararlo.
   - Nombres de herramienta sin comas, espacios ni controles (irían a una lista separada por comas).
2. **Plan = función pura del rol y de una capacidad del perfil** (Capability check): `RoleContext::tool_plan(ToolSearch)`, con `ToolSearch::from_capability(Capabilities::tool_search)`. Modos:
   - `all_loaded`: rol sin tabla (Null Object, el comportamiento anterior).
   - `deferred`: perfil con búsqueda; `loaded` de inicio y el resto diferidas (habilitadas bajo demanda).
   - `fixed_subset`: perfil sin búsqueda; solo `subset`, el resto excluido (ni se declara ni se permite).
   El plan lleva cargadas, diferidas, excluidas, tokens estimados (cargadas, todas, ahorro) y `fingerprint` (SHA-256 de modo + cargadas + diferidas). Para un rol y un perfil la lista visible es siempre la misma: el cache del prefijo no se rompe entre corridas. El e2e lo mide con el diagnóstico de E10-S4: dos corridas del mismo rol tienen el mismo `runs.prefix_hash`, la misma huella y el mismo `--tools`. La huella queda en `runs.tools_fingerprint` (escritura única, migración 20261020190000; H28) y el diagnóstico la compara contra la corrida anterior: un cambio de `subset`, de `loaded` o de la capacidad de búsqueda del perfil sale como `tools_changed` aunque `prefix_hash` no cambie (no entra en el texto del prefijo, para no romper el diff por byte de `context_prefixes`).
3. **L0 no depende del perfil** (invariante 4: el worker fija L0 por rol y un `fallback_profile` de otra clase daría deriva). Sin tabla, la sección `tools` no cambia (el golden sigue igual). Con tabla nombra solo `loaded` ("Herramientas principales") y una frase fija: puede haber otras, usar las definidas y buscar si hay búsqueda. No lista diferidas ni excluidas.
4. **Entrega.** `RunRequest::tools` es lo que la corrida declara y permite (`plan.enabled()` = cargadas ∪ diferidas); el arnés CLI lo pasa a `--tools` y `--allowedTools` (antes salía de `ProfileSpec::tools`). El worker calcula el plan con el perfil que corre (`Worker::tool_plan`), lo loguea por perfil al cargar el rol (`tool_tokens_saved`) y lo deja en `context.json` bajo `tools`: es el registro de la diferencia de tokens que pide el criterio 2.
5. **La CLI es un perfil sin búsqueda** (`Capabilities::NONE`), y el arnés fija `ENABLE_TOOL_SEARCH=false` en el entorno del proceso después del filtro del proveedor (ni el agente ni `AK_AGENT_ENV` lo cambian). Motivo: sin la variable, la CLI puede diferir por su cuenta herramientas de `--tools`, y entonces lo que viaja no es lo que el plan dice, y no está verificado que `ToolSearch` funcione si no está en `--tools`/`--allowedTools` con `dontAsk`. Prender la búsqueda de la CLI es otra decisión, con la primera corrida real: `tool_search = true` en las capacidades del arnés, `ToolSearch` en `--allowedTools`, `ENABLE_TOOL_SEARCH=true` y `alwaysLoad` para lo cargado.
6. **El loop propio (E11-S1)** todavía no existe. Cuando exista, su perfil informará `tool_search = true` y el driver traduce el plan al formato de la API: las cargadas sin marca, las diferidas con `defer_loading: true` y la herramienta de búsqueda. `ak-context` no conoce ese formato (igual que con `cache_control`, ADR-0025).
7. **PEP.** Habilitar no es autorizar. El plan no llega al PEP: el hook con matcher `*` (ADR-0045) evalúa toda llamada, cargada o diferida, de la CLI o de MCP, y lo desconocido es R2 `unknown` que decide Cedar (test `deferred_and_mcp_tools_still_go_through_the_pdp`). Lo excluido no está ni en `--tools` ni en `--allowedTools`.
8. **Estimación.** `TOOL_DEFINITION_TOKENS_ESTIMATE` = 600 tokens por definición, plana y sin medir contra el tokenizador (como `HeuristicEstimator`, ADR-0025). La verdad es el `input_tokens` del ledger; el escenario `tool_defs` del `claude` falso cobra `FAKE_BASE_TOKENS + n × FAKE_TOOL_DEF_TOKENS` por las `n` herramientas de `--tools`, y el e2e (`crates/ak-worker/tests/deferred_tools.rs`) comprueba que el ahorro del ledger coincide con el registrado (rol de 6 herramientas con `subset` de 3: 4600 → 2800 tokens de entrada, 1800 de ahorro).

## Coordinación con E10-S2 (skills progresivas)
E10-S2 resuelve los cuerpos de skills con la Skill tool de la CLI y `load_skill` en el loop propio. Esas herramientas son de las que conviene tener en `loaded`/`subset`: E10-S2 no necesita otro mecanismo de diferido, y este ADR no toca skills. Las dos historias suman campos a `[context]` (`ContextTable`) y secciones a L0; al mergear la segunda, el conflicto es de unir campos.

## Consecuencias
- Los roles existentes no cambian (sin `[context.tools]`, 6 herramientas = 3600 ≤ 4000).
- Un rol con más de 6 herramientas sin tabla deja de cargar: hay que declarar `loaded`/`subset` o subir el tope.
- Sin búsqueda, una herramienta excluida no se puede usar en esa corrida: no hay habilitación en caliente con la CLI (la selección dinámica por tarea está fuera de alcance).
- Cambiar `[context.tools]` cambia L0 y la lista visible: rompe el cache del rol una vez, como cualquier cambio de rol (por PR en `roles/`).

## Pendiente / riesgos residuales
- MCP por rol: el arnés ya pasa `--strict-mcp-config` siempre y `RunRequest::mcp_config` existe, pero ningún rol declara servidores MCP (el worker manda `None`). Declarar servidores por rol (archivo, credenciales del broker, egress) queda para cuando haya un servidor MCP que usar.
- Estimación plana: calibrarla por herramienta con el ledger (evals, E13) si la diferencia importa.
- Búsqueda de la CLI apagada a propósito hasta verificarla con la CLI real.
- Plantillas de `roles/*.toml.example`: no se tocaron (protegidas); sumar `[context.tools]` a un rol es un PR humano.
