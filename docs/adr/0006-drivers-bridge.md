# ADR-0006 · Drivers como Bridge arnés × proveedor con matriz de capacidades

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Hay tres arneses posibles (Claude Code CLI, loop propio, Agent SDK) y seis o más proveedores (suscripción, API de Anthropic, Bedrock, Vertex, Foundry, OpenAI-compatible, local). Un adaptador por combinación no escala.

## Decisión
`ExecutionPort` como puerto; `Harness` como abstracción y `ProviderAdapter` como implementación (Bridge). Cada perfil declara `Capabilities` (TTL 1 h, tool search, context editing, memory tool, logprobs). Las features no soportadas se resuelven con Null Object. Decoradores fijos: medición (obligatoria por tipo), guarda de presupuesto, reintento. La fábrica rechaza combinaciones inválidas en el arranque; la suscripción solo va con la CLI y solo para el tenant interno.

## Consecuencias
- Agregar un proveedor no toca los arneses, y viceversa.
- El compilador de contexto se adapta a las capacidades en vez de asumirlas.
- Failover solo entre wakes: el cache no viaja entre proveedores.
