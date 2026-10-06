# ADR-0001 · Rust para control y ejecución; Python solo donde no hay alternativa

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Hay que elegir lenguajes para un plano de control determinista (ingress, scheduler, políticas, ledger) y un plano de ejecución que lanza agentes y llama a proveedores. El usuario pidió Go o Rust cuando se pueda y Python solo cuando sea estrictamente necesario, y eligió Rust como base.

## Decisión
- Rust para todos los crates, incluidos los drivers y el compilador de contexto. Claude Code headless se maneja por subproceso con `stream-json`; Bedrock, Vertex, Foundry y los proveedores compatibles con OpenAI se hablan por HTTP o por el SDK oficial de AWS para Rust.
- Python solo en `python/teams-adapter` (el Microsoft 365 Agents SDK no existe en Rust) y, si hace falta, en `python/agent-sdk-harness`. Cada paquete Python es un contenedor propio que solo habla con la API Rust.
- TypeScript solo en `ui/`.

## Consecuencias
- Un solo toolchain en el camino crítico; CI simple; binarios únicos.
- Se pierde Chat SDK (TypeScript): Slack y Teams se integran por separado.
- Rust con Claude Code compila más lento y cuesta más tokens de desarrollo que Go; mitigación: crates chicos, `cargo check` en el loop, sccache.
- Si aparece una necesidad real de Python fuera de los dos paquetes, se abre un ADR nuevo.
