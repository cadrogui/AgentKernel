# ADR-0012 · Plugins WASM diferidos a la fase SaaS

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Un sistema de plugins es necesario para terceros en el SaaS, pero en el MVP interno solo agrega superficie.

## Decisión
Hasta la fase 4, los puntos de extensión son traits de Rust con tipos serializables y sin referencias compartidas. En la fase 4 se envuelven como componentes WASM (Wasmtime, Component Model, WASI 0.2 estable; 0.3 cuando los toolchains de guest maduren) con manifiesto de capacidades, fuel y memoria, una instancia por tenant, y acceso a LLM solo vía la capacidad `llm.complete` que pasa por el gateway. Se descartan librerías dinámicas para terceros.

## Consecuencias
- Cero costo ahora; migración mecánica después si los traits se mantienen serializables.
