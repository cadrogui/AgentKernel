# ADR-0008 · Credenciales efímeras emitidas por el broker como capacidades

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Un agente con credenciales permanentes en su entorno puede filtrarlas en logs o prompts, y un prompt inyectado puede usarlas.

## Decisión
Ningún agente tiene credenciales permanentes. El broker emite credenciales de vida corta por corrida (GitHub App, AWS STS con session policy, Kubernetes TokenRequest), con el alcance que dicta la política y no el pedido del agente. Las credenciales R3 solo se emiten con una aprobación vigente. Se inyectan en el sandbox y se redactan en todas las salidas.

## Consecuencias
- La aprobación humana libera la capacidad, no solo el permiso.
- Corridas largas necesitan renovación; el supervisor la pide al broker.
