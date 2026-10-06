# ADR-0013 · Monolito modular con dos binarios antes que microservicios

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Un solo desarrollador con Claude Code; el reparto en servicios multiplicaría contratos y operación.

## Decisión
Dos binarios: `ak-server` (api, ingress, rules, scheduler, policy, broker, ledger, gateway) y `ak-worker` (supervisor, drivers, context, verifiers, procedures). Los crates no se comunican por red entre sí; comparten Postgres y la cola de jobs. Los paquetes Python y la UI hablan solo con la API.

## Consecuencias
- Despliegue simple (docker-compose, luego Kubernetes).
- Si un crate necesita escalar aparte, su frontera ya es un puerto y se puede extraer.
