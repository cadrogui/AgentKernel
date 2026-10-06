# ADR-0002 · Event sourcing con CQRS sobre un único Postgres

Estado: aceptada · Fecha: 2026-10-05

## Contexto
La plataforma necesita auditoría completa, reconstrucción de proyecciones (modelo del mundo, estadísticas) y replay de eventos para probar procedimientos. Agregar un broker externo en el MVP suma operación sin aportar.

## Decisión
`events` es la fuente de verdad, append-only. Proyecciones (modelo del mundo, vistas de costos) son reconstruibles desde el log. Outbox transaccional con `LISTEN/NOTIFY` para publicar dentro del proceso. Un solo Postgres para todo; `tenant_id` en todas las tablas desde el día 1.

## Consecuencias
- Replay y auditoría gratis; proyecciones que se pueden rehacer.
- Los consumidores deben ser idempotentes (at-least-once).
- Si el volumen lo exige, el outbox puede publicar a un broker externo sin cambiar el modelo.
