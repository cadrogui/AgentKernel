# ADR-0017 · Telemetría compartida en `ak-telemetry`

Estado: aceptada · Fecha: 2026-10-06

## Contexto
E0-S4 pide trazas OTLP, `correlation_id` de punta a punta y `/metrics` Prometheus con las métricas de `ARCHITECTURE.md §12` desde el arranque. En el sprint 0, `ingress`, `rules` y `scheduler` no tienen lógica (riesgo R10 de `docs/status/sprint-0.md`), las métricas con etiqueta `role` no aparecen sin una serie (R11) y no hay collector en dev.

## Decisión
- Un crate `crates/telemetry` (`ak-telemetry`) con `init(servicio)`, que usan `ak-server` y `ak-worker`. Logs JSON a stdout con `tracing-subscriber` (nivel por `RUST_LOG`, por defecto `info`); la capa OTLP (HTTP/protobuf, `opentelemetry-otlp`) se activa solo si `OTEL_EXPORTER_OTLP_ENDPOINT` está definido. Sin la variable no hay exportador ni errores. No se agrega collector a `docker-compose`.
- `correlation_id`: header `x-correlation-id`. El middleware HTTP lo toma si es válido (1 a 128 caracteres de `[A-Za-z0-9._:-]`) o genera un UUIDv7, lo pone en las extensiones del request, abre el span raíz `request` con el campo `correlation_id` y lo devuelve en la respuesta. Convención para los componentes: cada span de etapa (`ingress`, `rules`, `scheduler`, y luego job/run/ledger) lleva el campo `correlation_id`. La propagación por columnas (`events.correlation_id`, jobs, runs) la implementan las historias que crean esas tablas (E1-S2 en adelante).
- Secretos: el tipo `Secret<T>` imprime `[REDACTED]` en `Debug` y `Display`, que son las dos vías por las que `tracing` registra campos (logs y atributos OTel). Todo dato sensible se registra envuelto en `Secret`.
- Métricas: crate `prometheus` sin features por defecto, con un `Registry` propio (no el global) y nombres exactos de §12 más `runs_without_progress{role}` (BACKLOG E5). Las familias con etiqueta `role` arrancan con la serie `role="none"` en 0. Formato de texto 0.0.4.
- R10: los spans `ingress`, `rules` y `scheduler` se demuestran sobre un webhook de prueba en `crates/telemetry/tests/`; el test de punta a punta real queda para E1-S2.

## Consecuencias
- Un solo lugar define formato de logs, exportador y métricas; los binarios solo llaman a `init` y montan `with_observability`.
- El exportador OTLP no tiene TLS: alcanza para un collector local. Un entorno con https agrega la feature de rustls.
- `prometheus` (tikv) en vez de `prometheus-client`: este último agrega `_total` a los contadores y no permite `runs_without_progress` con el nombre del backlog.
- La redacción depende de usar `Secret`: un secreto registrado como `String` plano no se filtra. El broker (E7) y los drivers deben exponer credenciales solo como `Secret`.
