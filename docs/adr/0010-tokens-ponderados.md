# ADR-0010 · Tokens ponderados como métrica canónica de costo

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Los proveedores cobran distinto (cache write/read, output) y la suscripción no cobra por token. Hace falta una métrica comparable entre perfiles.

## Decisión
`weighted = input + 1.25·cache_write_5m + 2.0·cache_write_1h + 0.1·cache_read + r_out·output`, con `r_out` = precio output / precio input del modelo según una tabla versionada. El KPI de la plataforma es tokens ponderados por issue entregado. El costo en dinero se deriva y en local es cero.

## Consecuencias
- Los asientos congelan su `price_version`; los reportes históricos no cambian al actualizar precios.
- Toda palanca de ahorro se evalúa con esta métrica y con la tasa de éxito (L-006).
