# Evals

Aquí viven el baseline y los resultados de cada experimento. La métrica canónica es tokens ponderados por issue entregado (ADR-0010), siempre acompañada de la tasa de éxito medida por verificadores.

## Archivos esperados

- `baseline.md` (E0-S5): Paperclip con flags de ahorro + RTK sobre `evals/issues/`. Metodología, cifras y punteros a los datos crudos en `evals/baseline/`.
- `mvp-gate.md` (E9-S3): dos semanas de dogfooding contra el baseline; go/no-go.
- `exp-<slug>.md` (E13-S2): un archivo por experimento.

## Plantilla de experimento

```
# Experimento: <slug>
- Hipótesis: <qué palanca, qué ahorro esperado, en qué roles>
- Perfiles comparados: <A> vs <B>
- Set: evals/issues/ (sha del set)
- Resultado: tokens ponderados por issue entregado (A, B, diferencia %), tasa de éxito (A, B), tiempo
- Decisión: <activar por defecto en roles X / dejar apagado / repetir con más muestras>
- Cambio aplicado: <PR en roles/ o policies/>
```

## Reglas

- Mismo set, misma semilla, mismos verificadores para todos los perfiles.
- Una palanca sin mejora medible queda apagada por defecto (L-006).
- Los datos crudos no se editan; los reportes se regeneran con `just evals`.

## Definiciones del baseline (aprobadas 2026-10-05)

- **Issue entregado:** PR mergeado con CI en verde y sin revert en las 48 h siguientes. La misma definición vale para los verificadores (E8) y para el gate del MVP (E9-S3).
- **Tabla de precios:** se congela una tabla en `evals/baseline/prices.toml`, que entra por PR revisado, y el baseline se calcula con ella aunque después cambie `policies/prices.toml` (E5-S1). Si Paperclip no exporta por separado el cache write de 5 min y el de 1 h, se registra como limitación en `docs/evals/baseline.md`.
