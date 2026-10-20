# Experimento: RTK on/off

Historia: E13-S2 · Palanca: E3-S3, ADR-0009, ADR-0029 · ADR-0073

## Hipótesis
Pasar la salida de bash por RTK en el sandbox baja los tokens ponderados por issue entregado sin bajar la tasa de éxito.

## Cómo se mide
Palanca del worker, no del rol (`AK_SANDBOX=docker` activa el hook): no puede ser un brazo de `AK_EXPERIMENTS_FILE`. Se mide con dos perfiles de `ak-evals` sobre el mismo set (ADR-0063 §5): `fake-docker` (con RTK) contra un perfil en modo host, y con la CLI real cuando el usuario lo decida. `rtk_bytes_saved` del ledger da la señal intermedia.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

Nota: Hoy RTK está activo en docker por el invariante 8 (la salida pasa por RTK): este experimento solo puede confirmar su costo, no apagarlo sin cambiar el invariante.

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Sin cambios: RTK sigue como lo exige el invariante 8 en docker. Si la medición muestra que no ahorra, se discute el invariante en un ADR. Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
