# Experimento: Graphify on/off

Historia: E13-S2 · Palanca: E10-S6 · ADR-0073

## Hipótesis
Un subgrafo de ≤ 1,5k tokens en L2 baja los turnos y los tokens por issue entregado más de lo que cuesta.

## Cómo se mide
Brazo por rol cuando exista el flag de E10-S6 en `[context]` (lo pisaría `overrides = { context = { graphify = true } }`). Si el flag suma una regla a L0, el brazo declara `changes_l0 = true`.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

Nota: La palanca todavía no existe en `main` (E10-S6 pendiente).

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Apagada por defecto hasta tener datos. Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
