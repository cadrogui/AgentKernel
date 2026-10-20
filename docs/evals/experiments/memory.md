# Experimento: Memoria del rol on/off

Historia: E13-S2 · Palanca: E10-S5, ADR-0037, ADR-0068 · ADR-0073

## Hipótesis
La memoria tipada del rol baja los tokens por issue entregado (menos redescubrimiento) sin bajar el éxito.

## Cómo se mide
Brazo por rol: `overrides = { context = { memory = true } }` con `changes_l0 = true` (suma la regla `rules_memory` a L0). Ejemplo en `policies/experiments.toml.example` (`memory-dev-v1`). Necesita issues con `subject.repo` seguro para que haya memoria que leer.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Apagada por defecto (`[context] memory = false`). Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
