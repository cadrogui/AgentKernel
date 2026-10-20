# Experimento: Delegación de lecturas on/off

Historia: E13-S2 · Palanca: E11-S5, ADR-0034 · ADR-0073

## Hipótesis
Delegar lecturas grandes a un modelo barato baja los tokens ponderados totales, contando los del modelo delegado, con la misma tasa de éxito.

## Cómo se mide
Brazo por rol cuando exista la palanca de E11-S5. Los tokens del modelo delegado tienen que entrar en los asientos de la corrida (invariante 3) para que el costo por issue los cuente.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

Nota: La palanca todavía no existe (E11-S5 pendiente, depende del gateway).

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Apagada por defecto hasta tener datos (ADR-0034 lo exige). Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
