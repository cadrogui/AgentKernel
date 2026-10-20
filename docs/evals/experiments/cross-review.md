# Experimento: Revisión cruzada on/off

Historia: E13-S2 · Palanca: E8-S6, ADR-0036 · ADR-0073

## Hipótesis
Un revisor de otra familia de modelo encuentra defectos que los verificadores no ven, y el costo por defecto encontrado lo justifica.

## Cómo se mide
Brazo por rol cuando exista `cross_review` (E8-S6). Hoy los `[[verifiers]]` no se pueden pisar en un brazo (cambiaría qué cuenta como éxito): habilitar este experimento necesita un ADR que lo permita solo para `cross_review`, que únicamente puede rechazar. Además de tokens y éxito, mide defectos encontrados contra costo.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

Nota: E8-S6 no está en `main`.

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Apagada por defecto (ADR-0036: se activa solo con resultado favorable de este experimento). Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
