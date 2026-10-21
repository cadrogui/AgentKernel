# Experimento: Router estático contra modelo fijo

Historia: E13-S2 · Palanca: E11-S2 · ADR-0073

## Hipótesis
Elegir el modelo por tipo de trabajo (modelo pequeño para handoffs, escalación tras N fallos) baja el costo por issue entregado sin bajar el éxito.

## Cómo se mide
Brazo por rol: `control` deja actuar al router de E11-S2 y el brazo `fixed` pisa `profiles` con un único perfil del modelo fijo. El A/B asigna la variante; el modelo lo elige el router, no se duplica la decisión.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

Nota: E11-S2 está en paralelo (sin merge al escribir esto).

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Hasta medir, el router queda como lo deje E11-S2 por PR; este experimento decide si se mantiene. Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
