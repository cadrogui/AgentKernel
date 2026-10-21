# Experimento: Guarda de lecturas grandes on/off

Historia: E13-S2 · Palanca: E3-S6, ADR-0046 · ADR-0073

## Hipótesis
Cortar los `Read` sin rango a 400 líneas ahorra tokens sin costar éxito (el agente pide el rango que necesita).

## Cómo se mide
Brazo por rol: `overrides = { max_read_lines = 0 }` apaga la guarda en el brazo (no cambia L0). Solo tiene efecto en `AK_SANDBOX=docker`. Ejemplo en `policies/experiments.toml.example` (`read-guard-dev-v1`). Señal intermedia: `read_guard_blocks_total{role}`.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Hoy la guarda está activa por defecto (400 líneas, ADR-0046). Si el experimento no muestra ahorro, se propone apagarla por PR en `roles/`. Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
