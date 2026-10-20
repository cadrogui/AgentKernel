# Experimento: TTL de cache 5m / 1h / auto

Historia: E13-S2 · Palanca: E2-S6, ADR-0041 · ADR-0073

## Hipótesis
Un TTL de 1 h (o el automático por EWMA) agrupa mejor los wakes y sube el ratio de cache lo suficiente para bajar el costo por issue entregado.

## Cómo se mide
La política vive en el scheduler (`AK_ROLE_TTL_POLICY`, `role_cache_policies`), que agrupa por rol y no ve brazos: no puede ser un brazo. Se mide con perfiles de `ak-evals` que fijan `AK_ROLE_TTL_POLICY` en `[flags]`, sobre el mismo set, y con el ratio de cache por rol de `role_efficiency`.

Métrica: tokens ponderados por issue entregado y tasa de éxito por brazo, con los intervalos y el mínimo de muestra de ADR-0073 §6 (`akctl experiment show <id>`, o la diferencia entre dos reportes de `ak-evals` cuando la palanca no es del rol).

Nota: Con el `claude` falso no hay cache real: los números del perfil falso no dicen nada del TTL.

## Resultado
Sin datos. Ninguna corrida con el modelo real midió esta palanca; con el `claude` falso los tokens son los del stream grabado y no dicen nada de la palanca.

| Brazo | Issues cerrados | Éxito (Wilson 95%) | Tokens ponderados / issue entregado |
|---|---|---|---|
| control | — | — | — |
| variante | — | — | — |

## Decisión
Sin política por defecto (un rol sin política no se agrupa) hasta tener datos. Sin mejora medible, queda apagada por defecto (criterio de E13-S2). La decisión, cuando haya datos, se aplica por PR en `roles/`.
