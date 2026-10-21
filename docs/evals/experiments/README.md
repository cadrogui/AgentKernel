# Experimentos A/B (E13-S2, ADR-0073)

Un documento por palanca con hipótesis, cómo se mide, resultado y decisión. La métrica es la de ADR-0063: tokens ponderados por issue entregado (tabla de precios congelada) y tasa de éxito por verificadores. El análisis de un experimento en producción es `akctl experiment show <id>`; decide solo con al menos 100 issues cerrados por brazo y con intervalos que no crucen los umbrales (ADR-0073 §6). Sin mejora medible, la palanca queda apagada.

Estado al 2026-10-21: ningún experimento tiene datos reales. En tests y CI solo corre el `claude` falso, cuyos tokens son los del stream grabado: miden la plataforma, no la palanca. Correr un experimento con la CLI real lo decide el usuario.

| Palanca | Cómo se mide | Datos | Decisión |
|---|---|---|---|
| [RTK on/off](rtk.md) | perfiles de evals | sin datos | apagada / sin cambios hasta medir |
| [Graphify on/off](graphify.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |
| [TTL de cache 5m / 1h / auto](ttl.md) | perfiles de evals | sin datos | apagada / sin cambios hasta medir |
| [Router estático contra modelo fijo](router.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |
| [Guarda de lecturas grandes on/off](read-guard.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |
| [Delegación de lecturas on/off](delegation.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |
| [Salida concisa on/off](concise.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |
| [Revisión cruzada on/off](cross-review.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |
| [Memoria del rol on/off](memory.md) | brazo por rol | sin datos | apagada / sin cambios hasta medir |

Otras palancas que sus ADR mandan medir acá con el mismo mecanismo (brazo por rol, `changes_l0 = true`): el extracto del modelo del mundo (`[context] world`, ADR-0067; ejemplo `world-sre-v1`) y el paquete de incidente (`[context] incident`, ADR-0070).
