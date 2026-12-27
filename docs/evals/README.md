# Evals

Aquí viven el baseline y los resultados de cada experimento. La métrica canónica es tokens ponderados por issue entregado (ADR-0010), siempre acompañada de la tasa de éxito medida por verificadores.

## Archivos esperados

- `kit-baseline.md` (T-28, RH-15): hoja de ruta para correr Paperclip + RTK sobre `evals/issues-limceron/`, capturar uso con `scripts/paperclip-claude-capture.sh`, importar (`ak-evals baseline import --captures`), verificar cada árbol final (`scripts/baseline-verify-cases.sh`) y calcular (`ak-evals baseline compute`).
- `baseline.md` (E0-S5): Paperclip con flags de ahorro + RTK sobre `evals/issues-limceron/`. Metodología, cifras y huellas calculadas desde `evals/baseline/raw/`; las cifras por rol y el `[total]` del sistema van en `evals/baseline/baseline.toml`, que es lo que lee el harness.
- `reports/<perfil>.{json,md}` (E13-S1): salida de `just evals <perfil>`; los de perfiles `fake-*` no se versionan.
- `mvp-gate.md` (E9-S3): dos semanas de dogfooding contra el baseline; go/no-go.
- `exp-<slug>.md` (E13-S2): un archivo por experimento.

## Harness (E13-S1, ADR-0063)

`just evals <perfil>` corre `evals/profiles/<perfil>.toml` sobre el set de `evals/issues/` con la plataforma real (worker, verificadores, ledger) en una base propia que se borra al terminar, y deja `docs/evals/reports/<perfil>.json` y `.md`. La puntuación es de datos: entregado = el issue llegó a `done` por sus verificadores; costo = tokens ponderados del ledger recalculados con `evals/baseline/prices.toml`. Nunca un LLM puntúa.

- `evals/issues/`: un caso por archivo (`<id>.toml`), `_set.toml` y `LICENSE` (CC0-1.0). Todo caso lleva `verify_cmd` y `[provenance]` (`source`, `author`, `license`); sin eso el set no carga. `[fake]` dice qué responde el `claude` falso (escenario `eval_write`: escribe `path` con `text`).
- `evals/issues-limceron/`: set real de casos `role = "dev"` derivados de la auditoría C-06 de `limceron-lang/limceron` (sin sección `[fake]`), cada uno con un `verify_cmd` autocontenido que falla sobre el commit base y pasa cuando el defecto está arreglado. `scripts/evals-limceron-check.sh <árbol-base> [id]` comprueba en un contenedor desechable `--rm --network none` de `ak-sandbox:dev` que cada `verify_cmd` falla sobre el árbol base.
- `evals/profiles/`: un punto de la matriz rol × arnés × proveedor × flags (`claude`, `seed`, `repeat`, `roles_dir`, `[role_profile]`, `[flags]`). El repo solo trae perfiles falsos: `fake-host` (CI y corrida nocturna) y `fake-docker` (cada corrida en un contenedor de la imagen de test). La CLI real exige `claude = "cli"`, `AK_EVALS_ALLOW_REAL_MODEL=1` y `AK_EVALS_CLAUDE_BIN`; la decide el usuario.
- `evals/baseline/prices.toml`: la tabla congelada aprobada (H27, copia literal de `policies/prices.toml@f9a3277`). `evals/baseline/baseline.toml`: las cifras del baseline en forma legible por máquina; `baseline.md` las explica. Formato:

```toml
source = "docs/evals/baseline.md"
measured = "2026-10-.."
set_sha256 = "<huella del set, la del reporte>"
prices_sha256 = "<sha256 de evals/baseline/prices.toml>"

# Opcional: total del sistema entero (incluye roles sin casos y despertares ociosos).
[total]
weighted_per_delivered = 150000
success_rate = 0.75
cases = 20
delivered = 15
total_weighted = 2250000
idle_wakes = 4
idle_weighted = 450000

[roles.dev]
weighted_per_delivered = 120000
success_rate = 0.75
cases = 20
```

- Plantilla de caso comentado en `evals/case.toml.example` (no se carga como caso); `ak-evals baseline validate-set <dir>` valida un set entero y lista todos los errores juntos.

- Reproducibilidad: con `repeat ≥ 2` el reporte da la dispersión de tokens por rol entre repeticiones ((máx − mín) / mín) y `ak-evals` sale con 1 si supera el 10%.

## Informe del gate (`ak-evals gate`, T-29 / E9-S3)

`ak-evals gate [--baseline <archivo>] --dogfood <archivo> [--out <ruta.md>] [--json-out <ruta.json>]` (o `just gate --dogfood <archivo>`) compara de forma offline y determinista el período de dogfooding contra el baseline (`evals/baseline/baseline.toml` por defecto) y escribe `docs/evals/mvp-gate.md` (por defecto) y opcionalmente el JSON estructurado.

Tabla de decisión (`docs/status/plan-2026-12-17.md`):

- **Go**: costo por issue entregado `≤ 50 %` del baseline, tasa de éxito `≥` baseline, `idle_wakes == 0`, `orphan_containers == 0`.
- **Go condicionado**: tasa de éxito `≥` baseline, `idle_wakes == 0`, `orphan_containers == 0`, y costo en `(50 %, 75 %]` del baseline.
- **No-go**: tasa de éxito `<` baseline, o `idle_wakes > 0`, o `orphan_containers > 0`, o costo `> 75 %` del baseline.

Con varios roles (y `[total]` si ambos archivos lo declaran), se evalúa cada ámbito y el veredicto global es el peor (`No-go` > `Go condicionado` > `Go`). Todos los roles del baseline deben figurar en `--dogfood`; si `set_sha256` o `prices_sha256` difieren o faltan, se informa como advertencia. Formato estricto (`deny_unknown_fields`) de `--dogfood`:

```toml
source = "docs/evals/dogfooding.md"
period = "2026-12-26..2027-01-09"
set_sha256 = "<huella del set>"       # opcional; advierte si difiere del baseline
prices_sha256 = "<huella de precios>" # opcional; advierte si difiere del baseline
idle_wakes = 0                        # obligatorio; > 0 fuerza No-go
orphan_containers = 0                 # obligatorio; > 0 fuerza No-go
notes = "Dos semanas sobre Limceron"  # opcional

# Opcional: si tanto el baseline como el dogfooding declaran [total], también se evalúa.
[total]
weighted_per_delivered = 70000
success_rate = 0.80
cases = 20
delivered = 16

[roles.dev]
weighted_per_delivered = 60000
success_rate = 0.80
cases = 20
delivered = 16
```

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
- Experimentos A/B por rol (E13-S2, ADR-0073): un documento por palanca en `experiments/`; análisis en producción con `akctl experiment show <id>`.
- Los datos crudos no se editan; los reportes se regeneran con `just evals`.

## Definiciones del baseline (aprobadas 2026-10-05)

- **Issue entregado:** PR mergeado con CI en verde y sin revert en las 48 h siguientes. La misma definición vale para los verificadores (E8) y para el gate del MVP (E9-S3).
- **Tabla de precios:** se congela una tabla en `evals/baseline/prices.toml`, que entra por PR revisado, y el baseline se calcula con ella aunque después cambie `policies/prices.toml` (E5-S1). Si Paperclip no exporta por separado el cache write de 5 min y el de 1 h, se registra como limitación en `docs/evals/baseline.md`.
