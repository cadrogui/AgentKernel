# Roadmap vivo

Se actualiza al cerrar cada sprint, al planificar uno nuevo o al reordenar los futuros. El detalle de cada historia está en `docs/BACKLOG.md`. Sprints de dos semanas; capacidad de referencia 20–25 puntos.

Estado: `pendiente` · `en curso` · `cerrado` · `descartado`.

## Fase 0 · Fundaciones y baseline

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S0 | E0-S1, E0-S2, E0-S3, E0-S4, E0-S5, E0-S6 | 22 | en curso | 2026-10-05 → 2026-10-16. E0-S5 corre en paralelo (manual, una semana). Tablero en `docs/status/sprint-0.md` |

Salida de fase: baseline documentado en `docs/evals/baseline.md`.

## Fase 1 · MVP

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S1 | E1-S1, E1-S2, E1-S3, E1-S4, E1-S5, E2-S1 | 24 | pendiente | |
| S2a | E2-S2, E2-S3, E2-S4, E2-S5, E2-S6, E9-S1, E9-S2 | 39 | pendiente | Scheduler + API/CLI. Sobrecargado: si no cierra, E2-S6 pasa a S2b |
| S2b | E3-S1, E3-S3, E3-S5, E4-S1, E4-S2, E4-S5 | 29 | pendiente | Sandbox + driver A |
| S3a | E5-S1, E5-S2, E5-S3, E6-S1, E6-S2, E4-S3, E4-S4 | 33 | pendiente | Ledger + políticas + decoradores |
| S3b | E6-S3, E6-S4, E6-S5, E3-S2, E3-S4, E7-S1, E7-S2, E7-S3, E5-S4 | 45 | pendiente | Broker + aprobaciones + Slack. Sobrecargado: E3-S4 y E5-S4 son candidatas a S4 |
| S4 | E7-S4, E8-S1, E8-S2, E8-S3, E8-S4, E8-S5 | 32 | pendiente | Verificadores + objetivos |
| S4+ | E9-S3 | 5 | pendiente | Dos semanas de dogfooding y gate |

Salida de fase (gate, E9-S3): tokens ponderados por issue entregado ≤ 50% del baseline con la misma tasa de éxito; `wakes_idle_total == 0`. Go/no-go se registra aquí.

Fase 1 completa: 7 sprints (S1, S2a, S2b, S3a, S3b, S4, dogfooding), unas 14 semanas. Los sprints marcados como sobrecargados se recortan en la planificación real; el orden de dependencias es el que manda.

## Fase 2 · Ahorro de contexto y proveedores

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S5a | E10-S1, E10-S2, E10-S4, E10-S5, E13-S1 | 27 | pendiente | Compilador de contexto + harness de evals |
| S5b | E11-S1, E10-S3, E12-S5 | 26 | pendiente | Loop propio + tools diferidas + modelo del mundo |
| S6a | E11-S2, E11-S3, E11-S4, E12-S1, E12-S4 | 21 | pendiente | Router, local, compactación, GitLab, hooks salientes |
| S6b | E10-S6, E12-S2, E12-S3, E13-S2 | 26 | pendiente | Graphify, enriquecimiento, Teams (Python, en paralelo), A/B |

Salida de fase: cuatro experimentos A/B documentados en `docs/evals/` con decisión aplicada en `roles/`.

## Fase 3 · Cristalización, optimizador y UI

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S7 | E14-S1, E14-S2, E14-S4, E14-S5 | 26 | pendiente | |
| S8 | E14-S3, E14-S6 | 13 | pendiente | Sprint corto; absorber deuda de S7 |
| S9 | E15-S1, E15-S2, E16-S1 (inicio) | 26 | pendiente | |
| S10 | E16-S1 (cierre) | — | pendiente | |

Salida de fase: `crystallization_rate` medida sobre alertas y fallos de CI; al menos un procedimiento promovido en producción no-crítica.

## Fase 4 · SaaS

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S11+ | E17-S1, E17-S2, E18-S1, E19-S1 (si hace falta) | 39 | pendiente | Depende del gate comercial |

## Riesgos abiertos

- Que Paperclip mejore su heartbeat upstream y el baseline deje de ser representativo: repetir E0-S5 antes del gate del MVP.
- Que recortar contexto baje la tasa de éxito: por eso el gate mide ambas cosas.
- Que las flags de Claude Code CLI cambien entre versiones: `infra/versions.toml` y el test de prefijo de E4-S2.
- Que la política de uso de la suscripción cambie: el perfil `subscription` es solo interno y el loop propio (E11-S1) es el camino para todo lo demás.

## Historial de cambios

| Fecha | Cambio |
|---|---|
| 2026-10-05 | Roadmap inicial a partir del backlog v1 |
| 2026-10-05 | S0 pasa a en curso; E0-S1 asignada al agente coder |
| 2026-10-06 | S0: E0-S1, E0-S2, E0-S3 y E0-S6 cerradas y mergeadas (QA ok). E0-S4 en curso; E0-S5 pendiente (usuario). A pedido del usuario se adelanta el código del esqueleto vertical (E1-S1, E2-S3, E2-S5, E4-S1, E4-S2, E4-S5, E5-S1), probado con un `claude` falso y sin ejecutar el modelo real; la primera corrida real espera la decisión del usuario sobre dónde ejecutar |
| 2026-10-06 | Esqueleto vertical en main: E1-S1, E2-S3, E2-S5, E4-S1, E4-S2, E4-S5 y E5-S1, más la integración (worker, verificador mínimo provisional, `akctl`), con ADR-0018. Fuera del esqueleto siguen pendientes las partes de esas historias que no se cubrieron (soak real de 24 h, handoff de max_turns E4-S4, hook RTK E3-S3). La primera corrida real espera la decisión del usuario |
