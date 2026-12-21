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
| S2b | E3-S1, E3-S3, E3-S5, E3-S6, E4-S1, E4-S2, E4-S5, E4-S6 | 37 | pendiente | Sandbox + driver A. E4-S6 (cuota proactiva, ADR-0033) es obligatoria antes de la primera corrida real sostenida |
| S3a | E5-S1, E5-S2, E5-S3, E6-S1, E6-S2, E4-S3, E4-S4, E4-S7, E5-S5 | 38 | pendiente | Ledger + políticas + decoradores. E4-S7 (failover crítico a la API, apagado por defecto, ADR-0035). E5-S5 (retiro de modelos, ADR-0036) |
| S3b | E6-S3, E6-S4, E6-S5, E3-S2, E3-S4, E7-S1, E7-S2, E7-S3, E5-S4 | 45 | pendiente | Broker + aprobaciones + Slack. Sobrecargado: E3-S4 y E5-S4 son candidatas a S4. E3-S2 en rama `e3s2` (2026-10-17, ADR-0048): inyección y revocación hechas; la renovación en caliente queda como E3-S2b a definir. E6-S3 y E7-S2 implementadas juntas el 2026-10-16 (rama `e6s3-e7s2`, ADR-0047). E5-S4 en rama `e5s4` (2026-10-17, ADR-0056): métricas por rol en `akctl stats` y digest diario `efficiency.daily` por el notificador común. E3-S4 en rama `e3s4` (2026-10-19, ADR-0057): herramientas largas en background (PEP → `awaiting_tool`, contenedor `ak-tool-*` sin credenciales, `tool.completed` reencola, resumen RTK en L2, log por la API); pendientes de revisión: `policies/long_tools.toml`, credenciales para herramientas y reuso del workspace |
| S3c | E7-S5, E7-S6, E7-S7 | 16 | pendiente | Estado visible del agente (con fatiga de avisos, latido del worker y `needs_human`), Telegram (solo avisos) y checkpoints (ADR-0033, ADR-0034). E7-S7 suma el estado final declarado (ADR-0036). E7-S7 en rama `e7s7` (2026-10-17, ADR-0053): checkpoints en vivo y `AK-STATUS`. E7-S6 en rama `e7s6` (2026-10-19, ADR-0061): `ak-telegram`, solo avisos, key `read` |
| S4 | E7-S4, E8-S1, E8-S2, E8-S3, E8-S4, E8-S5 | 32 | pendiente | Verificadores + objetivos |
| S4+ | E9-S3 | 5 | pendiente | Dos semanas de dogfooding y gate |

Salida de fase (gate, E9-S3): tokens ponderados por issue entregado ≤ 50% del baseline con la misma tasa de éxito; `wakes_idle_total == 0`. Go/no-go se registra aquí.

Fase 1 completa: 7 sprints (S1, S2a, S2b, S3a, S3b, S4, dogfooding), unas 14 semanas. Los sprints marcados como sobrecargados se recortan en la planificación real; el orden de dependencias es el que manda.

## Fase 2 · Ahorro de contexto y proveedores

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S5a | E10-S1, E10-S2, E10-S4, E10-S5, E13-S1 | 29 | pendiente (E10-S4 en la rama `e10s4`, ADR-0064) | Compilador de contexto + harness de evals. E10-S2 en la rama `e10s2` (ADR-0065): índice de skills en L0, cuerpo cercado bajo demanda por `Read`, `run_skill_loads` y `akctl skills promote --dry-run`. E10-S5 rediseñada: memoria sin LLM con procedencia (ADR-0037); implementada en la rama `e10s5` (2026-10-20, ADR-0068), en QA. E13-S1 hecha (2026-10-20, ADR-0063): `just evals <perfil>` con el `claude` falso; falta el baseline real (E0-S5) para la comparación |
| S5b | E11-S1, E10-S3, E12-S5 | 26 | pendiente (E12-S5 en la rama `e12s5`, ADR-0067; E11-S1 en la rama `e11s1`, ADR-0069: loop propio solo con `anthropic_api`, apagado por defecto; Bedrock/OpenAI-compatible quedan para otra historia) | Loop propio + tools diferidas + modelo del mundo. E10-S3 en rama `e10s3` (2026-10-20, ADR-0066): plan de herramientas por rol y capacidad del perfil (`[context.tools]`), CLI con subconjunto fijo y `ENABLE_TOOL_SEARCH=false`; el diferido real (`defer_loading`) llega con el loop propio |
| S6a | E11-S2, E11-S3, E11-S4, E12-S1, E12-S4 | 21 | pendiente (E11-S2 en la rama `e11s2`, ADR-0072: router de modelos por reglas, apagado por defecto) | Router, local, compactación, GitLab (E12-S1 hecha 2026-10-20, ADR-0071), hooks salientes |
| S6b | E10-S6, E12-S2, E12-S3, E13-S2 | 26 | pendiente (E12-S2 en la rama `e12s2`, ADR-0070; E13-S2 mecanismo en la rama `e13s2`, ADR-0073, sin datos reales) | Graphify, enriquecimiento, Teams (Python, en paralelo), A/B. E12-S2: paquete de incidente en L2 del primer wake (`[context] incident`), Prometheus y Loki acotados, ≤ 4k tokens |

Salida de fase: nueve experimentos A/B documentados en `docs/evals/` con decisión aplicada en `roles/`.

## Fase 3 · Cristalización, optimizador y UI

| Sprint | Historias | Puntos | Estado | Notas |
|---|---|---|---|---|
| S7 | E14-S1, E14-S2, E14-S4, E14-S5 | 26 | pendiente | |
| S8 | E14-S3, E14-S6, E11-S5, E8-S6 | 23 | pendiente | Sprint corto; absorber deuda de S7. E11-S5 (delegación medida, ADR-0034) necesita el gateway de S7. E8-S6 (revisión cruzada, apagada por defecto, ADR-0036) |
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
| 2026-10-08 | Requisitos nuevos del usuario (ADR-0033): cuota de 5 h proactiva con reanudación automática (E4-S6, sube a S2b), estado visible del agente con notificador común (E7-S5), avisos por Telegram (E7-S6) y checkpoints de corrida (E7-S7) en un sprint nuevo S3c. Señal: stream de la CLI + reintento, sin el endpoint no documentado de uso |
| 2026-10-08 | ADR-0034: endurecimientos tomados de Orca, Spotify Portal y OpenBot. E7-S5 sube a 8 puntos (fatiga de avisos, latido del worker, `needs_human`); E4-S6 suma la dosificación tras una pausa; nueva E3-S6 en S2b (guarda de `Read` y aislamiento de red); nueva E11-S5 en fase 2 (delegación medida); E13-S2 suma dos experimentos |
| 2026-10-08 | ADR-0035 (ideas de OmniRoute, sin usar su código): estados de cuota honestos (`unknown` no es `exhausted`) en E4-S6; el breaker de E5-S3 solo cuenta fallas del agente (la rama actual cuenta `UsageLimit` y bloquearía la reanudación automática: corregir antes del merge); nueva E4-S7 en S3a (failover crítico a la API, apagado por defecto); E13-S2 suma la salida concisa |
| 2026-10-08 | ADR-0036 (ideas de gstack, sin instalarlo): `AK-STATUS` como estado final declarado (E7-S7 sube a 5), E5-S5 chequeo semanal de retiro de modelos (S3a), E8-S6 revisión cruzada con otro modelo apagada por defecto (S8); los borradores `dev`, `reviewer` y `security` suman escalera de reutilización, deriva de alcance, verificación de hallazgos y STRIDE |
| 2026-10-08 | ADR-0037 (ideas de claude-mem, sin usarlo): E10-S5 rediseñada (3 → 5 pts) como memoria sin LLM, tipada y con procedencia, instantánea de solo lectura + outbox validado, recuperación en tres capas (índice, timeline, detalle) y purga humana; apagada por defecto y medida en E13-S2 (nueve experimentos) |
| 2026-10-17 | E4-S4 (S3a) en rama `e4s4`: política resume vs handoff (ADR-0051), handoff en toda corrida con `HandoffDecorator`; resume solo en modo host y sin verificar todavía con la CLI real (H20) |
| 2026-12-17 | Se retoma tras dos meses. Las columnas "Estado" de arriba están desfasadas: en `main` están las fases 0 y 1 completas salvo E0-S5 y E9-S3, y 13 de 17 historias de la fase 2. `docs/status/revision-humana.md` quedó resuelto por delegación y se propone `docs/status/plan-2026-12-17.md` (primera corrida real, auditoría de Limceron, huecos funcionales, baseline y gate); espera el visto bueno del usuario |
| 2026-12-18 | Primera corrida con el modelo real (C-05 del plan): issue de humo en `done`, rol `dev`, docker, CLI 2.1.292. Resultados y tres diferencias con el `claude` falso en `docs/evals/primera-corrida.md`. El plan sigue en ejecución; avance en `docs/status/sprint-0.md` |
| 2026-12-18 | Etapa 1 del plan cerrada: dos corridas reales en `done`, cache entre corridas confirmado (4.171 tokens ponderados contra 14.075) y las dos diferencias con el `claude` falso corregidas (T-C05a, T-C05b). Sigue la etapa 2: auditoría de Limceron, empezando por T-04 |
| 2026-12-20 | Auditoría real de Limceron (C-06 del plan) entregada: cinco áreas en `done` con el rol `auditor`, 110 hallazgos (4 críticos, 30 altos), 3,6 millones de tokens ponderados y la cuota semanal de 16 % a 19 %. Tres ajustes de política y de rol en el camino (T-10c, T-10d, T-10e; H46, H47 y H51 de `docs/status/revision-humana.md`). Detalle en `docs/evals/auditoria-limceron.md`. Falta C-07 (elegir los hallazgos del set del baseline) para cerrar la etapa 2 |
| 2026-12-20 | Set del baseline armado (C-07 del plan): `evals/issues-limceron/` con 30 casos del rol `dev` sacados de la auditoría, cada uno con un `verify_cmd` que falla sobre el commit base de Limceron y pasa con el arreglo (`scripts/evals-limceron-check.sh`). Con esto la etapa 2 queda cerrada salvo tres tareas chicas (T-09d, H44, mantenimiento de espejos). Sigue la etapa 3: parada de emergencia, publicar PRs y endurecimiento |
| 2026-12-20 | Etapa 2 del plan cerrada: el guardado de la rama cubre también las herramientas largas (T-09d), el worker limpia temporales y mantiene el espejo al arrancar (T-09f) y el commit guardado se ve en la API (T-09e). `main` en 1367 tests pasados. Sigue la etapa 3, empezando por el ADR-0075 de la parada de emergencia |
| 2026-12-20 | Etapa 3 empezada: ADR-0075 de la parada de emergencia aceptado (C-08). La implementan T-11, T-12, T-13a y T-13b |
| 2026-12-21 | Parada de emergencia completa (ADR-0075; T-11, T-12, T-13a, T-13b): `akctl halt` frena el despacho y corta corridas, verificadores y herramientas largas. `main` en 1406 tests pasados. Sigue el bloque "Publicar" de la etapa 3, empezando por el escaneo de secretos (T-14) |
