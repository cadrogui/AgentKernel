# ADR-0007 · Autonomía total salvo acciones irreversibles (R3)

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Los agentes deben cumplir objetivos sin supervisión turno a turno. Pedir aprobación por cada cambio produce fatiga del aprobador y no escala; no pedirla nunca expone a pérdidas irreversibles.

## Decisión
Clases de riesgo R0–R3 clasificadas en código. R0–R2 corren en autonomía con verificadores, canary con rollback automático y circuit breakers. R3 (destrucción de datos, IAM, secretos, pérdida de historial git) exige aprobación humana atada al hash del artefacto; el timeout rechaza, nunca aprueba. Desconocido → R2. Las políticas viven en Cedar, versionadas, con fixtures en CI.

## Consecuencias
- El control vive en la infraestructura (PEP + broker), no en el prompt: un prompt inyectado no puede saltarse R3.
- Cambios en producción sin humano: el riesgo se gestiona con verificadores y rollback, y el gate del MVP mide la tasa de éxito.
- La lista R3 es política y se puede ampliar por PR.

## Enmienda (2026-12-20, T-10e)

Un rol de solo lectura puede tener R3 como `deny` directo en la política, tenga o no `approval_id` (hoy solo `auditor`, mediante `r3-denied-auditor` con motivo `r3_not_allowed` y exclusión en `r3-requires-approval`). Es más estricto que pedir aprobación humana y evita que un falso positivo del clasificador o un desliz del modelo corte la corrida y deje el issue una hora en `waiting_approval`. Generalizarlo a otro rol es sumar el rol en Cedar, no introducir un mecanismo nuevo en código.
