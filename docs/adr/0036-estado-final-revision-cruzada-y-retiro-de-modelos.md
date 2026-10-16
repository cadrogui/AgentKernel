# ADR-0036 · Estado final declarado, revisión cruzada y chequeo de retiro de modelos

Estado: aceptada · Fecha: 2026-10-08

## Contexto
El 2026-10-08 se analizó gstack (`garrytan/gstack`, MIT): skills de Claude Code interactivo para revisar, hacer QA, auditar seguridad y publicar. **No se instala en el sandbox**, por tres motivos:
- cada skill pesa entre 30 y 136 KB (de 10 a 35 mil tokens por invocación);
- se autoactualiza cada hora y su `gstack-skill-start` emite instrucciones dinámicas que el modelo debe seguir: un canal remoto de instrucciones que rompe el invariante 4 y es un riesgo de cadena de suministro;
- está pensado para una persona presente (preguntas y un navegador con sesiones reales).

Mikel pidió adaptar lo que tuviera sentido. La metodología de revisión entró en los borradores de roles (D6; ver `roles/ORIGEN-agency-agents.md`). Este ADR cubre lo que toca la plataforma.

## Decisión

### 1. Estado final declarado por el agente (E7-S7)
- Regla de plataforma en la sección `rules` de L0, idéntica para todos los roles (invariante 4): el agente termina con una sola línea `AK-STATUS: <estado> — <motivo en una oración>`.
- Los estados posibles son `done`, `done_with_concerns`, `blocked` y `needs_context`. La idea sale del "Completion Status Protocol" de gstack.
- La extracción es la misma que la de checkpoints y `AK-NEEDS-HUMAN` (ADR-0033 §4, ADR-0034 §4): la última línea válida de la corrida, hasta 300 caracteres, con la redacción del entorno, tratada como dato de terceros.
- **La autoridad sigue siendo el verificador.** El estado declarado solo informa y ahorra:

| Declarado | Efecto |
|---|---|
| `done` | Pasa al verificador, como hoy. |
| `done_with_concerns` | Pasa al verificador **y** el motivo sale como aviso en tiempo real (`run.concerns`), aunque el verificador apruebe. |
| `blocked` | No pasa al verificador. Termina con `agent_blocked`: cuenta un intento, cuenta para el breaker (es falla del agente, ADR-0035 §2) y se avisa. Ahorra la verificación de algo que el propio agente sabe roto. |
| `needs_context` | Igual que `AK-NEEDS-HUMAN` (ADR-0034 §4), detrás de la misma opción `allow_needs_human`; sin la opción, se trata como `blocked`. |
| Sin línea | Pasa al verificador y se cuenta en `missing_status_total{role}` (es una métrica de calidad del rol en evals). |

- Un `done` que el verificador rechaza se registra como `status_mismatch` y es la señal principal de sobreconfianza del rol. Va a los evals (E13) y al digest.

### 2. Revisión cruzada con otro modelo (E8-S6) — apagada por defecto
- Es un verificador más del framework de E8-S1 (`kind = "cross_review"`), configurable por rol y clase de riesgo.
- Corre un modelo **distinto** del que hizo el cambio (otro proveedor u otra familia), a través del gateway (E14-S5) con asiento en el ledger atribuido a la corrida. Recibe el diff, el issue y el veredicto de los demás verificadores, y devuelve hallazgos con confianza (formato del charter de `reviewer`).
- **"El acuerdo entre modelos es señal, nunca permiso"** (de gstack):
  - la revisión cruzada solo puede rechazar o pedir cambios, nunca aprobar algo que otro verificador rechazó;
  - nunca reemplaza la aprobación humana de R3 (invariante 6);
  - sus hallazgos entran a la próxima corrida como dato en L2.
- Se activa solo por rol y clase de riesgo, después de un resultado favorable en E13-S2 (que mida los defectos encontrados contra el costo).

### 3. Chequeo de retiro de modelos (E5-S5)
- Es una tarea periódica semanal, sin LLM, en `ak-server`. Compara cada modelo usado en `policies/prices.toml` y en los perfiles de `AK_ROLES_DIR` contra una fuente oficial de deprecaciones.
- La fuente es la página oficial de deprecaciones de modelos de Anthropic. La URL y el formato quedan fijados en `infra/versions.toml`, que es protegido.
- Emite `model.retirement_scheduled` con el modelo, la fecha y quién lo usa: aviso en tiempo real si faltan 30 días o menos, y en el digest si falta más.
- **Nunca cambia de modelo solo.** Precios y roles entran por PR humano (invariante 7). La tarea solo avisa y abre un issue de mantenimiento para el humano.
- Ventanas perdidas: si no pudo correr, corre una vez al volver (ADR-0034 §3).
- Si la fuente no responde o cambia de formato, emite `model.retirement_check_failed`, una vez por episodio. No reporta "sin novedades" cuando no pudo leer (estados honestos, ADR-0035 §1).
- Motivo: H2 (retiro de Haiku 4.5 desde el 2026-10-15) se detectó a mano.

## Consecuencias
- La sección `rules` de L0 suma la regla `AK-STATUS` (junto a `AK-CHECKPOINT` y `AK-NEEDS-HUMAN`) y se regenera el golden. Cuesta unos 60 tokens de prefijo cacheado por rol.
- E7-S7 crece a 5 puntos (estado final). Nacen E8-S6 (5 puntos, depende de E14-S5, fase 3) y E5-S5 (2 puntos, S3a). E13-S2 suma un experimento (revisión cruzada), ocho en total.
- Eventos nuevos: `run.concerns`, `model.retirement_scheduled` y `model.retirement_check_failed`, con su regla en el router y entrada en `known_events.json`. El `run.status_mismatch` va como métrica, no como evento.
- `ak-server` gana una salida de red a la fuente oficial de deprecaciones: es plano de control, no llama a ningún LLM y `lint-arch` sigue en verde.

## Nota de implementación de §3 (E5-S5, 2026-10-15)
- Formato fijado: `anthropic-model-status-md-v1`, la tabla "Model status" de `https://platform.claude.com/docs/en/about-claude/model-deprecations.md` (columnas `API model name | Current state | Deprecated | Tentative retirement date`; fechas `Month D, YYYY`, con o sin "Not sooner than"). Una tabla ausente, vacía o con una fecha ilegible es formato desconocido.
- La sección queda **pendiente de PR humano** en `infra/versions.toml` (protegido); el agente no la escribió. Propuesta:
  ```toml
  [model-deprecations]
  url = "https://platform.claude.com/docs/en/about-claude/model-deprecations.md"
  format = "anthropic-model-status-md-v1"
  ```
  Mientras falte, cada episodio emite un `model.retirement_check_failed` (`not_configured`).
- Un modelo activo con un piso "not sooner than" a más de 30 días no es un retiro anunciado y no se avisa; uno no activo con fecha sí (digest si faltan más de 30 días).
- Se suma `model.retirement_checked` (marca de corrida y cierre del episodio de fallas), que no es un "sin novedades" porque solo existe si la fuente se leyó.
- El "issue de mantenimiento para el humano" no es un issue de la plataforma: un issue despierta a un agente (invariante 2) y el cambio de modelo es humano (invariante 7). El aviso es el propio evento, con `payload.action` y los roles afectados, por Slack o un hook saliente. Un ticket en el tracker del humano queda para cuando exista ese canal (E7).
