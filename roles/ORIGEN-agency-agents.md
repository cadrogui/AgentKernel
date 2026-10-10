# Origen de los borradores de rol destilados de agency-agents

Estado: BORRADOR, pendiente de revisión humana (invariante 7). Fecha: 2026-10-08.

## Fuente

- Repositorio: <https://github.com/msitarzewski/agency-agents>
- Commit: `f99f6aa910a442b0197b768ce0ea7751e35e2060` (2026-10-07)
- Licencia: MIT, "Copyright (c) 2025 AgentLand Contributors"

Los charters son una destilación en español escrita para AgentKernel, no una copia. Si en la revisión se decide pegar texto literal de los originales, hay que incluir el aviso de licencia MIT junto al texto copiado.

## Correspondencia

| Borrador | Archivos de origen (en ese commit) | Tamaño de origen | Charter |
|---|---|---|---|
| `dev.toml.example` | `engineering/engineering-backend-architect.md`, `testing/testing-test-automation-engineer.md` | ~24 KB | ~380 tokens |
| `sre.toml.example` | `engineering/engineering-sre.md`, `engineering/engineering-incident-response-commander.md`, `engineering/engineering-devops-automator.md` | ~38 KB | ~320 tokens |
| `reviewer.toml.example` | `engineering/engineering-code-reviewer.md`, `testing/testing-reality-checker.md` | ~14 KB | ~340 tokens |
| `security.toml.example` | `security/security-appsec-engineer.md`, `security/security-ai-generated-code-auditor.md`, `security/security-secrets-credential-engineer.md` | ~60 KB | ~375 tokens |

Los tokens son una estimación de 4 caracteres por token. Los cuatro roles entran en el presupuesto por defecto de L0 (4000) y en el tope de 15k de L0+L1: lo verifican `role_drafts_from_agency_agents_are_loadable` (`crates/drivers/tests/factory.rs`) y `default_roles_compile_l0_plus_l1_within_15k` (`crates/context/tests/compiler.rs`).

## Criterio de destilación

Qué se tomó:
- Las secciones "Critical Rules", "Core Mission" y "AUTOMATIC FAIL", reescritas como instrucciones para un agente sin humano en la conversación.

Qué se descartó en todos los casos:
- Identidad, personalidad, "vibe", emoji y estilo de comunicación. No le aportan nada a un agente headless y ocupan prefijo en cada turno.
- Ejemplos de código y comandos de un stack concreto (Laravel, Playwright, Supabase, Next.js). Son datos de proyecto: si hacen falta, van a L1/L2 o a una skill, nunca a L0 (invariante 4).
- Las "métricas de éxito" de producción (p95, uptime, MTTR, metas trimestrales). No son verificables por corrida. El éxito lo decide el verificador (`verify_command`, objetivos de E8).
- Las prácticas organizacionales humanas: guardias, talleres, champions, encuestas, comunicación con stakeholders.

Adaptaciones a AgentKernel:
- `sre`: la clasificación SEV1–4 del original se reemplaza por la de riesgo R0–R3 de la plataforma; R3 espera aprobación humana (invariante 6).
- `security`: se quitó "los secretos nunca van en variables de entorno", que choca con la inyección efímera del broker (invariante 5). Se mantuvo "nunca imprimir el valor de un secreto".
- `reviewer` y `security` no tienen `Edit` ni `Write`: informan, no corrigen (como el auditor de origen).

## Qué decide el humano

1. Si los charters reflejan cómo querés que trabaje cada rol (texto, tono, reglas).
2. `verify_command` de cada rol (quedó comentado a propósito).
3. Modelo y `max_turns` de cada perfil (hoy están copiados del demo).
4. Si `reviewer` y `security` se usan ya o esperan a que haya una forma de encadenar issues (revisión tras un cambio de `dev`).
5. Para pasar uno a uso real: copiarlo a `roles/<nombre>.toml` en un PR revisado.

## Candidatos a skills (E10-S2, no incluidos)

Las secciones largas de proceso y ejemplos de los originales sirven como cuerpos de skills de carga diferida: solo nombre y descripción en L0, el cuerpo a pedido. Candidatos: proceso de migraciones con expandir y contraer (backend-architect), triage de tests inestables (test-automation-engineer), respuesta a un secreto filtrado (secrets-credential-engineer), postmortem sin culpables (incident-response-commander). Esperan al formato de skills de E10-S2.

## Experimento propuesto (E13-S2)

Comparar la persona original completa contra el charter destilado, con el mismo set de issues de `evals/issues/`, midiendo tokens ponderados por issue y tasa de éxito del verificador. Hipótesis: la persona cuesta varias veces más prefijo y no mejora el éxito. Si se confirma, queda registrada con datos la decisión de no usar personas.

## Agregados de gstack (2026-10-08)

Ideas destiladas (no copiadas) de garrytan/gstack, licencia MIT (`review/SKILL.md`, `cso/`, `agents-digest/gstack-AGENTS.md`), ADR-0036:
- `dev`: la "escalera de reutilización" (repo, biblioteca estándar, función nativa de la plataforma, dependencia ya instalada) y arreglar los bugs en la causa compartida.
- `reviewer`: detección de deriva de alcance (lo que falta y lo que sobra respecto del issue), verificación de cada hallazgo antes de emitirlo y confianza explícita por hallazgo.
- `security`: STRIDE por frontera de confianza, con OWASP Top 10 como lista de control.

Se descartó: las skills completas (de 30 a 136 KB cada una, entre 10 y 35 mil tokens por invocación), la autoactualización con instrucciones dinámicas, la telemetría, las preguntas al usuario y el navegador con sesiones reales. El estado final de la corrida (`AK-STATUS`) no va en los charters: es una regla de plataforma en la sección `rules` de L0 (ADR-0036).
