# Referencia: Paperclip

Notas de la revisión del repo `paperclipai/paperclip` (clonado el 2026-09-30) y de sus issues. Sirve para no repetir su diseño donde gasta tokens y para copiar lo que sí funciona.

## Qué es

Servidor Node.js con UI React que orquesta agentes como una empresa: organigrama, metas, presupuestos, gobernanza. No ejecuta el LLM; cualquier runtime que reciba un heartbeat se integra. MIT.

## Arquitectura (observada en el código)

- Monorepo TypeScript: Express + Drizzle + better-auth sobre Postgres embebido; UI React + Vite + TanStack Query; CLI de onboarding.
- 12 adapters (Claude Code, Codex, Cursor, Gemini, OpenCode, OpenClaw, entre otros). El de Claude lanza la CLI headless con `--resume`, `--append-system-prompt-file` y `--mcp-config`, o vía ACP.
- Ciclo: timer → wake → el agente consulta su inbox por API → si está vacío, termina. Si hay trabajo: checkout atómico del issue, trabajo, comentario, reporte de costos.
- Presupuestos con aviso al 80% y pausa al 100%.
- Tamaño: ~1,17 M de líneas TS sin tests, 224 tablas, 289 migraciones. `heartbeat.ts` solo tiene 30k líneas.

## Dónde gasta tokens (issue #3401, mediciones reales)

- Un heartbeat sin trabajo: ~180k tokens de input, ~1,9 M cacheados, ~13k de salida; unos diez turnos releyendo un prefijo de ~190k (system prompt, skills, settings, schemas MCP), 48 veces al día.
- En una empresa de 11 agentes, los 5 casi ociosos se llevaron el 66% del contexto y entregaron el 6% de los issues. El peor: 859,6 M de tokens de contexto en 8 días sin entregar ninguno.
- Mitigaciones opt-in poco documentadas: `skipTimerWhenNoActionableWork` (apagada por defecto), topes diarios de corridas y de costo.
- Baseline medido: 6,7 M de contexto por issue entregado; 4,5 M en una organización más plana con rutinas programadas.

Causa de diseño: el agente es una caja negra. Paperclip controla lo que agrega al prompt, no el system prompt ni las tools de la CLI. El ADR de su runner mantiene esa separación.

## Lo que vale la pena copiar

- Checkout atómico de issues y reporte de costos por corrida.
- Decisiones humanas guardadas como ejemplos de entrenamiento (`decision_training_examples`): útil para afinar políticas.
- Separación entre módulos de plataforma (en proceso, confiables) y plugins de terceros (fuera de proceso, con manifiesto de capacidades).

## Lo que no se copia

- El heartbeat que despierta al LLM (ADR-0003).
- Dejar el prefijo en manos de la herramienta (ADR-0004).
- Aprobaciones solo de gobierno (contratar, estrategia) sin control por acción (ADR-0007).
- Chat conversacional con agentes como interfaz principal.

## Control plane de Paperclip (si se integra con una instancia existente)

Si alguna tarea escribe en un control plane de Paperclip: toda escritura lleva `Authorization: Bearer $PAPERCLIP_API_KEY` (sin él responde 404 engañoso) y el comentario va en `body`, no `content`. Ver L-005.
