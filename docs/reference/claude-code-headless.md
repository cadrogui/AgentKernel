# Referencia: Claude Code headless como arnés

Cómo la plataforma usa la CLI de Claude Code sin heredar su contexto por defecto. Las flags cambian entre versiones: antes de implementar E4-S2, verificar cada una contra `claude --help` de la versión fijada en `infra/versions.toml` y registrar diferencias aquí.

## Invocación de referencia

```text
claude -p \
  --output-format stream-json --verbose \
  --system-prompt-file /ak/prompt/l0_l1.txt \
  --append-system-prompt-file /ak/prompt/l2.txt \
  --setting-sources "" \
  --settings /ak/settings.json \
  --allowedTools "Bash,Read,Edit,Write,Grep,Glob" \
  --mcp-config /ak/mcp.json --strict-mcp-config \
  --model <modelo del perfil> \
  --max-turns <según rol> \
  [--resume <session_id>] \
  "<instrucción de la tarea>"
```

Notas:
- `--setting-sources ""` evita cargar settings de usuario y de proyecto (ahí viven CLAUDE.md, skills y MCP ajenos). Los settings que sí queremos (hooks de RTK y del PEP) van por `--settings` explícito. Verificar que ambas flags conviven en la versión fijada; si no, generar un `HOME` aislado en el sandbox con solo nuestros settings.
- El modo de permisos debe evitar prompts interactivos dentro del sandbox; el control real es el hook PreToolUse que llama a `akctl policy check` (E6-S5).
- `--max-turns` es el último freno; el presupuesto del ledger actúa antes.

## Uso por turno (stream-json)

- Eventos `assistant`: `message.usage` con `input_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens`, `output_tokens`.
- Evento `result`: totales, `total_cost_usd` (orientativo), `num_turns`, `duration_ms`, `session_id`.
- El `Usage` canónico suma los turnos; el test de E4-S2 verifica que coincide con el `result`.

## Qué no controla la plataforma con este arnés

- Breakpoints de cache y TTL: los decide la CLI. Por eso aquí solo ayuda la agrupación por rol (ADR-0005).
- Un hash por conversación en el system prompt de la CLI, reportado por una auditoría independiente, rompería el cache compartido entre agentes del mismo rol. Medir el ratio real (E10-S4); si se confirma, el loop propio (E11-S1) es el camino para los roles de alto volumen.

## Suscripción

- `claude -p` y el Agent SDK cuentan contra el plan de suscripción mientras Anthropic no cambie la política (en junio de 2026 pausó un cambio anunciado y avisará antes de retomarlo).
- Uso interno solamente: Anthropic no permite ofrecer el login de claude.ai ni sus límites a terceros. El perfil `subscription` está restringido al tenant interno en la fábrica (E4-S1).

## Skills

- Al inicio entran solo nombre y descripción de cada skill; el cuerpo se carga al activarse. Mantener el set de skills fijo por rol para no romper L0.
- En el Agent SDK, `skills` y `plugins` permiten cargar skills desde rutas propias con `setting_sources=[]` (solo relevante para E19-S1).
