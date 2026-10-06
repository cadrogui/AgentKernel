# ADR-0004 · Prefijo de prompt compilado por la plataforma, no por la herramienta

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Claude Code carga por defecto su system prompt, settings, CLAUDE.md, skills y schemas MCP. Medido en Paperclip: ~190k tokens de prefijo releídos en cada turno.

## Decisión
La plataforma compila el prompt en capas (L0 rol, L1 proyecto, L2 wake) y se lo entrega al arnés con `--setting-sources ""`, `--system-prompt-file`, `--allowedTools` mínimas y `--strict-mcp-config`. CLAUDE.md de los repos no se carga en los agentes; su contenido curado va en L1. Skills por divulgación progresiva; tools diferidas donde el proveedor lo soporte.

## Consecuencias
- L0 idéntica byte a byte por rol (invariante 4), lo que permite compartir el cache entre agentes del rol.
- Hay que verificar el tamaño del prefijo en cada bump de versión de la CLI (L-001).
