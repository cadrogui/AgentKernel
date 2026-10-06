# LEARNINGS.md

Laboratorio de reglas. `CLAUDE.md` es la doctrina; esto es donde se prueban. Leer antes de cualquier tarea no trivial.

## Template de entrada

```
### L-NNN · <título corto> · <fecha ISO> · estado: ACTIVA | PROMOVIDA | DEPRECATED
- Síntoma: qué falló o qué se hizo mal.
- Causa raíz: la causa real, no la superficial.
- Regla: instrucción ejecutable para la próxima vez.
- Trigger: cómo reconocer la situación.
- Aplicaciones: N (al llegar a 3 estables, promover a CLAUDE.md y marcar PROMOVIDA).
- Si DEPRECATED: evidencia que la invalidó.
```

## Precargadas desde la fase de diseño

Estas no son errores cometidos en este repo; son trampas conocidas de las herramientas que usamos. Se cargan con la misma estructura para que apliquen desde el sprint 0.

### L-001 · Claude Code carga settings aunque se pida lo contrario · 2026-10-05 · estado: ACTIVA
- Síntoma: el prefijo del prompt sale mucho más grande de lo esperado (skills, CLAUDE.md del usuario, MCP de usuario adentro).
- Causa raíz: una versión del Agent SDK ignoraba `setting_sources=[]` y la CLI cargaba los settings por defecto. Ya corregido, pero el comportamiento depende de la versión.
- Regla: fijar la versión de la CLI en `infra/versions.toml` y verificar con el ledger que el prefijo L0 queda bajo el umbral del rol en cada actualización de versión (E4-S2).
- Trigger: cualquier bump de versión de Claude Code CLI o del Agent SDK.
- Aplicaciones: 0

### L-002 · El cache compartido por rol se rompe con bytes variables · 2026-10-05 · estado: ACTIVA
- Síntoma: cache hit ratio bajo aunque todos los agentes del rol usan "el mismo" prompt.
- Causa raíz: cualquier byte distinto al inicio (timestamp, id de sesión, orden de tools, hash por conversación que inyecta Claude Code en su system prompt) invalida el prefijo compartido.
- Regla: L0 se construye desde plantillas sin datos variables y se verifica por hash (E10-S1); con el driver CLI, medir el ratio real y no asumirlo.
- Trigger: ratio de cache < umbral del rol o dos agentes del mismo rol con hashes de L0 distintos.
- Aplicaciones: 0

### L-003 · El filtro de Terraform de RTK corta el final del plan · 2026-10-05 · estado: ACTIVA
- Síntoma: el agente no ve el resumen final del plan ni algunos cambios destructivos.
- Causa raíz: `terraform-plan.toml` de RTK trunca a 80 líneas conservando el inicio.
- Regla: usar el filtro propio con `keep_lines_matching` (destroy, replace) y `tail_lines` para el resumen (E3-S3). Nunca confiar en el filtro por defecto para R3.
- Trigger: cualquier comando `terraform plan` o `terraform apply` dentro del sandbox.
- Aplicaciones: 0

### L-004 · Esperar a un humano con una sesión abierta quema tokens · 2026-10-05 · estado: ACTIVA
- Síntoma: una corrida en espera de aprobación sigue consumiendo turnos o mantiene contexto vivo.
- Causa raíz: la espera se modela dentro de la sesión del agente en vez de como estado del kernel.
- Regla: la corrida termina con una solicitud estructurada y sale; la decisión humana es un evento que despierta en frío con handoff (E6-S3).
- Trigger: cualquier acción R3 o cualquier pregunta al humano desde un agente.
- Aplicaciones: 0

### L-005 · Un 404 del control plane puede ser un 401 disfrazado · 2026-10-05 · estado: ACTIVA
- Síntoma: escrituras a una API responden 404 y se pierde tiempo buscando el recurso.
- Causa raíz: APIs que ocultan recursos cuando falta auth. Vino de la experiencia con el control plane de Paperclip.
- Regla: nuestra API distingue 401, 403 y 404 explícitamente (E9-S1); al integrar APIs externas, probar primero con auth antes de concluir que el recurso no existe.
- Trigger: 404 inesperado en una escritura.
- Aplicaciones: 0

### L-006 · El benchmark no mide lo que importa · 2026-10-05 · estado: ACTIVA
- Síntoma: una herramienta promete "90% de ahorro" y el ledger no lo refleja.
- Causa raíz: RTK mide reducción de la salida de bash en bytes/4, no de la factura; Graphify mide precisión, no tokens.
- Regla: toda palanca de ahorro entra con una hipótesis medible en tokens ponderados por issue entregado y se valida con el harness de evals (E13) antes de quedar por defecto.
- Trigger: propuesta de activar una herramienta "porque ahorra tokens".
- Aplicaciones: 0
