# ADR-0009 · RTK como capa obligatoria de compresión de salida

Estado: aceptada · Fecha: 2026-10-05

## Contexto
Cada salida de herramienta queda en el historial y se relee en cada turno. RTK (Rust, Apache 2.0) reescribe comandos y comprime su salida con filtros declarativos.

## Decisión
RTK va en la imagen del sandbox con el hook PreToolUse activo, versión fijada, y un filtro propio para Terraform que conserva `destroy`/`replace` y el resumen final. Su efecto se mide en el ledger (`rtk_bytes_saved`) y en el A/B de la fase 2.

## Consecuencias
- Solo actúa sobre Bash; la exploración debe ir por Bash y Read se reserva para lo que se va a editar.
- El store de recall guarda salidas crudas: vive dentro del sandbox de cada corrida.
