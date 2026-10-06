
## Riesgo aceptado 3a (QA, 2026-10-06)
La app es el router: con `consume_event('router', evento, '{"decision":"ignore"}')` puede silenciar un evento, y hoy nada distingue un resultado falso de uno real. Una variante equivalente es insertar antes que el router una fila `annotate` en `issue_events`. Se acepta como riesgo de la misma clase que el resto de la confianza en la app.

**Deuda con dueño (próxima tanda):**
- `consume_event` deja un evento de auditoría `bus.consumed` con la decisión;
- un reconciliador periódico re-enruta en seco una muestra de lo consumido con el router determinista y alerta si la decisión no coincide.
