---
name: incident-triage
description: Pasos para clasificar una alerta, juntar evidencia y decidir si se corrige, se escala o se cierra.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# incident-triage

## Cuándo usarla

Pasos para clasificar una alerta, juntar evidencia y decidir si se corrige, se escala o se cierra.

## Pasos

1. Leé la alerta completa y anotá servicio, entorno y hora.
2. Buscá cambios recientes en el servicio afectado.
3. Mirá métricas de error y latencia antes y después del inicio.
4. Si el impacto es alto, escalá antes de investigar más.
5. Dejá en el resumen qué viste, qué hiciste y qué falta.

## Errores frecuentes

- Saltear el paso 1: leé la alerta completa y anotá servicio, entorno y hora.
- Saltear el paso 2: buscá cambios recientes en el servicio afectado.
- Saltear el paso 3: mirá métricas de error y latencia antes y después del inicio.
- Saltear el paso 4: si el impacto es alto, escalá antes de investigar más.
- Saltear el paso 5: dejá en el resumen qué viste, qué hiciste y qué falta.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
