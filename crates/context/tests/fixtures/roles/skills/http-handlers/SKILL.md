---
name: http-handlers
description: Cómo agregar un endpoint HTTP con axum y utoipa, con auth por scope, errores tipados y test de contrato.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# http-handlers

## Cuándo usarla

Cómo agregar un endpoint HTTP con axum y utoipa, con auth por scope, errores tipados y test de contrato.

## Pasos

1. Declará la ruta y la anotación `utoipa::path` con todas las respuestas.
2. Validá el scope antes de tocar la base.
3. Devolvé 404 para recursos de otro tenant, nunca 403.
4. Regenerá el OpenAPI versionado.
5. Agregá el caso al test de contrato.

## Errores frecuentes

- Saltear el paso 1: declará la ruta y la anotación `utoipa::path` con todas las respuestas.
- Saltear el paso 2: validá el scope antes de tocar la base.
- Saltear el paso 3: devolvé 404 para recursos de otro tenant, nunca 403.
- Saltear el paso 4: regenerá el OpenAPI versionado.
- Saltear el paso 5: agregá el caso al test de contrato.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
