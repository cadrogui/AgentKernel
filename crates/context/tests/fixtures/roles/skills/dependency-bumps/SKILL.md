---
name: dependency-bumps
description: Cómo subir una dependencia de Cargo de forma segura: changelog, versión fijada en el workspace y tests.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# dependency-bumps

## Cuándo usarla

Cómo subir una dependencia de Cargo de forma segura: changelog, versión fijada en el workspace y tests.

## Pasos

1. Leé el changelog entre la versión actual y la nueva.
2. Cambiá la versión solo en `[workspace.dependencies]`.
3. Corré `cargo update -p <crate>` y revisá el diff del lock.
4. Corré los tests y el linter del workspace.
5. No bajes una versión sin aprobación humana.

## Errores frecuentes

- Saltear el paso 1: leé el changelog entre la versión actual y la nueva.
- Saltear el paso 2: cambiá la versión solo en `[workspace.dependencies]`.
- Saltear el paso 3: corré `cargo update -p <crate>` y revisá el diff del lock.
- Saltear el paso 4: corré los tests y el linter del workspace.
- Saltear el paso 5: no bajes una versión sin aprobación humana.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
