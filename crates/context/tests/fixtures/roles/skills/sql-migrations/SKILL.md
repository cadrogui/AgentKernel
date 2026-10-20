---
name: sql-migrations
description: Cómo escribir una migración de Postgres append-only con timestamp, permisos por rol y CHECKs explícitos.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# sql-migrations

## Cuándo usarla

Cómo escribir una migración de Postgres append-only con timestamp, permisos por rol y CHECKs explícitos.

## Pasos

1. Nombre `migrations/<AAAAMMDDhhmmss>_<nombre>.sql`.
2. Nunca edites una migración ya aplicada: agregá una nueva.
3. Dale a la aplicación solo los permisos que necesita, por tabla o por columna.
4. Escribí CHECKs para formatos y topes en vez de confiar en el código.
5. Si redefinís una función, partí de su última versión vigente.
6. Probá la migración contra una base vacía.

## Errores frecuentes

- Saltear el paso 1: nombre `migrations/<AAAAMMDDhhmmss>_<nombre>.sql`.
- Saltear el paso 2: nunca edites una migración ya aplicada: agregá una nueva.
- Saltear el paso 3: dale a la aplicación solo los permisos que necesita, por tabla o por columna.
- Saltear el paso 4: escribí CHECKs para formatos y topes en vez de confiar en el código.
- Saltear el paso 5: si redefinís una función, partí de su última versión vigente.
- Saltear el paso 6: probá la migración contra una base vacía.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
