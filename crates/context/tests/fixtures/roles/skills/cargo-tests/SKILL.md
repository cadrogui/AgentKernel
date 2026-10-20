---
name: cargo-tests
description: Cómo correr, filtrar y escribir tests de Rust con cargo y sqlx::test en un workspace con Postgres.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# cargo-tests

## Cuándo usarla

Cómo correr, filtrar y escribir tests de Rust con cargo y sqlx::test en un workspace con Postgres.

## Pasos

1. Levantá la base del proyecto antes de correr los tests de integración.
2. Corré primero el crate que tocaste: `cargo test -p <crate>`.
3. Filtrá por nombre de test para iterar rápido y después corré el crate entero.
4. Un test de integración nuevo usa `#[sqlx::test]` y crea sus datos en el propio test.
5. No dependas del orden de los tests ni de datos de otro test.
6. Si un test falla de forma intermitente, buscá relojes reales o puertos fijos.

## Errores frecuentes

- Saltear el paso 1: levantá la base del proyecto antes de correr los tests de integración.
- Saltear el paso 2: corré primero el crate que tocaste: `cargo test -p <crate>`.
- Saltear el paso 3: filtrá por nombre de test para iterar rápido y después corré el crate entero.
- Saltear el paso 4: un test de integración nuevo usa `#[sqlx::test]` y crea sus datos en el propio test.
- Saltear el paso 5: no dependas del orden de los tests ni de datos de otro test.
- Saltear el paso 6: si un test falla de forma intermitente, buscá relojes reales o puertos fijos.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
