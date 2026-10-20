---
name: clippy-fixes
description: Cómo leer y corregir advertencias de clippy y rustfmt sin desactivar lints del workspace.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# clippy-fixes

## Cuándo usarla

Cómo leer y corregir advertencias de clippy y rustfmt sin desactivar lints del workspace.

## Pasos

1. Corré `cargo clippy --all-targets -- -D warnings` sobre el crate tocado.
2. Corregí la causa; no agregues `allow` salvo con un comentario que diga por qué.
3. Formateá con `cargo fmt` antes de commitear.
4. Si el lint es del workspace, no lo cambies en el crate.
5. Repetí hasta que no quede ninguna advertencia.

## Errores frecuentes

- Saltear el paso 1: corré `cargo clippy --all-targets -- -D warnings` sobre el crate tocado.
- Saltear el paso 2: corregí la causa; no agregues `allow` salvo con un comentario que diga por qué.
- Saltear el paso 3: formateá con `cargo fmt` antes de commitear.
- Saltear el paso 4: si el lint es del workspace, no lo cambies en el crate.
- Saltear el paso 5: repetí hasta que no quede ninguna advertencia.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
