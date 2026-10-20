---
name: git-commits
description: Mensajes de commit convencionales, commits chicos y qué revisar antes de commitear en el repo de la corrida.
license: Apache-2.0
source: propia (fixture de tests de AgentKernel)
---

# git-commits

## Cuándo usarla

Mensajes de commit convencionales, commits chicos y qué revisar antes de commitear en el repo de la corrida.

## Pasos

1. Revisá `git status` y `git diff --stat` antes de agregar archivos.
2. Agregá solo los archivos de la tarea; nunca artefactos de build ni secretos.
3. Un commit por cambio lógico, con prefijo `feat`, `fix`, `docs`, `test` o `refactor`.
4. La primera línea dice qué cambia en menos de 72 caracteres.
5. El cuerpo explica el porqué cuando no es obvio.
6. No reescribas historia compartida.

## Errores frecuentes

- Saltear el paso 1: revisá `git status` y `git diff --stat` antes de agregar archivos.
- Saltear el paso 2: agregá solo los archivos de la tarea; nunca artefactos de build ni secretos.
- Saltear el paso 3: un commit por cambio lógico, con prefijo `feat`, `fix`, `docs`, `test` o `refactor`.
- Saltear el paso 4: la primera línea dice qué cambia en menos de 72 caracteres.
- Saltear el paso 5: el cuerpo explica el porqué cuando no es obvio.
- Saltear el paso 6: no reescribas historia compartida.

## Verificación

Antes de cerrar, repasá cada paso y dejá en el resumen cuáles aplicaste y con qué resultado.
