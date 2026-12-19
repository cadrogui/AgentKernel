---
name: test-strategy
description: Revisión de estrategia y calidad de tests (categoría tests): cobertura real, casos límite, fragilidad y alineación con riesgos. Cargala al auditar tests.
license: Propietaria
source: propia (AgentKernel, T-10b)
---

# test-strategy

## Cuándo usarla

Cargá esta skill cuando el issue pida auditar la suite de pruebas, la
estrategia de testing, la cobertura de casos límite o la confiabilidad de los
tests (`category = "tests"`).

## Procedimiento paso a paso

1. **Identificá cómo se ejecuta la suite**: leé el `Makefile`, scripts de
   prueba o configuración de CI para saber qué comandos corren tests, con qué
   banderas y si hay suites separadas que no corren por defecto.
2. **Armá el mapa de módulos vs. tests**: con `Glob`, listá todos los archivos
   fuente del área y todos los archivos de test. Identificá qué módulos tienen
   tests directos, cuáles solo se cubren de rebote y cuáles no tienen ningún
   test.
3. **Corré la suite si es seguro hacerlo**: si podés ejecutarla en un
   directorio temporal o limpiando todos los artefactos después (dejando
   `git status` limpio), observá si pasa, cuánto tarda, qué tests realmente
   corren y si alguno se omite en silencio.
4. **Leé los tests de las rutas críticas**: inspeccioná por rangos las
   aserciones de los tests existentes. Verificá que puedan fallar si se rompe
   el código bajo prueba (sin aserciones vacías, sin errores ignorados, sin
   comparar solo códigos de salida 0 cuando importa el contenido).
5. **Contrastá los riesgos del código con la cobertura**: tomá las funciones
   más complejas o críticas del área (parsers, manejo de memoria, persistencia,
   cálculos clave, manejo de errores) y comprobá si existen tests para
   entradas vacías, inválidas, límites de tamaño y rutas de error.
6. **Buscá fragilidad y acoplamiento al entorno**: con `Grep`, buscá `sleep`,
   fechas/horas reales, rutas fijas en `/tmp`, puertos fijos, variables de
   entorno externas, dependencia del orden de ejecución o archivos que un test
   deja sucios para el siguiente.

## Lista de comprobación

- **Módulos críticos sin cobertura**: componentes centrales sin tests
  unitarios ni de integración dedicados.
- **Casos límite ausentes**: entrada vacía, tamaño 0 o 1, tamaño máximo o
  desborde, caracteres nulos/inválidos, UTF-8 o bytes arbitrarios, valores
  negativos o cero, EOF inesperado.
- **Rutas de error sin probar**: solo se prueba el camino feliz; nunca se
  verifica qué devuelve o cómo limpia el código cuando falla una entrada, un
  archivo o una condición inválida.
- **Tests que no pueden fallar**: aserciones ausentes, macros de assert
  deshabilitadas en build de release (`NDEBUG`), errores capturados y
  descartados, o scripts de test que no propagan fallos (sin `set -e` o
  ignorando el exit code del binario).
- **Tests frágiles o no deterministas**: esperas por tiempo fijo (`sleep`),
  dependencia del reloj del sistema, orden de iteración no determinista, uso
  de nombres temporales fijos que chocan en paralelo.
- **Dependencia de orden o estado compartido**: un test depende del estado
  dejado por otro anterior y falla si se corre aislado.
- **Tests desconectados del target principal**: archivos de test que existen
  en el repo pero no se compilan ni se ejecutan al correr el comando estándar
  de pruebas.

## Revisión específica para C

- **Uso de `assert()` con `NDEBUG`**: si los tests usan `<assert.h>` y el
  build pasa `-DNDEBUG` (o permite que `CFLAGS` lo incluya), todas las
  aserciones desaparecen en silencio y la suite pasa siempre.
- **Sanitizers ausentes en el build de tests**: revisá si existe al menos un
  target o soporte para compilar y correr los tests con AddressSanitizer y
  UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`). En C, una suite
  que pasa sin sanitizers puede ocultar lecturas fuera de rango, fugas y UB.
- **Scripts de shell que lanzan binarios de test**: en suites basadas en
  `Makefile` o `.sh`, verificá que cada ejecución de test aborte o acumule el
  código de salida (cuidado con `cmd | grep ...` sin `pipefail` o bucles `for`
  en `Makefile` sin `|| exit 1`).
- **Comparación de salidas por fixture**: tests golden que comparan stdout o
  stderr con `diff` pero ignoran stderr o el código de salida del programa, o
  que se rompen por rutas absolutas o timestamps impresos.
- **Fugas de memoria y limpieza en tests**: tests que no liberan memoria
  propia impiden activar LeakSanitizer o Valgrind sobre la suite real.

## Qué cuenta como hallazgo y qué no

**Cuenta como hallazgo:**
- Un módulo o ruta crítica del código sin cobertura o con casos límite
  peligrosos completamente sin probar.
- Un test que no puede fallar o un runner que ignora fallos de sub-tests.
- Tests desconectados del comando estándar de prueba.
- Fragilidad demostrable (archivos temporales fijos en `/tmp`, dependencia de
  orden, `sleep` para sincronización).

**No cuenta como hallazgo:**
- Pedir «100% de cobertura de líneas» como meta abstracta sin señalar qué
  riesgo o comportamiento queda descubierto.
- Preferir un framework de testing externo cuando el harness propio del
  proyecto funciona bien y es claro.
- Falta de tests para getters triviales o código sin lógica.

## Evidencia mínima exigible

- Referencia exacta (`archivo:línea`) al archivo de test, al `Makefile`/runner
  o a la función sin cobertura.
- Qué escenario concreto falta probar o por qué el test actual no detectaría
  una regresión (por ejemplo: «el bucle del Makefile en línea X no tiene
  `set -e` ni `|| exit 1`, así que un fallo en los primeros N tests queda
  tapado por el último»).
- Si corriste la suite, mencioná el comando y el conteo observado de tests
  ejecutados (recordando dejar el árbol limpio).

## Severidad en esta disciplina

- `critical`: raro en `tests`; solo si el runner principal reporta éxito
  siempre aunque fallen los tests (falsa sensación de seguridad total en el
  comando de verificación del proyecto).
- `high`: módulo de alto riesgo (parser de entrada no confiable, gestor de
  memoria, motor central) sin tests o con cero pruebas de casos inválidos o
  límites; tests huérfanos que no corren en `make test`; aserciones anulables
  por `NDEBUG`.
- `medium`: casos límite importantes ausentes en funciones con aritmética o
  manejo de buffers; falta de soporte de sanitizers en un proyecto en C con
  memoria manual; tests frágiles con rutas fijas o dependencia de orden.
- `low`: aserciones débiles en rutas secundarias, duplicación menor de
  fixtures o mensajes de error de test poco informativos.

## Cómo redactar el issue propuesto

- `title`: verbo en imperativo y alcance claro (por ejemplo: «Agregar tests de
  casos límite y entradas malformadas para el parser en tests/test_parser.c»).
- `body`: listá los casos concretos que deben cubrirse (entrada y resultado
  esperado) o el defecto exacto del runner, y definí el criterio de aceptación
  (los tests nuevos corren dentro del comando estándar y fallan si se revierte
  la validación correspondiente).
- `verify_cmd`: indicá el comando estándar de la suite (por ejemplo
  `make test`) o el target específico si ya existe en el proyecto.

## Errores frecuentes del auditor

- **Medir cantidad en vez de riesgo**: reportar que falta un test en una
  utilidad trivial mientras el parser principal no tiene pruebas de entrada
  inválida.
- **No revisar el runner**: asumir que todos los archivos en `tests/`
  realmente se ejecutan sin comprobar el `Makefile`.
- **Contaminar el clon al correr tests**: ejecutar `make test` dentro del repo
  y dejar binarios, `.o` o archivos temporales de test sin limpiar, haciendo
  fallar el verificador `solo-entregables`.
- **Duplicar hallazgos de `correctness`**: si un código tiene un bug
  confirmado y además no tiene test, el bug va en `correctness` (con su test
  en el criterio de aceptación); `tests` cubre huecos sistemáticos de
  estrategia o defectos de la suite.
