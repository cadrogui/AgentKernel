# Auditoría real de Limceron (C-06)

Corridas del rol `auditor` con la CLI real sobre `limceron-lang/limceron`, un issue por área y de a una corrida. Opera el coordinador. Nada se publica: el resultado queda en el espejo local (`~/ak-repos`). Entorno: Postgres propio `ak-smoke` (puerto 5544), sandbox docker con la imagen `ak-sandbox:dev`, red `ak-sandbox` con salida solo a `api.anthropic.com`.

## Área "tests y build", primera corrida (2026-12-20)

La corrida trabajó 74 segundos y quedó cortada antes de escribir los entregables: el PEP pidió aprobación humana por el comando con el que el agente intentaba generar `hallazgos.json`. El issue está en `waiting_approval`.

| Dato | Valor |
|---|---|
| Issue | `1e6fa4d6-039d-4d86-8a2c-77b0d75d5619`, "Auditoría de Limceron: tests y build", rol `auditor`, 2 intentos como máximo |
| Corrida | `8c55dcb2-206a-4e66-a790-eb90bc6ce00d`, `fresh`, resultado `awaiting_approval` |
| `main` de AgentKernel | `296ef0f`; política con digest `cf65af7d…` (incluye `allow-r2-unknown-auditor-nonprod`) |
| CLI y modelo | 2.1.292, `claude-sonnet-5-5`, perfil `auditor-subscription` |
| Turnos | 12 según el worker (14 según la CLI), 73,8 s de reloj, 66,7 s de API |
| Tokens | entrada 24, escritura de cache 43.080 (TTL 1 h), lectura de cache 301.898, salida 8.758 |
| Primer turno | escribió 8.300 tokens de prefijo (tope 15.000) |
| Ledger | 1 asiento, 160.164 tokens ponderados, costo 0 (suscripción), precios `f9a3277` |
| Costo de lista que informa la CLI | 0,32 USD (solo referencia) |
| RTK | 27 comandos, 51,5 % de ahorro (unos 6.000 tokens; 23.860 bytes en el ledger) |
| Cuota | ventana de 7 días, `allowed`, 16 % usado al empezar |
| PEP | 13 decisiones, todas de `Bash`: 4 R0 `allow`, 8 R2 `unknown` `allow` por la regla nueva, 1 R3 `approval_required` |
| Guardado | rama `ak/issue-1e6fa4d6…` en el espejo, commit `ca60296` (el de la base: el árbol no cambió) |
| Token en el log del worker | 0 apariciones |

### Qué hizo el agente

1. Miró el árbol, el `Makefile` y los tamaños de los tests.
2. Copió el repo a `/tmp/w` y corrió `make test`: falla con las banderas por defecto en GCC 14.2 (`-Werror` con una variable asignada y no usada y otra posiblemente sin inicializar en `src/typecheck.c`).
3. Probó con `-w` y encontró el segundo problema: `-std=c99` estricto sin macros de prueba de características (`readlink`, `PATH_MAX`, `realpath`, `getaddrinfo`).
4. Con `CFLAGS="-std=c99 -O1 -w -D_GNU_SOURCE"` compiló y corrió los tres binarios de test: 481, 121 y 16 `PASS`, salida 0.
5. Leyó `test/test.h`, los scripts de `stage1/` y `test/wasm/` con `sed` y `grep`.
6. Armó doce hallazgos y trató de escribir `hallazgos.json` con un script de Python pasado por here-doc a `Bash`. Ahí se cortó.

El hallazgo que se esperaba (la suite no compila en Linux con GCC 14) apareció como H-001, con comando y diagnóstico exactos.

### Por qué se cortó

El octavo hallazgo cita una línea de los tests de Limceron que llama a `system()` con un borrado recursivo. Ese texto viajaba dentro del comando de `Bash`, y el clasificador trata el cuerpo de un here-doc como texto opaco: si contiene un patrón R3 (`R3_PATTERNS` en `crates/policy/src/rules.rs`), la llamada entera es R3 `data_destruction`. Es el comportamiento diseñado (ante la duda, hacia arriba), no un defecto del PEP.

Comprobado después con el PDP local: el mismo texto escrito con `Write` en `/workspace/hallazgos.json` o `/workspace/AUDITORIA.md` es R1 `allow`. El contenido de un `Write` no se clasifica; el de un comando, sí.

### Lo que la corrida comprobó

| Punto | Resultado |
|---|---|
| Espejo y clon del repo real | Funciona: `/workspace` nació como clon de Limceron en la rama del issue |
| Regla `allow-r2-unknown-auditor-nonprod` con el PEP real | Funciona: ocho `allow` de R2 `unknown` (`make`, binarios bajo `/tmp`, comandos compuestos) |
| Compilar y correr la suite bajo `/tmp` como `agent` | Funciona |
| Lectura de la utilización de la cuota (T-C05a) | Funciona: `provider_quota.utilization = 0,16` |
| Saga R3 con la CLI real | Funciona hasta el pedido: `approval.requested`, issue en `waiting_approval`, corrida cerrada con handoff |
| Guardado de la rama al cerrar | Funciona; sin foto porque el árbol no cambió |
| RTK con la CLI real | Funciona: 27 comandos filtrados |

### Diferencias con lo esperado

1. **Los entregables por `Bash`.** El charter dice qué archivos crear pero no con qué herramienta. El agente eligió un script con here-doc; además la imagen no trae `python3`, así que habría fallado igual. Corrección: el charter y el cuerpo de cada issue piden escribir los entregables con `Write` (T-10d).
2. **Las skills se leyeron con `cat`.** El charter pide cargarlas con `Read`; el agente hizo `cat /ak/skills/test-strategy.md /ak/skills/tech-debt.md | head -80`. Dos efectos: leyó solo las primeras 80 líneas del conjunto y `run_skill_loads` quedó en 0, porque el worker solo registra los `Read`. La medición de uso de skills (ADR-0065) subestima cuando el agente lee por `Bash`.
3. **No usó `Read`, `Grep` ni `Glob`.** Todo fue `Bash` (`cat`, `sed -n`, `grep`). Fue barato en turnos (varios comandos por llamada) y RTK recortó la salida, pero la guarda de `Read` no intervino nunca y el `Makefile` entró entero al contexto.
4. **Turnos.** El worker contó 12 y la CLI 14. Sin efecto práctico; queda anotado.

### No verificado todavía

- Los verificadores `hallazgos` y `solo-entregables` sobre una entrega real (la corrida no llegó).
- Un commit del agente con la identidad de la plataforma.
- El wake posterior a una aprobación vencida y un `reopen` con comentario.
- Subagentes (H28) y modelo auxiliar (H2): la corrida no lanzó ninguno (`subagent_stats.spawned = 0`).
