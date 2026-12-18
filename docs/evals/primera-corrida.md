# Primeras corridas con el modelo real (C-05)

Fecha: 2026-12-18. Operó el coordinador con el visto bueno de Mikel para cada corrida. Es la primera vez que AgentKernel corre con la CLI real; hasta hoy todo se había probado con el `claude` falso. Fueron dos corridas del rol `dev`, con 11 minutos entre una y otra.

## Primera corrida

El issue quedó en `done` con una sola corrida de 2 turnos. La corrida duró 3,7 s (2,5 s de API) y la verificación 0,3 s.

| Dato | Valor |
|---|---|
| Issue | "Humo: crear hola.txt", rol `dev`, `--verify-cmd "test -f hola.txt"` |
| Corrida | `af57ca25-e46c-425f-9e96-87dd93153df2`, resultado `completed` |
| Sandbox | docker, imagen `ak-sandbox:dev` reconstruida ese día desde `main` (`7bcbe6b`) |
| CLI | 2.1.292, `permissionMode: dontAsk`, `apiKeySource: none` (token de la suscripción) |
| Modelo | `claude-sonnet-5-5`, perfil `dev-subscription` |
| Red | solo `api.anthropic.com` por el proxy; alcanzó |
| Tokens | entrada 4, escritura de cache 6.236 (TTL 1 h), lectura de cache 6.093, salida 198 |
| Ledger | 1 asiento, 14.075 tokens ponderados, costo 0 (suscripción), precios `f9a3277` |
| Costo de lista que informa la CLI | 0,028 USD (solo referencia) |
| Cuota | ventana de 7 días, `allowed`, 5 % usado |

Cómo se corrió: el comando del README tal cual, más `AK_TRACES_DIR` y un Postgres propio (`COMPOSE_PROJECT_NAME=ak-smoke`, puerto 5544) para no mezclar con los datos de las demos. `AK_MAX_RUNS_PER_DAY=1`.

## Segunda corrida

Una tarea que obliga a usar `Bash`: crear `suma.sh`, ejecutarlo y guardar la salida en `resultado.txt`, verificada con `test "$(cat resultado.txt)" = 5`. Quedó en `done` con 2 turnos y 4,2 s.

| Dato | Valor |
|---|---|
| Corrida | `bbcb1c91-ba8f-4827-ac94-93237c9e9de9`, resultado `completed`, tope del día subido a 2 |
| Tokens | entrada 4, escritura de cache 836, lectura de cache 11.495, salida 269 |
| Primer turno | leyó 5.395 tokens del cache que dejó la primera corrida y escribió 705 |
| Ledger | 4.171 tokens ponderados: 70 % menos que la primera (14.075) |
| `akctl cache` | 93,2 % leído, TTL 3.600 s, corrida anterior del rol identificada |
| PEP | `policy.decided` con `Bash`, `R2` desconocido, `allow` por `base/allow-r2-nonprod` |
| Costo de lista que informa la CLI | 0,008 USD (solo referencia) |

## Lo que había que anotar

| Punto | Resultado |
|---|---|
| Modelo auxiliar de la CLI (H2) | Ninguno en esta corrida: `modelUsage` solo trae `claude-sonnet-5-5`. Una corrida larga podría usar uno; se vuelve a mirar en la auditoría. |
| Prefijo del primer turno (≤ 15.000) | 6.095 tokens. Cumple. La estimación propia era 4.618 (L0 1.006, L1 12, herramientas 3.600): la CLI suma cerca de un 32 %. |
| `cache_read > 0` en la segunda corrida (H20) | Sí: el primer turno de la segunda corrida leyó 5.395 tokens del cache, 11 minutos después. El prefijo del rol es estable entre corridas nuevas en docker. |
| `--setting-sources=` vacío | La CLI arrancó sin error y sin servidores MCP. Sigue listando 17 skills, 5 agentes y 2 plugins propios, y una ruta de memoria automática dentro del `HOME` vacío de la corrida. Ninguno es invocable: solo hay 6 herramientas. |
| Subagentes y `--tools` (H28) | Sin medir: el rol no tiene herramienta para lanzar subagentes y la CLI respetó la lista de 6. |
| Ahorro de RTK | Sin medir. En la segunda corrida el agente encadenó todo en un comando con redirecciones y el hook no lo reescribe: `rtk gain` informó 0 comandos. El hook de la imagen sí reescribe `cat`, `ls -la` y `git status` (probado a mano, sin modelo). Falta ver que la CLI real aplique la reescritura. |

## Lo que funcionó igual que con el falso

- El parser leyó el stream sin errores; el checkpoint y `AK-STATUS: done` quedaron en `run.checkpoint` y `runs.declared_status`.
- El PEP decidió dentro del contenedor: `policy.decided` con `Write`, `R1`, `allow`, y con `Bash`, `R2`, `allow` en la segunda.
- La corrida dejó handoff, traza subida (`runs.trace_ref`) y asiento en el ledger.
- El token no aparece en el log del worker, el spool, la traza ni el directorio de trabajo (búsqueda del valor, solo conteo: 0).
- La comprobación de login al arrancar pasó con el token del archivo.

## Diferencias con el `claude` falso

Cada una fue una tarea para el agente de desarrollo; las dos están corregidas en `main` (T-C05a y T-C05b, 2026-12-18).

1. **La utilización de la cuota no se lee.** La CLI real la manda en `rate_limit_info.unifiedWindows.<ventana>.utilization`; el parser la busca en `rate_limit_info.utilization`, que es lo que emite el falso. Efecto: `provider_quota.utilization` quedó vacío aunque la CLI informó 0,05, y la guarda proactiva de cuota (ADR-0033 §1) decide sin ese dato. El evento real trae además `overageStatus`, `overageDisabledReason` e `isUsingOverage`.
2. **Aviso falso en cada corrida real.** `la suma por turno no coincide con el total informado por la CLI`: los mensajes `assistant` del stream traen la salida parcial (16 + 118 = 134) y el `result` la final (198). El ledger asienta el total correcto, pero la línea "corrida terminada" del log muestra 134 y el aviso por turno a la guarda de presupuesto cuenta de menos.

Las dos se repitieron en la segunda corrida.

Correcciones: el parser lee la utilización de `unifiedWindows` (T-C05a). La comparación trata la salida por turno como cota inferior y el log de cierre muestra el total informado (T-C05b). La guarda de presupuesto sigue contando la salida de menos durante la corrida: quedó documentado y pendiente de ratificar (H35 de `docs/status/revision-humana.md`). La traza de la primera corrida es ahora un fixture de los tests (`crates/drivers/tests/fixtures/stream/real_2_1_292_hola.jsonl`).

Descartado: la primera corrida mostró un TTL de 300 s para el rol mientras la CLI escribe el cache con 1 h. En la segunda, la plataforma ya usó 3.600 s, tomados de lo que escribió la corrida anterior. Los 300 s eran el valor inicial de un rol sin historia.

## Qué falta medir

- RTK con la CLI real: que aplique la reescritura del hook y que el ahorro llegue al ledger. Se ve en la auditoría de Limceron, que corre `git`, `ls` y `make test`.
- Subagentes (H28) y modelo auxiliar (H2) en una corrida larga.
- Un agente que encadena comandos con `&&` y redirecciones pasa sin RTK. Si en la auditoría es lo habitual, el ahorro real será menor que el esperado.

## Dónde quedó la evidencia

- Base: contenedor `ak-smoke-postgres-1` (puerto 5544), sigue arriba.
- Spool y directorio de trabajo: `~/ak-workspaces/`. Traza: `~/ak-traces/`.
