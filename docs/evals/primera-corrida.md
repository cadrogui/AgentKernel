# Primera corrida con el modelo real (C-05)

Fecha: 2026-12-18. Operó el coordinador con el visto bueno de Mikel. Es la primera vez que AgentKernel corre con la CLI real; hasta hoy todo se había probado con el `claude` falso.

## Resultado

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

## Lo que había que anotar

| Punto | Resultado |
|---|---|
| Modelo auxiliar de la CLI (H2) | Ninguno en esta corrida: `modelUsage` solo trae `claude-sonnet-5-5`. Una corrida larga podría usar uno; se vuelve a mirar en la auditoría. |
| Prefijo del primer turno (≤ 15.000) | 6.095 tokens. Cumple. La estimación propia era 4.618 (L0 1.006, L1 12, herramientas 3.600): la CLI suma cerca de un 32 %. |
| `cache_read > 0` en la segunda corrida (H20) | Sin medir: hubo una sola corrida. Dentro de la corrida el segundo turno sí leyó del cache los 6.093 tokens del primero. |
| `--setting-sources=` vacío | La CLI arrancó sin error y sin servidores MCP. Sigue listando 17 skills, 5 agentes y 2 plugins propios, y una ruta de memoria automática dentro del `HOME` vacío de la corrida. Ninguno es invocable: solo hay 6 herramientas. |
| Subagentes y `--tools` (H28) | Sin medir: el rol no tiene herramienta para lanzar subagentes y la CLI respetó la lista de 6. |
| Ahorro de RTK | Sin medir: la tarea no usó `Bash`. `rtk gain` informó 0 comandos. |

## Lo que funcionó igual que con el falso

- El parser leyó el stream sin errores; el checkpoint y `AK-STATUS: done` quedaron en `run.checkpoint` y `runs.declared_status`.
- El PEP decidió dentro del contenedor: `policy.decided` con `Write`, `R1`, `allow`.
- La corrida dejó handoff, traza subida (`runs.trace_ref`) y asiento en el ledger.
- El token no aparece en el log del worker, el spool, la traza ni el directorio de trabajo (búsqueda del valor, solo conteo: 0).
- La comprobación de login al arrancar pasó con el token del archivo.

## Diferencias con el `claude` falso

Cada una es una tarea para el agente de desarrollo.

1. **La utilización de la cuota no se lee.** La CLI real la manda en `rate_limit_info.unifiedWindows.<ventana>.utilization`; el parser la busca en `rate_limit_info.utilization`, que es lo que emite el falso. Efecto: `provider_quota.utilization` quedó vacío aunque la CLI informó 0,05, y la guarda proactiva de cuota (ADR-0033 §1) decide sin ese dato. El evento real trae además `overageStatus`, `overageDisabledReason` e `isUsingOverage`.
2. **Aviso falso en cada corrida real.** `la suma por turno no coincide con el total informado por la CLI`: los mensajes `assistant` del stream traen la salida parcial (16 + 118 = 134) y el `result` la final (198). El ledger asienta el total correcto, pero la línea "corrida terminada" del log muestra 134 y el aviso por turno a la guarda de presupuesto cuenta de menos.
3. **TTL del rol contra TTL real del cache.** La CLI escribe el cache con TTL de 1 h; `akctl cache` y la decisión de sesión usan 300 s para el rol. Falta ver en una segunda corrida si el diagnóstico dice "TTL vencido" cuando el cache todavía pega.

## Qué falta medir

Una segunda corrida del mismo rol, con una tarea que use `Bash`, cubre H20, RTK, el PEP sobre `Bash` y el punto 3. Gasta suscripción: necesita el visto bueno de Mikel.

## Dónde quedó la evidencia

- Base: contenedor `ak-smoke-postgres-1` (puerto 5544), sigue arriba para la segunda corrida.
- Spool y directorio de trabajo: `~/ak-workspaces/`. Traza: `~/ak-traces/`.
