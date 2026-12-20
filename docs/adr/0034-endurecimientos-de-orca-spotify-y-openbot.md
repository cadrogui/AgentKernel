# ADR-0034 · Endurecimientos tomados de Orca, Spotify Portal y OpenBot

Estado: aceptada (el punto 4 queda a ratificar en H12) · Fecha: 2026-10-08

## Contexto
El 2026-10-08 se analizaron tres proyectos externos y Mikel pidió adaptar lo que tuviera sentido para robustecer el producto:
- Orca (`stablyai/orca`, MIT): IDE para agentes en paralelo.
- Spotify Portal, con su plugin "shunt" (`sorantis/portal-ai-plugins`, Apache-2.0): delega lecturas grandes a un modelo barato.
- OpenBot (`CopilotKit/openbot`, MIT): plantilla de coworkers con un gateway que audita antes de actuar.

Las partes de Orca que eran requisito (cuota proactiva, estado visible, checkpoints) ya están en ADR-0033. Este ADR suma lo que endurece ese diseño. No se toma código de ninguno de los tres, solo ideas.

## Decisión

### 1. Fatiga de avisos (E7-S5; de OpenBot, `docs/routines.md`)
Un aviso tiene que decir algo nuevo:
- **Clave de fatiga:** `(tenant, rol, clase de falla)`. La clase sale del `driver_outcome` o del motivo del verificador, nunca del texto libre.
- **Cuándo sale en tiempo real:** solo la primera falla de una clave después de un éxito del rol. Las repeticiones de la misma clave van al digest como contador ("+N fallas iguales desde HH:MM").
- **Cuándo se reinicia:** el próximo éxito del rol libera la clave.
- **Muchas repeticiones seguidas** son un problema sistémico (token vencido, repo roto). Las detecta el breaker (E5-S3), y `breaker.tripped` sale en tiempo real por su propia regla. El notificador no reimplementa el breaker.
- **Persistencia:** el estado de fatiga vive en la base (`notification_fatigue`), no en memoria del adaptador: un reinicio no puede repetir avisos ya dados.

### 2. Latido del worker (E7-S5; de OpenBot, `routine_sweeps`)
Sin worker, hoy un issue diría "en cola" para siempre y se vería igual que un sistema sano.
- **Registro:** cada vuelta del worker hace upsert en `worker_heartbeats(worker_id, host, version, started_at, last_seen_at)`.
- **Detección:** el loop de `ak-server` (SQL puro, sin LLM) revisa si hay trabajo encolado sin ningún latido en los últimos `AK_WORKER_STALE_SECS` (120 s por defecto). En ese caso emite `worker.missing`, uno por episodio, y `worker.back` cuando vuelve un latido.
- **Visibilidad:** mientras dura el episodio, el estado visible de lo encolado es `waiting{reason: no_worker}`. `akctl status` y `GET /v1/stats` listan los workers con su último latido.

### 3. Dosificación tras una pausa y ventanas perdidas (E4-S6; de OpenBot)
- **Dosificación:** cuando vence un hold de cuota, se permite **un solo** job a la vez por perfil de suscripción (la sonda). Se mantiene así hasta que exista una observación `rate_limit_event` posterior al vencimiento; desde ahí rige el `QuotaGate` normal. Soltar toda la cola de golpe quemaría la ventana nueva en minutos, sin dar tiempo al gate de ver la utilización.
- **Ventanas perdidas:** toda tarea periódica de la plataforma (recómputo de objetivos, digest, detecciones de latido y de corrida trabada) calcula su próxima ejecución desde ahora. Nunca repite las ejecuciones que se perdieron mientras el proceso estaba caído.

### 4. Salida explícita "necesito criterio humano" (E7-S5; de OpenBot, `ask_person`)
Un modelo sin una forma explícita de detenerse adivina, y una respuesta segura pero equivocada es peor que una pregunta.
- **Marcador:** el agente puede terminar con la línea `AK-NEEDS-HUMAN: <pregunta concreta>`. La extracción es la misma que la de checkpoints (ADR-0033 §4): hasta 500 caracteres, con la redacción del entorno, como dato de terceros.
- **Efecto:** la corrida termina con `needs_human`, el issue pasa a `blocked` con motivo `needs_human` y la pregunta guardada, y el aviso sale en tiempo real.
- **Respuesta:** por `akctl issue reopen --comment` o, con E7-S4, en el hilo. La respuesta entra a la próxima corrida como dato en L2 (con cerca), nunca como instrucción ni como autorización. Desde T-10f (H49), si la reapertura lleva `--comment` sin pregunta `AK-NEEDS-HUMAN` previa, el comentario entra igualmente a L2 como dato cercado (`dato:comentario_reapertura`) solo en el wake de esa reapertura.
- **Compatibilidad con el invariante 6:** no es una aprobación. No crea ni reemplaza `approval_request`, una respuesta humana no habilita nada que el PEP niegue y las acciones R3 siguen pasando solo por E6. Se mide como costo de autonomía con `needs_human_total{role}`, que entra en los evals (E13). Con dos preguntas en el mismo issue sin que el issue avance, queda `blocked` y no se reabre solo.

### 5. Guarda de lecturas grandes (E3-S6; de Spotify shunt, sin la delegación)
- **Qué hace:** un hook PreToolUse sobre la tool `Read` de la CLI, en los settings explícitos del arnés, junto al de RTK. Si el archivo supera `max_read_lines` del rol (400 por defecto) y la llamada no trae `offset`/`limit`, la bloquea con un mensaje accionable: el tamaño y la sugerencia de leer por tramos o usar `rg -n`. Es el invariante 8 aplicado a `Read`, que RTK no cubre.
- **Implementación:** es un subcomando del mismo ejecutable estático que usa el PEP dentro del sandbox (E6-S2), sin python ni `cat`. Lecciones de Orca, en L-210: leer stdin con timeout, no depender de `PATH` ni de `HOME`.
- **Medición:** cada bloqueo se cuenta (`read_guard_blocks_total{role}`) y se mide en E13-S2 como un experimento on/off.

### 6. Delegación de lecturas masivas, solo medida (E11-S5, fase 3, S8; de Spotify shunt)
- **Diseño:** una tool MCP `bulk_read` en el sandbox que resume archivos con un modelo barato **a través del gateway** (E14-S5). Así deja asiento en el ledger con `run_id` (invariante 3), el modelo lo elige el router (E11-S2) o es local (E11-S3) y no hay egress a terceros fuera de la allowlist.
- **Qué se descarta:** el `code-write` de Spotify (escribe código que el agente no ve).
- **Activación:** apagada por defecto. Se enciende solo si E13-S2 muestra menos tokens ponderados totales (contando los del modelo delegado) con la misma tasa de éxito. Si se mide bien, el `QuotaGate` puede activarla por encima del umbral de aviso como alternativa a frenar trabajo.

### 7. Topes duros a lo que un modelo puede programar (regla; de OpenBot)
Hoy ningún agente puede crear issues, objetivos ni tareas periódicas (ADR-0026: definir objetivos es humano). Toda capacidad futura que lo permita necesita, en código y no en el prompt:
- un intervalo mínimo;
- un máximo de elementos activos por rol;
- un tope de profundidad si un agente puede despertar a otro;
- el disparador registrado en el evento.

### 8. Aislamiento de la base respecto del sandbox (E3-S6; de OpenBot)
- **Verificado el 2026-10-08:** en `AK_SANDBOX=docker`, la red es `--internal` (el worker lo exige, `check_network`), el proxy solo hace `CONNECT :443` a la allowlist y el Postgres de compose está en otra red. Se suma una verificación más al arrancar: la red del sandbox no puede tener conectado ningún contenedor que no sea el proxy o un `ak-run-*` propio.
- **Modo `host` (el que viene por defecto hoy):** el agente sí llega a `127.0.0.1:5433`, con contraseñas triviales en dev. Queda explícito en H5. Las corridas reales van con `docker`.

## Consecuencias
- E7-S5 crece: suma fatiga, latido y `needs_human`, y pasa de 5 a 8 puntos. E4-S6 suma la dosificación. Nace E3-S6 (3 puntos, S2b) y E11-S5 (5 puntos, S8, tras el gateway). E13-S2 suma dos experimentos.
- Tablas nuevas: `notification_fatigue` y `worker_heartbeats`. Eventos nuevos: `worker.missing`, `worker.back` y `run.needs_human` (con regla en el router y entrada en `known_events.json`).
- El marcador `AK-NEEDS-HUMAN` va en la sección `rules` de L0, junto al de checkpoints. Se regenera el golden.
- El punto 4 toca el espíritu del invariante 6 aunque no su letra: queda a ratificar por Mikel (H12). Hasta que lo ratifique, se implementa detrás de la opción de rol `[agent] allow_needs_human` (apagada por defecto).
