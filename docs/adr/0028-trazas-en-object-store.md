# ADR-0028 · Trazas de corridas: object store local con puerto S3, topes en origen y retención

Estado: aceptada · Fecha: 2026-10-06

## Contexto
E3-S5 pide poder reconstruir cualquier corrida: transcript completo redactado, `trace_ref` en `runs`, retención configurable y tope de tamaño con marcadores. Hasta acá la "traza" era el `stream.jsonl` redactado del spool (ADR-0019), local al host del worker y sin tope. El backlog nombra MinIO en dev; el encargo pide no depender de servicios externos.

## Decisión

**Qué es la traza.** El stdout de la CLI en `stream-json --verbose`: turnos, tool calls y salidas, una línea JSON por evento. Es lo mismo que ya iba al spool; no hay un segundo formato.

**Puerto `ObjectStore` en `ak-store` (`objects.rs`), implementación en disco.** `put` (atómico: temporal + `rename`), `get`, `list(prefix)` y `delete`, con la semántica mínima de S3/R2 y claves validadas (`[A-Za-z0-9._-]` por segmento, sin `..`). `FsObjectStore` guarda en `<root>/<clave>` con directorios 0700 y objetos 0600. Síncrono: se llama desde `spawn_blocking`. Un adaptador S3/R2 implementa el mismo trait sin tocar a quien llama. Vive en `ak-store` porque lo usan el worker (escribe) y la API (lee), y no sabe nada de modelos (invariante 1 intacto).

**Clave y referencia.** `traces/<tenant>/<YYYY-MM-DD>/<run_id>.jsonl` (fecha UTC de captura) en `runs.trace_ref` (columna que ya existía en §7; no hizo falta migración). Se guarda la clave, no una URL: el backend es configuración del despliegue.

**Redacción y topes en origen, en el arnés.** `ak_drivers::TraceWriter` escribe cada línea del spool: primero redacta con el entorno completo del pedido y después recorta (recortar antes podría partir un secreto, L-062). Dos topes (`TraceLimits`):
- por línea (`AK_TRACE_MAX_LINE_BYTES`, 1 MiB, mínimo 4096): una línea mayor se reemplaza por `{"type":"ak_truncated","reason":"max_line_bytes","line","original_type","original_bytes","kept_bytes","head"}`;
- total (`AK_TRACE_MAX_BYTES`, 64 MiB): al pasarlo se omiten las líneas sin uso; las de tipo `assistant`, `result`, `system` y `rate_limit_event` se siguen escribiendo porque la recuperación reconstruye el asiento desde el spool.
Si hubo recortes u omisiones, una línea final `ak_truncated` anota bytes y líneas originales y omitidas. Toda línea escrita es JSON válido; el parser ignora `ak_truncated`. El tope protege también el disco del spool, no solo el object store.

**Captura.** Al terminar la corrida (y al asentar una corrida recuperada desde el spool) el worker lee `stream.jsonl`, lo vuelve a redactar con `AK_AGENT_ENV` (defensa en profundidad), lo sube y guarda `trace_ref`. Un fallo no cambia el resultado de la corrida: se loguea y la traza queda en el spool. `RunReport::trace_ref` lo expone a los tests.

**Lectura.** La API solo sirve una `trace_ref` con prefijo `traces/<tenant del pedido>/` y sufijo `/<run_id>.jsonl`, y `FsObjectStore::get` resuelve la ruta (`canonicalize`) y rechaza cualquier enlace simbólico o ruta fuera de la raíz (QA D7). `GET /v1/runs/{id}/trace` (scope `read`): `application/x-ndjson`; 404 si la corrida no existe, es de otro tenant o no tiene traza; 410 si la borró la retención; 501 si el server no tiene `AK_TRACES_DIR`. La clave sale de la base, nunca del pedido.

**Retención.** `AK_TRACE_RETENTION_DAYS` (30, 1..3650). El worker barre `traces/` como mucho una vez por hora y borra lo escrito antes del corte (`last_modified`). `trace_ref` queda: la traza vencida responde 410. Con S3/R2 el barrido equivale a una regla de ciclo de vida sobre el prefijo.

**Configuración.** `AK_TRACES_DIR` en el worker (por defecto `<temporal del sistema>/ak-traces`, fuera de `AK_WORKSPACES_DIR`, donde en Linux escribe el agente; QA D7) y en `ak-server` (sin default: sin ella el endpoint responde 501). Tienen que apuntar al mismo directorio; con más de un host, ese es el momento del adaptador S3.

## Deuda (QA D6)
- **Redacción por coincidencia exacta:** `SandboxEnv::redact` reemplaza los valores literales (8+ caracteres) del entorno del agente. Un secreto transformado (base64, partido en dos líneas, en minúsculas, URL-encoded) o uno que el agente obtuvo por otro medio queda en la traza. Mitigación futura: variantes codificadas de cada valor y un escáner de patrones (gitleaks) antes de subir.

## Consecuencias
- Con un solo host todo funciona sin servicios externos; con varios workers en hosts distintos hace falta el adaptador S3/R2 (o un volumen compartido).
- El tope por línea se mide sobre el texto redactado; `original_bytes` es el tamaño crudo de la línea.
- La redacción es la de `SandboxEnv::redact` (valores de 8+ caracteres del entorno del agente). Credenciales que el agente obtenga por otros medios no se conocen y no se redactan; E3-S2 suma las que emita el broker.
- El spool conserva su copia de `stream.jsonl`; la limpieza del spool queda fuera de esta historia.
- Fuera de alcance: búsqueda en trazas, adaptador S3/R2.
