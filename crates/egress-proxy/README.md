# ak-egress-proxy

Proxy de egress endurecido del sandbox de AgentKernel (ADR-0076 §5).

## Qué hace

- Escucha únicamente en la dirección IP y puerto configurados (o descubriendo su IP local dentro de `AK_EGRESS_CLIENT_CIDR` con `AK_EGRESS_LISTEN_PORT`; nunca `0.0.0.0` ni `[::]`) y acepta solo clientes pertenecientes al CIDR configurado. Comprueba origen y toma el permiso de conexión antes de crear la tarea; los rechazos por origen o límite se registran con freno (como máximo 1 línea/s por IP y resultado, reportando `suppressed`).
- Admite únicamente el método `CONNECT` hacia el puerto `443` y hacia nombres exactos presentes en el archivo de lista blanca (ASCII minúsculas LDH, al menos dos etiquetas, última etiqueta empezando por letra ASCII, sin punto final, sin direcciones IP literales).
- Rechaza con `403` cabeceras `Content-Length` / `Transfer-Encoding`, cabecera `Host` distinta del destino o cualquier byte adelantado detrás de `\r\n\r\n`.
- Resuelve el destino con un semáforo acotado (16 permisos cuyo permiso viaja dentro de la tarea bloqueante; `502` con `dns_busy` si no hay permiso, `dns_failed` / `dns_timeout` en fallo o plazo) y valida **todas** las direcciones resueltas con `ak-net-guard` (`403` si alguna no es pública ni pertenece a `AK_EGRESS_ALLOW_CIDRS`).
- Responde `200 Connection established` y reensambla + valida el primer `ClientHello` TLS (sin terminar TLS) **antes de abrir ninguna conexión TCP al destino**:
  - exige `legacy_version` en `0x0301..=0x0303` (excluye SSL 3.0 `0x0300`);
  - rechaza cualquier tipo de extensión repetido;
  - exige exactamente una extensión SNI (`0x0000`) con exactamente una entrada `host_name` sin punto final igual (ASCII sin distinguir mayúsculas) al host del `CONNECT`;
  - rechaza extensiones ECH/ESNI (`0xfe0d`, `0xfd00`, `0xffce`, `0xfe08..=0xfe0c`);
  - si viene ALPN (`0x0010`), exige que todos los protocolos ofrecidos sean `h2` o `http/1.1`;
  - ignora extensiones desconocidas (GREASE, relleno, etc.).
  - **Nota sobre bytes pegados tras el registro `ClientHello`:** el proxy inspecciona solo el primer `ClientHello` (ADR-0076 §5); cualquier byte que llegue después del cierre de ese registro (incluso en la misma lectura TCP) se reenvía intacto al destino como parte del túnel y cuenta en `bytes_tx`. En cambio, la función pura `parse_client_hello` recibe un mensaje completo y exige que no sobren bytes.
- Conecta en orden a las direcciones ya verificadas repartiendo el presupuesto restante entre las direcciones faltantes (sin volver a resolver DNS), reenvía el `ClientHello` dentro de ese presupuesto y copia tráfico en ambos sentidos aplicando topes duros tanto a lecturas como a escrituras.
- Runtime Tokio armado a mano con `2` hilos de trabajo y `16` hilos bloqueantes como máximo (compatible con `--pids-limit 64`).
- Emite una sola línea JSON de metadatos por conexión al cerrarla en `stdout` (nunca rutas, parámetros, credenciales, cabeceras ni contenido del túnel).

## Configuración (variables de entorno)

Debe definirse **exactamente una** de `AK_EGRESS_LISTEN_ADDR` o `AK_EGRESS_LISTEN_PORT` (con ambas o sin ninguna, el proxy no arranca).

| Variable | Obligatoria | Descripción |
|---|---|---|
| `AK_EGRESS_LISTEN_ADDR` | Una de las dos | Dirección IP y puerto de escucha (`ip:puerto`). Rechaza `0.0.0.0` y `[::]`. Sin valor por defecto. |
| `AK_EGRESS_LISTEN_PORT` | Una de las dos | Puerto de escucha (`1..=65535`). Descubre la IP local del contenedor perteneciente a `AK_EGRESS_CLIENT_CIDR` sin salir a red y enlaza solo ahí; si no existe ninguna, no arranca. |
| `AK_EGRESS_CLIENT_CIDR` | Sí | Subred CIDR desde la que se aceptan clientes (p. ej. `172.28.0.0/24`). Sin valor por defecto. |
| `AK_EGRESS_ALLOWLIST_FILE` | Sí | Ruta al archivo de nombres permitidos (un nombre exacto por línea; líneas vacías y comentarios `#` permitidos). |
| `AK_EGRESS_ALLOW_CIDRS` | No | Lista separada por comas de CIDRs/IPs permitidas para la guarda anti-SSRF (vacía por defecto; pensada solo para pruebas herméticas). Si está definida, queda registrada al arrancar con `"warning": "allow_cidrs_active"`. |

No existen variables de entorno para aflojar los topes operativos.

## Topes iniciales (`ProxyLimits::default()`)

| Tope | Valor |
|---|---|
| Conexiones simultáneas totales | `64` |
| Conexiones simultáneas por IP de origen | `32` |
| Cabecera `CONNECT` | `4 KiB`, `32` líneas, `5 s` |
| DNS + conexión TCP al destino | `10 s` |
| `ClientHello` reensamblado | `32 KiB`, `5 s` (registros TLS `1..=16384` bytes) |
| Inactividad del túnel | `900 s` |
| Duración máxima por conexión | `4000 s` |
| Bytes enviados por el cliente (`bytes_tx`) | `256 MiB` |

## Códigos de resultado (`outcome`)

Cada línea JSON de conexión incluye `ts`, `event`, `src`, `host` (saneado y acotado a 253 bytes), `port`, `outcome`, `bytes_tx`, `bytes_rx` y `duration_ms`.

- `ok`: túnel cerrado normalmente por ambos extremos.
- `relay_error`: error de lectura o escritura en el túnel.
- `denied_client`: IP de origen fuera de `AK_EGRESS_CLIENT_CIDR` (con freno de registro; incluye `suppressed` cuando se omitieron eventos).
- `limit_connections` / `limit_per_ip`: tope global o por IP de conexiones simultáneas alcanzado (con freno de registro; incluye `suppressed` cuando se omitieron eventos).
- `connect_timeout` / `connect_malformed` / `connect_too_large` / `connect_too_many_lines`: error o tope al leer la cabecera `CONNECT`.
- `denied_method`: método distinto de `CONNECT`.
- `denied_port`: puerto distinto de `443`.
- `denied_host`: host fuera de la lista blanca, IP literal, punto final, caracteres inválidos o cabecera `Host` incoherente.
- `denied_header`: presencia de `Content-Length` o `Transfer-Encoding`.
- `denied_early_bytes`: bytes adelantados después de `\r\n\r\n` antes de recibir `200`.
- `dns_failed` / `dns_timeout` / `dns_busy`: el destino no resolvió, venció el plazo o no hubo permiso libre en el semáforo de resolución.
- `denied_address`: al menos una dirección resuelta fue rechazada por `ak-net-guard`.
- `hello_timeout` / `hello_too_large` / `hello_malformed`: `ClientHello` incompleto, fuera de tope o malformado.
- `sni_missing` / `sni_mismatch`: falta SNI o no coincide con el host del `CONNECT`.
- `ech_forbidden`: extensión ECH/ESNI presente.
- `alpn_denied`: protocolo ALPN distinto de `h2`/`http/1.1`.
- `upstream_connect_failed` / `upstream_timeout` / `upstream_write_failed` / `client_write_failed`: fallo al conectar o escribir al destino/cliente.
- `limit_tx`: superado el tope de bytes enviados por el cliente.
- `idle_timeout`: superado el tiempo de inactividad.
- `max_lifetime`: superada la duración máxima de la conexión.
