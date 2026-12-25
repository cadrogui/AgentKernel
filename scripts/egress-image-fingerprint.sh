# shellcheck shell=bash
# Huella de contenido de la configuración efectiva del proxy de egress (tinyproxy).
# Pensado para incluirse con `source` desde scripts/sandbox-net.sh y scripts/preflight-real-run.sh.
# Compatible con bash 3.2 (macOS) y bash 5 (Linux).
#
# En Docker con almacén de imágenes de containerd, reconstruir la misma imagen sin cambios produce
# un identificador de índice distinto cada vez y desreferencia el digest anterior del catálogo de
# imágenes. Comparar por contenido (/etc/tinyproxy/tinyproxy.conf y /etc/tinyproxy/allowlist)
# evita falsos positivos y recreaciones innecesarias.

EGRESS_FINGERPRINT_CMD='test -f /etc/tinyproxy/tinyproxy.conf && test -r /etc/tinyproxy/tinyproxy.conf && test -f /etc/tinyproxy/allowlist && test -r /etc/tinyproxy/allowlist && sha256sum /etc/tinyproxy/tinyproxy.conf /etc/tinyproxy/allowlist'

# Valida que la salida tenga exactamente las dos líneas sha256sum esperadas.
# Evita falsos iguales en imágenes o contenedores ajenos.
egress_validate_fingerprint_output() {
    local out="${1:-}"
    local line1 line2 extra

    line1="$(printf '%s\n' "$out" | sed -n '1p')"
    line2="$(printf '%s\n' "$out" | sed -n '2p')"
    extra="$(printf '%s\n' "$out" | sed -n '3p')"
    [ -z "$extra" ] || return 1
    printf '%s\n' "$line1" | LC_ALL=C grep -E -q '^[0-9a-f]{64}  /etc/tinyproxy/tinyproxy\.conf$' || return 1
    printf '%s\n' "$line2" | LC_ALL=C grep -E -q '^[0-9a-f]{64}  /etc/tinyproxy/allowlist$' || return 1

    printf '%s\n%s\n' "$line1" "$line2"
}

# Calcula la huella sha256 de /etc/tinyproxy/tinyproxy.conf y /etc/tinyproxy/allowlist dentro de la
# imagen indicada con un contenedor desechable sin red y entrypoint explícito.
egress_image_fingerprint() {
    local img="${1:-}"
    local out

    [ -n "$img" ] || return 1
    docker image inspect "$img" >/dev/null 2>&1 || return 1

    out="$(docker run --rm --pull=never --network none \
        --cap-drop ALL --security-opt no-new-privileges \
        --entrypoint /bin/sh "$img" -c "$EGRESS_FINGERPRINT_CMD" \
        2>/dev/null)" || return 1

    egress_validate_fingerprint_output "$out"
}

# Calcula la huella de la configuración efectiva del contenedor del proxy.
# Si el contenedor está corriendo, lee los archivos directamente con `docker exec` (en Docker con
# almacén de containerd, el digest viejo desaparece del catálogo de imágenes al reconstruir la misma
# etiqueta, aunque el contenedor siga vivo). Si está detenido, cae a su imagen `{{.Image}}`.
egress_container_fingerprint() {
    local proxy_container="${1:-}"
    local running="" out current_image_id

    [ -n "$proxy_container" ] || return 1
    running="$(docker container inspect -f '{{.State.Running}}' "$proxy_container" 2>/dev/null || true)"
    if [ "$running" = "true" ]; then
        out="$(docker exec "$proxy_container" /bin/sh -c "$EGRESS_FINGERPRINT_CMD" 2>/dev/null)" || return 1
        egress_validate_fingerprint_output "$out"
        return $?
    fi

    current_image_id="$(docker container inspect -f '{{.Image}}' "$proxy_container" 2>/dev/null || true)"
    [ -n "$current_image_id" ] || return 1
    egress_image_fingerprint "$current_image_id"
}

# Compara la configuración efectiva de la imagen del contenedor del proxy con la de la imagen
# esperada. Códigos de salida:
#   0: huellas idénticas
#   1: huellas distintas
#   2: no se pudo calcular la huella de la imagen esperada (se trata como distinta)
#   3: no se pudo calcular la huella de la imagen del contenedor (se trata como distinta)
# Cuando el código es distinto de 0, imprime el detalle legible por stdout.
egress_proxy_compare() {
    local proxy_container="${1:-}"
    local expected_image="${2:-}"
    local expected_fp current_fp

    if ! expected_fp="$(egress_image_fingerprint "$expected_image")"; then
        printf 'imagen esperada %s ausente o sin configuración válida de tinyproxy\n' "$expected_image"
        return 2
    fi

    if ! current_fp="$(egress_container_fingerprint "$proxy_container")"; then
        printf 'contenedor %s ausente, con imagen borrada o sin configuración válida de tinyproxy\n' \
            "$proxy_container"
        return 3
    fi

    if [ "$current_fp" = "$expected_fp" ]; then
        return 0
    fi

    printf 'la configuración efectiva (/etc/tinyproxy/tinyproxy.conf o /etc/tinyproxy/allowlist) difiere\n'
    return 1
}
