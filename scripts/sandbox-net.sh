#!/usr/bin/env bash
# Red del sandbox con egress por lista blanca exacta (ADR-0019, ADR-0076 §5).
#
#   scripts/sandbox-net.sh up   [red]   crea la red interna <red> (sin gateway) y el proxy
#                                       <red>-egress (ak-egress-proxy), conectado a <red> y a la
#                                       red puente <red>-out, que es la única con salida
#   scripts/sandbox-net.sh down [red]   borra el proxy y las dos redes
#
# Red por defecto: ak-sandbox. El worker la usa con AK_SANDBOX_NETWORK=<red> y
# AK_SANDBOX_PROXY=http://<red>-egress:3128. La imagen del proxy es ak-egress:dev
# (`just egress-build`). Nunca define AK_EGRESS_ALLOW_CIDRS.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/egress-image-fingerprint.sh
source "${script_dir}/egress-image-fingerprint.sh"

action="${1:?uso: $0 up|down [red]}"
net="${2:-ak-sandbox}"
proxy="${net}-egress"
out="${net}-out"
image="${AK_EGRESS_IMAGE:-ak-egress:dev}"

start_proxy() {
    local client_cidr="" ready=0 running=""
    client_cidr="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net")"
    if [ -z "$client_cidr" ]; then
        echo "error: no se pudo leer la subred CIDR de la red interna ${net}" >&2
        return 1
    fi

    # create -> network connect -> start: la interfaz interna debe existir antes de que
    # ak-egress-proxy busque su IP local dentro de AK_EGRESS_CLIENT_CIDR.
    # Nunca se define AK_EGRESS_ALLOW_CIDRS en el proxy real.
    docker create --name "$proxy" --network "$out" \
        --label ak.sandbox-net="$net" \
        --cap-drop ALL --security-opt no-new-privileges \
        --memory 128m --pids-limit 64 --restart unless-stopped \
        --log-opt max-size=10m --log-opt max-file=3 \
        -e AK_EGRESS_LISTEN_PORT=3128 \
        -e "AK_EGRESS_CLIENT_CIDR=${client_cidr}" \
        -e AK_EGRESS_ALLOWLIST_FILE=/etc/egress/allowlist \
        "$image" >/dev/null
    if ! docker network connect "$net" "$proxy" || ! docker start "$proxy" >/dev/null; then
        docker rm -f "$proxy" >/dev/null 2>&1 || true
        return 1
    fi

    for _ in $(seq 1 50); do
        if docker logs "$proxy" 2>/dev/null | grep -q '"event":"startup"'; then
            ready=1
            break
        fi
        running="$(docker container inspect -f '{{.State.Running}}' "$proxy" 2>/dev/null || true)"
        if [ "$running" != "true" ]; then
            break
        fi
        sleep 0.1
    done
    if [ "$ready" -ne 1 ]; then
        echo "error: el proxy ${proxy} no completó el arranque" >&2
        docker logs "$proxy" >&2 2>&1 || true
        return 1
    fi
}

case "$action" in
    up)
        docker network inspect "$net" >/dev/null 2>&1 \
            || docker network create --internal --label ak.sandbox-net="$net" "$net" >/dev/null
        docker network inspect "$out" >/dev/null 2>&1 \
            || docker network create --label ak.sandbox-net="$net" "$out" >/dev/null
        if ! docker container inspect "$proxy" >/dev/null 2>&1; then
            start_proxy
        else
            cmp_rc=0
            cmp_detail=""
            cmp_detail="$(egress_proxy_compare "$proxy" "$image")" || cmp_rc=$?
            if [ "$cmp_rc" -ne 0 ]; then
                case "$cmp_rc" in
                    2)
                        reason="no se pudo calcular la huella de la imagen esperada ${image} (${cmp_detail}); se trata como distinta"
                        ;;
                    3)
                        reason="no se pudo calcular la huella de la imagen del contenedor ${proxy} (${cmp_detail}); se trata como distinta"
                        ;;
                    *)
                        reason="el proxy ${proxy} usa un binario o una lista distintos a ${image}"
                        ;;
                esac
                others=""
                while IFS= read -r cname; do
                    [ -n "$cname" ] || continue
                    if [ "$cname" != "$proxy" ]; then
                        if [ -z "$others" ]; then
                            others="$cname"
                        else
                            others="${others}, ${cname}"
                        fi
                    fi
                done <<EOF
$(docker network inspect -f '{{range .Containers}}{{println .Name}}{{end}}' "$net")
EOF
                if [ -n "$others" ]; then
                    echo "error: ${reason}, pero hay otros contenedores en la red ${net} (${others}); no se recrea mientras haya una corrida activa" >&2
                    exit 1
                fi
                if [ "$cmp_rc" -eq 2 ]; then
                    echo "error: ${reason}; no se recrea ${proxy} porque la imagen esperada no es válida" >&2
                    exit 1
                fi
                if [ "$cmp_rc" -eq 3 ]; then
                    echo "aviso: ${reason}; recreando ${proxy} con ${image}" >&2
                fi
                docker rm -f "$proxy" >/dev/null
                start_proxy
            fi
        fi
        echo "red $net lista; proxy http://$proxy:3128"
        ;;
    down)
        docker rm -f "$proxy" >/dev/null 2>&1 || true
        docker network rm "$net" >/dev/null 2>&1 || true
        docker network rm "$out" >/dev/null 2>&1 || true
        ;;
    *)
        echo "acción desconocida: $action" >&2
        exit 2
        ;;
esac
