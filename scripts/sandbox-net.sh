#!/usr/bin/env bash
# Red del sandbox con egress por lista blanca (E3-S1, ADR-0019).
#
#   scripts/sandbox-net.sh up   [red]   crea la red interna <red> (sin gateway) y el proxy
#                                       <red>-egress, conectado a <red> y a la red puente
#                                       <red>-out, que es la única con salida
#   scripts/sandbox-net.sh down [red]   borra el proxy y las dos redes
#
# Red por defecto: ak-sandbox. El worker la usa con AK_SANDBOX_NETWORK=<red> y
# AK_SANDBOX_PROXY=http://<red>-egress:3128. La imagen del proxy es ak-egress:dev
# (`just egress-build`).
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
    docker run -d --name "$proxy" --network "$out" \
        --label ak.sandbox-net="$net" \
        --cap-drop ALL --security-opt no-new-privileges \
        --memory 128m --pids-limit 64 --restart unless-stopped \
        --log-opt max-size=10m --log-opt max-file=3 \
        "$image" >/dev/null
    docker network connect "$net" "$proxy"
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
                        reason="el proxy ${proxy} usa una configuración distinta a ${image}"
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
