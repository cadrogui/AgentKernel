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

action="${1:?uso: $0 up|down [red]}"
net="${2:-ak-sandbox}"
proxy="${net}-egress"
out="${net}-out"
image="${AK_EGRESS_IMAGE:-ak-egress:dev}"

case "$action" in
    up)
        docker network inspect "$net" >/dev/null 2>&1 \
            || docker network create --internal --label ak.sandbox-net="$net" "$net" >/dev/null
        docker network inspect "$out" >/dev/null 2>&1 \
            || docker network create --label ak.sandbox-net="$net" "$out" >/dev/null
        if ! docker container inspect "$proxy" >/dev/null 2>&1; then
            docker run -d --name "$proxy" --network "$out" \
                --label ak.sandbox-net="$net" \
                --cap-drop ALL --security-opt no-new-privileges \
                --memory 128m --pids-limit 64 --restart unless-stopped \
                "$image" >/dev/null
            docker network connect "$net" "$proxy"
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
