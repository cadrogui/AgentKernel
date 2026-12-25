#!/usr/bin/env bash
# Prueba hermética opt-in del proxy de egress con el binario real de la CLI (/usr/local/bin/claude)
# dentro de la imagen del sandbox (ADR-0076 §5 y sección "Pruebas").
#
# IMPORTANTE: requiere AK_EGRESS_VERIFY_CLI=1 explícito y el visto bueno del dueño del proyecto.
# Nunca lee ningún archivo de token ni el llavero: usa un token inventado fijo pasado por FD 3.
# Opera sobre dos redes Docker --internal (cero ruta a Internet) y un servidor falso que anuncia
# api.anthropic.com en la red superior.
#
# Uso:
#   AK_EGRESS_VERIFY_CLI=1 scripts/egress-verify-cli.sh
#   AK_EGRESS_VERIFY_CLI=1 just egress-verify-cli
#
# Variables opcionales:
#   AK_SANDBOX_IMAGE         imagen del sandbox con /usr/local/bin/claude (por defecto: ak-sandbox:dev)
#   AK_EGRESS_VERIFY_PREFIX  prefijo único para redes, contenedores e imágenes
#
# Compatible con bash 3.2 (macOS) y bash 5 (Linux).
set -euo pipefail

if [ "${AK_EGRESS_VERIFY_CLI:-0}" != "1" ]; then
    cat >&2 <<'EOF'
error: esta prueba lanza /usr/local/bin/claude (aunque sin red ni token real) y es opt-in.
Requiere el visto bueno del dueño del proyecto y definirse explícitamente con:
  AK_EGRESS_VERIFY_CLI=1 just egress-verify-cli
EOF
    exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
sandbox_image="${AK_SANDBOX_IMAGE:-ak-sandbox:dev}"
prefix="${AK_EGRESS_VERIFY_PREFIX:-ak-egress-verify-cli-$$}"
case "$prefix" in
    *[!a-zA-Z0-9_.-]*|""|-*|.*)
        echo "error: AK_EGRESS_VERIFY_PREFIX inválido: $prefix" >&2
        exit 2
        ;;
esac

if ! docker image inspect "$sandbox_image" >/dev/null 2>&1; then
    echo "error: falta la imagen del sandbox ${sandbox_image} (corre 'just sandbox-build')" >&2
    exit 1
fi

label="ak.egress-verify-cli=${prefix}"
net_in="${prefix}-in"
net_up="${prefix}-up"
proxy_img="${prefix}-proxy:test"
aux_img="${prefix}-aux:test"
upstream_ctr="${prefix}-upstream"
proxy_ctr="${prefix}-proxy"

tmp="${TMPDIR:-/tmp}"
work="$(mktemp -d "${tmp%/}/ak-egress-verify-cli.XXXXXX")"

# shellcheck disable=SC2329
cleanup() {
    local cid
    for cid in $(docker ps -aq --filter "label=${label}" 2>/dev/null || true); do
        docker rm -f "$cid" >/dev/null 2>&1 || true
    done
    docker rm -f "$proxy_ctr" "$upstream_ctr" >/dev/null 2>&1 || true
    docker network rm "$net_in" "$net_up" >/dev/null 2>&1 || true
    docker rmi -f "$proxy_img" "$aux_img" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

base_from="$(awk '
    /^\[/ { section = $0; gsub(/[][[:space:]]/, "", section); next }
    section == "sandbox" && /^[[:space:]]*base-image[[:space:]]*=/ {
        val = $0; sub(/^[^=]*=[[:space:]]*"/, "", val); sub(/".*$/, "", val); print val; found = 1
    }
    END { if (!found) exit 1 }
' "$root/infra/versions.toml")" || {
    echo "error: falta [sandbox] base-image en $root/infra/versions.toml" >&2
    exit 2
}

mkdir -p "$work/aux"

cat > "$work/aux/upstream.py" <<'PYEOF'
#!/usr/bin/env python3
import json
import socket
import ssl
import subprocess
import threading

LOG_PATH = "/tmp/upstream.log"
CERT_PATH = "/tmp/cert.pem"
KEY_PATH = "/tmp/key.pem"
READY_PATH = "/tmp/upstream.ready"
LOG_LOCK = threading.Lock()


def log_event(ev):
    line = json.dumps(ev, separators=(",", ":"))
    with LOG_LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()


def peek_client_hello_size(conn):
    try:
        hdr = conn.recv(9, socket.MSG_PEEK)
    except Exception:
        return 0
    if len(hdr) >= 9 and hdr[0] == 0x16 and hdr[5] == 0x01:
        ch_len = (hdr[6] << 16) | (hdr[7] << 8) | hdr[8]
        return 4 + ch_len
    return 0


def handle_client(conn):
    conn.settimeout(5.0)
    sni_holder = {"sni": ""}
    ch_bytes = 0
    s = conn
    try:
        first = conn.recv(1, socket.MSG_PEEK)
        if not first:
            log_event({"proto": "empty", "sni": "", "ch_bytes": 0, "tls_ok": False})
            return
        if first == b"\x16":
            ch_bytes = peek_client_hello_size(conn)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)

            def on_sni(ssl_sock, server_name, ssl_ctx):
                sni_holder["sni"] = server_name or ""

            ctx.sni_callback = on_sni
            s = ctx.wrap_socket(conn, server_side=True)
            log_event({
                "proto": "tls",
                "sni": sni_holder["sni"],
                "ch_bytes": ch_bytes,
                "tls_ok": True,
            })
            body = b'{"error":{"type":"authentication_error","message":"synthetic_hermetic_upstream"}}\n'
            resp = (
                b"HTTP/1.1 401 Unauthorized\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            s.sendall(resp)
        else:
            log_event({"proto": "non_tls", "sni": "", "ch_bytes": 0, "tls_ok": False})
    except Exception as e:
        log_event({
            "proto": "tls_err",
            "sni": sni_holder["sni"],
            "ch_bytes": ch_bytes,
            "tls_ok": False,
            "err": type(e).__name__,
        })
    finally:
        try:
            s.close()
        except Exception:
            pass


def main():
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", KEY_PATH, "-out", CERT_PATH,
            "-days", "1", "-nodes", "-subj", "/CN=api.anthropic.com",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    open(LOG_PATH, "w", encoding="utf-8").close()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 443))
    srv.listen(32)
    open(READY_PATH, "w", encoding="utf-8").write("ready\n")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
PYEOF

cat > "$work/aux/Dockerfile" <<EOF
FROM ${base_from}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --no-create-home --uid 10001 --user-group probe
COPY --chmod=0555 upstream.py /opt/egress-verify-cli/upstream.py
EOF

"$root/scripts/egress-build.sh" "$proxy_img" -q --label "$label" >/dev/null
docker build -q --label "$label" -t "$aux_img" "$work/aux" >/dev/null

# ── Topología hermética (dos redes --internal) ────────────────────────────────
docker network create --internal --label "$label" "$net_in" >/dev/null
docker network create --internal --label "$label" "$net_up" >/dev/null

# Comprobar antes de lanzar nada que ambas redes son efectivamente internas.
net_in_internal="$(docker network inspect -f '{{.Internal}}' "$net_in")"
net_up_internal="$(docker network inspect -f '{{.Internal}}' "$net_up")"
if [ "$net_in_internal" != "true" ] || [ "$net_up_internal" != "true" ]; then
    echo "error: las redes no son internas (net_in=${net_in_internal}, net_up=${net_up_internal}); abortando" >&2
    exit 1
fi

# Comprobar desde una sonda en net_in que no hay ruta a una IP pública.
pub_check="$(docker run --rm --label "$label" --network "$net_in" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    "$aux_img" python3 -c '
import socket
try:
    with socket.create_connection(("1.1.1.1", 443), timeout=2.0):
        print("REACHABLE")
except Exception:
    print("BLOCKED")
')"
if [ "$pub_check" != "BLOCKED" ]; then
    echo "error: la red interna ${net_in} tiene salida a 1.1.1.1:443 (${pub_check}); abortando" >&2
    exit 1
fi

net_in_cidr="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net_in")"
net_up_cidr="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net_up")"

# Levantar servidor falso con alias api.anthropic.com en net_up.
docker run -d --name "$upstream_ctr" --label "$label" \
    --network "$net_up" --network-alias api.anthropic.com \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges \
    --memory 128m --pids-limit 64 \
    "$aux_img" python3 /opt/egress-verify-cli/upstream.py >/dev/null

upstream_ready=0
for _ in $(seq 1 50); do
    if docker exec "$upstream_ctr" test -f /tmp/upstream.ready >/dev/null 2>&1; then
        upstream_ready=1
        break
    fi
    sleep 0.1
done
if [ "$upstream_ready" -ne 1 ]; then
    echo "error: el servidor falso no arrancó a tiempo" >&2
    exit 1
fi

# Levantar el proxy propio con excepción únicamente para la subred de net_up.
docker create --name "$proxy_ctr" --label "$label" \
    --network "$net_up" \
    --cap-drop ALL --security-opt no-new-privileges \
    --memory 128m --pids-limit 64 \
    -e AK_EGRESS_LISTEN_PORT=3128 \
    -e "AK_EGRESS_CLIENT_CIDR=${net_in_cidr}" \
    -e AK_EGRESS_ALLOWLIST_FILE=/etc/egress/allowlist \
    -e "AK_EGRESS_ALLOW_CIDRS=${net_up_cidr}" \
    "$proxy_img" >/dev/null
docker network connect "$net_in" "$proxy_ctr"
docker start "$proxy_ctr" >/dev/null

proxy_ready=0
for _ in $(seq 1 50); do
    if docker logs "$proxy_ctr" 2>/dev/null | grep -q '"event":"startup"'; then
        proxy_ready=1
        break
    fi
    sleep 0.1
done
if [ "$proxy_ready" -ne 1 ]; then
    echo "error: el proxy ${proxy_ctr} no arrancó a tiempo" >&2
    docker logs "$proxy_ctr" >&2 2>&1 || true
    exit 1
fi

# Lanzar /usr/local/bin/claude con un token inventado fijo pasado por FD 3 (nunca lee archivos reales).
proxy_url="http://${proxy_ctr}:3128"
docker run --rm --label "$label" \
    --network "$net_in" \
    --user agent \
    --cap-drop ALL --security-opt no-new-privileges \
    --ulimit core=0 --memory 512m --pids-limit 128 \
    -e "HTTPS_PROXY=${proxy_url}" \
    -e "HTTP_PROXY=${proxy_url}" \
    -e "https_proxy=${proxy_url}" \
    -e "http_proxy=${proxy_url}" \
    -e "NO_PROXY=" \
    "$sandbox_image" \
    perl -e '
        use strict;
        use warnings;
        use Socket;
        use POSIX ();
        use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
        my $token = "AK_DUMMY_TOKEN_HERMETIC_CLI_VERIFY_0000";
        socketpair(my $r, my $w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!";
        syswrite($w, $token);
        close($w);
        open(my $fd3, "<&=", $r) or die "dup: $!";
        if (fileno($fd3) != 3) {
            POSIX::dup2(fileno($r), 3) or die "dup2: $!";
            close($r);
        }
        open(my $t3, "<&=3") or die "reopen 3: $!";
        my $flags = fcntl($t3, F_GETFD, 0) // 0;
        fcntl($t3, F_SETFD, $flags & ~FD_CLOEXEC);
        $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3";
        alarm(20);
        exec("/usr/local/bin/claude", "--print", "ping", "--max-turns", "1");
        die "exec claude: $!";
    ' >/dev/null 2>&1 || true

upstream_logs="$(docker exec "$upstream_ctr" cat /tmp/upstream.log 2>/dev/null || true)"
proxy_logs="$(docker logs "$proxy_ctr" 2>&1 || true)"

echo "=== Observación en servidor falso (api.anthropic.com en ${net_up}) ==="
if [ -z "$upstream_logs" ]; then
    echo "FALLA: el servidor falso registró 0 conexiones (el ClientHello de la CLI no llegó al destino)."
    echo "=== Registro del proxy ==="
    printf '%s\n' "$proxy_logs"
    exit 1
fi

printf '%s\n' "$upstream_logs"
python3 - "$upstream_logs" <<'PYEOF'
import json
import sys

lines = [ln for ln in sys.argv[1].splitlines() if ln.strip()]
events = [json.loads(ln) for ln in lines]
with_sni = [e for e in events if e.get("sni") == "api.anthropic.com" and e.get("ch_bytes", 0) > 0]
if not with_sni:
    print("FALLA: ninguna conexión al servidor falso trajo SNI=api.anthropic.com con ClientHello medido.")
    sys.exit(1)
first = with_sni[0]
print(
    f"ok: el ClientHello de /usr/local/bin/claude pasó el proxy y llegó al servidor falso "
    f"(SNI={first['sni']}, tamaño={first['ch_bytes']} bytes, eventos={len(events)})."
)
PYEOF
