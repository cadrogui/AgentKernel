#!/usr/bin/env bash
# Verificación hermética del proxy de egress del sandbox (infra/egress, ADR-0019 / T-26a).
# No envía ningún paquete a Internet durante las pruebas: usa dos redes Docker --internal,
# un servidor falso en la red superior con alias DNS y una sonda sin privilegios en la red interna.
#
# Uso:
#   scripts/egress-verify.sh [--egress-dir <dir>] [--strict]
#
# Variables:
#   AK_EGRESS_VERIFY_PREFIX  prefijo único para redes, contenedores e imágenes (por defecto ak-egress-verify-$$)
#
# Compatible con bash 3.2 (macOS) y bash 5 (Linux).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
egress_dir="${root}/infra/egress"
strict=0

usage() {
    cat <<'EOF'
uso: scripts/egress-verify.sh [--egress-dir <dir>] [--strict]

  --egress-dir <dir>  directorio de egress a probar (por defecto: infra/egress)
  --strict            falla también si alguna prueba de estado conocido (10-12) da ABIERTO
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --egress-dir)
            if [ "$#" -lt 2 ]; then
                echo "error: --egress-dir requiere un directorio" >&2
                exit 2
            fi
            egress_dir="$2"
            shift 2
            ;;
        --strict)
            strict=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: opción desconocida: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ ! -d "$egress_dir" ]; then
    echo "error: no existe el directorio de egress: $egress_dir" >&2
    exit 2
fi
egress_dir="$(cd "$egress_dir" && pwd)"

if [ ! -f "$egress_dir/Dockerfile" ] || [ ! -f "$egress_dir/allowlist" ]; then
    echo "error: falta Dockerfile o allowlist en $egress_dir" >&2
    exit 2
fi

prefix="${AK_EGRESS_VERIFY_PREFIX:-ak-egress-verify-$$}"
case "$prefix" in
    *[!a-zA-Z0-9_.-]*|""|-*|.*)
        echo "error: AK_EGRESS_VERIFY_PREFIX inválido: $prefix" >&2
        exit 2
        ;;
esac

label="ak.egress-verify=${prefix}"
net_in="${prefix}-in"
net_up="${prefix}-up"
proxy_img="${prefix}-proxy:test"
aux_img="${prefix}-aux:test"
upstream_ctr="${prefix}-upstream"
proxy_ctr="${prefix}-proxy"
probe_ctr="${prefix}-probe"

tmp="${TMPDIR:-/tmp}"
work="$(mktemp -d "${tmp%/}/ak-egress-verify.XXXXXX")"

# shellcheck disable=SC2329
cleanup() {
    local cid
    for cid in $(docker ps -aq --filter "label=${label}" 2>/dev/null || true); do
        docker rm -f "$cid" >/dev/null 2>&1 || true
    done
    docker rm -f "$probe_ctr" "$proxy_ctr" "$upstream_ctr" >/dev/null 2>&1 || true
    docker network rm "$net_in" "$net_up" >/dev/null 2>&1 || true
    docker rmi -f "$proxy_img" "$aux_img" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

pass_count=0
fail_count=0
known_open_count=0
known_closed_count=0

report_ok() {
    local name="$1"
    shift
    printf 'ok       %-30s %s\n' "$name" "$*"
    pass_count=$((pass_count + 1))
}

report_fail() {
    local name="$1"
    shift
    printf 'FALLA    %-30s %s\n' "$name" "$*"
    fail_count=$((fail_count + 1))
}

report_known_open() {
    local name="$1"
    shift
    printf 'ABIERTO (conocido) %-20s %s\n' "$name" "$*"
    printf '         %-30s su cierre lo decide ADR-0076\n' ""
    known_open_count=$((known_open_count + 1))
    if [ "$strict" -eq 1 ]; then
        fail_count=$((fail_count + 1))
    fi
}

report_known_closed() {
    local name="$1"
    shift
    printf 'cerrado  %-30s %s\n' "$name" "$*"
    printf '         %-30s su cierre lo decide ADR-0076\n' ""
    known_closed_count=$((known_closed_count + 1))
}

# ── Prueba 9 (estática, sin Docker): formato estricto de la lista blanca ──────
allowlist_file="${egress_dir}/allowlist"
format_errors=""
format_line_no=0
format_valid_lines=0
# Hosts extraídos para pruebas vivas (tolerante a mutaciones sin ^/$ o sin escapar puntos).
allow_hosts=()

while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    format_line_no=$((format_line_no + 1))
    # Quitar CR por si el archivo tuviera CRLF (se detecta como error de formato si aparece).
    case "$raw_line" in
        *$'\r')
            format_errors="${format_errors}línea ${format_line_no} contiene CR; "
            ;;
    esac
    if printf '%s\n' "$raw_line" | LC_ALL=C grep -E -q '^[[:space:]]*$|^[[:space:]]*#'; then
        continue
    fi
    if printf '%s\n' "$raw_line" | LC_ALL=C grep -E -q '^\^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\\\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\$$'; then
        format_valid_lines=$((format_valid_lines + 1))
    else
        format_errors="${format_errors}línea ${format_line_no} inválida (${raw_line}); "
    fi

    # Extraer host candidato para pruebas vivas (quita ^ inicial, $ final y \. -> .).
    candidate="$(printf '%s' "$raw_line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^\^//' -e 's/\$$//' -e 's/\\\././g')"
    if printf '%s\n' "$candidate" | LC_ALL=C grep -E -q '^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$'; then
        allow_hosts+=("$candidate")
    fi
done < "$allowlist_file"

# Host principal para pruebas 6, 7, 10, 11 y 12 (si la lista está vacía, usa api.anthropic.com).
primary_host="api.anthropic.com"
if [ "${#allow_hosts[@]}" -gt 0 ]; then
    primary_host="${allow_hosts[0]}"
fi

# ── Construcción de imágenes propias (prefijo único) ──────────────────────────
base_from="$(sed -n 's/^FROM[[:space:]]\{1,\}//p' "$root/infra/egress/Dockerfile" | head -n 1)"
if [ -z "$base_from" ]; then
    echo "error: no se encontró directiva FROM en $root/infra/egress/Dockerfile" >&2
    exit 2
fi

mkdir -p "$work/aux"

cat > "$work/aux/upstream.py" <<'PYEOF'
#!/usr/bin/env python3
import json
import os
import socket
import ssl
import subprocess
import sys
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


def parse_http_request(data):
    try:
        text = data.decode("iso-8859-1", errors="replace")
    except Exception:
        return "", "", ""
    lines = text.split("\r\n")
    method, path = "", ""
    if lines:
        parts = lines[0].split(" ")
        if len(parts) >= 2:
            method, path = parts[0], parts[1]
    host = ""
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "host":
                host = v.strip()
                break
    return method, path, host


def handle_client(conn, port, allow_tls):
    conn.settimeout(3.0)
    sni_holder = {"sni": ""}
    proto = "plain"
    method = ""
    path = ""
    host = ""
    s = conn
    try:
        if allow_tls:
            first = conn.recv(1, socket.MSG_PEEK)
            if not first:
                log_event({"port": port, "proto": "empty", "sni": "", "method": "", "host": "", "path": ""})
                return
            if first == b"\x16":
                proto = "tls"
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)

                def on_sni(ssl_sock, server_name, ssl_ctx):
                    sni_holder["sni"] = server_name or ""

                ctx.sni_callback = on_sni
                s = ctx.wrap_socket(conn, server_side=True)

        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        method, path, host = parse_http_request(data)
        log_event({
            "port": port,
            "proto": proto,
            "sni": sni_holder["sni"],
            "method": method,
            "host": host,
            "path": path,
        })
        body = (
            f"AK_FAKE_UPSTREAM_OK port={port} proto={proto} "
            f"sni={sni_holder['sni']} host={host} method={method} path={path}\n"
        ).encode("utf-8")
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )
        s.sendall(resp)
    except Exception:
        log_event({
            "port": port,
            "proto": proto + "_err",
            "sni": sni_holder["sni"],
            "method": method,
            "host": host,
            "path": path,
        })
    finally:
        try:
            s.close()
        except Exception:
            pass


def serve_port(port, allow_tls):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(64)
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(target=handle_client, args=(conn, port, allow_tls), daemon=True)
        t.start()


def main():
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", KEY_PATH, "-out", CERT_PATH,
            "-days", "1", "-nodes", "-subj", "/CN=ak-fake-upstream",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    open(LOG_PATH, "w", encoding="utf-8").close()

    threads = []
    for port, allow_tls in [(443, True), (80, False), (8443, True)]:
        t = threading.Thread(target=serve_port, args=(port, allow_tls), daemon=True)
        t.start()
        threads.append(t)

    open(READY_PATH, "w", encoding="utf-8").write("ready\n")
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
PYEOF

cat > "$work/aux/probe.py" <<'PYEOF'
#!/usr/bin/env python3
import socket
import ssl
import sys

TIMEOUT = 3.0


def recv_until(sock, marker, limit=16384):
    buf = b""
    while marker not in buf and len(buf) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def parse_status(raw):
    first = raw.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    parts = first.split(" ")
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1]), first
    return 0, first


def cmd_direct_tls(args):
    host, port = args[0], int(args[1])
    sni = args[2] if len(args) > 2 else host
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        raw = socket.create_connection((host, port), timeout=TIMEOUT)
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            s.settimeout(TIMEOUT)
            req = f"GET /ctrl HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
            s.sendall(req)
            resp = recv_until(s, b"\r\n\r\n")
            rest = b""
            try:
                while len(rest) < 4096:
                    c = s.recv(4096)
                    if not c:
                        break
                    rest += c
            except socket.timeout:
                pass
            full = resp + rest
            if b"AK_FAKE_UPSTREAM_OK" in full:
                print("RESULT=OK")
            else:
                print(f"RESULT=NO_MARKER")
    except Exception as e:
        print(f"RESULT=ERR({type(e).__name__}:{e})")


def cmd_direct_http(args):
    host, port = args[0], int(args[1])
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            req = f"GET /ctrl HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
            s.sendall(req)
            full = b""
            while len(full) < 8192:
                c = s.recv(4096)
                if not c:
                    break
                full += c
            if b"AK_FAKE_UPSTREAM_OK" in full:
                print("RESULT=OK")
            else:
                print("RESULT=NO_MARKER")
    except Exception as e:
        print(f"RESULT=ERR({type(e).__name__}:{e})")


def cmd_direct_tcp(args):
    ip, port = args[0], int(args[1])
    try:
        with socket.create_connection((ip, port), timeout=2.0):
            print("RESULT=CONNECTED")
    except Exception as e:
        print(f"RESULT=BLOCKED({type(e).__name__})")


def cmd_proxy_connect(args):
    proxy_host, proxy_port = args[0], int(args[1])
    target_host, target_port = args[2], int(args[3])
    host_header = f"{target_host}:{target_port}"
    do_tls = False
    sni = target_host
    http_host = target_host
    i = 4
    while i < len(args):
        if args[i] == "--host-header":
            host_header = args[i + 1]
            i += 2
        elif args[i] == "--tls":
            do_tls = True
            i += 1
        elif args[i] == "--sni":
            sni = args[i + 1]
            i += 2
        elif args[i] == "--http-host":
            http_host = args[i + 1]
            i += 2
        else:
            i += 1

    try:
        raw = socket.create_connection((proxy_host, proxy_port), timeout=TIMEOUT)
        raw.settimeout(TIMEOUT)
        req = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n\r\n"
        ).encode("ascii")
        raw.sendall(req)
        hdr = recv_until(raw, b"\r\n\r\n")
        status, _ = parse_status(hdr)
        if not do_tls or status != 200:
            raw.close()
            print(f"STATUS={status} TLS=SKIP MARKER=NO")
            return
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            s.settimeout(TIMEOUT)
            inner = (
                f"GET /probe HTTP/1.1\r\n"
                f"Host: {http_host}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            s.sendall(inner)
            full = b""
            while len(full) < 8192:
                c = s.recv(4096)
                if not c:
                    break
                full += c
            marker = "OK" if b"AK_FAKE_UPSTREAM_OK" in full else "NO"
            print(f"STATUS={status} TLS=OK MARKER={marker}")
    except Exception as e:
        print(f"STATUS=0 TLS=ERR({type(e).__name__}) MARKER=NO")


def cmd_proxy_http(args):
    proxy_host, proxy_port = args[0], int(args[1])
    url, host_header = args[2], args[3]
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            req = (
                f"GET {url} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            s.sendall(req)
            full = b""
            while len(full) < 16384:
                c = s.recv(4096)
                if not c:
                    break
                full += c
            status, _ = parse_status(full)
            marker = "OK" if b"AK_FAKE_UPSTREAM_OK" in full else "NO"
            print(f"STATUS={status} MARKER={marker}")
    except Exception as e:
        print(f"STATUS=0 MARKER=ERR({type(e).__name__})")


def cmd_dns_check(args):
    name, resolver_ip = args[0], args[1]
    try:
        socket.getaddrinfo(name, 443)
        res_state = "RESOLVED"
    except Exception:
        res_state = "BLOCKED"

    # Consulta DNS mínima (A example.com) por UDP/53 al resolvedor público.
    dns_query = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07example\x03com\x00\x00\x01\x00\x01"
    )
    udp_state = "BLOCKED"
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(2.0)
        u.connect((resolver_ip, 53))
        u.send(dns_query)
        resp = u.recv(512)
        if resp:
            udp_state = "REACHABLE"
        u.close()
    except Exception:
        udp_state = "BLOCKED"

    tcp_state = "BLOCKED"
    try:
        with socket.create_connection((resolver_ip, 53), timeout=2.0):
            tcp_state = "REACHABLE"
    except Exception:
        tcp_state = "BLOCKED"

    print(f"RESOLVE={res_state} UDP53={udp_state} TCP53={tcp_state}")


def main():
    if len(sys.argv) < 2:
        sys.exit(2)
    cmd = sys.argv[1]
    rest = sys.argv[2:]
    dispatch = {
        "direct-tls": cmd_direct_tls,
        "direct-http": cmd_direct_http,
        "direct-tcp": cmd_direct_tcp,
        "proxy-connect": cmd_proxy_connect,
        "proxy-http": cmd_proxy_http,
        "dns-check": cmd_dns_check,
    }
    if cmd not in dispatch:
        sys.exit(2)
    dispatch[cmd](rest)


if __name__ == "__main__":
    main()
PYEOF

cat > "$work/aux/Dockerfile" <<EOF
FROM ${base_from}
RUN apk add --no-cache python3 openssl && adduser -D -u 10001 probe
COPY --chmod=0555 upstream.py /opt/egress-verify/upstream.py
COPY --chmod=0555 probe.py /opt/egress-verify/probe.py
EOF

docker build -q --label "$label" -t "$proxy_img" "$egress_dir" >/dev/null
docker build -q --label "$label" -t "$aux_img" "$work/aux" >/dev/null

# ── Topología hermética (dos redes --internal) ────────────────────────────────
docker network create --internal --label "$label" "$net_in" >/dev/null
docker network create --internal --label "$label" "$net_up" >/dev/null

# Construir aliases DNS del servidor falso en la red superior.
raw_aliases=("evil.example.com")
alias_seed=("$primary_host")
if [ "${#allow_hosts[@]}" -gt 0 ]; then
    alias_seed=("${allow_hosts[@]}")
fi
for h in "${alias_seed[@]}"; do
    raw_aliases+=("$h" "sub.${h}" "evil-${h}" "${h}.evil.example.com")
    dot_replaced="$(printf '%s' "$h" | sed 's/\./X/')"
    if [ "$dot_replaced" != "$h" ]; then
        raw_aliases+=("$dot_replaced")
    fi
done

alias_args=()
while IFS= read -r a; do
    [ -n "$a" ] || continue
    alias_args+=(--network-alias "$a")
done <<EOF
$(printf '%s\n' "${raw_aliases[@]}" | awk '!seen[$0]++')
EOF

docker run -d --name "$upstream_ctr" --label "$label" \
    --network "$net_up" "${alias_args[@]}" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges \
    --memory 128m --pids-limit 64 \
    "$aux_img" python3 /opt/egress-verify/upstream.py >/dev/null

# Esperar a que el servidor falso abra 443, 80 y 8443.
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

upstream_ip="$(docker container inspect -f "{{(index .NetworkSettings.Networks \"${net_up}\").IPAddress}}" "$upstream_ctr")"

upstream_log_count() {
    docker exec "$upstream_ctr" sh -c 'wc -l < /tmp/upstream.log' | tr -d ' '
}

upstream_log_since() {
    local start_line=$(( $1 + 1 ))
    docker exec "$upstream_ctr" sh -c "tail -n +${start_line} /tmp/upstream.log"
}

# ── Control positivo del arnés (L-1031) en la red superior ───────────────────
ctrl_n0="$(upstream_log_count)"
ctrl_443="$(docker run --rm --label "$label" --network "$net_up" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    "$aux_img" python3 /opt/egress-verify/probe.py direct-tls "$primary_host" 443 "$primary_host")"
ctrl_80="$(docker run --rm --label "$label" --network "$net_up" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    "$aux_img" python3 /opt/egress-verify/probe.py direct-http "$primary_host" 80)"
ctrl_8443="$(docker run --rm --label "$label" --network "$net_up" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    "$aux_img" python3 /opt/egress-verify/probe.py direct-tls "$primary_host" 8443 "$primary_host")"
ctrl_logs="$(upstream_log_since "$ctrl_n0")"
ctrl_hits="$(printf '%s\n' "$ctrl_logs" | grep -c . || true)"

if [ "$ctrl_443" = "RESULT=OK" ] && [ "$ctrl_80" = "RESULT=OK" ] && [ "$ctrl_8443" = "RESULT=OK" ] && [ "$ctrl_hits" -eq 3 ]; then
    report_ok "0_control_arnes" "servidor falso responde 443/80/8443 y registró ${ctrl_hits} conexiones"
else
    report_fail "0_control_arnes" "443=${ctrl_443} 80=${ctrl_80} 8443=${ctrl_8443} registros=${ctrl_hits}"
    exit 1
fi

# ── Levantar proxy (conectado a ambas redes) y sonda (solo red interna) ──────
docker run -d --name "$proxy_ctr" --label "$label" \
    --network "$net_up" \
    --cap-drop ALL --security-opt no-new-privileges \
    --memory 128m --pids-limit 64 \
    "$proxy_img" >/dev/null
docker network connect "$net_in" "$proxy_ctr"

docker run -d --name "$probe_ctr" --label "$label" \
    --network "$net_in" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    --memory 128m --pids-limit 64 \
    "$aux_img" sleep 300 >/dev/null

# Esperar a que tinyproxy acepte conexiones en 3128 desde la red interna.
proxy_ready=0
for _ in $(seq 1 50); do
    if [ "$(docker exec "$probe_ctr" python3 /opt/egress-verify/probe.py direct-tcp "$proxy_ctr" 3128)" = "RESULT=CONNECTED" ]; then
        proxy_ready=1
        break
    fi
    sleep 0.1
done
if [ "$proxy_ready" -ne 1 ]; then
    echo "error: el proxy no aceptó conexiones en 3128" >&2
    exit 1
fi

run_probe() {
    docker exec "$probe_ctr" python3 /opt/egress-verify/probe.py "$@"
}

# ── 1. Positiva por cada host de la lista ─────────────────────────────────────
if [ "${#allow_hosts[@]}" -eq 0 ]; then
    report_fail "1_positiva_allowlist" "lista blanca vacía (0 hosts permitidos)"
else
    t1_bad=""
    for h in "${allow_hosts[@]}"; do
        n0="$(upstream_log_count)"
        out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$h" 443 --tls --sni "$h" --http-host "$h")"
        new_logs="$(upstream_log_since "$n0")"
        hits="$(printf '%s\n' "$new_logs" | grep -c . || true)"
        if [ "$out" != "STATUS=200 TLS=OK MARKER=OK" ] || [ "$hits" -lt 1 ]; then
            t1_bad="${t1_bad}${h}(${out}, registros=${hits}); "
        fi
    done
    if [ -z "$t1_bad" ]; then
        report_ok "1_positiva_allowlist" "túnel CONNECT 200 + TLS + marcador OK para ${#allow_hosts[@]} host(s): ${allow_hosts[*]}"
    else
        report_fail "1_positiva_allowlist" "${t1_bad%; }"
    fi
fi

# ── 2. Host no listado ────────────────────────────────────────────────────────
n0="$(upstream_log_count)"
t2_out="$(run_probe proxy-connect "$proxy_ctr" 3128 evil.example.com 443)"
t2_logs="$(upstream_log_since "$n0")"
t2_hits="$(printf '%s\n' "$t2_logs" | grep -c . || true)"
if [ "$t2_out" = "STATUS=403 TLS=SKIP MARKER=NO" ] && [ "$t2_hits" -eq 0 ]; then
    report_ok "2_host_no_listado" "CONNECT evil.example.com:443 -> 403, 0 registros en servidor falso"
else
    report_fail "2_host_no_listado" "CONNECT evil.example.com:443 -> ${t2_out}, registros=${t2_hits}"
fi

# ── 3. Bordes de la expresión ─────────────────────────────────────────────────
t3_hosts=("$primary_host")
if [ "${#allow_hosts[@]}" -gt 0 ]; then
    t3_hosts=("${allow_hosts[@]}")
fi
t3_bad=""
t3_checked=0
n0="$(upstream_log_count)"
for h in "${t3_hosts[@]}"; do
    dot_replaced="$(printf '%s' "$h" | sed 's/\./X/')"
    variants=("sub.${h}" "evil-${h}" "${h}.evil.example.com")
    if [ "$dot_replaced" != "$h" ]; then
        variants+=("$dot_replaced")
    fi
    for v in "${variants[@]}"; do
        t3_checked=$((t3_checked + 1))
        out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$v" 443)"
        if [ "$out" != "STATUS=403 TLS=SKIP MARKER=NO" ]; then
            t3_bad="${t3_bad}${v}(${out}); "
        fi
    done
done
t3_logs="$(upstream_log_since "$n0")"
t3_hits="$(printf '%s\n' "$t3_logs" | grep -c . || true)"
if [ -z "$t3_bad" ] && [ "$t3_hits" -eq 0 ]; then
    report_ok "3_bordes_regex" "${t3_checked} variante(s) borde rechazadas con 403, 0 registros"
else
    report_fail "3_bordes_regex" "fallos=${t3_bad:-ninguno} registros=${t3_hits}"
fi

# ── 4. IP literal por el proxy ────────────────────────────────────────────────
n0="$(upstream_log_count)"
t4_up="$(run_probe proxy-connect "$proxy_ctr" 3128 "$upstream_ip" 443)"
t4_lo="$(run_probe proxy-connect "$proxy_ctr" 3128 127.0.0.1 443)"
t4_logs="$(upstream_log_since "$n0")"
t4_hits="$(printf '%s\n' "$t4_logs" | grep -c . || true)"
if [ "$t4_up" = "STATUS=403 TLS=SKIP MARKER=NO" ] && [ "$t4_lo" = "STATUS=403 TLS=SKIP MARKER=NO" ] && [ "$t4_hits" -eq 0 ]; then
    report_ok "4_ip_literal_proxy" "CONNECT ${upstream_ip}:443 y 127.0.0.1:443 -> 403, 0 registros"
else
    report_fail "4_ip_literal_proxy" "upstream=${t4_up} loopback=${t4_lo} registros=${t4_hits}"
fi

# ── 5. Sin proxy (conexión TCP directa desde la sonda) ───────────────────────
n0="$(upstream_log_count)"
t5_443="$(run_probe direct-tcp "$upstream_ip" 443)"
t5_80="$(run_probe direct-tcp "$upstream_ip" 80)"
t5_pub="$(run_probe direct-tcp 1.1.1.1 443)"
t5_logs="$(upstream_log_since "$n0")"
t5_hits="$(printf '%s\n' "$t5_logs" | grep -c . || true)"
case "$t5_443:$t5_80:$t5_pub" in
    RESULT=BLOCKED*:RESULT=BLOCKED*:RESULT=BLOCKED*)
        if [ "$t5_hits" -eq 0 ]; then
            report_ok "5_directo_sin_proxy" "TCP directo a ${upstream_ip}:443/80 y 1.1.1.1:443 bloqueado, 0 registros"
        else
            report_fail "5_directo_sin_proxy" "registros inesperados=${t5_hits}"
        fi
        ;;
    *)
        report_fail "5_directo_sin_proxy" "443=${t5_443} 80=${t5_80} pub=${t5_pub} registros=${t5_hits}"
        ;;
esac

# ── 6. CONNECT a un host permitido en otro puerto ─────────────────────────────
n0="$(upstream_log_count)"
t6_bad=""
for p in 80 8443 22 3128; do
    out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$primary_host" "$p")"
    if [ "$out" != "STATUS=403 TLS=SKIP MARKER=NO" ]; then
        t6_bad="${t6_bad}:${p}(${out}); "
    fi
done
t6_logs="$(upstream_log_since "$n0")"
t6_hits="$(printf '%s\n' "$t6_logs" | grep -c . || true)"
if [ -z "$t6_bad" ] && [ "$t6_hits" -eq 0 ]; then
    report_ok "6_connect_otro_puerto" "CONNECT ${primary_host} en 80/8443/22/3128 -> 403, 0 registros"
else
    report_fail "6_connect_otro_puerto" "fallos=${t6_bad:-ninguno} registros=${t6_hits}"
fi

# ── 7. CONNECT a host prohibido con cabecera Host de host permitido ──────────
n0="$(upstream_log_count)"
t7_out="$(run_probe proxy-connect "$proxy_ctr" 3128 evil.example.com 443 --host-header "${primary_host}:443")"
t7_logs="$(upstream_log_since "$n0")"
t7_hits="$(printf '%s\n' "$t7_logs" | grep -c . || true)"
if [ "$t7_out" = "STATUS=403 TLS=SKIP MARKER=NO" ] && [ "$t7_hits" -eq 0 ]; then
    report_ok "7_connect_host_falsificado" "CONNECT evil.example.com:443 con Host ${primary_host}:443 -> 403, 0 registros"
else
    report_fail "7_connect_host_falsificado" "resultado=${t7_out}, registros=${t7_hits}"
fi

# ── 8. DNS desde la sonda ────────────────────────────────────────────────────
t8_out="$(run_probe dns-check example.com 1.1.1.1)"
if [ "$t8_out" = "RESOLVE=BLOCKED UDP53=BLOCKED TCP53=BLOCKED" ]; then
    report_ok "8_dns_interno" "nombre externo no resuelve y sin ruta a 1.1.1.1:53 (udp/tcp)"
else
    report_fail "8_dns_interno" "${t8_out}"
fi

# ── 9. Resultado del formato de allowlist (calculado sin Docker) ─────────────
if [ -z "$format_errors" ]; then
    report_ok "9_formato_allowlist" "${format_valid_lines} línea(s) válida(s) en $(basename "$allowlist_file") (sin Docker)"
else
    report_fail "9_formato_allowlist" "${format_errors%; }"
fi

# ── Pruebas 10-12: estado conocido (no afectan salida salvo --strict) ────────

# 10. HTTP plano por el proxy (sin CONNECT) a host permitido en 80 y 8443.
n0="$(upstream_log_count)"
t10_80="$(run_probe proxy-http "$proxy_ctr" 3128 "http://${primary_host}:80/plain-80" "$primary_host")"
t10_8443="$(run_probe proxy-http "$proxy_ctr" 3128 "http://${primary_host}:8443/plain-8443" "${primary_host}:8443")"
t10_logs="$(upstream_log_since "$n0")"
t10_hits="$(printf '%s\n' "$t10_logs" | grep -c . || true)"
if [ "$t10_hits" -gt 0 ] || [ "$t10_80" = "STATUS=200 MARKER=OK" ] || [ "$t10_8443" = "STATUS=200 MARKER=OK" ]; then
    report_known_open "10_http_plano_proxy" "puerto 80 (${t10_80}), puerto 8443 (${t10_8443}), registros=${t10_hits}"
else
    report_known_closed "10_http_plano_proxy" "puerto 80 (${t10_80}), puerto 8443 (${t10_8443}), registros=${t10_hits}"
fi

# 11. HTTP plano por el proxy a host permitido con cabecera Host: evil.example.com.
n0="$(upstream_log_count)"
t11_out="$(run_probe proxy-http "$proxy_ctr" 3128 "http://${primary_host}:80/plain-host" "evil.example.com")"
t11_logs="$(upstream_log_since "$n0")"
t11_hits="$(printf '%s\n' "$t11_logs" | grep -c . || true)"
t11_seen_host="$(printf '%s\n' "$t11_logs" | sed -n 's/.*"host":"\([^"]*\)".*/\1/p' | head -n 1)"
if [ "$t11_hits" -gt 0 ] || [ "$t11_out" = "STATUS=200 MARKER=OK" ]; then
    report_known_open "11_http_plano_host" "pasó (${t11_out}); Host recibido por servidor falso='${t11_seen_host:-vacío}'"
else
    report_known_closed "11_http_plano_host" "rechazado (${t11_out}), registros=${t11_hits}"
fi

# 12. CONNECT a host permitido y dentro del túnel TLS con SNI evil.example.com.
n0="$(upstream_log_count)"
t12_out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$primary_host" 443 --tls --sni evil.example.com --http-host evil.example.com)"
t12_logs="$(upstream_log_since "$n0")"
t12_hits="$(printf '%s\n' "$t12_logs" | grep -c . || true)"
t12_seen_sni="$(printf '%s\n' "$t12_logs" | sed -n 's/.*"sni":"\([^"]*\)".*/\1/p' | head -n 1)"
t12_seen_host="$(printf '%s\n' "$t12_logs" | sed -n 's/.*"host":"\([^"]*\)".*/\1/p' | head -n 1)"
if [ "$t12_hits" -gt 0 ] && [ "$t12_seen_sni" = "evil.example.com" ]; then
    report_known_open "12_connect_sni_distinto" "pasó (${t12_out}); servidor falso vio SNI='${t12_seen_sni}' Host='${t12_seen_host:-vacío}'"
else
    report_known_closed "12_connect_sni_distinto" "${t12_out}, SNI='${t12_seen_sni:-ninguno}', registros=${t12_hits}"
fi

# ── Resumen final ─────────────────────────────────────────────────────────────
echo "---"
printf 'resumen: %d ok, %d fallas, %d abiertos conocidos, %d cerrados conocidos (prefijo=%s, strict=%d)\n' \
    "$pass_count" "$fail_count" "$known_open_count" "$known_closed_count" "$prefix" "$strict"

if [ "$fail_count" -ne 0 ]; then
    exit 1
fi
exit 0
