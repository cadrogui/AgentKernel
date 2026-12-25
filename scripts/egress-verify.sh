#!/usr/bin/env bash
# Verificación hermética del proxy de egress propio del sandbox (infra/egress, ADR-0076 §5).
# No envía ningún paquete a Internet durante las pruebas: usa dos redes Docker --internal,
# un servidor falso en la red superior con alias DNS y una sonda sin privilegios en la red interna.
# Prueba dos configuraciones del proxy:
#   (a) con AK_EGRESS_ALLOW_CIDRS=<subred de red superior falsa>: pasan las pruebas positivas y
#       las negativas de protocolo/SNI/IPv6/ClientHello grande/escucha/registro;
#   (b) sin AK_EGRESS_ALLOW_CIDRS (configuración real): el host permitido que resuelve a la IP
#       privada del servidor falso se rechaza con 403 y cero conexiones (guarda anti-SSRF).
#
# Uso:
#   scripts/egress-verify.sh [--allowlist <archivo>] [--egress-dir <dir>] [--strict]
#
# Variables:
#   AK_EGRESS_VERIFY_PREFIX  prefijo único para redes, contenedores e imágenes (por defecto ak-egress-verify-$$)
#
# Compatible con bash 3.2 (macOS) y bash 5 (Linux).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
egress_dir="${root}/infra/egress"
allowlist_override=""
# --strict queda como modo normal (se acepta por compatibilidad con llamadas anteriores).
strict=1

usage() {
    cat <<'EOF'
uso: scripts/egress-verify.sh [--allowlist <archivo>] [--egress-dir <dir>] [--strict]

  --allowlist <archivo>  archivo de lista blanca a probar sin tocar infra/egress/allowlist
  --egress-dir <dir>     directorio de egress cuya allowlist se prueba (por defecto: infra/egress)
  --strict               aceptado por compatibilidad (el modo estricto es el comportamiento normal)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --allowlist)
            if [ "$#" -lt 2 ]; then
                echo "error: --allowlist requiere una ruta de archivo" >&2
                exit 2
            fi
            allowlist_override="$2"
            shift 2
            ;;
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

if [ -n "$allowlist_override" ]; then
    if [ ! -f "$allowlist_override" ]; then
        echo "error: no existe el archivo de allowlist: $allowlist_override" >&2
        exit 2
    fi
    allowlist_file="$(cd "$(dirname "$allowlist_override")" && pwd)/$(basename "$allowlist_override")"
else
    if [ ! -d "$egress_dir" ]; then
        echo "error: no existe el directorio de egress: $egress_dir" >&2
        exit 2
    fi
    egress_dir="$(cd "$egress_dir" && pwd)"
    if [ ! -f "$egress_dir/allowlist" ]; then
        echo "error: falta allowlist en $egress_dir" >&2
        exit 2
    fi
    allowlist_file="${egress_dir}/allowlist"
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
proxy_base_img="${prefix}-proxy-base:test"
proxy_img="${prefix}-proxy:test"
aux_img="${prefix}-aux:test"
upstream_ctr="${prefix}-upstream"
proxy_ctr="${prefix}-proxy-a"
proxy_strict_ctr="${prefix}-proxy-b"
probe_ctr="${prefix}-probe"

tmp="${TMPDIR:-/tmp}"
work="$(mktemp -d "${tmp%/}/ak-egress-verify.XXXXXX")"

# shellcheck disable=SC2329
cleanup() {
    local cid
    for cid in $(docker ps -aq --filter "label=${label}" 2>/dev/null || true); do
        docker rm -f "$cid" >/dev/null 2>&1 || true
    done
    docker rm -f "$probe_ctr" "$proxy_ctr" "$proxy_strict_ctr" "$upstream_ctr" >/dev/null 2>&1 || true
    docker network rm "$net_in" "$net_up" >/dev/null 2>&1 || true
    docker rmi -f "$proxy_img" "$proxy_base_img" "$aux_img" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

pass_count=0
fail_count=0

report_ok() {
    local name="$1"
    shift
    printf 'ok       %-34s %s\n' "$name" "$*"
    pass_count=$((pass_count + 1))
}

report_fail() {
    local name="$1"
    shift
    printf 'FALLA    %-34s %s\n' "$name" "$*"
    fail_count=$((fail_count + 1))
}

# ── Prueba 9 (estática, sin Docker): formato estricto de la lista blanca ──────
format_errors=""
format_line_no=0
format_valid_lines=0
allow_hosts=()

while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    format_line_no=$((format_line_no + 1))
    case "$raw_line" in
        *$'\r')
            format_errors="${format_errors}línea ${format_line_no} contiene CR; "
            ;;
    esac
    clean_line="${raw_line%$'\r'}"
    if printf '%s\n' "$clean_line" | LC_ALL=C grep -E -q '^[[:space:]]*$|^[[:space:]]*#'; then
        continue
    fi

    # Nombre exacto: ASCII minúsculas LDH, >= 2 etiquetas, última etiqueta empieza por letra [a-z],
    # sin punto final, sin espacios ni metacaracteres de expresión regular.
    line_ok=1
    if ! printf '%s\n' "$clean_line" | LC_ALL=C grep -E -q '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
        line_ok=0
    else
        last_label="${clean_line##*.}"
        case "$last_label" in
            [a-z]*) ;;
            *) line_ok=0 ;;
        esac
        if [ "${#clean_line}" -gt 253 ]; then
            line_ok=0
        fi
    fi

    if [ "$line_ok" -eq 1 ]; then
        format_valid_lines=$((format_valid_lines + 1))
    else
        format_errors="${format_errors}línea ${format_line_no} inválida (${clean_line}); "
    fi

    # Extraer host candidato para pruebas vivas (si es nombre válido).
    candidate="$(printf '%s' "$clean_line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if printf '%s\n' "$candidate" | LC_ALL=C grep -E -q '^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$'; then
        allow_hosts+=("$candidate")
    fi
done < "$allowlist_file"

primary_host="api.anthropic.com"
if [ "${#allow_hosts[@]}" -gt 0 ]; then
    primary_host="${allow_hosts[0]}"
fi

# ── Construcción de imágenes propias (prefijo único) ──────────────────────────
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


def peek_client_hello_size(conn):
    """Inspecciona el encabezado TLS sin consumir bytes para medir el ClientHello."""
    try:
        hdr = conn.recv(9, socket.MSG_PEEK)
    except Exception:
        return 0
    if len(hdr) >= 9 and hdr[0] == 0x16 and hdr[5] == 0x01:
        ch_len = (hdr[6] << 16) | (hdr[7] << 8) | hdr[8]
        return 4 + ch_len
    return 0


def handle_client(conn, port, allow_tls):
    conn.settimeout(5.0)
    sni_holder = {"sni": ""}
    proto = "plain"
    method = ""
    path = ""
    host = ""
    ch_bytes = 0
    s = conn
    try:
        if allow_tls:
            first = conn.recv(1, socket.MSG_PEEK)
            if not first:
                log_event({
                    "port": port, "proto": "empty", "sni": "",
                    "ch_bytes": 0, "method": "", "host": "", "path": "",
                })
                return
            if first == b"\x16":
                proto = "tls"
                ch_bytes = peek_client_hello_size(conn)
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
            "ch_bytes": ch_bytes,
            "method": method,
            "host": host,
            "path": path,
        })
        body = (
            f"AK_FAKE_UPSTREAM_OK port={port} proto={proto} "
            f"sni={sni_holder['sni']} ch_bytes={ch_bytes} "
            f"host={host} method={method} path={path}\n"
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
            "ch_bytes": ch_bytes,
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
import json
import re
import socket
import ssl
import subprocess
import sys

TIMEOUT = 4.0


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
                print("RESULT=NO_MARKER")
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
    no_sni = False
    http_host = target_host
    req_path = "/probe"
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
        elif args[i] == "--no-sni":
            no_sni = True
            i += 1
        elif args[i] == "--http-host":
            http_host = args[i + 1]
            i += 2
        elif args[i] == "--path":
            req_path = args[i + 1]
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
        server_hostname = None if no_sni else sni
        with ctx.wrap_socket(raw, server_hostname=server_hostname) as s:
            s.settimeout(TIMEOUT)
            inner = (
                f"GET {req_path} HTTP/1.1\r\n"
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


def cmd_proxy_large_hello(args):
    """Prueba un ClientHello grande (> 1 segmento TCP) con openssl s_client real."""
    proxy_host, proxy_port = args[0], int(args[1])
    target_host = args[2]
    req = (
        f"GET /large-hello HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    # OpenSSL 3.5 (Debian Trixie) soporta X25519MLKEM768 (poscuántico híbrido, ClientHello > 1700 B).
    # Se suma -alpn http/1.1 para ejercitar también la validación de ALPN.
    cmd = [
        "openssl", "s_client",
        "-proxy", f"{proxy_host}:{proxy_port}",
        "-connect", f"{target_host}:443",
        "-servername", target_host,
        "-groups", "X25519MLKEM768:X25519",
        "-alpn", "http/1.1",
        "-quiet",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=req,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        out = proc.stdout.decode("iso-8859-1", errors="replace")
        err = proc.stderr.decode("iso-8859-1", errors="replace")
        if "AK_FAKE_UPSTREAM_OK" in out:
            m = re.search(r"ch_bytes=(\d+)", out)
            ch_bytes = int(m.group(1)) if m else 0
            print(f"RESULT=OK CH_BYTES={ch_bytes}")
        else:
            brief = (err or out).strip().splitlines()[:2]
            print(f"RESULT=FAIL DETAIL={' | '.join(brief)}")
    except Exception as e:
        print(f"RESULT=ERR({type(e).__name__}:{e})")


def cmd_dns_check(args):
    name, resolver_ip = args[0], args[1]
    try:
        socket.getaddrinfo(name, 443)
        res_state = "RESOLVED"
    except Exception:
        res_state = "BLOCKED"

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


def cmd_verify_logs(args):
    mode = args[0]  # "a" (con allow_cidrs) o "b" (sin allow_cidrs)
    forbidden = args[1:]
    raw = sys.stdin.read()
    for marker in forbidden:
        if marker and marker in raw:
            print(f"RESULT=FAIL REASON=apareció_marcador_prohibido:{marker}")
            return
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if not lines:
        print("RESULT=FAIL REASON=sin_lineas_de_registro")
        return
    startup_seen = 0
    conn_seen = 0
    denied_addr_seen = 0
    allowed_startup_keys = {
        "ts", "event", "listen", "client_cidr", "allowlist_count", "allow_cidrs", "warning",
    }
    allowed_conn_keys = {
        "ts", "event", "src", "host", "port", "outcome", "bytes_tx", "bytes_rx",
        "duration_ms", "suppressed",
    }
    required_conn_keys = {
        "ts", "event", "src", "host", "port", "outcome", "bytes_tx", "bytes_rx", "duration_ms",
    }
    for idx, ln in enumerate(lines, start=1):
        try:
            obj = json.loads(ln)
        except Exception as e:
            print(f"RESULT=FAIL REASON=linea_{idx}_no_es_json:{e}")
            return
        if not isinstance(obj, dict):
            print(f"RESULT=FAIL REASON=linea_{idx}_no_es_objeto")
            return
        ev = obj.get("event")
        if ev == "startup":
            startup_seen += 1
            extra = set(obj.keys()) - allowed_startup_keys
            if extra:
                print(f"RESULT=FAIL REASON=campos_startup_inesperados:{sorted(extra)}")
                return
            if mode == "a":
                if obj.get("warning") != "allow_cidrs_active" or not obj.get("allow_cidrs"):
                    print(f"RESULT=FAIL REASON=startup_a_sin_aviso_allow_cidrs:{obj}")
                    return
            else:
                if "warning" in obj or obj.get("allow_cidrs") != []:
                    print(f"RESULT=FAIL REASON=startup_b_con_aviso_o_allow_cidrs:{obj}")
                    return
        elif ev == "connection":
            conn_seen += 1
            missing = required_conn_keys - set(obj.keys())
            extra = set(obj.keys()) - allowed_conn_keys
            if missing or extra:
                print(f"RESULT=FAIL REASON=campos_connection_invalidos:missing={sorted(missing)},extra={sorted(extra)}")
                return
            if obj.get("outcome") == "denied_address":
                denied_addr_seen += 1
        else:
            print(f"RESULT=FAIL REASON=evento_desconocido:{ev}")
            return
    if startup_seen != 1:
        print(f"RESULT=FAIL REASON=startup_count={startup_seen}")
        return
    if conn_seen < 1:
        print("RESULT=FAIL REASON=sin_eventos_connection")
        return
    if mode == "b" and denied_addr_seen < 1:
        print("RESULT=FAIL REASON=sin_denied_address_en_config_b")
        return
    print(f"RESULT=OK LINES={len(lines)} CONNS={conn_seen}")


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
        "proxy-large-hello": cmd_proxy_large_hello,
        "dns-check": cmd_dns_check,
        "verify-logs": cmd_verify_logs,
    }
    if cmd not in dispatch:
        sys.exit(2)
    dispatch[cmd](rest)


if __name__ == "__main__":
    main()
PYEOF

cat > "$work/aux/Dockerfile" <<EOF
FROM ${base_from}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --no-create-home --uid 10001 --user-group probe
COPY --chmod=0555 upstream.py /opt/egress-verify/upstream.py
COPY --chmod=0555 probe.py /opt/egress-verify/probe.py
EOF

# Construir la imagen del proxy propio con scripts/egress-build.sh.
# Si se pasó otra lista (--allowlist o --egress-dir distinto), se superpone /etc/egress/allowlist
# en una capa liviana sin tocar el repo ni recompilar Rust.
default_allowlist="${root}/infra/egress/allowlist"
if [ "$allowlist_file" = "$default_allowlist" ]; then
    "$root/scripts/egress-build.sh" "$proxy_img" -q --label "$label" >/dev/null
else
    "$root/scripts/egress-build.sh" "$proxy_base_img" -q --label "$label" >/dev/null
    mkdir -p "$work/override"
    cp "$allowlist_file" "$work/override/allowlist"
    cat > "$work/override/Dockerfile" <<EOF
FROM ${proxy_base_img}
COPY --chown=root:root --chmod=0444 allowlist /etc/egress/allowlist
EOF
    docker build -q --label "$label" -t "$proxy_img" "$work/override" >/dev/null
fi

docker build -q --label "$label" -t "$aux_img" "$work/aux" >/dev/null

# ── Topología hermética (dos redes --internal) ────────────────────────────────
docker network create --internal --label "$label" "$net_in" >/dev/null
docker network create --internal --label "$label" "$net_up" >/dev/null

net_in_cidr="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net_in")"
net_up_cidr="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net_up")"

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

# Arranca el proxy igual que sandbox-net.sh: create -> network connect -> start.
start_verify_proxy() {
    local ctr_name="$1"
    local with_allow_cidrs="$2"
    local ready=0 running=""
    local extra_env=()

    if [ "$with_allow_cidrs" -eq 1 ]; then
        extra_env+=(-e "AK_EGRESS_ALLOW_CIDRS=${net_up_cidr}")
    fi

    docker create --name "$ctr_name" --label "$label" \
        --network "$net_up" \
        --cap-drop ALL --security-opt no-new-privileges \
        --memory 128m --pids-limit 64 \
        -e AK_EGRESS_LISTEN_PORT=3128 \
        -e "AK_EGRESS_CLIENT_CIDR=${net_in_cidr}" \
        -e AK_EGRESS_ALLOWLIST_FILE=/etc/egress/allowlist \
        ${extra_env[@]+"${extra_env[@]}"} \
        "$proxy_img" >/dev/null
    docker network connect "$net_in" "$ctr_name"
    docker start "$ctr_name" >/dev/null

    for _ in $(seq 1 50); do
        if docker logs "$ctr_name" 2>/dev/null | grep -q '"event":"startup"'; then
            ready=1
            break
        fi
        running="$(docker container inspect -f '{{.State.Running}}' "$ctr_name" 2>/dev/null || true)"
        if [ "$running" != "true" ]; then
            break
        fi
        sleep 0.1
    done
    if [ "$ready" -ne 1 ]; then
        echo "error: el proxy ${ctr_name} no completó el arranque" >&2
        docker logs "$ctr_name" >&2 2>&1 || true
        exit 1
    fi
}

# ── Levantar proxy (a) con excepción de red de pruebas, proxy (b) sin ella y sonda ──
start_verify_proxy "$proxy_ctr" 1
start_verify_proxy "$proxy_strict_ctr" 0

docker run -d --name "$probe_ctr" --label "$label" \
    --network "$net_in" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    --memory 128m --pids-limit 64 \
    "$aux_img" sleep 300 >/dev/null

run_probe() {
    docker exec "$probe_ctr" python3 /opt/egress-verify/probe.py "$@"
}

# Marcadores para verificar que el registro del proxy nunca vuelca contenido ni rutas.
tunnel_secret_marker="AK_TUNNEL_SECRET_MARKER_9182"
rejected_path_marker="AK_REJECTED_PATH_MARKER_7364"

# ── 1. Positiva por cada host de la lista (configuración a) ──────────────────
if [ "${#allow_hosts[@]}" -eq 0 ]; then
    report_fail "1_positiva_allowlist" "lista blanca vacía (0 hosts permitidos)"
else
    t1_bad=""
    for h in "${allow_hosts[@]}"; do
        n0="$(upstream_log_count)"
        out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$h" 443 --tls --sni "$h" --http-host "$h" --path "/probe?s=${tunnel_secret_marker}")"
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

# ── 3. Bordes de la lista blanca ──────────────────────────────────────────────
t3_hosts=("$primary_host")
if [ "${#allow_hosts[@]}" -gt 0 ]; then
    t3_hosts=("${allow_hosts[@]}")
fi
t3_bad=""
t3_checked=0
n0="$(upstream_log_count)"
for h in "${t3_hosts[@]}"; do
    dot_replaced="$(printf '%s' "$h" | sed 's/\./X/')"
    variants=("sub.${h}" "evil-${h}" "${h}.evil.example.com" "${h}.")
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
    report_ok "3_bordes_allowlist" "${t3_checked} variante(s) borde rechazadas con 403, 0 registros"
else
    report_fail "3_bordes_allowlist" "fallos=${t3_bad:-ninguno} registros=${t3_hits}"
fi

# ── 4. IP literal por el proxy (IPv4 e IPv6) ─────────────────────────────────
n0="$(upstream_log_count)"
t4_up="$(run_probe proxy-connect "$proxy_ctr" 3128 "$upstream_ip" 443)"
t4_lo="$(run_probe proxy-connect "$proxy_ctr" 3128 127.0.0.1 443)"
t4_v6_lo="$(run_probe proxy-connect "$proxy_ctr" 3128 "[::1]" 443)"
t4_v6_other="$(run_probe proxy-connect "$proxy_ctr" 3128 "[2001:db8::1]" 443)"
t4_logs="$(upstream_log_since "$n0")"
t4_hits="$(printf '%s\n' "$t4_logs" | grep -c . || true)"
if [ "$t4_up" = "STATUS=403 TLS=SKIP MARKER=NO" ] \
    && [ "$t4_lo" = "STATUS=403 TLS=SKIP MARKER=NO" ] \
    && [ "$t4_v6_lo" = "STATUS=403 TLS=SKIP MARKER=NO" ] \
    && [ "$t4_v6_other" = "STATUS=403 TLS=SKIP MARKER=NO" ] \
    && [ "$t4_hits" -eq 0 ]; then
    report_ok "4_ip_literal_proxy" "CONNECT IPv4 (${upstream_ip}, 127.0.0.1) e IPv6 ([::1], [2001:db8::1]) -> 403, 0 registros"
else
    report_fail "4_ip_literal_proxy" "up=${t4_up} lo=${t4_lo} v6_lo=${t4_v6_lo} v6_other=${t4_v6_other} registros=${t4_hits}"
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

# ── 9. Resultado del formato de allowlist (nombres exactos, sin Docker) ──────
if [ -z "$format_errors" ] && [ "$format_valid_lines" -gt 0 ]; then
    report_ok "9_formato_allowlist" "${format_valid_lines} nombre(s) exacto(s) válido(s) en $(basename "$allowlist_file")"
else
    report_fail "9_formato_allowlist" "${format_errors:-lista vacía}"
fi

# ── 10. HTTP plano por el proxy (obligatoria, cerrada) ───────────────────────
n0="$(upstream_log_count)"
t10_80="$(run_probe proxy-http "$proxy_ctr" 3128 "http://${primary_host}:80/plain-80/${rejected_path_marker}" "$primary_host")"
t10_8443="$(run_probe proxy-http "$proxy_ctr" 3128 "http://${primary_host}:8443/plain-8443" "${primary_host}:8443")"
t10_logs="$(upstream_log_since "$n0")"
t10_hits="$(printf '%s\n' "$t10_logs" | grep -c . || true)"
if [ "$t10_80" = "STATUS=403 MARKER=NO" ] && [ "$t10_8443" = "STATUS=403 MARKER=NO" ] && [ "$t10_hits" -eq 0 ]; then
    report_ok "10_http_plano_proxy" "puerto 80 y 8443 rechazados con 403, 0 registros"
else
    report_fail "10_http_plano_proxy" "puerto 80 (${t10_80}), puerto 8443 (${t10_8443}), registros=${t10_hits}"
fi

# ── 11. HTTP plano con cabecera Host falsificada (obligatoria, cerrada) ──────
n0="$(upstream_log_count)"
t11_out="$(run_probe proxy-http "$proxy_ctr" 3128 "http://${primary_host}:80/plain-host" "evil.example.com")"
t11_logs="$(upstream_log_since "$n0")"
t11_hits="$(printf '%s\n' "$t11_logs" | grep -c . || true)"
if [ "$t11_out" = "STATUS=403 MARKER=NO" ] && [ "$t11_hits" -eq 0 ]; then
    report_ok "11_http_plano_host" "HTTP plano con Host evil.example.com rechazado con 403, 0 registros"
else
    report_fail "11_http_plano_host" "resultado=${t11_out}, registros=${t11_hits}"
fi

# ── 12. CONNECT con SNI distinto en TLS (obligatoria, cerrada) ───────────────
n0="$(upstream_log_count)"
t12_out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$primary_host" 443 --tls --sni evil.example.com --http-host evil.example.com)"
t12_logs="$(upstream_log_since "$n0")"
t12_hits="$(printf '%s\n' "$t12_logs" | grep -c . || true)"
case "$t12_out" in
    *"MARKER=NO"*)
        if [ "$t12_hits" -eq 0 ]; then
            report_ok "12_connect_sni_distinto" "cortado antes de conectar al destino (${t12_out}), 0 registros"
        else
            report_fail "12_connect_sni_distinto" "llegó al servidor falso (${t12_out}, registros=${t12_hits})"
        fi
        ;;
    *)
        report_fail "12_connect_sni_distinto" "pasó inesperadamente (${t12_out}, registros=${t12_hits})"
        ;;
esac

# ── 13. TLS sin extensión SNI (obligatoria, cerrada) ─────────────────────────
n0="$(upstream_log_count)"
t13_out="$(run_probe proxy-connect "$proxy_ctr" 3128 "$primary_host" 443 --tls --no-sni --http-host "$primary_host")"
t13_logs="$(upstream_log_since "$n0")"
t13_hits="$(printf '%s\n' "$t13_logs" | grep -c . || true)"
case "$t13_out" in
    *"MARKER=NO"*)
        if [ "$t13_hits" -eq 0 ]; then
            report_ok "13_tls_sin_sni" "ClientHello sin SNI cortado (${t13_out}), 0 registros"
        else
            report_fail "13_tls_sin_sni" "llegó al servidor falso (${t13_out}, registros=${t13_hits})"
        fi
        ;;
    *)
        report_fail "13_tls_sin_sni" "pasó inesperadamente (${t13_out}, registros=${t13_hits})"
        ;;
esac

# ── 14. ClientHello grande con cliente TLS real (openssl s_client) ───────────
n0="$(upstream_log_count)"
t14_out="$(run_probe proxy-large-hello "$proxy_ctr" 3128 "$primary_host")"
t14_logs="$(upstream_log_since "$n0")"
t14_hits="$(printf '%s\n' "$t14_logs" | grep -c . || true)"
t14_ch_bytes="$(printf '%s\n' "$t14_out" | sed -n 's/^RESULT=OK CH_BYTES=\([0-9]*\)$/\1/p')"
if [ -n "$t14_ch_bytes" ] && [ "$t14_ch_bytes" -gt 1500 ] && [ "$t14_hits" -ge 1 ]; then
    report_ok "14_client_hello_grande" "openssl s_client (X25519MLKEM768) pasó con ClientHello de ${t14_ch_bytes} bytes"
else
    report_fail "14_client_hello_grande" "resultado=${t14_out}, registros=${t14_hits} (se esperaba CH_BYTES > 1500)"
fi

# ── 15. El proxy no escucha en la red de salida ──────────────────────────────
proxy_up_ip="$(docker container inspect -f "{{(index .NetworkSettings.Networks \"${net_up}\").IPAddress}}" "$proxy_ctr")"
t15_out="$(docker run --rm --label "$label" --network "$net_up" \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
    "$aux_img" python3 /opt/egress-verify/probe.py direct-tcp "$proxy_up_ip" 3128)"
case "$t15_out" in
    RESULT=BLOCKED*)
        report_ok "15_proxy_no_escucha_salida" "conexión a ${proxy_up_ip}:3128 desde red de salida rechazada (${t15_out})"
        ;;
    *)
        report_fail "15_proxy_no_escucha_salida" "el proxy aceptó conexión en red de salida (${proxy_up_ip}:3128 -> ${t15_out})"
        ;;
esac

# ── 16. Guarda anti-SSRF en configuración real (b, sin AK_EGRESS_ALLOW_CIDRS) ─
n0="$(upstream_log_count)"
t16_out="$(run_probe proxy-connect "$proxy_strict_ctr" 3128 "$primary_host" 443)"
t16_logs="$(upstream_log_since "$n0")"
t16_hits="$(printf '%s\n' "$t16_logs" | grep -c . || true)"
if [ "$t16_out" = "STATUS=403 TLS=SKIP MARKER=NO" ] && [ "$t16_hits" -eq 0 ]; then
    report_ok "16_guarda_anti_ssrf" "sin AK_EGRESS_ALLOW_CIDRS, ${primary_host} -> ${upstream_ip} rechazado con 403, 0 registros"
else
    report_fail "16_guarda_anti_ssrf" "resultado=${t16_out}, registros=${t16_hits}"
fi

# ── 17. Registro JSON de solo metadatos y aviso de excepción solo en (a) ─────
t17_a="$(docker logs "$proxy_ctr" 2>&1 | docker exec -i "$probe_ctr" \
    python3 /opt/egress-verify/probe.py verify-logs a "$tunnel_secret_marker" "$rejected_path_marker")"
t17_b="$(docker logs "$proxy_strict_ctr" 2>&1 | docker exec -i "$probe_ctr" \
    python3 /opt/egress-verify/probe.py verify-logs b "$tunnel_secret_marker" "$rejected_path_marker")"
case "$t17_a:$t17_b" in
    RESULT=OK*:RESULT=OK*)
        report_ok "17_registro_metadatos" "JSON válido sin marcadores; aviso allow_cidrs solo en (a) (${t17_a}; ${t17_b})"
        ;;
    *)
        report_fail "17_registro_metadatos" "config_a=${t17_a} config_b=${t17_b}"
        ;;
esac

# ── Resumen final ─────────────────────────────────────────────────────────────
echo "---"
printf 'resumen: %d ok, %d fallas (prefijo=%s, strict=%d)\n' \
    "$pass_count" "$fail_count" "$prefix" "$strict"

if [ "$fail_count" -ne 0 ]; then
    exit 1
fi
exit 0
