#!/usr/bin/env bash
# Comprueba los requisitos previos para la primera corrida del worker con la CLI real en Docker
# (T-02 / RH-01). Compatible con bash 3.2 (macOS). Solo lectura: nunca lee ni imprime el token.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/egress-image-fingerprint.sh
source "${script_dir}/egress-image-fingerprint.sh"

image="${AK_SANDBOX_IMAGE:-ak-sandbox:dev}"
cli_bin="${AK_CLAUDE_BIN:-/usr/local/bin/claude}"
network="${AK_SANDBOX_NETWORK:-ak-sandbox}"
proxy="${network}-egress"
egress_image="${AK_EGRESS_IMAGE:-ak-egress:dev}"
roles_dir="${AK_ROLES_DIR:-roles}"
prices_file="${AK_PRICES_FILE:-policies/prices.toml}"
token_file="${AK_CLAUDE_TOKEN_FILE:-$HOME/.config/agentkernel/claude.env}"
token_service="ak-claude-token"

failed=0

ok() {
    printf 'ok: %s\n' "$1"
}

warn() {
    printf 'aviso: %s\n' "$1"
}

missing() {
    printf 'falta: %s\n' "$1"
    failed=1
}

check_egress_proxy() {
    local proxy_running="" cmp_rc=0 cmp_detail="" allow_cidrs_rc=0
    if proxy_running="$(docker container inspect -f '{{.State.Running}}' "$proxy" 2>/dev/null)" \
        && [ "$proxy_running" = "true" ]; then
        cmp_detail="$(egress_proxy_compare "$proxy" "$egress_image")" || cmp_rc=$?
        egress_proxy_has_allow_cidrs_env "$proxy" || allow_cidrs_rc=$?
        if [ "$allow_cidrs_rc" -eq 1 ]; then
            missing "proxy de egress ${proxy} tiene AK_EGRESS_ALLOW_CIDRS definida (excepción solo de pruebas anti-SSRF; recrealo sin ella con 'just sandbox-net down && just sandbox-net up')"
        elif [ "$allow_cidrs_rc" -eq 2 ]; then
            missing "no se pudo leer el entorno del contenedor ${proxy} para comprobar AK_EGRESS_ALLOW_CIDRS (corre 'just sandbox-net up')"
        fi
        if [ "$cmp_rc" -eq 0 ]; then
            if [ "$allow_cidrs_rc" -eq 0 ]; then
                ok "proxy de egress ${proxy} corriendo con la imagen actual (${egress_image})"
            fi
        elif [ "$cmp_rc" -eq 2 ]; then
            missing "no se pudo calcular la huella de la imagen esperada ${egress_image} (${cmp_detail}; se trata como distinta; corre 'just egress-build' y 'just sandbox-net up')"
        elif [ "$cmp_rc" -eq 3 ]; then
            missing "no se pudo calcular la huella de la imagen del contenedor ${proxy} (${cmp_detail}; se trata como distinta; corre 'just sandbox-net up')"
        else
            missing "proxy de egress ${proxy} usa una imagen distinta a ${egress_image} (corre 'just sandbox-net up')"
        fi
    else
        missing "proxy de egress ${proxy} corriendo (corre 'just sandbox-net up')"
    fi
}

main() {
# 1. Docker responde y existe la imagen del sandbox.
docker_ok=0
if docker info >/dev/null 2>&1; then
    docker_ok=1
    if docker image inspect "$image" >/dev/null 2>&1; then
        ok "docker responde y existe la imagen ${image}"
        nodump_out=""
        if nodump_out="$(docker run --rm --network none --user agent "$image" perl -e '
            my $bin = $ARGV[0];
            my @st = stat($bin);
            if (!@st) {
                print "PERMS=FAIL:stat($bin) falló: $!\n";
            } else {
                my $mode = $st[2] & 07777;
                my ($uid, $gid) = @st[4, 5];
                if ($mode == 0711 && $uid == 0 && $gid == 0) {
                    print "PERMS=OK\n";
                } else {
                    printf "PERMS=FAIL:modo %04o dueño %d:%d (esperado 0711 0:0)\n", $mode, $uid, $gid;
                }
            }
            if (open(my $fh, "<", "/proc/sys/fs/suid_dumpable")) {
                my $v = <$fh> // "";
                close $fh;
                chomp $v;
                if ($v eq "0") {
                    print "SUID=OK\n";
                } else {
                    print "SUID=FAIL:fs.suid_dumpable=$v (esperado 0)\n";
                }
            } else {
                print "SUID=FAIL:no se pudo leer /proc/sys/fs/suid_dumpable: $!\n";
            }
        ' -- "$cli_bin" 2>&1)"; then
            perms_line="$(printf '%s\n' "$nodump_out" | sed -n 's/^PERMS=//p' | head -n 1)"
            suid_line="$(printf '%s\n' "$nodump_out" | sed -n 's/^SUID=//p' | head -n 1)"
            if [ "$perms_line" = "OK" ] && [ "$suid_line" = "OK" ]; then
                ok "binario ${cli_bin} en ${image} es 0711 root:root y fs.suid_dumpable=0"
            else
                if [ "$perms_line" != "OK" ]; then
                    perms_detail="${perms_line#FAIL:}"
                    missing "binario ${cli_bin} en ${image} no es 0711 root:root (${perms_detail:-salida inesperada}; reconstruí la imagen con 'just sandbox-build')"
                fi
                if [ "$suid_line" != "OK" ]; then
                    suid_detail="${suid_line#FAIL:}"
                    missing "fs.suid_dumpable en ${image} no vale 0 (${suid_detail:-salida inesperada}; ajustá fs.suid_dumpable=0 en el kernel del host Docker)"
                fi
            fi
        else
            missing "no se pudo comprobar ${cli_bin} y fs.suid_dumpable en ${image} (reconstruí la imagen con 'just sandbox-build')"
        fi
    else
        missing "imagen Docker ${image} (corre 'just sandbox-build')"
    fi
else
    missing "docker no responde (no se pudo comprobar la imagen ${image})"
fi

# 2. Red del sandbox y proxy de egress corriendo (nombres de scripts/sandbox-net.sh).
if [ "$docker_ok" -eq 1 ]; then
    if docker network inspect "$network" >/dev/null 2>&1; then
        ok "red Docker ${network}"
    else
        missing "red Docker ${network} (corre 'just sandbox-net up')"
    fi

    check_egress_proxy
else
    missing "red Docker ${network} (docker no responde)"
    missing "proxy de egress ${proxy} corriendo (docker no responde)"
fi

# 3. Al menos un rol real *.toml en roles/ (los *.toml.example no cuentan).
role_count=0
if [ -d "$roles_dir" ]; then
    for role_file in "$roles_dir"/*.toml; do
        if [ -f "$role_file" ]; then
            role_count=$((role_count + 1))
        fi
    done
fi
if [ "$role_count" -gt 0 ]; then
    ok "${role_count} rol(es) real(es) *.toml en ${roles_dir}"
else
    missing "al menos un rol real *.toml en ${roles_dir} (los *.toml.example no cuentan)"
fi

# 4. Token en archivo fuera del repo o en el llavero de macOS (sin leer ni imprimir el valor).
file_state="absent"
file_reason=""

if [ -L "$token_file" ]; then
    file_state="invalid"
    file_reason="archivo de token ${token_file} es un enlace simbólico (debe ser un archivo regular)"
elif [ -e "$token_file" ]; then
    if [ ! -f "$token_file" ]; then
        file_state="invalid"
        file_reason="archivo de token ${token_file} no es un archivo regular"
    else
        repo_dir="$(pwd -P)"
        file_dir="$(cd -- "$(dirname -- "$token_file")" 2>/dev/null && pwd -P || true)"
        file_base="$(basename -- "$token_file")"
        if [ -z "$file_dir" ]; then
            file_abs="$token_file"
        elif [ "$file_dir" = "/" ]; then
            file_abs="/${file_base}"
        else
            file_abs="${file_dir}/${file_base}"
        fi
        repo_prefix="${repo_dir%/}"
        in_repo=0
        case "$file_abs" in
            "${repo_prefix}/"*) in_repo=1 ;;
        esac

        file_mode=""
        if file_mode="$(stat -c '%a' "$token_file" 2>/dev/null)"; then
            :
        elif file_mode="$(stat -f '%Lp' "$token_file" 2>/dev/null)"; then
            :
        else
            file_mode=""
        fi

        if [ "$in_repo" -eq 1 ]; then
            file_state="invalid"
            file_reason="archivo de token ${token_file} está dentro del repo (hay que sacarlo del repo)"
        elif [ "$file_mode" != "600" ] && [ "$file_mode" != "0600" ] && [ "$file_mode" != "400" ] && [ "$file_mode" != "0400" ]; then
            file_state="invalid"
            file_reason="permisos de ${token_file} (${file_mode:-desconocidos}; deben ser 0600 o 0400)"
        elif [ ! -r "$token_file" ]; then
            file_state="invalid"
            file_reason="archivo de token ${token_file} no es legible"
        elif LC_ALL=C grep -E -v -q '^([[:space:]]*|[[:space:]]*#.*|[A-Za-z_][A-Za-z0-9_]*=.*)$' "$token_file" 2>/dev/null; then
            file_state="invalid"
            file_reason="formato de ${token_file}: hay líneas sueltas (el token tiene que ir en una sola línea)"
        else
            all_token_lines="$(LC_ALL=C grep -E -c '^CLAUDE_TOKEN=' "$token_file" 2>/dev/null || true)"
            valid_token_lines="$(LC_ALL=C grep -E -c '^CLAUDE_TOKEN=[A-Za-z0-9_-]+$' "$token_file" 2>/dev/null || true)"
            if [ "${all_token_lines:-0}" -ne 1 ] || [ "${valid_token_lines:-0}" -ne 1 ]; then
                file_state="invalid"
                file_reason="formato de ${token_file}: debe contener una sola línea CLAUDE_TOKEN=<valor> no vacía ([A-Za-z0-9_-])"
            else
                file_state="valid"
            fi
        fi
    fi
fi

if [ "$file_state" = "valid" ]; then
    ok "token en ${token_file}"
else
    keychain_ok=0
    if command -v security >/dev/null 2>&1 && security find-generic-password -s "$token_service" >/dev/null 2>&1; then
        keychain_ok=1
    fi

    if [ "$keychain_ok" -eq 1 ]; then
        if [ "$file_state" = "invalid" ]; then
            warn "$file_reason"
        fi
        ok "token ${token_service} en el llavero de macOS"
    elif [ "$file_state" = "invalid" ]; then
        missing "${file_reason}; tampoco está el token ${token_service} en el llavero de macOS"
    else
        missing "token ${token_service} en el llavero de macOS ni en archivo ${token_file}"
    fi
fi

# 5. Versión de precios: policies/prices.toml existe, tiene hash en git y sin cambios sin commitear.
if [ ! -f "$prices_file" ]; then
    missing "archivo de precios ${prices_file}"
else
    price_hash=""
    if ! price_hash="$(git log -1 --format=%h -- "$prices_file" 2>/dev/null)" || [ -z "$price_hash" ]; then
        missing "versión git de ${prices_file} (git log no devolvió un hash)"
    elif ! price_status="$(git status --porcelain -- "$prices_file" 2>/dev/null)"; then
        missing "estado git de ${prices_file} (git status falló)"
    elif [ -n "$price_status" ]; then
        missing "${prices_file} sin cambios sin commitear (el hash ${price_hash} no coincide con el archivo actual)"
    else
        ok "versión de precios ${prices_file} limpia en commit ${price_hash}"
    fi
fi

# 6. Conexión de operador (ADR-0075 §9): definida y capaz de leer `platform_is_halted`, sin
# imprimir nunca la URL ni la contraseña ni pasarlas en argumentos de ningún proceso.
check_operator_db() {
    local url="$1" rest query authority dbname userinfo hostport
    local pg_host pg_port pg_user pg_pass pg_sslmode kv

    case "$url" in
        postgres://*) rest="${url#postgres://}" ;;
        postgresql://*) rest="${url#postgresql://}" ;;
        *) return 2 ;;
    esac

    rest="${rest%%#*}"
    query=""
    case "$rest" in
        *\?*)
            query="${rest#*\?}"
            rest="${rest%%\?*}"
            ;;
    esac

    case "$rest" in
        */*)
            authority="${rest%%/*}"
            dbname="${rest#*/}"
            ;;
        *)
            return 2
            ;;
    esac

    userinfo=""
    hostport="$authority"
    case "$authority" in
        *@*)
            userinfo="${authority%@*}"
            hostport="${authority##*@}"
            ;;
    esac

    pg_user=""
    pg_pass=""
    if [ -n "$userinfo" ]; then
        case "$userinfo" in
            *:*)
                pg_user="${userinfo%%:*}"
                pg_pass="${userinfo#*:}"
                ;;
            *)
                pg_user="$userinfo"
                ;;
        esac
    fi

    pg_host="$hostport"
    pg_port=""
    case "$hostport" in
        \[*\]:*)
            pg_host="${hostport#\[}"
            pg_host="${pg_host%%\]:*}"
            pg_port="${hostport##*\]:}"
            ;;
        \[*\])
            pg_host="${hostport#\[}"
            pg_host="${pg_host%\]}"
            ;;
        *:*)
            pg_host="${hostport%%:*}"
            pg_port="${hostport#*:}"
            ;;
    esac

    if [ -z "$pg_host" ] || [ -z "$dbname" ]; then
        return 2
    fi
    if [ -n "$pg_port" ]; then
        case "$pg_port" in
            *[!0-9]*) return 2 ;;
        esac
    fi

    pg_sslmode=""
    while [ -n "$query" ]; do
        case "$query" in
            *'&'*)
                kv="${query%%&*}"
                query="${query#*&}"
                ;;
            *)
                kv="$query"
                query=""
                ;;
        esac
        case "$kv" in
            sslmode=*) pg_sslmode="${kv#sslmode=}" ;;
        esac
    done

    if (
        unset PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD PGPASSFILE PGSERVICE PGSSLMODE
        export PGHOST="$pg_host"
        if [ -n "$pg_port" ]; then export PGPORT="$pg_port"; fi
        export PGDATABASE="$dbname"
        if [ -n "$pg_user" ]; then export PGUSER="$pg_user"; fi
        if [ -n "$pg_pass" ]; then export PGPASSWORD="$pg_pass"; fi
        if [ -n "$pg_sslmode" ]; then export PGSSLMODE="$pg_sslmode"; fi
        exec psql -v ON_ERROR_STOP=1 -Atc \
            "SELECT platform_is_halted('00000000-0000-0000-0000-000000000000'::uuid)"
    ) >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

if [ -z "${AK_OPERATOR_DATABASE_URL:-}" ]; then
    missing "AK_OPERATOR_DATABASE_URL (necesaria para parada de emergencia y operaciones humanas)"
elif ! command -v psql >/dev/null 2>&1; then
    missing "cliente psql para comprobar AK_OPERATOR_DATABASE_URL"
else
    op_rc=0
    check_operator_db "$AK_OPERATOR_DATABASE_URL" || op_rc=$?
    if [ "$op_rc" -eq 0 ]; then
        ok "AK_OPERATOR_DATABASE_URL responde platform_is_halted (lanzá ak-worker sin ella: env -u AK_OPERATOR_DATABASE_URL)"
    elif [ "$op_rc" -eq 2 ]; then
        missing "AK_OPERATOR_DATABASE_URL con formato inválido (esperaba postgres://usuario:contraseña@host[:puerto]/base)"
    else
        missing "AK_OPERATOR_DATABASE_URL no pudo consultar platform_is_halted (verificá el usuario de operador y las migraciones)"
    fi
fi

exit "$failed"
}

if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
    main "$@"
fi
