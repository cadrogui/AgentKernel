#!/usr/bin/env bash
# Comprueba los requisitos previos para la primera corrida del worker con la CLI real en Docker
# (T-02 / RH-01). Compatible con bash 3.2 (macOS). Solo lectura: nunca lee ni imprime el token.
set -euo pipefail

image="${AK_SANDBOX_IMAGE:-ak-sandbox:dev}"
network="${AK_SANDBOX_NETWORK:-ak-sandbox}"
proxy="${network}-egress"
roles_dir="${AK_ROLES_DIR:-roles}"
prices_file="${AK_PRICES_FILE:-policies/prices.toml}"
token_service="ak-claude-token"

failed=0

ok() {
    printf 'ok: %s\n' "$1"
}

missing() {
    printf 'falta: %s\n' "$1"
    failed=1
}

# 1. Docker responde y existe la imagen del sandbox.
docker_ok=0
if docker info >/dev/null 2>&1; then
    docker_ok=1
    if docker image inspect "$image" >/dev/null 2>&1; then
        ok "docker responde y existe la imagen ${image}"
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

    proxy_running=""
    if proxy_running="$(docker container inspect -f '{{.State.Running}}' "$proxy" 2>/dev/null)" \
        && [ "$proxy_running" = "true" ]; then
        ok "proxy de egress ${proxy} corriendo"
    else
        missing "proxy de egress ${proxy} corriendo (corre 'just sandbox-net up')"
    fi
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

# 4. Token en el llavero de macOS sin leerlo ni imprimirlo (sin -w ni -g).
if security find-generic-password -s "$token_service" >/dev/null 2>&1; then
    ok "token ${token_service} en el llavero de macOS"
else
    missing "token ${token_service} en el llavero de macOS (claude setup-token y agregar al llavero)"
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

exit "$failed"
