#!/usr/bin/env bash
# Crea o actualiza los usuarios LOGIN del Postgres de compose, con la contraseña de su URL:
#   - agentkernel_app (AK_APP_DATABASE_URL): server, worker y pools de los tests;
#   - agentkernel_admin (AK_ADMIN_DATABASE_URL): solo `akctl key ...` (ADR-0024);
#   - agentkernel_op (AK_OPERATOR_DATABASE_URL): miembro de `agentkernel_operator` (ADR-0075 §9).
# Idempotente; corre en `just db-up`. Solo desarrollo y CI: en otros entornos los usuarios los
# aprovisiona la infraestructura. Los permisos los dan las migraciones, no este script.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# postgres://usuario:contraseña@host:puerto/base → contraseña, si el usuario es el esperado.
password_of() {
    local var="$1" expected="$2" url creds user password
    url="${!var:-}"
    if [[ -z "$url" ]]; then
        echo "db-app-user: falta $var" >&2
        return 1
    fi
    creds="${url#*://}"
    creds="${creds%%@*}"
    user="${creds%%:*}"
    password="${creds#*:}"
    if [[ "$user" != "$expected" || -z "$password" || "$password" == "$creds" ]]; then
        echo "db-app-user: $var debe usar $expected con contraseña" >&2
        return 1
    fi
    printf '%s' "$password"
}

app_pw="$(password_of AK_APP_DATABASE_URL agentkernel_app)"
admin_pw="$(password_of AK_ADMIN_DATABASE_URL agentkernel_admin)"
op_pw="$(password_of AK_OPERATOR_DATABASE_URL agentkernel_op)"
if [[ "$app_pw" == "$admin_pw" || "$app_pw" == "$op_pw" || "$admin_pw" == "$op_pw" ]]; then
    echo "db-app-user: agentkernel_app, agentkernel_admin y agentkernel_op no pueden compartir contraseña" >&2
    exit 1
fi

docker compose -f "$ROOT/infra/docker-compose.yml" exec -T postgres \
    psql -U agentkernel -d agentkernel -v ON_ERROR_STOP=1 -q \
    -v app_pw="$app_pw" -v admin_pw="$admin_pw" -v op_pw="$op_pw" <<'SQL'
DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;
SELECT format('CREATE ROLE agentkernel_app LOGIN PASSWORD %L', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentkernel_app') \gexec
SELECT format(
    'ALTER ROLE agentkernel_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_pw') \gexec
SELECT format('CREATE ROLE agentkernel_admin LOGIN PASSWORD %L', :'admin_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentkernel_admin') \gexec
SELECT format(
    'ALTER ROLE agentkernel_admin LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
    :'admin_pw') \gexec
SELECT format('CREATE ROLE agentkernel_op LOGIN PASSWORD %L', :'op_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentkernel_op') \gexec
SELECT format(
    'ALTER ROLE agentkernel_op LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'op_pw') \gexec
GRANT agentkernel_operator TO agentkernel_op;
SQL
echo "db-app-user: agentkernel_app, agentkernel_admin y agentkernel_op listos"
