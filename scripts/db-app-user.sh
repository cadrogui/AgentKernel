#!/usr/bin/env bash
# Crea o actualiza el usuario LOGIN de la aplicación (agentkernel_app) en el Postgres de
# compose, con la contraseña de AK_APP_DATABASE_URL. Idempotente; corre en `just db-up`.
# Solo desarrollo y CI: en otros entornos el usuario lo aprovisiona la infraestructura.
# Los permisos sobre las tablas los dan las migraciones, no este script.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
url="${AK_APP_DATABASE_URL:?falta AK_APP_DATABASE_URL}"

# postgres://usuario:contraseña@host:puerto/base
creds="${url#*://}"
creds="${creds%%@*}"
user="${creds%%:*}"
password="${creds#*:}"
if [[ "$user" != "agentkernel_app" || -z "$password" || "$password" == "$creds" ]]; then
    echo "db-app-user: AK_APP_DATABASE_URL debe usar agentkernel_app con contraseña" >&2
    exit 1
fi

docker compose -f "$ROOT/infra/docker-compose.yml" exec -T postgres \
    psql -U agentkernel -d agentkernel -v ON_ERROR_STOP=1 -q -v pw="$password" <<'SQL'
SELECT format('CREATE ROLE agentkernel_app LOGIN PASSWORD %L', :'pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentkernel_app') \gexec
SELECT format(
    'ALTER ROLE agentkernel_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'pw') \gexec
SQL
echo "db-app-user: agentkernel_app listo"
