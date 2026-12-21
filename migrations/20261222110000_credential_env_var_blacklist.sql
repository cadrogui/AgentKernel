-- T-15 (RH-06, D12, ADR-0048): endurece la lista negra de `env_var` en `credential_catalog` con
-- once variables que alteran la carga de bibliotecas, TLS, resolución de nombres, clientes cloud o
-- herramientas de build/paquetes.
--
-- Parte de la última definición vigente: `20261017110100_credentials_hardening.sql`.
-- La misma lista vive en `ak_broker::ENV_VAR_DENIED_*`; el test
-- `env_var_blacklist_matches_the_database` comprueba que ambas coinciden.

CREATE OR REPLACE FUNCTION credential_env_var_allowed(p_name text) RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT p_name IS NOT NULL
        AND p_name ~ '^[A-Z][A-Z0-9_]{0,127}$'
        AND NOT (p_name = ANY (ARRAY[
            'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'PWD', 'OLDPWD', 'HOSTNAME', 'TMPDIR',
            'TMP', 'TEMP', 'TZ', 'LANG', 'LANGUAGE', 'TERM', 'NO_COLOR', 'IFS', 'ENV', 'PS4',
            'PROMPT_COMMAND', 'SHELLOPTS', 'BASHOPTS', 'CDPATH', 'GLOBIGNORE', 'EDITOR', 'VISUAL',
            'PAGER', 'SSH_AUTH_SOCK', 'SSH_ASKPASS', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
            'CURL_CA_BUNDLE', 'REQUESTS_CA_BUNDLE',
            'GLIBC_TUNABLES', 'OPENSSL_CONF', 'SSLKEYLOGFILE', 'AWS_CA_BUNDLE',
            'AWS_ENDPOINT_URL', 'LESSOPEN', 'HOSTALIASES', 'RES_OPTIONS', 'RUSTC_WRAPPER',
            'PIP_INDEX_URL', 'KUBECONFIG']))
        AND NOT EXISTS (
            SELECT 1 FROM unnest(ARRAY[
                'AK_', 'LD_', 'DYLD_', 'CLAUDE_', 'ANTHROPIC_', 'RTK_', 'XDG_', 'LC_', 'BASH_',
                'DOCKER_', 'GIT_', 'NODE_', 'NPM_CONFIG_', 'PYTHON', 'PERL', 'RUBY', 'JAVA_',
                'OTEL_']) AS p(prefix)
            WHERE starts_with(p_name, p.prefix))
        AND strpos(p_name, 'PROXY') = 0
$$;
