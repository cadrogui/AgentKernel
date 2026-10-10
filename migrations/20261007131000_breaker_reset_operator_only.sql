-- QA de E5-S3 (D4, L-077): el reset del breaker es poder humano. Concedido a la aplicación,
-- cualquiera con sus credenciales podía resetear con un "humano" inventado ('bot'). Pasa al
-- rol administrativo `agentkernel_operator` (como `set_budget`); la aplicación ya no lo tiene.
-- `akctl breaker reset` entra con `AK_OPERATOR_DATABASE_URL`.

-- Idempotente: otras ramas (E9-S2) también crean o usan este rol.
DO $$
BEGIN
    CREATE ROLE agentkernel_operator NOLOGIN;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;
GRANT USAGE ON SCHEMA public TO agentkernel_operator;

REVOKE ALL ON FUNCTION reset_issue_breaker(uuid, text) FROM PUBLIC, agentkernel_app;
REVOKE ALL ON FUNCTION reset_role_breaker(uuid, text, text) FROM PUBLIC, agentkernel_app;
GRANT EXECUTE ON FUNCTION reset_issue_breaker(uuid, text) TO agentkernel_operator;
GRANT EXECUTE ON FUNCTION reset_role_breaker(uuid, text, text) TO agentkernel_operator;
