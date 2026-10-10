-- ADR-0031 + E5-S2/E5-S3: `job_dispatchable` es el único predicado de despacho del checkout.
-- Reúne lo que E5 filtraba en la consulta: rol sin pausa y ningún presupuesto agotado que
-- alcance al issue. Un job no despachable sigue en cola, sin abrir corrida (no es un wake).
CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT role_is_paused(j.tenant_id, j.role, p_now)
        AND issue_exhausted_budget(j.issue_id, p_now) IS NULL
$$;
