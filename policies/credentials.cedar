// ============================================================================
// BORRADOR · PENDIENTE DE REVISIÓN HUMANA (invariante 7, CODEOWNERS)
// Lo propuso el agente de E6-S4 (ADR-0043).
// ============================================================================
//
// Qué rol puede recibir cada credencial del catálogo (`credentials.toml`). El
// broker evalúa `resource.tool = "credential:<name>"` con la clase de riesgo
// del catálogo; `base.cedar` sigue aplicando (R2 por rol y entorno, R3 con
// aprobación). Lo que esta lista no nombra se niega con `credential_not_granted`.

@id("credentials-by-role")
@reason("credential_not_granted")
forbid (
    principal,
    action == AgentKernel::Action::"execute",
    resource
)
when { resource.tool like "credential:*" }
unless {
    (principal == AgentKernel::Role::"dev" &&
        ["credential:github-dev"].contains(resource.tool)) ||
    (principal == AgentKernel::Role::"sre" &&
        ["credential:github-dev", "credential:aws-readonly"].contains(resource.tool)) ||
    (principal == AgentKernel::Role::"security" &&
        ["credential:aws-readonly", "credential:vault-admin"].contains(resource.tool)) ||
    (principal == AgentKernel::Role::"demo" &&
        ["credential:github-dev"].contains(resource.tool))
};
