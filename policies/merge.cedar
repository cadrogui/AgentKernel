// ============================================================================
// BORRADOR · PENDIENTE DE REVISIÓN HUMANA (invariante 7, CODEOWNERS)
// Lo propuso el agente de E8-S5 (ADR-0052).
// ============================================================================
//
// Política de merge autónomo por repo y entorno. El worker la evalúa recién cuando todos los
// verificadores del rol están en verde (incluido el CI de la forja); el agente nunca decide
// el merge. Lo que ningún permit cubre es deny (`no_permit`): el issue queda bloqueado.
//
//   permit       roles y repos que se mergean solos (el entorno está en resource.env).
//   human_review el PR toca rutas marcadas en `merge.toml`: espera a que una persona apruebe
//                el PR en la forja (es política, no R3; el issue sigue en `merging`).
//   R3           un issue R3 nunca se mergea solo: `approval_required` bloquea el issue y,
//                hasta la saga de aprobaciones (E6-S3), no hay aprobación que lo destrabe.

@id("auto-merge")
permit (
    principal,
    action == AgentKernel::Action::"merge",
    resource
)
when {
    context.risk <= 2 &&
    [
        AgentKernel::Role::"dev",
        AgentKernel::Role::"sre",
        AgentKernel::Role::"demo"
    ].contains(principal) &&
    ["acme/api"].contains(resource.name)
};

@id("human-review-paths")
@reason("human_review_required")
forbid (
    principal,
    action == AgentKernel::Action::"merge",
    resource
)
when { context.human_review && !context.human_approved };

@id("merge-r3-requires-approval")
@reason("approval_required")
forbid (
    principal,
    action == AgentKernel::Action::"merge",
    resource
)
when { context.risk >= 3 };
