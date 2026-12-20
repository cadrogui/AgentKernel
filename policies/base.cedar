// ============================================================================
// BORRADOR · PENDIENTE DE REVISIÓN HUMANA (invariante 7, CODEOWNERS)
// Lo propuso el agente de E6-S2 (ADR-0038). Hasta que un humano lo revise en
// un PR, es la política base propuesta, no la aprobada.
// ============================================================================
//
// Política base (ADR-0007): autonomía total salvo R3.
//   R0/R1        -> allow, cualquier rol y entorno.
//   R2 fuera de prod -> allow para los roles que cambian cosas.
//   R2 `unknown` fuera de prod -> también allow para `auditor` (compila y
//                   corre la suite en su copia descartable); no cubre los R2
//                   de motivo conocido.
//   R2 en prod   -> allow solo para sre, con la obligación verifiers=[canary].
//   R3           -> approval_required sin approval_id; con approval_id, allow
//                   (la saga E6-S3 verifica que la aprobación ate el hash).
//                   Para `auditor`, deny directo (`r3_not_allowed`), con o sin
//                   approval_id: es un rol de solo lectura y un pedido de
//                   aprobación le corta la corrida.
// Lo que ningún permit cubre es deny (motivo `no_permit`).
//
// Anotaciones que lee el PDP:
//   @reason("...")    en un forbid: el motivo del rechazo; `approval_required`
//                     convierte el deny en pedido de aprobación.
//   @verifiers("...") en un permit: obligaciones del allow (lista con comas).

@id("allow-r0-r1")
permit (
    principal,
    action == AgentKernel::Action::"execute",
    resource
)
when { context.risk <= 1 };

@id("allow-r2-nonprod")
permit (
    principal,
    action == AgentKernel::Action::"execute",
    resource
)
when {
    context.risk == 2 &&
    resource.env != AgentKernel::Env::"prod" &&
    [
        AgentKernel::Role::"dev",
        AgentKernel::Role::"sre",
        AgentKernel::Role::"security",
        AgentKernel::Role::"demo"
    ].contains(principal)
};

@id("allow-r2-unknown-auditor-nonprod")
permit (
    principal == AgentKernel::Role::"auditor",
    action == AgentKernel::Action::"execute",
    resource
)
when {
    context.risk == 2 &&
    context.reason == "unknown" &&
    resource.env != AgentKernel::Env::"prod"
};

@id("allow-r2-prod-sre")
@verifiers("canary")
permit (
    principal == AgentKernel::Role::"sre",
    action == AgentKernel::Action::"execute",
    resource
)
when { context.risk == 2 && resource.env == AgentKernel::Env::"prod" };

@id("allow-r3-approved")
permit (
    principal,
    action == AgentKernel::Action::"execute",
    resource
)
when { context.risk == 3 && context has approval_id };

@id("r3-requires-approval")
@reason("approval_required")
forbid (
    principal,
    action == AgentKernel::Action::"execute",
    resource
)
when {
    context.risk == 3 &&
    !(context has approval_id) &&
    principal != AgentKernel::Role::"auditor"
};

@id("r3-denied-auditor")
@reason("r3_not_allowed")
forbid (
    principal == AgentKernel::Role::"auditor",
    action == AgentKernel::Action::"execute",
    resource
)
when { context.risk == 3 };
