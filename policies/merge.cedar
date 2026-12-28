// ============================================================================
// BORRADOR · PENDIENTE DE REVISIÓN HUMANA (invariante 7, CODEOWNERS)
// Actualizado por RH-17 (D14, ADR-0052).
// ============================================================================
//
// Política de merge autónomo por repo y entorno. El worker la evalúa recién cuando todos los
// verificadores del rol están en verde (incluido el CI de la forja); el agente nunca decide
// el merge. Lo que ningún permit cubre es deny (`no_permit`): el issue queda bloqueado.
//
//   D14          EL MERGE AUTÓNOMO ESTÁ APAGADO POR DEFECTO: no hay ningún `permit` activo
//                (ni `acme/api` ni ningún repo real). Se enciende solo por PR revisado por
//                CODEOWNERS agregando un `permit` explícito con roles y repos concretos.
//   human_review el PR toca rutas marcadas en `merge.toml`: espera a que una identidad humana
//                explícitamente listada en `approvers` de `merge.toml` apruebe el PR en el
//                commit verificado (`context.human_approved`). Si vence el plazo
//                (`AK_MERGE_REVIEW_TIMEOUT_SECS`), emite `merge.review_timeout` y bloquea.
//   R3           `context.risk` es el máximo entre la clase del issue y la clasificación del
//                contenido real del PR (archivos y diff completo; falla cerrado a R3 si no se
//                puede leer). Un merge R3 nunca se autoaprueba (`approval_required`).
//
// Plantilla para encender un repo por PR revisado (requiere además `[[repo]]` con
// `allowed_base_branches` y `approvers` en `policies/merge.toml`, y la credencial dedicada
// `github-merge` distinta de `publish_credential`):
//
// @id("auto-merge")
// permit (
//     principal,
//     action == AgentKernel::Action::"merge",
//     resource
// )
// when {
//     context.risk <= 2 &&
//     [AgentKernel::Role::"dev"].contains(principal) &&
//     ["dueño/repo"].contains(resource.name)
// };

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
