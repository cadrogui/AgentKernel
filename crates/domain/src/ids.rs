use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! uuid_id {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }
    )+};
}

impl TenantId {
    /// Tenant de la propia organización: el único que puede usar la suscripción (E4-S1). Es el
    /// tenant por defecto de `akctl` y `ak-worker` mientras no haya multi-tenant (fase 4).
    pub const INTERNAL: Self = Self(Uuid::from_u128(1));
}

uuid_id!(
    TenantId,
    IssueId,
    JobId,
    RunId,
    ApprovalId,
    ProcedureId,
    EventId,
    CorrelationId,
    ToolJobId,
);
