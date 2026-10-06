use std::fmt::Debug;

/// Transición rechazada. Quien la recibe conserva el estado previo: `apply` consume una copia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("transición inválida: {event:?} desde {from:?}")]
pub struct InvalidTransition<S: Debug, E: Debug> {
    pub from: S,
    pub event: E,
}

/// Máquina de estados de una entidad. `apply` es total: toda combinación estado × evento
/// devuelve el siguiente estado o `InvalidTransition`, nunca un estado corrupto.
pub trait StateMachine: Copy + Eq + Debug {
    type Event: Copy + Debug;

    const INITIAL: Self;

    fn apply(self, event: Self::Event) -> Result<Self, InvalidTransition<Self, Self::Event>>;

    /// Terminal significa "ninguna transición sale de este estado" (riesgo R8).
    fn is_terminal(self) -> bool;
}

pub(crate) fn step<S: Debug, E: Debug>(
    from: S,
    event: E,
    next: Option<S>,
) -> Result<S, InvalidTransition<S, E>> {
    match next {
        Some(state) => Ok(state),
        None => Err(InvalidTransition { from, event }),
    }
}
