use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

/// Fuente de la hora para leases y vencimientos. En producción es `now()` de Postgres: un solo
/// reloj para todos los workers, sin depender del reloj de cada máquina.
#[derive(Debug, Clone)]
pub enum Clock {
    Database,
    /// Hora fija que se avanza a mano: simula horas de corrida en un test de segundos.
    Manual(ManualClock),
}

#[derive(Debug, Clone)]
pub struct ManualClock(Arc<Mutex<DateTime<Utc>>>);

impl ManualClock {
    pub fn new(start: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(start)))
    }

    pub fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// # Panics
    /// Si `by` no entra en un `TimeDelta` (más de ~292 mil millones de años).
    pub fn advance(&self, by: Duration) {
        let by = TimeDelta::from_std(by).expect("avance del reloj fuera de rango");
        let mut now = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *now += by;
    }
}
