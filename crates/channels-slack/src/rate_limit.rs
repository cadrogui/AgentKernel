//! Límite de frecuencia en memoria para interacciones y comandos no autorizados (RH-18).
//!
//! Evita que un usuario sin permiso en Slack sature el log de auditoría de AgentKernel o la cuota
//! de `chat.postEphemeral` haciendo clics repetidos sobre una tarjeta R3 o disparando `/ak`.
//! Solo se consulta en la rama no autorizada: nunca frena a los aprobadores autorizados.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Intentos no autorizados que pasan (se auditan y reciben efímero) por ventana y por identidad.
pub const DEFAULT_LIMIT: usize = 3;
/// Ventana deslizante por `(team_id, user_id)`.
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
/// Tope de identidades recordadas en memoria para evitar crecimiento ilimitado.
pub const DEFAULT_MAX_ENTRIES: usize = 4_096;

/// Ventana deslizante acotada por `(team_id, user_id)`.
#[derive(Debug)]
pub struct UnauthorizedLimiter {
    limit: usize,
    window: Duration,
    max_entries: usize,
    entries: HashMap<(String, String), VecDeque<Instant>>,
}

impl Default for UnauthorizedLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_LIMIT, DEFAULT_WINDOW, DEFAULT_MAX_ENTRIES)
    }
}

impl UnauthorizedLimiter {
    pub fn new(limit: usize, window: Duration, max_entries: usize) -> Self {
        Self {
            limit,
            window,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
        }
    }

    /// Devuelve `true` si el intento no autorizado todavía entra en la cuota (se audita y se
    /// responde); `false` si debe descartarse por límite de frecuencia.
    pub fn allow(&mut self, team: &str, user: &str) -> bool {
        self.allow_at(team, user, Instant::now())
    }

    pub fn allow_at(&mut self, team: &str, user: &str, now: Instant) -> bool {
        if self.limit == 0 {
            return false;
        }
        let key = (team.to_owned(), user.to_owned());
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.prune_expired(now);
            if self.entries.len() >= self.max_entries {
                self.evict_oldest();
            }
        }
        let queue = self.entries.entry(key).or_default();
        prune_queue(queue, self.window, now);
        if queue.len() >= self.limit {
            return false;
        }
        queue.push_back(now);
        true
    }

    fn prune_expired(&mut self, now: Instant) {
        let window = self.window;
        self.entries.retain(|_, queue| {
            prune_queue(queue, window, now);
            !queue.is_empty()
        });
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, queue)| queue.back().copied())
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            self.entries.remove(&key);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn prune_queue(queue: &mut VecDeque<Instant>, window: Duration, now: Instant) {
    while let Some(&front) = queue.front() {
        if now.saturating_duration_since(front) >= window {
            queue.pop_front();
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_burst_and_recovers_after_window() {
        let mut limiter = UnauthorizedLimiter::new(3, Duration::from_secs(60), 64);
        let t0 = Instant::now();
        assert!(limiter.allow_at("T1", "UBAD", t0));
        assert!(limiter.allow_at("T1", "UBAD", t0 + Duration::from_secs(1)));
        assert!(limiter.allow_at("T1", "UBAD", t0 + Duration::from_secs(2)));
        // 4º y 5º clic dentro de la ventana: bloqueados.
        assert!(!limiter.allow_at("T1", "UBAD", t0 + Duration::from_secs(3)));
        assert!(!limiter.allow_at("T1", "UBAD", t0 + Duration::from_secs(59)));
        // Al vencer la ventana del primer clic, vuelve a dejar pasar uno.
        assert!(limiter.allow_at("T1", "UBAD", t0 + Duration::from_secs(60)));
        assert!(!limiter.allow_at("T1", "UBAD", t0 + Duration::from_secs(60)));
    }

    #[test]
    fn isolates_buckets_by_team_and_user() {
        let mut limiter = UnauthorizedLimiter::new(1, Duration::from_secs(60), 64);
        let t0 = Instant::now();
        assert!(limiter.allow_at("T1", "U1", t0));
        assert!(!limiter.allow_at("T1", "U1", t0));
        // Mismo usuario en otro workspace y otro usuario en el mismo workspace tienen cuota propia.
        assert!(limiter.allow_at("T2", "U1", t0));
        assert!(limiter.allow_at("T1", "U2", t0));
    }

    #[test]
    fn prunes_expired_and_caps_memory_at_max_entries() {
        let mut limiter = UnauthorizedLimiter::new(2, Duration::from_secs(10), 3);
        let t0 = Instant::now();
        assert!(limiter.allow_at("T1", "U1", t0));
        assert!(limiter.allow_at("T1", "U2", t0 + Duration::from_secs(1)));
        assert!(limiter.allow_at("T1", "U3", t0 + Duration::from_secs(2)));
        assert_eq!(limiter.len(), 3);

        // Con capacidad llena y ninguno vencido, desaloja al más viejo (U1).
        assert!(limiter.allow_at("T1", "U4", t0 + Duration::from_secs(3)));
        assert_eq!(limiter.len(), 3);

        // Al vencer todos, la poda limpia antes de insertar.
        assert!(limiter.allow_at("T1", "U5", t0 + Duration::from_secs(30)));
        assert_eq!(limiter.len(), 1);
    }
}
