//! Zegar strażnika (M1 przeglądu planu K17 S3): jeden dla sprawdzeń wywołań, lekkiego klienta
//! i odczytów łańcucha.
//!
//! Do przyjęcia sekretów to zegar ścienny. Od przyjęcia pakietu z czasem podpisu `issued_at`
//! (FW-309) to max(zegar ścienny, `issued_at` + czas monotoniczny od przyjęcia). Zegar komórki
//! cofnięty po przyjęciu (np. przez gospodarza) nie cofa więc strażnika poniżej czasu, który
//! potwierdził nadawca, i nie przywraca zaufania, które już wygasło. Do przodu ten zegar nie
//! ma ograniczenia: zegar, który ucieka naprzód, tylko skraca zaufanie i okna wywołań.

use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime};

/// Zegar w postaci, którą biorą ledger i lekki klient.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Zegar strażnika z dolną granicą od przyjęcia sekretów.
#[derive(Debug, Clone, Default)]
pub struct GuardClock {
    floor: Arc<OnceLock<(SystemTime, Instant)>>,
}

impl GuardClock {
    /// Zegar bez dolnej granicy: zegar ścienny, dopóki strażnik nie przyjmie sekretów.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bieżący czas strażnika.
    pub fn now(&self) -> SystemTime {
        let wall = SystemTime::now();
        match self.floor.get() {
            None => wall,
            Some((issued, accepted)) => wall.max(*issued + accepted.elapsed()),
        }
    }

    /// Ustala dolną granicę z czasu podpisu przyjętego pakietu. Zwraca `false`, gdy granica już
    /// jest: strażnik przyjmuje jeden pakiet na życie procesu.
    pub(crate) fn floor_at(&self, issued: SystemTime) -> bool {
        self.floor.set((issued, Instant::now())).is_ok()
    }

    /// Ten zegar jako [`Clock`].
    pub fn as_clock(&self) -> Clock {
        let clock = self.clone();
        Arc::new(move || clock.now())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_floor_holds_the_clock_at_the_issue_time_and_moves_it_on() {
        let clock = GuardClock::new();
        let before = SystemTime::now();
        assert!(clock.now() >= before);

        let ahead = SystemTime::now() + Duration::from_secs(3600);
        assert!(clock.floor_at(ahead));
        assert!(!clock.floor_at(SystemTime::UNIX_EPOCH));
        let first = clock.now();
        assert!(first >= ahead, "the clock is below the issue time");
        let shared = clock.as_clock();
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            shared() > first,
            "the floor does not move with monotonic time"
        );
    }

    #[test]
    fn a_floor_in_the_past_leaves_the_wall_clock() {
        let clock = GuardClock::new();
        assert!(clock.floor_at(SystemTime::UNIX_EPOCH));
        let wall = SystemTime::now();
        let now = clock.now();
        assert!(now >= wall && now < wall + Duration::from_secs(60));
    }
}
