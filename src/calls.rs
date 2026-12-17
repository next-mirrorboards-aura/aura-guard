//! Wywołania w locie (przegląd K7, N1): przydział na tożsamość i limit całego strażnika.
//!
//! Strażnik ma jedno połączenie HTTP/2 do usługi, a usługa przyjmuje na nim skończoną liczbę
//! strumieni; nadmiar czekałby w kolejce bez końca, a długie strumienie (`watch --follow`)
//! zatrzymałyby każde wywołanie każdej tożsamości. Strażnik bierze więc miejsce przed
//! przekazaniem i oddaje je, gdy odpowiedź się skończy albo klient ją porzuci; bez miejsca
//! odmawia od razu. Limit strażnika nie może być większy niż limit strumieni usługi.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Domyślny limit wywołań w locie całego strażnika; równy domyślnemu limitowi strumieni
/// serwera Korei (`KOREA_SERVER_MAX_STREAMS`).
pub const MAX_CALLS: usize = 128;

/// Domyślny przydział wywołań w locie jednej tożsamości.
pub const CALLS_PER_IDENTITY: usize = 32;

/// Odmowa miejsca.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallsError {
    /// Tożsamość ma pełny przydział.
    #[error("this identity has too many calls in flight")]
    Identity,
    /// Strażnik ma pełny limit.
    #[error("this guard has too many calls in flight")]
    Total,
}

/// Wywołania w locie.
#[derive(Debug)]
pub struct Calls {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    max: usize,
    per_identity: usize,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    total: usize,
    by_identity: HashMap<u64, usize>,
}

/// Miejsce jednego wywołania; wraca, gdy znika.
#[derive(Debug)]
pub struct Slot {
    inner: Arc<Inner>,
    identity: u64,
}

impl Calls {
    /// Limit `max` wywołań strażnika i `per_identity` jednej tożsamości.
    pub fn new(max: usize, per_identity: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                max,
                per_identity,
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// Bierze miejsce dla tożsamości o numerze `identity`.
    pub fn take(&self, identity: u64) -> Result<Slot, CallsError> {
        let mut state = self.inner.lock();
        let mine = state.by_identity.get(&identity).copied().unwrap_or(0);
        if mine >= self.inner.per_identity {
            return Err(CallsError::Identity);
        }
        if state.total >= self.inner.max {
            return Err(CallsError::Total);
        }
        state.total += 1;
        state.by_identity.insert(identity, mine + 1);
        Ok(Slot {
            inner: Arc::clone(&self.inner),
            identity,
        })
    }

    /// Liczba wywołań w locie.
    pub fn in_flight(&self) -> usize {
        self.inner.lock().total
    }

    /// Liczba tożsamości z wywołaniami w locie.
    pub fn identities(&self) -> usize {
        self.inner.lock().by_identity.len()
    }
}

impl Inner {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("the calls lock is not poisoned")
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.inner.lock();
        state.total -= 1;
        if let Some(mine) = state.by_identity.get_mut(&self.identity) {
            *mine -= 1;
            if *mine == 0 {
                state.by_identity.remove(&self.identity);
            }
        }
    }
}
