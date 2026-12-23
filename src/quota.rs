//! Przydziały w locie (przegląd K7, N1; przegląd K8, B1): przydział na tożsamość i limit całego
//! strażnika, liczone w jednostkach. Strażnik ma dwa: wywołania (jednostka to jedno wywołanie)
//! i bajty ciał (jednostka to bajt).
//!
//! Strażnik ma jedno połączenie HTTP/2 do usługi, a usługa przyjmuje na nim skończoną liczbę
//! strumieni; nadmiar czekałby w kolejce bez końca, a długie strumienie (`watch --follow`)
//! zatrzymałyby każde wywołanie każdej tożsamości. Ciała strażnik trzyma w pamięci, aż je
//! przekaże. Bierze więc udział przed użyciem i oddaje go, gdy znika; bez miejsca odmawia od
//! razu. Przydział tożsamości jest mniejszy niż limit strażnika, więc jedna tożsamość nie
//! zajmie wszystkiego.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Odmowa udziału.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuotaError {
    /// Tożsamość ma pełny przydział.
    #[error("this identity has too much in flight")]
    Identity,
    /// Strażnik ma pełny limit.
    #[error("this guard has too much in flight")]
    Total,
}

/// Przydział w locie.
#[derive(Debug)]
pub struct Quota {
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

/// Udział jednej tożsamości; wraca, gdy znika.
#[derive(Debug)]
pub struct Share {
    inner: Arc<Inner>,
    identity: u64,
    amount: usize,
}

impl Quota {
    /// Limit `max` jednostek strażnika i `per_identity` jednej tożsamości.
    ///
    /// # Panics
    ///
    /// Gdy przydział tożsamości jest większy niż limit strażnika.
    pub fn new(max: usize, per_identity: usize) -> Self {
        assert!(
            per_identity <= max,
            "the share of one identity fits in the limit of the guard"
        );
        Self {
            inner: Arc::new(Inner {
                max,
                per_identity,
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// Bierze `amount` jednostek dla tożsamości o numerze `identity`.
    pub fn take(&self, identity: u64, amount: usize) -> Result<Share, QuotaError> {
        self.inner.add(identity, amount)?;
        Ok(Share {
            inner: Arc::clone(&self.inner),
            identity,
            amount,
        })
    }

    /// Jednostki w locie.
    pub fn in_flight(&self) -> usize {
        self.inner.lock().total
    }

    /// Liczba tożsamości z udziałem w locie.
    pub fn identities(&self) -> usize {
        self.inner.lock().by_identity.len()
    }
}

impl Share {
    /// Powiększa udział o `amount` jednostek; odmowa zostawia go bez zmian.
    pub fn grow(&mut self, amount: usize) -> Result<(), QuotaError> {
        self.inner.add(self.identity, amount)?;
        self.amount += amount;
        Ok(())
    }

    /// Jednostki udziału.
    pub fn amount(&self) -> usize {
        self.amount
    }
}

impl Inner {
    /// Dolicza `amount` jednostek tożsamości `identity`, gdy mieszczą się w obu limitach.
    fn add(&self, identity: u64, amount: usize) -> Result<(), QuotaError> {
        let mut state = self.lock();
        let mine = state.by_identity.get(&identity).copied().unwrap_or(0);
        if amount > self.per_identity - mine {
            return Err(QuotaError::Identity);
        }
        if amount > self.max - state.total {
            return Err(QuotaError::Total);
        }
        state.total += amount;
        if amount > 0 {
            state.by_identity.insert(identity, mine + amount);
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("the quota lock is not poisoned")
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut state = self.inner.lock();
        state.total -= self.amount;
        if let Some(mine) = state.by_identity.get_mut(&self.identity) {
            *mine -= self.amount;
            if *mine == 0 {
                state.by_identity.remove(&self.identity);
            }
        }
    }
}
