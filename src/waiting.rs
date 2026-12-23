//! Miejsca na czekanie na łańcuch. Wywołanie, które czeka, trzyma nagłówki i początek ciała, więc
//! czeka ich skończona liczba, a reszta dostaje odmowę od razu.
//!
//! Przed podpisem strażnik nie wie, kto dzwoni, więc obcy mają osobną, małą pulę, wspólną dla
//! wszystkich. Po podpisie liczy się tożsamość. Wywołanie, na które strażnik zna odpowiedź łańcucha,
//! nie czeka i miejsca nie bierze: zalew obcych go nie dotyka.

use tokio::sync::{Semaphore, SemaphorePermit};

use aura_chain_sdk::guard::Reason;

use crate::quota::{Quota, QuotaError, Share};
use crate::refusal::Refusal;

/// Miejsca na czekanie przed podpisem.
const STRANGERS: usize = 16;

/// Miejsca na czekanie po podpisie.
const CALLERS: usize = 64;

/// Miejsca po podpisie dla jednej tożsamości: tyle wywołań naraz może zacząć ktoś, kogo klucza
/// strażnik jeszcze nie zna.
const CALLERS_PER_IDENTITY: usize = 16;

/// Najwięcej wywołań, które naraz czekają na łańcuch.
#[cfg(test)]
pub(crate) const PLACES: usize = STRANGERS + CALLERS;

/// Pule strażnika.
#[derive(Debug)]
pub(crate) struct Waiting {
    strangers: Semaphore,
    callers: Quota,
}

/// W czyim imieniu strażnik pyta łańcuch.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Line<'a> {
    /// Wywołania przed sprawdzeniem podpisu.
    Stranger(&'a Waiting),
    /// Tożsamości o tym numerze, której podpis przeszedł.
    Caller(&'a Waiting, u64),
    /// Swoim, dla odpowiedzi w toku: czeka bez miejsca i nie dostaje odmowy.
    Guard,
}

/// Miejsce na czekanie; wraca, gdy znika.
pub(crate) enum Place<'a> {
    Stranger { _permit: SemaphorePermit<'a> },
    Caller { _share: Share },
    Guard,
}

impl Default for Waiting {
    fn default() -> Self {
        Self {
            strangers: Semaphore::new(STRANGERS),
            callers: Quota::new(CALLERS, CALLERS_PER_IDENTITY),
        }
    }
}

impl<'a> Line<'a> {
    /// Miejsce na czekanie albo odmowa od razu.
    pub(crate) fn place(self) -> Result<Place<'a>, Refusal> {
        let full = |why: &str| Refusal::new(Reason::CallsExhausted, why);
        match self {
            Self::Stranger(waiting) => waiting
                .strangers
                .try_acquire()
                .map(|permit| Place::Stranger { _permit: permit })
                .map_err(|_| full("too many calls wait for the chain before their signature")),
            Self::Caller(waiting, identity) => waiting
                .callers
                .take(identity, 1)
                .map(|share| Place::Caller { _share: share })
                .map_err(|error| {
                    full(match error {
                        QuotaError::Identity => {
                            "this identity has too many calls that wait for the chain"
                        }
                        QuotaError::Total => "too many calls wait for the chain",
                    })
                }),
            Self::Guard => Ok(Place::Guard),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CALLERS, CALLERS_PER_IDENTITY, Line, Reason, STRANGERS, Waiting};

    #[test]
    fn strangers_and_callers_have_their_own_places_and_the_guard_waits_always() {
        let waiting = Waiting::default();
        let reason = |line: Line<'_>| line.place().err().map(|refusal| refusal.reason());

        let strangers: Vec<_> = (0..STRANGERS)
            .map(|_| Line::Stranger(&waiting).place().ok().unwrap())
            .collect();
        assert_eq!(
            reason(Line::Stranger(&waiting)),
            Some(Reason::CallsExhausted)
        );

        let mut callers = Vec::new();
        for identity in 0..(CALLERS / CALLERS_PER_IDENTITY) as u64 {
            for _ in 0..CALLERS_PER_IDENTITY {
                callers.push(Line::Caller(&waiting, identity).place().ok().unwrap());
            }
            assert_eq!(
                reason(Line::Caller(&waiting, identity)),
                Some(Reason::CallsExhausted)
            );
        }
        assert_eq!(
            reason(Line::Caller(&waiting, 99)),
            Some(Reason::CallsExhausted)
        );
        assert_eq!(reason(Line::Guard), None);

        drop(strangers);
        assert_eq!(reason(Line::Stranger(&waiting)), None);
        drop(callers);
        assert_eq!(reason(Line::Caller(&waiting, 99)), None);
    }
}
