//! Pamięć wywołań, które przeszły (AF-Q185, P1): jeden podpis przechodzi najwyżej raz.
//!
//! Wpis to numer tożsamości dzwoniącego, czas podpisu i nonce. Pamięć ma stałe miejsce
//! ([`crate::memory`]) i nigdy nie odmawia z jego braku: zapomina najstarszy wpis, a zapomniany
//! wpis zostawia **próg**, czyli czas swojego podpisu. Podpis z czasem nie późniejszym niż próg
//! nie przechodzi, więc zapomniane wywołanie nie przejdzie drugi raz.
//!
//! - Tożsamość z wpisami ma własny próg, a wszystkie bez wpisów jeden wspólny. Zapomnienie
//!   podnosi próg tożsamości do czasu zapomnianego wpisu; z ostatnim wpisem tożsamość znika,
//!   a podnosi się próg wspólny. Progi nigdy nie maleją i rosną tylko do czasów podpisów, nie do
//!   wskazania zegara.
//! - Wpis wypada tak samo po końcu okna podpisu i z braku miejsca. Miejsce oddaje tożsamość, która
//!   ma najwięcej wpisów, więc kto dzwoni dużo, zwęża okno sobie, a nie innym.
//! - „Najstarszy” to najwcześniejszy czas podpisu, a nie kolejność przyjścia.
//!
//! Każda operacja jest logarytmiczna. Restart strażnika zapomina wszystko, także progi; powtórki
//! nie przepuszcza wtedy instancja strażnika w podpisie (FW-321): nowy proces ma nową.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use mirrorboards_chain_sdk::call::{NONCE_LENGTH, PAST_MS};

/// Odmowa zapisu wywołania.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NonceError {
    /// To wywołanie już przeszło.
    #[error("the nonce was used")]
    Used,
    /// Podpis nie jest późniejszy niż próg: strażnik nie pamięta już, czy to wywołanie przeszło.
    #[error("the call is not signed later than the calls this guard has forgotten")]
    Overtaken,
}

type Nonce = [u8; NONCE_LENGTH];

/// Tożsamość z wpisami.
#[derive(Debug, Clone, Copy)]
struct Caller {
    /// Próg.
    passed: u64,
    calls: usize,
    /// Czas najstarszego wpisu.
    oldest: u64,
}

/// Pamięć wywołań. Czasy są w milisekundach od epoki Unix, jak czas podpisu wywołania.
#[derive(Debug)]
pub struct Nonces {
    max: usize,
    /// Próg tożsamości bez wpisów.
    passed: u64,
    /// (tożsamość, czas podpisu, nonce): najstarszy wpis tożsamości jest pierwszy w jej zakresie.
    calls: BTreeSet<(u64, u64, Nonce)>,
    callers: BTreeMap<u64, Caller>,
    /// (czas najstarszego wpisu, tożsamość): czyj wpis wygaśnie pierwszy.
    by_time: BTreeSet<(u64, u64)>,
    /// (liczba wpisów, czas najstarszego, tożsamość): na końcu ta, która oddaje miejsce.
    by_calls: BTreeSet<(usize, Reverse<u64>, u64)>,
}

impl Nonces {
    /// Pusta pamięć na `max` wpisów.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            passed: 0,
            calls: BTreeSet::new(),
            callers: BTreeMap::new(),
            by_time: BTreeSet::new(),
            by_calls: BTreeSet::new(),
        }
    }

    /// Zapisuje wywołanie tożsamości `identity` podpisane w chwili `time`, w chwili `now`.
    ///
    /// Okno podpisu sprawdza ten, kto woła, na tym samym `now`, odczytanym już z tą pamięcią
    /// na wyłączność.
    ///
    /// # Errors
    ///
    /// [`NonceError`], gdy to wywołanie przeszło albo mogło przejść; pamięć się wtedy nie zmienia
    /// poza wpisami, które wygasły.
    pub fn remember(
        &mut self,
        identity: u64,
        nonce: &Nonce,
        time: u64,
        now: u64,
    ) -> Result<(), NonceError> {
        self.forget_expired(now);
        if self.calls.contains(&(identity, time, *nonce)) {
            return Err(NonceError::Used);
        }
        if self.overtaken(identity, time) {
            return Err(NonceError::Overtaken);
        }

        self.calls.insert((identity, time, *nonce));
        let known = self.callers.get(&identity).copied();
        let caller = known.unwrap_or(Caller {
            passed: self.passed,
            calls: 0,
            oldest: time,
        });
        self.replace(
            identity,
            known,
            Some(Caller {
                calls: caller.calls + 1,
                oldest: caller.oldest.min(time),
                ..caller
            }),
        );
        // Ten wpis może wypaść od razu: wywołanie przeszło, a jego powtórkę zatrzyma próg.
        if self.calls.len() > self.max
            && let Some(&(_, _, largest)) = self.by_calls.last()
        {
            self.forget_oldest(largest);
        }
        Ok(())
    }

    /// Czy wywołanie tożsamości `identity` podpisane w chwili `time` jest w pamięci w chwili `now`;
    /// niczego nie zapisuje.
    pub fn used(&mut self, identity: u64, nonce: &Nonce, time: u64, now: u64) -> bool {
        self.forget_expired(now);
        self.calls.contains(&(identity, time, *nonce))
    }

    /// Czy czas podpisu `time` tożsamości `identity` nie jest późniejszy niż jej próg.
    pub fn overtaken(&self, identity: u64, time: u64) -> bool {
        let passed = self
            .callers
            .get(&identity)
            .map_or(self.passed, |caller| caller.passed);
        time <= passed
    }

    /// Zapomina wpisy, których okno skończyło się przed `now`.
    fn forget_expired(&mut self, now: u64) {
        while let Some(&(oldest, identity)) = self.by_time.first() {
            if oldest.saturating_add(PAST_MS) >= now {
                break;
            }
            self.forget_oldest(identity);
        }
    }

    /// Zapomina najstarszy wpis tożsamości `identity` i podnosi próg do jego czasu.
    fn forget_oldest(&mut self, identity: u64) {
        let Some(known) = self.callers.get(&identity).copied() else {
            return;
        };
        let first = |calls: &BTreeSet<(u64, u64, Nonce)>| {
            calls
                .range(
                    (identity, 0, [0; NONCE_LENGTH])
                        ..=(identity, u64::MAX, [u8::MAX; NONCE_LENGTH]),
                )
                .next()
                .copied()
        };
        if let Some(entry) = first(&self.calls) {
            self.calls.remove(&entry);
        }
        let passed = known.passed.max(known.oldest);
        let left = first(&self.calls).map(|(_, oldest, _)| Caller {
            passed,
            calls: known.calls - 1,
            oldest,
        });
        if left.is_none() {
            self.passed = self.passed.max(passed);
        }
        self.replace(identity, Some(known), left);
    }

    /// Zastępuje `known` tożsamości `identity` przez `next` we wszystkich spisach.
    fn replace(&mut self, identity: u64, known: Option<Caller>, next: Option<Caller>) {
        if let Some(known) = known {
            self.by_time.remove(&(known.oldest, identity));
            self.by_calls
                .remove(&(known.calls, Reverse(known.oldest), identity));
        }
        if let Some(next) = next {
            self.by_time.insert((next.oldest, identity));
            self.by_calls
                .insert((next.calls, Reverse(next.oldest), identity));
            self.callers.insert(identity, next);
        } else {
            self.callers.remove(&identity);
        }
    }

    /// Liczba wpisów, także po terminie, jeszcze nie zapomnianych.
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    /// Czy pamięć nie ma wpisów.
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    /// Liczba tożsamości z wpisami.
    pub fn identities(&self) -> usize {
        self.callers.len()
    }
}
