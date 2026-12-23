//! Pamięć zużytych nonce (AF-Q185, P1).
//!
//! Wpis to numer tożsamości dzwoniącego i nonce, żywy do końca okna podpisu włącznie: podpis
//! przechodzi sprawdzenie czasu jeszcze w tej chwili, a potem już nie. Każda tożsamość ma
//! przydział żywych wpisów; pełny odmawia tylko jej, zamiast zapominać jej żywe wpisy (fail
//! closed), a inne tożsamości tego nie odczuwają. Cała pamięć też ma limit ([`crate::memory`]):
//! pełna odmawia każdemu, nigdy nie zapomina żywych. Wpisy po terminie wypadają po drodze: każdy
//! zapis zdejmuje z kolejki wygasania tylko to, co już wygasło, więc żaden zapis nie przegląda
//! całej pamięci. Restart strażnika zapomina wszystko; powtórki nie przepuszcza wtedy instancja
//! strażnika w podpisie (FW-321): nowy proces ma nową.
//! Wzorzec: aura-kbs 4cb6c93 `crates/aura-kbs-service/src/replay.rs`, napisany od nowa.

use std::collections::{BTreeSet, HashMap, HashSet};

use mirrorboards_chain_sdk::call::NONCE_LENGTH;

/// Odmowa zapisu nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NonceError {
    /// Ta tożsamość już użyła tego nonce w żywym oknie.
    #[error("the nonce was used")]
    Used,
    /// Przydział tej tożsamości jest pełny żywych wpisów.
    #[error("the nonce share of this identity is full")]
    Identity,
    /// Pamięć strażnika jest pełna żywych wpisów.
    #[error("the nonce memory of this guard is full")]
    Total,
}

type Nonce = [u8; NONCE_LENGTH];

/// Pamięć nonce.
#[derive(Debug)]
pub struct Nonces {
    max: usize,
    per_identity: usize,
    live: HashMap<u64, HashSet<Nonce>>,
    /// Kolejka wygasania: (koniec okna, tożsamość, nonce), od najwcześniejszego.
    expiry: BTreeSet<(u64, u64, Nonce)>,
}

impl Nonces {
    /// Pusta pamięć na `max` żywych wpisów, z przydziałem `per_identity` na tożsamość.
    pub fn new(max: usize, per_identity: usize) -> Self {
        Self {
            max,
            per_identity,
            live: HashMap::new(),
            expiry: BTreeSet::new(),
        }
    }

    /// Zapisuje nonce tożsamości `identity` do chwili `expires` włącznie, w chwili `now`; obie
    /// w milisekundach od epoki Unix, w tej samej jednostce co czas podpisu wywołania (M3
    /// przeglądu planu dodatku 2).
    pub fn remember(
        &mut self,
        identity: u64,
        nonce: &Nonce,
        expires: u64,
        now: u64,
    ) -> Result<(), NonceError> {
        self.forget_expired(now);

        let nonces = self.live.get(&identity);
        if nonces.is_some_and(|nonces| nonces.contains(nonce)) {
            return Err(NonceError::Used);
        }
        if nonces.map_or(0, HashSet::len) >= self.per_identity {
            return Err(NonceError::Identity);
        }
        if self.expiry.len() >= self.max {
            return Err(NonceError::Total);
        }

        self.live.entry(identity).or_default().insert(*nonce);
        self.expiry.insert((expires, identity, *nonce));
        Ok(())
    }

    /// Czy tożsamość `identity` użyła nonce w żywym oknie w chwili `now`; niczego nie zapisuje.
    pub fn used(&mut self, identity: u64, nonce: &Nonce, now: u64) -> bool {
        self.forget_expired(now);
        self.live
            .get(&identity)
            .is_some_and(|nonces| nonces.contains(nonce))
    }

    /// Zapomina wpisy, których okno skończyło się przed `now`.
    fn forget_expired(&mut self, now: u64) {
        while let Some(&(until, identity, nonce)) = self.expiry.first() {
            if until >= now {
                break;
            }
            self.expiry.pop_first();
            if let Some(nonces) = self.live.get_mut(&identity) {
                nonces.remove(&nonce);
                if nonces.is_empty() {
                    self.live.remove(&identity);
                }
            }
        }
    }

    /// Liczba wpisów, także po terminie, jeszcze nie zapomnianych.
    pub fn len(&self) -> usize {
        self.expiry.len()
    }

    /// Czy pamięć jest pusta.
    pub fn is_empty(&self) -> bool {
        self.expiry.is_empty()
    }

    /// Liczba tożsamości z wpisami.
    pub fn identities(&self) -> usize {
        self.live.len()
    }
}
