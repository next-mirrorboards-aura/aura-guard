//! Pamięć zużytych nonce (AF-Q185, P1).
//!
//! Wpis to klucz z delegacji i nonce, ważny do końca okna podpisu: potem ten sam podpis i tak
//! nie przejdzie sprawdzenia czasu. Pamięć ma stałą pojemność; pełna najpierw zapomina wpisy po
//! terminie, a gdy wszystkie są żywe, odmawia zamiast zapominać (fail closed). Restart
//! strażnika zapomina wszystko; powtórkę ogranicza wtedy samo okno. Wzorzec: aura-kbs 4cb6c93
//! `crates/aura-kbs-service/src/replay.rs`, napisany od nowa.

use std::collections::HashMap;

use mirrorboards_chain_sdk::call::NONCE_LENGTH;

/// Domyślna pojemność: 2^16 wpisów.
pub const CAPACITY: usize = 1 << 16;

/// Odmowa zapisu nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NonceError {
    /// Ten klucz już użył tego nonce w żywym oknie.
    #[error("the nonce was used")]
    Used,
    /// Pamięć jest pełna żywych wpisów.
    #[error("the nonce memory is full")]
    Full,
}

/// Pamięć nonce.
#[derive(Debug)]
pub struct Nonces {
    capacity: usize,
    entries: HashMap<(Vec<u8>, [u8; NONCE_LENGTH]), i128>,
}

impl Nonces {
    /// Pusta pamięć na `capacity` wpisów.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
        }
    }

    /// Zapisuje nonce klucza `key` do chwili `expires` (nanosekundy od epoki), w chwili `now`.
    pub fn remember(
        &mut self,
        key: &[u8],
        nonce: &[u8; NONCE_LENGTH],
        expires: i128,
        now: i128,
    ) -> Result<(), NonceError> {
        let entry = (key.to_vec(), *nonce);
        if self.entries.get(&entry).is_some_and(|&until| until > now) {
            return Err(NonceError::Used);
        }

        if self.entries.len() >= self.capacity && !self.entries.contains_key(&entry) {
            self.entries.retain(|_, &mut until| until > now);
            if self.entries.len() >= self.capacity {
                return Err(NonceError::Full);
            }
        }

        self.entries.insert(entry, expires);
        Ok(())
    }

    /// Liczba wpisów, także po terminie, jeszcze nie zapomnianych.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Czy pamięć jest pusta.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
