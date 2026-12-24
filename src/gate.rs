//! Bramka polityki usługi za strażnikiem (KP3; FW-249, FW-256, FW-282): polityka, którą usługa
//! przypięła w aurze, przeczytana z dowodem z tej samej wysokości co korzeń migawki.
//!
//! [`crate::ledger::ProvenLedger`] liczy bramkę w tle razem z migawką i publikuje obie naraz:
//! tożsamość usługi z łańcucha Mirrorboards, jej przypięcie w magazynie `catalog` aury, głowę
//! przypiętej polityki i jej treść w magazynie `policy`. Kroki bez wejścia i wyjścia (co
//! z udowodnionych bajtów wynika dla bramki) i ocenę wywołania strażnik bierze z
//! [`aura_policy::pinned`], tej samej drogi, której ma użyć `x`. Fakt udowodniony daje bramkę gotową
//! albo niegotową ([`Unready`]); błąd węzła albo dowodu nie jest faktem i odrzuca całe
//! odświeżenie w ledgerze.

use aura_policy::pinned::{Ready, Unready};

/// Bramka jednej migawki: epoka, stan i wiązanie usługi z tej samej wysokości.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    epoch: u64,
    state: GateState,
    bound: Bound,
}

impl Gate {
    /// Bramka w epoce `epoch` w stanie `state` z wiązaniem `bound`.
    pub fn new(epoch: u64, state: GateState, bound: Bound) -> Self {
        Self {
            epoch,
            state,
            bound,
        }
    }

    /// Epoka: rośnie przy każdej zmianie stanu bramki albo wiązania.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Stan bramki.
    pub fn state(&self) -> &GateState {
        &self.state
    }

    /// Wiązanie usługi z najmem (FW-316): strażnik obsługuje tylko wtedy, gdy wskazuje jego
    /// ([`Bound::Ours`]).
    pub fn bound(&self) -> Bound {
        self.bound
    }
}

/// Stan bramki: przypięta polityka gotowa do oceny albo powód, dla którego jej nie ma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateState {
    /// Przypięta polityka przeczytana i sprawdzona.
    Ready(Ready),
    /// Usługa nie ma ważnej przypiętej polityki: każde wywołanie dostaje odmowę (FW-249).
    Unready(Unready),
}

/// Wiązanie usługi z najmem w katalogu aury (FW-316, K18.6), z dowodem z tej samej wysokości co
/// bramka migawki: czy wskazuje ten strażnik, a jeśli nie, dlaczego. Nie niesie najmu ani
/// żadnej wartości z wpisu poza licznikiem, więc jego opis może iść do dziennika i do komórki.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Bound {
    /// Wiązanie podpisane bieżącym kluczem usługi wskazuje najem, usługę manifestu i skrót
    /// konfiguracji tego strażnika.
    #[error("the binding {sequence} of the service points to this guard")]
    Ours {
        /// Licznik wiązania.
        sequence: u64,
    },
    /// Wiązanie wskazuje inny najem, inną usługę manifestu albo inną konfigurację strażnika.
    #[error("the binding {sequence} of the service points to another {what}")]
    Elsewhere {
        /// Licznik wiązania.
        sequence: u64,
        /// Pierwsze pole celu, które się nie zgadza.
        what: &'static str,
    },
    /// Wiązanie nie mówi, który najem obsługuje usługę: odwołane, z innego łańcucha albo
    /// podpisane innym kluczem niż bieżący klucz usługi.
    #[error("{why} (binding {sequence})")]
    NotServing {
        /// Licznik wiązania.
        sequence: u64,
        /// Dlaczego.
        why: aura_chain_sdk::binding::NotServing,
    },
    /// Aura dowodzi, że usługi nigdy nie wiązano.
    #[error("the service was never bound to a lease")]
    Never,
    /// Aura daje wiązanie starsze niż to, które strażnik już widział, albo dowód braku po nim
    /// (zapadka): węzeł kłamie albo się myli.
    #[error("aura gives an older binding of the service than the guard saw (binding {sequence})")]
    Older {
        /// Licznik wiązania z aury; 0 przy dowodzie braku.
        sequence: u64,
    },
    /// Aura daje inną treść wiązania o tym samym liczniku niż ta, którą strażnik już widział.
    #[error(
        "aura gives another binding of the service of the same sequence than the guard saw (binding {sequence})"
    )]
    Conflicting {
        /// Licznik wiązania.
        sequence: u64,
    },
    /// Udowodnione bajty spod klucza wiązania nie są wiązaniem.
    #[error("aura holds a binding of the service that does not decode")]
    Unreadable,
    /// Migawka nie ma tożsamości usługi, więc strażnik nie ocenia wiązania; dawne wiązanie nie
    /// obowiązuje.
    #[error("the guard checks no binding without the identity of the service")]
    Unchecked,
}

impl Bound {
    /// Licznik wiązania, które wskazuje ten strażnik; `None` w każdym innym stanie.
    pub fn ours(&self) -> Option<u64> {
        match self {
            Self::Ours { sequence } => Some(*sequence),
            _ => None,
        }
    }

    /// Licznik wiązania, które strażnik widzi; 0, gdy żadnego nie widzi.
    pub fn sequence(&self) -> u64 {
        match self {
            Self::Ours { sequence }
            | Self::Elsewhere { sequence, .. }
            | Self::NotServing { sequence, .. }
            | Self::Older { sequence }
            | Self::Conflicting { sequence } => *sequence,
            Self::Never | Self::Unreadable | Self::Unchecked => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_guard_takes_the_roles_from_the_one_place_in_aura_policy() {
        // KP6 zmienia tryb ról jednym cięciem w `aura_policy::pinned`: strażnik nie wybiera ról
        // sam ani nie ocenia z pominięciem `pinned::admits`, więc w jego źródłach nie ma ról ani
        // wołania oceny.
        let sources = [
            include_str!("at.rs"),
            include_str!("bin/aura-guard-shared.rs"),
            include_str!("body.rs"),
            include_str!("caller.rs"),
            include_str!("check.rs"),
            include_str!("clock.rs"),
            include_str!("config.rs"),
            include_str!("gate.rs"),
            include_str!("guard.rs"),
            include_str!("ledger.rs"),
            include_str!("lib.rs"),
            include_str!("life.rs"),
            include_str!("listens.rs"),
            include_str!("local.rs"),
            include_str!("local/relay.rs"),
            include_str!("memory.rs"),
            include_str!("nonces.rs"),
            include_str!("paced.rs"),
            include_str!("quota.rs"),
            include_str!("ratchet.rs"),
            include_str!("reads.rs"),
            include_str!("refusal.rs"),
            include_str!("registry.rs"),
            include_str!("response.rs"),
            include_str!("shared.rs"),
            include_str!("stage.rs"),
            include_str!("state.rs"),
            include_str!("trust.rs"),
            include_str!("waiting.rs"),
        ];
        for needle in [["Rol", "es"].concat(), ["decide", "("].concat()] {
            let uses: usize = sources
                .iter()
                .map(|source| source.matches(needle.as_str()).count())
                .sum();
            assert_eq!(uses, 0, "{needle}");
        }
        let files = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
            .unwrap()
            .count();
        assert_eq!(files, sources.len(), "every source of the guard is counted");
    }
}
