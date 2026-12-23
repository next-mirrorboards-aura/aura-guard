//! Gdzie działa strażnik (FW-316): najem jego komórki albo miejsce wspólnej usługi u providera.

use aura_chain_sdk::binding;
use mirrorboards_chain_sdk::at::At;

/// Miejsce strażnika jako jedyny napis, który o nim mówi: ten sam stoi w podpisie wywołania,
/// w widoku i w pliku zaufania.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Here {
    /// Najem komórki, `owner/dseq/gseq/oseq/provider` (`AURA_CELL_LEASE`).
    Lease(String),
    /// Miejsce wspólnej usługi, `provider/nazwa` (`AURA_SHARED_PLACE`).
    Place(String),
}

impl Here {
    /// Miejsce, na które wskazuje wiązanie z `at`.
    pub fn of(at: &binding::At) -> Self {
        match at {
            binding::At::Lease(leased) => Self::Lease(leased.lease.to_string()),
            binding::At::Place(placed) => Self::Place(placed.place.to_string()),
        }
    }

    /// Miejsce do podpisu wywołania.
    pub fn at(&self) -> At<'_> {
        match self {
            Self::Lease(lease) => At::Lease(lease),
            Self::Place(place) => At::Place(place),
        }
    }
}
