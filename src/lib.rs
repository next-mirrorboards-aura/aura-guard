//! Strażnik Aury (FW-181, FW-182, FW-184, AF-Q185): sprawdza dzwoniącego każdego wywołania
//! (podpis i delegację, FW-103) i przekazuje je usłudze za sobą z nagłówkami `Aura-Caller-*`.
//!
//! Przebieg jednego wywołania:
//! 1. ścieżka musi być metodą usługi za strażnikiem, a ciało mieć najwyżej
//!    [`Settings::max_body_bytes`];
//! 2. nagłówki `Aura-Delegation` i `Aura-Signature` (base64 kanoniczny, po jednym);
//! 3. tożsamość z delegacji na łańcuchu Mirrorboards, delegacja w dwóch etapach (podpis i treść,
//!    potem odwołanie z łańcucha);
//! 4. podpis wywołania kluczem z delegacji: łańcuch, metoda, skrót ciała, okno czasu;
//! 5. cel z podpisu na łańcuchu: wpis usługi tej instalacji i tego typu;
//! 6. pamięć nonce;
//! 7. przekazanie: bez żadnego nagłówka `Aura-*` od dzwoniącego, z trzema nagłówkami
//!    dzwoniącego (`korea::caller`); ciało bez zmian, odpowiedź strumieniem.
//!
//! Odmowę opisuje [`refusal`]: jedna tabela powodów i kodów, odpowiedź w protokole żądania.
//! Kanał, polityka akcji i providerów, nagrywanie i umowa (FW-182, FW-185) przychodzą później.

mod check;
mod guard;
pub mod ledger;
pub mod nonces;
pub mod refusal;

pub use guard::{BoxError, Guard, GuardBody};

/// Najdłuższe ciało żądania: 1 MiB (AF-Q185, P8).
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Ustawienia strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Chain-id łańcucha Mirrorboards, na którym leżą tożsamości i delegacje.
    pub chain_id: String,
    /// Instalacja Aury strażnika: chain-id jej aura chaina (FW-13).
    pub installation: String,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo` (FW-77).
    pub service_type: String,
    /// Pojemność pamięci nonce.
    pub nonce_capacity: usize,
    /// Najdłuższe ciało żądania.
    pub max_body_bytes: usize,
}
