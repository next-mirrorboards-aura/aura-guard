//! Strażnik Aury (FW-181, FW-182, FW-184, AF-Q185): sprawdza dzwoniącego każdego wywołania
//! (podpis i delegację, FW-103) i przekazuje je usłudze za sobą z nagłówkami `Aura-Caller-*`.
//!
//! Przebieg jednego wywołania, od sprawdzeń najtańszych; ciało strażnik czyta dopiero, gdy
//! wszystko poza nim przeszło:
//! 1. żądanie to POST bez zapytania (metoda i zapytanie leżą poza podpisem), a ścieżka to
//!    metoda usługi za strażnikiem;
//! 2. nagłówki `Aura-Delegation` i `Aura-Signature` (base64 kanoniczny, po jednym);
//! 3. treść podpisu bez łańcucha i bez kryptografii (`call::screen`): łańcuch, cel równy
//!    [`Settings::service_identity`], metoda, skrót delegacji, okno czasu;
//! 4. tożsamość z delegacji na łańcuchu Mirrorboards, delegacja w dwóch etapach (podpis i treść,
//!    potem odwołanie z łańcucha); każde pytanie łańcucha ma [`Settings::chain_timeout`];
//! 5. podpis wywołania kluczem z delegacji, na świeżym zegarze;
//! 6. usługa strażnika na łańcuchu: wpis usługi tej instalacji i tego typu;
//! 7. ciało: najwyżej [`Settings::max_body_bytes`] w czasie [`Settings::body_timeout`], jego
//!    skrót z podpisu;
//! 8. pamięć nonce z przydziałem na tożsamość ([`nonces`]);
//! 9. przekazanie: bez żadnego nagłówka `Aura-*`, `Forwarded`, `X-Forwarded-*` ani nagłówków
//!    połączenia od dzwoniącego (nazwy z `_` jak z `-`), z trzema nagłówkami dzwoniącego
//!    i tokenem strażnika (`korea::caller`); ciało bez zmian, odpowiedź strumieniem.
//!
//! Odmowę opisuje [`refusal`]: jedna tabela powodów i kodów, odpowiedź w protokole żądania.
//! Kanał, polityka akcji i providerów, nagrywanie i umowa (FW-182, FW-185) przychodzą później.

use std::time::Duration;

use korea::caller::GuardToken;

mod check;
mod guard;
pub mod ledger;
pub mod nonces;
pub mod refusal;

pub use guard::{BoxError, Guard, GuardBody};

/// Najdłuższe ciało żądania: 1 MiB (AF-Q185, P8).
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Domyślny najdłuższy czas na jedno pytanie łańcucha Mirrorboards.
pub const CHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Domyślny najdłuższy czas na całe ciało żądania.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// Ustawienia strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Chain-id łańcucha Mirrorboards, na którym leżą tożsamości i delegacje.
    pub chain_id: String,
    /// Instalacja Aury strażnika: chain-id jej aura chaina (FW-13).
    pub installation: String,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo` (FW-77).
    pub service_type: String,
    /// Pełna nazwa tożsamości usługi za strażnikiem, np. `mania/echo`: jedyny cel, który
    /// strażnik przyjmuje.
    pub service_identity: String,
    /// Token strażnika, który zna usługa za nim (`korea::caller`).
    pub guard_token: GuardToken,
    /// Przydział żywych wpisów nonce na tożsamość.
    pub nonces_per_identity: usize,
    /// Najdłuższe ciało żądania.
    pub max_body_bytes: usize,
    /// Najdłuższy czas na jedno pytanie łańcucha.
    pub chain_timeout: Duration,
    /// Najdłuższy czas na całe ciało żądania.
    pub body_timeout: Duration,
}
