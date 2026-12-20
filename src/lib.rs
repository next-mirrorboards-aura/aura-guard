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
//! 4. nonce z treści i numer z delegacji w pamięci nonce, bez zapisu: powtórka nie kosztuje
//!    łańcucha ani ciała;
//! 5. tożsamość z delegacji na łańcuchu Mirrorboards, z bieżącego korzenia w aurze (pobieranego
//!    w tle, z dowodem względem nagłówka aury) i wpisów z dowodem ([`ledger`]), wszystko
//!    jednego wywołania z jednej wysokości (każde pytanie
//!    łańcucha ma [`Settings::chain_timeout`]), podpis i treść delegacji jej kluczem, zaraz
//!    potem podpis wywołania kluczem z delegacji; dopiero wtedy pytanie o odwołanie, a po nim,
//!    na świeżym zegarze, okres delegacji i okno wywołania;
//! 6. usługa strażnika na łańcuchu: wpis usługi tej instalacji i tego typu, a potem bramka polityki
//!    ([`gate`]): polityka, którą usługa przypięła w aurze, z tej samej migawki co reszta
//!    widoku, ocenia wywołanie metody ścieżką żądania bez normalizacji; bez ważnej polityki
//!    odmowa (FW-249);
//! 7. miejsce wywołania w locie ([`quota`]): przydział tożsamości i limit strażnika;
//! 8. ciało: bajty z `Content-Length`, a bez niego [`Settings::max_body_bytes`], w przydziale
//!    bajtów ciał tożsamości i w limicie strażnika ([`quota`]); najwyżej tyle bajtów w czasie
//!    [`Settings::body_timeout`], jego skrót z podpisu, potem znów okno wywołania i okres
//!    delegacji. Bajty wracają, gdy usługa weźmie ciało;
//! 9. pamięć nonce z przydziałem na tożsamość ([`nonces`]);
//! 10. przekazanie, z odpowiedzią usługi (nagłówkami) w [`Settings::stream_timeout`] dla strumienia
//!     Connect albo w [`Settings::unary_timeout`] dla reszty: bez żadnego
//!     nagłówka `Aura-*`, `Forwarded`, `X-Forwarded-*` ani nagłówków połączenia od dzwoniącego
//!     (nazwy z `_` jak z `-`), z trzema nagłówkami dzwoniącego i tokenem strażnika
//!     (`korea::caller`); ciało bez zmian, odpowiedź strumieniem. Miejsce wywołania wraca, gdy
//!     odpowiedź się skończy albo klient ją porzuci.
//!
//! Odmowę opisuje [`refusal`]: jedna tabela powodów i kodów, odpowiedź w protokole żądania.
//! Kanał, polityka providerów, nagrywanie i umowa (FW-182, FW-185) przychodzą później.

use std::time::Duration;

use korea::caller::GuardToken;

mod check;
pub mod gate;
mod guard;
pub mod ledger;
pub mod nonces;
pub mod quota;
pub mod ratchet;
pub mod refusal;
mod registry;
mod response;

pub use guard::{BoxError, Guard, GuardBody};

/// Najdłuższe ciało żądania: 1 MiB (AF-Q185, P8).
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Domyślny najdłuższy czas na jedno pytanie łańcucha Mirrorboards.
pub const CHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Domyślny najdłuższy czas na całe ciało żądania.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// Domyślny najdłuższy czas na otwarcie strumienia Connect: nagłówki odpowiedzi usługi, po
/// których strumień trwa dowolnie. Usługa wysyła je od razu, więc dłuższa cisza to usługa,
/// która nie odpowiada.
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Domyślny najdłuższy czas na odpowiedź usługi na wywołanie bez strumienia (przegląd K8, B2).
/// W Connect i gRPC nagłówki takiej odpowiedzi przychodzą razem z całą odpowiedzią, więc to
/// limit całej akcji: musi zmieścić najdłuższą poprawną akcję, a tylko chroni miejsce
/// wywołania przed usługą, która zawisła. Dzwoniący ma zwykle własny, krótszy limit.
pub const UNARY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Domyślny limit wywołań w locie całego strażnika; równy domyślnemu limitowi strumieni
/// serwera Korei (`KOREA_SERVER_MAX_STREAMS`).
pub const MAX_CALLS: usize = 128;

/// Domyślny przydział wywołań w locie jednej tożsamości.
pub const CALLS_PER_IDENTITY: usize = 32;

/// Domyślny limit bajtów ciał w locie całego strażnika: 32 MiB.
pub const BODY_BYTES_IN_FLIGHT: usize = 32 << 20;

/// Domyślny przydział bajtów ciał w locie jednej tożsamości: 8 MiB, ćwierć limitu strażnika,
/// jak przydział wywołań (przegląd K8, B1).
pub const BODY_BYTES_PER_IDENTITY: usize = 8 << 20;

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
    /// Najdłuższy czas na otwarcie strumienia Connect (nagłówki odpowiedzi usługi).
    pub stream_timeout: Duration,
    /// Najdłuższy czas na odpowiedź usługi na każde inne wywołanie.
    pub unary_timeout: Duration,
    /// Limit wywołań w locie całego strażnika; nie większy niż limit strumieni usługi.
    pub max_calls: usize,
    /// Przydział wywołań w locie jednej tożsamości.
    pub calls_per_identity: usize,
    /// Limit bajtów ciał w locie; nie mniejszy niż [`Settings::body_bytes_per_identity`].
    pub body_bytes_in_flight: usize,
    /// Przydział bajtów ciał w locie jednej tożsamości; nie mniejszy niż
    /// [`Settings::max_body_bytes`].
    pub body_bytes_per_identity: usize,
}
