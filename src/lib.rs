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
//!    łańcucha ani ciała; potem wiązanie usługi z instancją wywołania w migawce widoku (FW-316,
//!    K18.6), też bez pytania łańcucha;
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
//! 8. ciało: bajty z `Content-Length`, a bez niego [`MAX_BODY_BYTES`], w przydziale
//!    bajtów ciał tożsamości i w limicie strażnika ([`quota`]); najwyżej tyle bajtów w czasie
//!    [`Settings::body_timeout`], jego skrót z podpisu, potem znów okno wywołania i okres
//!    delegacji. Bajty wracają, gdy usługa weźmie ciało;
//! 9. pamięć nonce z przydziałem na tożsamość ([`nonces`]);
//! 10. przekazanie, z odpowiedzią usługi (nagłówkami) w [`Settings::stream_timeout`] dla strumienia
//!     (Connect, gRPC, gRPC-Web) albo w [`Settings::unary_timeout`] dla wywołania Connect bez
//!     strumienia: bez żadnego
//!     nagłówka `Aura-*`, `Forwarded`, `X-Forwarded-*` ani nagłówków połączenia od dzwoniącego
//!     (nazwy z `_` jak z `-`), z trzema nagłówkami dzwoniącego i tokenem strażnika
//!     (`korea::caller`), z ogłoszeniem kodowań odpowiedzi nadpisanym na `identity`; ciało bez
//!     zmian, odpowiedź strumieniem. Miejsce wywołania wraca, gdy odpowiedź się skończy albo
//!     klient ją porzuci;
//! 11. odpowiedź (FW-294, FW-295): bez `Aura-*` w nagłówkach i trailerach HTTP, bez kompresji,
//!     każda wiadomość najwyżej [`MAX_MESSAGE_BYTES`] (strumień z kopert, unarna z dokładnego
//!     `Content-Length`); inaczej odmowa przed nagłówkami albo własny koniec strumienia.
//!
//! Wywołanie przez strażnika idzie bez kompresji w obie strony (FW-294): kodowanie treści inne
//! niż `identity`, koperta z bitem kompresji i `application/grpc-web-text` to odmowa.
//!
//! Odmowę opisuje [`refusal`]: jedna tabela powodów i kodów, odpowiedź w protokole żądania.
//!
//! Strażnik obsługuje wywołania tylko w stanie [`stage::Stage::Serving`]: wcześniej czeka na
//! pakiet sekretów z kluczem stanu i na zaufaną aurę ([`life`]), potem obsługuje tylko, gdy
//! wiązanie usługi wskazuje jego najem ([`stage::Stage::Unbound`] bez niego, K18.6), a po
//! błędzie, którego sam nie naprawi, odmawia do końca procesu. Konfigurację czyta [`config`], a czas wszystkich sprawdzeń
//! daje jeden zegar ([`clock`]).
//! Kanał, polityka providerów, nagrywanie i umowa (FW-182, FW-185) przychodzą później.

use std::time::Duration;

mod check;
pub mod clock;
pub mod config;
pub mod gate;
mod guard;
pub mod ledger;
pub mod life;
pub mod listens;
pub mod nonces;
pub mod quota;
pub mod ratchet;
pub mod refusal;
mod registry;
mod response;
pub mod stage;
pub mod state;
pub mod trust;

pub use guard::{BoxError, Guard, GuardBody};

pub use mirrorboards_chain_sdk::call::MAX_MESSAGE_BYTES;

/// Nagłówek koperty gRPC, gRPC-Web i strumienia Connect: flaga i długość (u32, big-endian).
pub(crate) const ENVELOPE: usize = 5;

/// Najdłuższe ciało żądania: jedna wiadomość [`MAX_MESSAGE_BYTES`] w kopercie (FW-294,
/// AF-Q185, P8). Każda wiadomość żądania i odpowiedzi ma najwyżej [`MAX_MESSAGE_BYTES`].
pub const MAX_BODY_BYTES: usize = MAX_MESSAGE_BYTES + ENVELOPE;

/// Domyślny najdłuższy czas na jedno pytanie łańcucha Mirrorboards.
pub const CHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Domyślny najdłuższy czas na całe ciało żądania.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// Domyślny najdłuższy czas na otwarcie strumienia (Connect, gRPC, gRPC-Web): nagłówki odpowiedzi
/// usługi, po których strumień trwa dowolnie. Usługa wysyła je od razu, więc dłuższa cisza to
/// usługa, która nie odpowiada. W gRPC strażnik nie odróżnia metody unarnej od strumienia, więc
/// i unarna metoda gRPC musi dać nagłówki w tym czasie (przegląd zagrożeń K18.6, 4).
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Domyślny najdłuższy czas na odpowiedź usługi na wywołanie Connect bez strumienia (przegląd K8,
/// B2). Nagłówki takiej odpowiedzi przychodzą razem z całą odpowiedzią, więc to limit całej akcji: musi zmieścić najdłuższą poprawną akcję, a tylko chroni miejsce
/// wywołania przed usługą, która zawisła. Dzwoniący ma zwykle własny, krótszy limit.
pub const UNARY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Domyślny limit wywołań w locie całego strażnika; równy domyślnemu limitowi strumieni
/// serwera Korei (`KOREA_SERVER_MAX_STREAMS`).
pub const MAX_CALLS: usize = 128;

/// Okno HTTP/2 jednego strumienia do usługi: tyle bajtów odpowiedzi, której dzwoniący nie
/// odbiera, czeka w strażniku. Okno połączenia do usługi to [`Settings::max_calls`] takich okien,
/// więc nieczytane odpowiedzi nie zajmą go całego i nie zatrzymają odpowiedzi innych wywołań.
pub const SERVICE_STREAM_WINDOW: u32 = 256 * 1024;

/// Największe okno HTTP/2 (RFC 9113, 6.9.1).
const MAX_WINDOW: u32 = (1 << 31) - 1;

/// Okno połączenia z usługą na okna wszystkich `max_calls` wywołań w locie: nieczytany strumień
/// zajmuje najwyżej własne okno, a reszta połączenia zostaje dla innych. `None`, gdy się nie
/// mieszczą w największym oknie HTTP/2 (od 8192 wywołań).
pub fn service_connection_window(max_calls: usize) -> Option<u32> {
    u32::try_from(max_calls)
        .ok()
        .and_then(|calls| calls.checked_mul(SERVICE_STREAM_WINDOW))
        .filter(|window| *window <= MAX_WINDOW)
}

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
    /// Wersja wpisu katalogu typu, którą strażnik obsługuje (FW-311).
    pub catalog_version: u64,
    /// Pełna nazwa tożsamości usługi za strażnikiem, np. `mania/echo`: jedyny cel, który
    /// strażnik przyjmuje.
    pub service_identity: String,
    /// Najem komórki strażnika w jedynej formie `owner/dseq/gseq/oseq/provider`
    /// (`AURA_CELL_LEASE`): podpis wywołania go obejmuje, a wywołanie podpisane dla innego najmu
    /// strażnik odrzuca przed instancją (K18.7 §5, FW-321).
    pub lease: String,
    /// Przydział żywych wpisów nonce na tożsamość.
    pub nonces_per_identity: usize,
    /// Najdłuższy czas na jedno pytanie łańcucha.
    pub chain_timeout: Duration,
    /// Najdłuższy czas na całe ciało żądania.
    pub body_timeout: Duration,
    /// Najdłuższy czas na otwarcie strumienia: Connect, gRPC, gRPC-Web (nagłówki odpowiedzi
    /// usługi).
    pub stream_timeout: Duration,
    /// Najdłuższy czas na odpowiedź usługi na wywołanie Connect bez strumienia.
    pub unary_timeout: Duration,
    /// Limit wywołań w locie całego strażnika; nie większy niż limit strumieni usługi.
    pub max_calls: usize,
    /// Przydział wywołań w locie jednej tożsamości.
    pub calls_per_identity: usize,
    /// Limit bajtów ciał w locie; nie mniejszy niż [`Settings::body_bytes_per_identity`].
    pub body_bytes_in_flight: usize,
    /// Przydział bajtów ciał w locie jednej tożsamości; nie mniejszy niż [`MAX_BODY_BYTES`].
    pub body_bytes_per_identity: usize,
}
