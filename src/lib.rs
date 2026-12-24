//! Strażnik Aury (FW-181, FW-182, FW-184, AF-Q185): sprawdza dzwoniącego każdego wywołania
//! (podpis i delegację, FW-103) i przekazuje je usłudze za sobą z nagłówkami `Aura-Caller-*`.
//!
//! Przebieg jednego wywołania, od sprawdzeń najtańszych; ciało strażnik czyta dopiero, gdy
//! wszystko poza nim przeszło:
//! 1. żądanie to POST bez zapytania (metoda i zapytanie leżą poza podpisem), a ścieżka to
//!    metoda usługi za strażnikiem albo jedna z czterech ścieżek cyklu życia zasobu
//!    (`aura.kit.v1.Lifecycle`, FW-45), te tylko jako `application/proto`
//!    bez `Content-Encoding`;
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
//!    ([`gate`], droga i ocena z `aura_policy::pinned`): polityka, którą usługa przypięła
//!    w aurze, z tej samej migawki co reszta widoku, ocenia wywołanie metody ścieżką żądania bez
//!    normalizacji; bez ważnej polityki odmowa (FW-249);
//!    Pytanie, na które strażnik nie zna odpowiedzi, czeka tylko z miejscem: przed podpisem
//!    w małej puli dla obcych, po podpisie w przydziale tożsamości; bez miejsca odmowa od razu;
//! 7. miejsce wywołania w locie ([`quota`]): przydział tożsamości i limit strażnika;
//! 8. ciało w jednym buforze: bajty z `Content-Length`, a bez niego po 64 KiB, w przydziale
//!    bajtów ciał tożsamości i w limicie strażnika ([`quota`]); najwyżej tyle bajtów w terminie, który
//!    rośnie z tym, co przyszło ([`Settings::body_timeout`]). Potem skrót ciała z podpisu, a gdy w tym
//!    czasie przyszedł nowszy korzeń, klucz dzwoniącego jeszcze raz na nim, i znów okno wywołania
//!    i okres delegacji. Bajty wracają, gdy usługa weźmie ciało;
//! 9. pamięć nonce ([`nonces`]), na tym samym odczycie zegara co ostatnie okna;
//! 10. przekazanie, z odpowiedzią usługi (nagłówkami) w [`Settings::stream_timeout`] dla strumienia
//!     (Connect, gRPC, gRPC-Web) albo w [`Settings::unary_timeout`] dla wywołania Connect bez
//!     strumienia: bez żadnego
//!     nagłówka `Aura-*`, `Forwarded`, `X-Forwarded-*` ani nagłówków połączenia od dzwoniącego
//!     (nazwy z `_` jak z `-`), z trzema nagłówkami dzwoniącego i tokenem strażnika
//!     (`korea::caller`), z ogłoszeniem kodowań odpowiedzi nadpisanym na `identity`; ciało bez
//!     zmian, odpowiedź strumieniem, ramka po ramce, w miarę jak dzwoniący ją odbiera. Miejsce wywołania wraca, gdy odpowiedź się skończy albo
//!     klient ją porzuci;
//! 11. odpowiedź (FW-294, FW-295): bez `Aura-*` w nagłówkach i trailerach HTTP, bez kompresji,
//!     każda wiadomość najwyżej [`MAX_MESSAGE_BYTES`] (strumień z kopert, unarna z dokładnego
//!     `Content-Length`); inaczej odmowa przed nagłówkami albo własny koniec strumienia.
//!
//! Wywołanie przez strażnika idzie bez kompresji w obie strony (FW-294): kodowanie treści inne
//! niż `identity`, koperta z bitem kompresji i `application/grpc-web-text` to odmowa.
//!
//! Wszystko, czego strażnik trzyma wiele naraz, wynika z limitu pamięci jego kontenera
//! ([`memory`]): strażnik odmawia, zanim zabraknie mu pamięci.
//!
//! Odmowę opisuje [`refusal`]: powody i kody z tabeli SDK (`aura_chain_sdk::guard`), odpowiedź
//! w protokole żądania.
//!
//! Strażnik obsługuje wywołania tylko w stanie [`stage::Stage::Serving`]: wcześniej czeka na
//! pakiet sekretów z kluczem stanu i na zaufaną aurę ([`life`]), potem obsługuje tylko, gdy
//! wiązanie usługi wskazuje jego najem ([`stage::Stage::Unbound`] bez niego, K18.6), a po
//! błędzie, którego sam nie naprawi, odmawia do końca procesu. Konfigurację czyta [`config`], a czas wszystkich sprawdzeń
//! daje jeden zegar ([`clock`]).
//! Kanał, polityka providerów, nagrywanie i umowa (FW-182, FW-185) przychodzą później.

use std::time::Duration;

pub mod at;
mod body;
mod caller;
mod check;
pub mod clock;
pub mod config;
pub mod gate;
mod guard;
pub mod ledger;
pub mod life;
pub mod listens;
pub mod local;
pub mod memory;
pub mod nonces;
mod paced;
pub mod quota;
pub mod ratchet;
pub mod reads;
pub mod refusal;
mod registry;
mod response;
pub mod shared;
pub mod stage;
pub mod state;
pub mod trust;
mod waiting;

pub use at::Here;
pub use guard::{BoxError, Guard, GuardBody};

pub use mirrorboards_chain_sdk::call::MAX_MESSAGE_BYTES;

/// Nagłówek koperty gRPC, gRPC-Web i strumienia Connect: flaga i długość (u32, big-endian).
pub(crate) const ENVELOPE: usize = 5;

/// Najdłuższe ciało żądania: jedna wiadomość [`MAX_MESSAGE_BYTES`] w kopercie (FW-294,
/// AF-Q185, P8). Każda wiadomość żądania i odpowiedzi ma najwyżej [`MAX_MESSAGE_BYTES`].
pub const MAX_BODY_BYTES: usize = MAX_MESSAGE_BYTES + ENVELOPE;

/// Domyślny najdłuższy czas na jedno pytanie łańcucha Mirrorboards.
pub const CHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Domyślny najdłuższy czas na największe ciało żądania ([`Settings::body_timeout`]). Razem ze sprawdzeniami
/// przed ciałem i po nim mieści się w oknie podpisu (60 s).
pub const BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// Domyślny najdłuższy czas na otwarcie strumienia (Connect, gRPC, gRPC-Web): nagłówki odpowiedzi
/// usługi, po których strumień trwa dowolnie. Usługa wysyła je od razu, więc dłuższa cisza to
/// usługa, która nie odpowiada. W gRPC strażnik nie odróżnia metody unarnej od strumienia, więc
/// i unarna metoda gRPC musi dać nagłówki w tym czasie (przegląd zagrożeń K18.6, 4).
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Domyślny najdłuższy czas na odpowiedź usługi na wywołanie Connect bez strumienia (przegląd K8,
/// B2). Nagłówki takiej odpowiedzi przychodzą razem z całą odpowiedzią, więc to limit całej akcji: musi zmieścić najdłuższą poprawną akcję, a tylko chroni miejsce
/// wywołania przed usługą, która zawisła. Dzwoniący ma zwykle własny, krótszy limit.
pub const UNARY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Okno HTTP/2 jednego strumienia do usługi: tyle bajtów odpowiedzi, której dzwoniący nie
/// odbiera, czeka w strażniku. Okno połączenia do usługi to [`Settings::max_calls`] takich okien,
/// więc nieczytane odpowiedzi nie zajmą go całego i nie zatrzymają odpowiedzi innych wywołań.
pub const SERVICE_STREAM_WINDOW: u32 = 32 * 1024;

/// Największe okno HTTP/2 (RFC 9113, 6.9.1).
const MAX_WINDOW: u32 = (1 << 31) - 1;

/// Okno połączenia z usługą na okna wszystkich `max_calls` wywołań w locie: nieczytany strumień
/// zajmuje najwyżej własne okno, a reszta połączenia zostaje dla innych. `None`, gdy się nie
/// mieszczą w największym oknie HTTP/2. Limit koperty (`MOST_CALLS` z SDK) mieści się zawsze.
pub fn service_connection_window(max_calls: usize) -> Option<u32> {
    u32::try_from(max_calls)
        .ok()
        .and_then(|calls| calls.checked_mul(SERVICE_STREAM_WINDOW))
        .filter(|window| *window <= MAX_WINDOW)
}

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
    /// Gdzie działa strażnik: podpis wywołania to obejmuje, a wywołanie podpisane dla innego najmu
    /// albo miejsca strażnik odrzuca przed instancją (K18.7 §5, FW-321).
    pub here: Here,
    /// Najdłuższy czas na jedno pytanie łańcucha.
    pub chain_timeout: Duration,
    /// Najdłuższy czas na największe ciało żądania ([`MAX_BODY_BYTES`]). Cisza od początku trwa najwyżej
    /// trzecią część, a każdy przyjęty bajt dodaje swoją część reszty, więc krótsze ciało ma mniej.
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
    /// Ile połączeń, bajtów ciał i nonce strażnik trzyma naraz, z limitu jego pamięci.
    pub memory: memory::Plan,
}
