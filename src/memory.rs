//! Budżet pamięci strażnika: z limitu pamięci jego kontenera wynika, ile połączeń, bajtów ciał
//! i nonce trzyma naraz. Suma największych wartości mieści się w limicie, więc strażnik odmawia,
//! zanim zabraknie mu pamięci. Większy kontener to więcej naraz, a nie inne reguły.
//!
//! ```text
//! limit × 85% = FIXED + max_calls × CALL + jednostki × UNIT
//! ```
//!
//! Strażnik wspólnej usługi trzyma ponad to odczyty `Relay` dla programu obok ([`RELAY`]), więc
//! jego część stała to `FIXED + RELAY`; rachunek strażnika komórki jej nie ma.
//!
//! Limit podaje ten, kto uruchamia kontener (operator, z limitu samego kontenera): jego brak albo
//! wartość poniżej [`SMALLEST`], a u strażnika wspólnej usługi poniżej [`SMALLEST_SHARED`], to odmowa
//! startu. Zła wartość daje najwyżej niedostępność; żadne sprawdzenie od niej nie zależy, więc nie
//! leży w skrócie konfiguracji strażnika.

use std::num::NonZeroU32;
use std::time::Duration;

use aura_chain_sdk::cell::guard_envelope::CALLS_PER_CONNECTION;
use korea::server::{HANDOVER, Limits};

use crate::ledger::{
    AURA_CATALOG_MESSAGE_LIMIT, AURA_CONTENT_MESSAGE_LIMIT, AURA_MESSAGE_LIMIT,
    MIRRORBOARDS_MESSAGE_LIMIT,
};
use crate::local::relay::{CATALOG_READS, RELAY_READS};
use crate::reads::READS_AT_ONCE;
use crate::{MAX_BODY_BYTES, SERVICE_STREAM_WINDOW};

/// Najmniejsza pamięć kontenera strażnika komórki: 64 MiB.
pub const SMALLEST: usize = 64 << 20;

/// Najmniejsza pamięć kontenera strażnika wspólnej usługi: 72 MiB, bo liczy też odczyty `Relay`
/// ([`RELAY`]).
pub const SMALLEST_SHARED: usize = 72 << 20;

const KIB: usize = 1024;

/// Część limitu, którą strażnik rozdziela, w procentach; reszta to zapas na to, czego suma nie
/// liczy (rozdrobnienie sterty, tablice jądra).
const USED_PERCENT: usize = 85;

/// To, co nie rośnie z ruchem: procesy z bibliotekami (10 MiB), wolumeny w pamięci (2), stan zaufania
/// w czasie odświeżenia (3: przy `MAX_VALIDATORS` walidatorach jeden krok lekkiego klienta), odczyty
/// łańcuchów w toku ([`READ`]) z wywołaniami, które na nie czekają (4), okna połączeń z węzłami
/// i pamięć odczytów (3). Połączenia, które czekają na miejsce, bierze zapas: najwyżej 64 bufory
/// odbioru, do 4 MiB.
const FIXED: usize = 22 << 20;

/// Jeden odczyt łańcucha w toku, na który [`FIXED`] daje jedno z [`READS_AT_ONCE`] miejsc:
/// odpowiedź węzła i jej kopia.
pub const READ: usize = 2 * AURA_MESSAGE_LIMIT;

const _: () = assert!(READS_AT_ONCE * READ <= 4 << 20);

/// Jeden odczyt wpisu katalogu w toku: najwyżej trzy odpowiedzi. Najpierw bufor, a przy
/// powiększaniu także jego poprzednia, dwa razy mniejsza wersja, potem bufor i kopia, a na końcu
/// wartość i dowód, który niesie ją drugi raz. Liczba dotyczy odpowiedzi uczciwego węzła.
pub const CATALOG_READ: usize = 3 * AURA_CATALOG_MESSAGE_LIMIT;

/// Odczyty `Relay` w locie u strażnika wspólnej usługi ([`crate::local::relay`]): [`RELAY_READS`]
/// zwykłych, z których każdy trzyma odpowiedź węzła i jej kopię, i [`CATALOG_READS`] katalogu
/// ([`CATALOG_READ`]). Miejsce wraca, gdy odczyt się kończy, więc odpowiedzi od tej chwili, jeszcze
/// przed zakodowaniem, aż program obok je odbierze, w tym rachunku nie ma. Ogranicza je tylko liczba
/// pytań naraz ([`crate::local::CONNECTIONS`] razy [`crate::local::STREAMS`]). Każda
/// odpowiedź ma granicę sprawdzaną przed dekodowaniem (`mirrorboards_chain_sdk::wire`): najwyżej
/// sto wpisów strony i `proof::MAX_DEPTH` operacji dowodu. Największa jest strona wiązań:
/// bufor do [`AURA_CONTENT_MESSAGE_LIMIT`], widok stu wpisów (bez kopii wiązań) i sto numerów.
/// Wpis z dowodem to bufor do [`AURA_MESSAGE_LIMIT`] (u Mirrorboards
/// [`MIRRORBOARDS_MESSAGE_LIMIT`]), wpis z niego i odpowiedź, razem mniej niż dwie strony wiązań.
pub const RELAY: usize =
    RELAY_READS * 2 * AURA_CONTENT_MESSAGE_LIMIT + CATALOG_READS * CATALOG_READ;

const _: () = assert!(
    3 * AURA_MESSAGE_LIMIT <= 2 * AURA_CONTENT_MESSAGE_LIMIT
        && 3 * MIRRORBOARDS_MESSAGE_LIMIT <= 2 * AURA_CONTENT_MESSAGE_LIMIT
);

/// Jedno wywołanie w locie: okno odpowiedzi usługi i jedna ramka, której dzwoniący jeszcze nie
/// odebrał ([`crate::paced`]).
const CALL: usize = SERVICE_STREAM_WINDOW as usize + FRAME;

/// Największa ramka HTTP/2, którą usługa może wysłać.
const FRAME: usize = 16 * KIB;

/// Strumienie na jedno połączenie od dzwoniącego. Za bramą połączenie dzielą wszyscy, a pełne
/// Envoy uzupełnia następnym. Liczbę zna z SDK także polityka trasy u providera, więc brama nie
/// wysyła więcej.
pub const STREAMS: u32 = CALLS_PER_CONNECTION;

/// Najwięcej bajtów nagłówków jednego żądania, liczonych jak w HTTP/2: nazwa, wartość i 32 bajty na
/// pole. Za duże dostają 431.
pub const HEADERS: usize = 4 * KIB;

/// Najwięcej bajtów nagłówków jednego żądania (nazwy i wartości), które brama przed strażnikiem może
/// przepuścić, przy najwyżej [`GATEWAY_FIELDS`] polach. Przy tej granicy strażnik odmawia samemu
/// żądaniu, a połączenie, które za bramą dzielą wszyscy, żyje dalej.
pub const GATEWAY_HEADERS: usize = 8 * KIB;

/// Najwięcej pól nagłówków jednego żądania, które brama może przepuścić (domyślnie w Envoyu).
pub const GATEWAY_FIELDS: usize = 100;

/// To, co brama dopisuje do żądania od siebie: adresy, protokół, identyfikator.
const GATEWAY_ADDS: usize = KIB;

const _: () = assert!(
    GATEWAY_HEADERS + 32 * GATEWAY_FIELDS + GATEWAY_ADDS <= 4 * HEADERS
        && GATEWAY_HEADERS + 8 * GATEWAY_FIELDS + GATEWAY_ADDS <= FRAME
);

/// Nagłówki jednego żądania w pamięci: pole zajmuje do 6 razy więcej, niż liczy [`HEADERS`], bo mapa
/// nagłówków rośnie dwukrotnie i trzyma nazwę osobno.
const HEADERS_HELD: usize = 6 * HEADERS;

/// Jedno żądanie na połączeniu, zanim strażnik mu odpowie: nagłówki, początek ciała i zadanie, które
/// je sprawdza. Biblioteka HTTP przyjmuje wszystkie żądania połączenia, zanim ruszy pierwsze.
const STREAM: usize = HEADERS_HELD + REQUEST_WINDOW + 8 * KIB;

/// Okno strumienia od dzwoniącego: tyle bajtów ciała strażnik trzyma, zanim zacznie je czytać.
const REQUEST_WINDOW: usize = 16 * KIB;

/// Okno połączenia od dzwoniących. Mieści okna wszystkich jego strumieni, więc wywołania, które stoją,
/// nie zatrzymują ciał innych na tym samym połączeniu. Od niego zależy też, ile małych ramek
/// trzyma biblioteka HTTP/2 ([`SMALL_FRAMES`]), dlatego jest tylko dwa razy większe, niż musi.
const CONNECTION_WINDOW: usize = 2 * STREAMS as usize * REQUEST_WINDOW;

/// Najwięcej małych ramek, które biblioteka HTTP/2 trzyma dla połączenia, zanim strażnik je
/// przeczyta: na ich narzut daje połowę okna, a ramka z jednym bajtem kosztuje 255. Ramek po 128 bajtów
/// mieści się dwa razy tyle, i wtedy żądanie zajmuje do 73 KiB zamiast 67 z tego rachunku
/// (zmierzone); różnicę, 2% limitu przy 64 MiB i do 5% przy 256, bierze zapas, który zostawia plan.
const SMALL_FRAMES: usize = CONNECTION_WINDOW / 2 / 255 + 1;

/// Pamięć jednej małej ramki w buforze biblioteki HTTP/2.
const SMALL_FRAME: usize = 256;

/// Bufor gniazda na odbiór i osobno na wysyłkę; jądro Linuksa liczy podwójną wartość.
const SOCKET_BUFFER: usize = 32 * KIB;

/// Jedno połączenie od dzwoniącego: bufory gniazda w obie strony, bufory biblioteki HTTP
/// i wszystkie strumienie.
const CONNECTION: usize =
    4 * SOCKET_BUFFER + 48 * KIB + STREAMS as usize * STREAM + SMALL_FRAMES * SMALL_FRAME;

/// Bajty ciał na jednostkę: trzy ósme największego ciała, w górę.
const BODIES: usize = (3 * MAX_BODY_BYTES).div_ceil(8);

/// Zapamiętane wywołania na jednostkę.
const NONCES: usize = 384;

/// Pamięć jednego zapamiętanego wywołania w spisach [`crate::nonces`]: do 266 bajtów z rachunku, gdy
/// każde jest od innej tożsamości, a węzły drzew są zapełnione najsłabiej (5 z 11 miejsc);
/// po wielu wymianach wpisów zmierzone 219.
const NONCE: usize = 272;

/// Jednostka, o którą rośnie strażnik.
const UNIT: usize = CONNECTION + BODIES + NONCES * NONCE;

/// Najmniej jednostek: tyle ciał, żeby jedna tożsamość wysłała dwa największe naraz i zostało
/// miejsce dla innych.
const FEWEST_UNITS: usize = 16;

/// Odstęp od otwarcia połączenia do wstępu HTTP/2.
const PREFACE: Duration = Duration::from_secs(5);

/// Najdłuższe czekanie połączenia ponad [`Plan::connections`] na miejsce. Brama otwiera je z każdego
/// swojego wątku, więc bywa ich więcej, niż wynikałoby z liczby wywołań; miejsce oddaje wtedy
/// najdłużej bezczynne albo to, które pierwsze skończy wywołania. Dłuższe niż [`HANDOVER`], więc klient,
/// który nie kończy zamykania, nie zabiera czekającemu miejsca.
const WAIT: Duration = Duration::from_secs(7);

const _: () = assert!(WAIT.as_millis() > HANDOVER.as_millis());

/// Czas bez wywołań, po którym połączenie się kończy; dłuższy niż bezczynność połączeń bramy.
const IDLE: Duration = Duration::from_secs(120);

/// Ile strażnik trzyma naraz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Połączenia od dzwoniących.
    pub connections: usize,
    /// Bajty ciał w locie całego strażnika; nie mniej niż [`Plan::body_bytes_per_identity`].
    pub body_bytes: usize,
    /// Bajty ciał w locie jednej tożsamości; nie mniej niż [`MAX_BODY_BYTES`].
    pub body_bytes_per_identity: usize,
    /// Zapamiętane wywołania całego strażnika.
    pub nonces: usize,
}

/// Limit pamięci, w którym strażnik się nie zmieści.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TooSmall {
    /// Poniżej najmniejszego kontenera tego strażnika.
    #[error(
        "a guard needs a memory limit of at least {} MiB ({smallest} bytes), not {limit}",
        smallest >> 20
    )]
    Limit {
        /// Limit pamięci kontenera.
        limit: usize,
        /// Najmniejsza pamięć tego strażnika.
        smallest: usize,
    },
    /// Wywołania w locie nie zostawiają miejsca na resztę.
    #[error("{max_calls} calls in flight do not fit in a memory limit of {limit} bytes")]
    Calls {
        /// Limit wywołań w locie.
        max_calls: usize,
        /// Limit pamięci kontenera.
        limit: usize,
    },
}

impl Plan {
    /// Podział limitu `limit` (bajty) strażnika komórki z `max_calls` wywołaniami w locie.
    ///
    /// # Errors
    ///
    /// [`TooSmall`], gdy limit nie starcza na najmniejszego strażnika z tyloma wywołaniami.
    pub const fn of(limit: usize, max_calls: usize) -> Result<Self, TooSmall> {
        Self::planned(limit, max_calls, SMALLEST, FIXED)
    }

    /// Podział limitu `limit` (bajty) strażnika wspólnej usługi z `max_calls` wywołaniami w locie
    /// i odczytami `Relay` ([`RELAY`]).
    ///
    /// # Errors
    ///
    /// [`TooSmall`], gdy limit nie starcza na najmniejszego strażnika z tyloma wywołaniami.
    pub const fn shared(limit: usize, max_calls: usize) -> Result<Self, TooSmall> {
        Self::planned(limit, max_calls, SMALLEST_SHARED, FIXED + RELAY)
    }

    /// Podział limitu `limit` strażnika o najmniejszej pamięci `smallest` z częścią stałą `fixed`.
    const fn planned(
        limit: usize,
        max_calls: usize,
        smallest: usize,
        fixed: usize,
    ) -> Result<Self, TooSmall> {
        if limit < smallest {
            return Err(TooSmall::Limit { limit, smallest });
        }
        let used = limit / 100 * USED_PERCENT;
        let fixed = fixed.saturating_add(max_calls.saturating_mul(CALL));
        let units = used.saturating_sub(fixed) / UNIT;
        if units < FEWEST_UNITS {
            return Err(TooSmall::Calls { max_calls, limit });
        }
        let (body_bytes, nonces) = (units * BODIES, units * NONCES);
        // Ćwierć dla jednej tożsamości, ale zawsze dość na dwa największe ciała naraz.
        let quarter = body_bytes / 4;
        let body_bytes_per_identity = if quarter < 2 * MAX_BODY_BYTES {
            2 * MAX_BODY_BYTES
        } else {
            quarter
        };
        Ok(Self {
            connections: units,
            body_bytes,
            body_bytes_per_identity,
            nonces,
        })
    }

    /// Granice portu strażnika dla korei.
    pub(crate) fn limits(&self) -> Limits {
        let fits = |bytes: usize| u32::try_from(bytes).expect("the windows of the plan are small");
        Limits {
            connections: self.connections,
            wait: WAIT,
            streams: NonZeroU32::new(STREAMS).expect("a connection has a stream"),
            stream_window: fits(REQUEST_WINDOW),
            connection_window: fits(CONNECTION_WINDOW),
            header_list: fits(HEADERS),
            socket_buffer: SOCKET_BUFFER,
            preface: PREFACE,
            idle: IDLE,
        }
    }
}

/// Domyślny strażnik mieści się w najmniejszym kontenerze: inaczej ten crate się nie kompiluje.
const _: () = assert!(
    Plan::of(
        SMALLEST,
        aura_chain_sdk::cell::guard_envelope::DEFAULT_MAX_CALLS as usize
    )
    .is_ok()
);

/// Domyślny strażnik wspólnej usługi mieści się w swoim najmniejszym kontenerze, z odczytami
/// `Relay`: inaczej ten crate się nie kompiluje.
const _: () = assert!(
    Plan::shared(
        SMALLEST_SHARED,
        aura_chain_sdk::cell::guard_envelope::DEFAULT_MAX_CALLS as usize
    )
    .is_ok()
);

#[cfg(test)]
mod tests {
    use aura_chain_sdk::cell::guard_envelope::DEFAULT_MAX_CALLS;

    use super::{
        CALL, CATALOG_READ, FIXED, MAX_BODY_BYTES, Plan, READ, RELAY, SMALLEST, SMALLEST_SHARED,
        TooSmall, UNIT,
    };
    use crate::ledger::AURA_CATALOG_MESSAGE_LIMIT;
    use crate::local::{CONNECTIONS, STREAMS};
    use crate::reads::CATALOG_PLACES;

    const CALLS: usize = DEFAULT_MAX_CALLS as usize;

    /// Odczyt wpisu katalogu bierze miejsca, które razem kosztują co najmniej tyle, ile on trzyma.
    #[test]
    fn a_catalog_entry_takes_the_places_its_memory_costs() {
        assert_eq!((READ, CATALOG_READ), (128 * 1024, 1_584 * 1024));
        assert_eq!(CATALOG_PLACES, 13);
    }

    /// Odpowiedzi `Relay`, których program nie odebrał, jest najwyżej tyle, ile pytań naraz, a każda
    /// ma najwyżej limit wpisu katalogu; w JSON-ie bajty idą jako base64, o jedną trzecią dłuższe.
    /// Razem to więcej niż zapas ponad rozdzielone 85% limitu, który mieści ich najwyżej tyle, ile
    /// podaje tabela.
    #[test]
    fn the_answers_the_program_has_not_taken_have_a_bound() {
        assert_eq!((CONNECTIONS, STREAMS), (4, 100));
        let binary = AURA_CATALOG_MESSAGE_LIMIT;
        let json = binary / 3 * 4;
        let answers = CONNECTIONS * usize::try_from(STREAMS).unwrap();
        assert_eq!(answers * binary, 211_200 * 1024);
        assert_eq!(answers * json, 281_600 * 1024);
        for (mebibytes, in_binary, in_json) in [(72_usize, 20, 15), (128, 37, 27)] {
            let limit = mebibytes << 20;
            let spare = limit - limit * 85 / 100;
            assert_eq!((spare / binary, spare / json), (in_binary, in_json));
        }
    }

    /// Suma największych wartości mieści się w 85% limitu, a większy kontener daje więcej naraz.
    #[test]
    fn everything_the_guard_holds_at_once_fits_in_its_limit() {
        let mut fewer = 0;
        for (mebibytes, files, files_of_one, connections, nonces) in [
            (64, 6, 2, 16, 6_144),
            (128, 18, 4, 49, 18_816),
            (256, 43, 10, 115, 44_160),
        ] {
            let limit = mebibytes << 20;
            let plan = Plan::of(limit, CALLS).unwrap();
            let sum = FIXED + CALLS * CALL + plan.connections * UNIT;
            assert!(sum <= limit * 85 / 100, "{mebibytes}: {sum}");
            assert!(limit * 85 / 100 - sum < UNIT + 100, "{mebibytes}: {sum}");
            assert_eq!(plan.body_bytes / MAX_BODY_BYTES, files, "{mebibytes}");
            assert_eq!(
                plan.body_bytes_per_identity / MAX_BODY_BYTES,
                files_of_one,
                "{mebibytes}"
            );
            assert_eq!((plan.connections, plan.nonces), (connections, nonces));
            assert!(plan.connections > fewer);
            fewer = plan.connections;
        }
    }

    /// Strażnik wspólnej usługi liczy osiem odczytów `Relay` po dwie strony wiązań i jeden odczyt
    /// katalogu ponad to, co liczy strażnik komórki, i nadal mieści sumę w 85% limitu.
    #[test]
    fn the_shared_guard_holds_its_relay_reads_within_its_limit() {
        assert_eq!(RELAY, (2_560 + 1_584) * 1024);
        for (mebibytes, connections, of_a_cell) in [(72, 17, 20), (128, 46, 49), (256, 112, 115)] {
            let limit = mebibytes << 20;
            let plan = Plan::shared(limit, CALLS).unwrap();
            let sum = FIXED + RELAY + CALLS * CALL + plan.connections * UNIT;
            assert!(sum <= limit * 85 / 100, "{mebibytes}: {sum}");
            assert!(limit * 85 / 100 - sum < UNIT + 100, "{mebibytes}: {sum}");
            assert_eq!(plan.connections, connections, "{mebibytes}");
            assert_eq!(Plan::of(limit, CALLS).unwrap().connections, of_a_cell);
        }
        // Poniżej 72 MiB odmowa nazywa najmniejszą pamięć strażnika wspólnej usługi.
        assert!(Plan::shared(SMALLEST_SHARED, CALLS).is_ok());
        for limit in [SMALLEST, SMALLEST_SHARED - 1] {
            let refused = Plan::shared(limit, CALLS).unwrap_err();
            assert_eq!(
                refused.to_string(),
                format!(
                    "a guard needs a memory limit of at least 72 MiB (75497472 bytes), not {limit}"
                )
            );
        }
    }

    #[test]
    fn a_limit_too_small_for_the_guard_or_its_calls_is_refused() {
        for limit in [0, 63 << 20, SMALLEST - 1] {
            let refused = Plan::of(limit, 1).unwrap_err();
            assert_eq!(
                refused,
                TooSmall::Limit {
                    limit,
                    smallest: SMALLEST
                }
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "a guard needs a memory limit of at least 64 MiB (67108864 bytes), not {limit}"
                )
            );
        }
        assert!(Plan::of(SMALLEST, CALLS).is_ok());
        for max_calls in [1000, usize::MAX] {
            assert_eq!(
                Plan::of(SMALLEST, max_calls),
                Err(TooSmall::Calls {
                    max_calls,
                    limit: SMALLEST
                })
            );
        }
        assert!(Plan::of(usize::MAX, 1000).is_ok());
    }

    /// Okno połączenia mieści okna wszystkich jego strumieni i zostaje dość na ciało, które płynie.
    #[test]
    fn calls_that_wait_do_not_stop_the_bodies_of_others() {
        let limits = Plan::of(SMALLEST, CALLS).unwrap().limits();
        let streams = limits.streams.get();
        assert!(limits.connection_window > streams * limits.stream_window);
    }
}
