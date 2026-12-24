//! Stan łańcucha Mirrorboards, który czyta strażnik: tożsamość po numerze i po nazwie i odwołanie
//! delegacji, z kopii nagłówków Mirrorboards w aurze (FW-11, `mirrorlink`).
//!
//! [`ProvenLedger`] ufa tylko nagłówkowi aury L, który sprawdził lekki klient strażnika
//! ([`crate::trust`], FW-296), a nie węzłowi. Bieżący korzeń Mirrorboards z przypięciem
//! (rekord `mirrorlink`, KP3) bierze z magazynu aury z dowodem z wysokości L−1 względem AppHash
//! nagłówka L, a z węzła Mirrorboards wpisy magazynu tożsamości z dowodem z wysokości o jeden
//! niższej niż nagłówek Mirrorboards. Węzłowi Mirrorboards nie ufa: wpis bez dowodu względem
//! korzenia nie przechodzi.
//!
//! Razem z korzeniem, z tych samych wysokości, strażnik liczy bramkę polityki usługi
//! ([`crate::gate`]): tożsamość usługi z dowodem z Mirrorboards, jej przypięcie oraz głowę
//! i treść przypiętej polityki z dowodem z aury na L−1, a obok wiązanie usługi z najmem
//! ([`Bound`], FW-316, K18.6) z tej samej wysokości aury, sprawdzone bieżącym kluczem usługi
//! z tego samego korzenia. Migawka, bramka i wiązanie są publikowane naraz; błąd węzła albo
//! dowodu odrzuca całe odświeżenie, a fakt udowodniony daje bramkę niegotową albo wiązanie, które
//! nie wskazuje tego strażnika, od razu. Zapadka trwała ([`Ratchet`]) dostaje to, co odświeżenie
//! przyjęło, przed publikacją.
//!
//! Wszystkie odczyty jednego wywołania idą przez jeden [`View`], czyli na jednej wysokości.
//! Korzeń pobiera tylko [`ProvenLedger::keep_fresh`] w tle co [`ProvenLedger::refresh`], nigdy
//! wywołanie; widok bierze ostatni korzeń, a odmawia, gdy go nie ma albo minął jego koniec życia:
//! `czas nagłówka + max_age` według zegara strażnika, dla nagłówka aury i dla nagłówka Mirrorboards
//! (limit instalacji z przypięcia, FW-11). Odczyty sprawdzone na korzeniu żyją razem z nim.
//! Wysokość nagłówka aury nigdy się nie cofa, a korzeń tego samego klienta też nie.
//!
//! Próg stanu ([`Floor`], FW-309): najmniejsza wysokość stanu aury, którą wymagają sekrety
//! strażnika. Migawka żyje, gdy nie minął jej koniec życia i jej stan (nagłówek − 1,
//! [`Anchor::state_height`]) jest co najmniej na progu ([`Published::live`]); widok poniżej progu
//! odmawia. Próg tylko rośnie. Nagłówek lekkiego klienta wyższy niż próg, gdy ostatnia migawka nie
//! żyje albo jest poniżej progu, budzi odświeżenie od razu, bez czekania na odstęp.
//!
//! Węzeł Mirrorboards, który kłamie, nie obciąża strażnika bez granic: odpowiedź ma najwyżej
//! [`MIRRORBOARDS_MESSAGE_LIMIT`] bajtów, ścieżka dowodu najwyżej `proof::MAX_DEPTH` operacji,
//! dowody liczą się poza wątkami asynchronicznymi, a o tożsamość o numerze spoza łańcucha
//! (nie mniejszym niż następny wolny numer) strażnik węzła nie pyta.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::num::{NonZeroI64, NonZeroU64};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::mirrorlink::{self, Aged, CurrentRootError};

use crate::clock::Clock;
use crate::trust::{Header, Latest};
use aura_chain_sdk::address::{self, Endpoint, Reach};
use aura_chain_sdk::binding::{self, At, BindingError, Target};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::chain::{Bindings, ChainError};
use aura_chain_sdk::market;
use aura_chain_sdk::proto::aura::catalog::v1::Pin;
use aura_chain_sdk::proto::aura::mirrorlink::v1::{CurrentRoot, Root};
use aura_chain_sdk::resource::{self, Life, Resource, ResourceError};
use aura_chain_sdk::serving::{self, Idle};
use aura_chain_sdk::{catalog, policy};
use aura_policy::pinned::{self, Ready, Service, Unready};
use buffa::Message;
use bytes::Bytes;
use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use connectrpc::{ConnectError, ErrorCode};
use futures::{FutureExt as _, StreamExt as _};
use mirrorboards_chain_sdk::chain::{self as mirrorboards_chain, node_config};
use mirrorboards_chain_sdk::delegation::Revocation;
use mirrorboards_chain_sdk::identity::{
    REVOKED_VALUE, STORE_KEY, identity_key, name_key, numbers_key, revocation_key,
};
use mirrorboards_chain_sdk::proof::{self, Proven};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, OnceCell, OwnedSemaphorePermit, Semaphore, watch};

use crate::gate::{Bound, Gate, GateState};
use crate::ratchet::{BindingMark, PinMark, Raised, Ratchet, VersionMark};
use crate::reads::{CATALOG_PLACES, PROGRAM_READS_OF_EACH, READS_AT_ONCE, Reads, Recent, Value};

/// Domyślny odstęp pobrań korzenia z aury w tle: odstęp kroków updatera kopii na localnecie.
pub const ROOT_REFRESH: Duration = Duration::from_secs(3);

/// Najdalsza przyszłość czasu nagłówka (aury i Mirrorboards) według zegara strażnika:
/// `max_clock_drift` klienta Mirrorboards w aurze (E5), ta sama stała co w SDK.
pub use aura_chain_sdk::mirrorlink::MAX_CLOCK_DRIFT;

/// Najwięcej zasobów w pamięci jednego nagłówka aury. Miejsce zajmuje pierwsze pytanie o zasób, także
/// gdy jego odczyt się nie uda; każde pytanie o zasób ponad tę liczbę to osobny odczyt bez zapisu.
pub const RESOURCES_PER_ROOT: usize = 1024;

/// Najdłużej tyle strażnik czyta dzwoniących na nowym korzeniu, zanim go opublikuje
/// ([`ProvenLedger::warm`]).
pub const WARM_TIME: Duration = Duration::from_secs(1);

/// Najwięcej dzwoniących czytanych naraz na nowym korzeniu.
const WARM_AT_ONCE: usize = 16;

/// Najwięcej dzwoniących usług, których miejsce strażnik pamięta do następnej migawki; o kolejne pyta
/// przy każdym wywołaniu.
pub const CALLERS_PER_ROOT: usize = 1024;

/// Najwięcej bajtów jednej odpowiedzi węzła Mirrorboards (ta sama stała co `x`).
pub use mirrorboards_chain_sdk::chain::MESSAGE_LIMIT as MIRRORBOARDS_MESSAGE_LIMIT;

/// Najwięcej znaków opisu błędu odczytu: opisy niosą napisy węzłów i idą do dziennika.
const ERROR_CHARS: usize = 512;

/// Stanu łańcucha nie da się przeczytać: węzeł nie odpowiada, kopia nie jest świeża albo dowód
/// nie przechodzi.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the Mirrorboards chain did not answer: {0}")]
pub struct LedgerError(pub String);

/// Błąd odczytu z opisem przyciętym do [`ERROR_CHARS`] znaków, ze znakami sterującymi jako
/// `\u{…}`.
fn error(text: impl Into<String>) -> LedgerError {
    let mut bounded = String::new();
    for (index, character) in text.into().chars().enumerate() {
        if index == ERROR_CHARS {
            bounded.push('…');
            break;
        }
        if character.is_control() {
            bounded.extend(character.escape_unicode());
        } else {
            bounded.push(character);
        }
    }
    LedgerError(bounded)
}

/// Najkrótszy odstęp ostrzeżeń o nieudanych odpowiedziach jednego węzła ([`Failures`]): tempo pytań
/// zależy od dzwoniących i od programu obok, więc ostrzeżenie przy każdym zalałoby dziennik.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// Nieudane odczyty jednego węzła: błąd dla wołającego, a gdy zawiodła sama odpowiedź, także
/// ostrzeżenie w dzienniku, najwyżej raz na [`WARN_EVERY`].
#[derive(Debug)]
struct Failures {
    /// Nazwa łańcucha węzła w opisie błędu.
    chain: &'static str,
    warned: Mutex<Option<Instant>>,
}

impl Failures {
    fn of(chain: &'static str) -> Self {
        Self {
            chain,
            warned: Mutex::new(None),
        }
    }

    /// Błąd `failure` odczytu `read` z odpowiedzią najwyżej `limit` bajtów; `answered` mówi, czy
    /// zawiodła odpowiedź. Ostrzeżenie podaje to, co wiadomo: kod w opisie błędu ma też inne powody
    /// niż odpowiedź ponad limit.
    fn failed(
        &self,
        read: &str,
        limit: usize,
        answered: bool,
        failure: impl std::fmt::Display,
    ) -> LedgerError {
        let failure = error(format!("{}: {failure}", self.chain));
        if answered && self.due(Instant::now()) {
            let LedgerError(failure) = &failure;
            tracing::warn!(%failure, read, limit, "a read of a node failed on its answer");
        }
        failure
    }

    /// Czy ostrzec w chwili `now`; jeśli tak, następne ostrzeżenie dopiero po [`WARN_EVERY`].
    fn due(&self, now: Instant) -> bool {
        let mut warned = self
            .warned
            .lock()
            .expect("the failures lock is not poisoned");
        if warned.is_some_and(|last| now.duration_since(last) < WARN_EVERY) {
            return false;
        }
        *warned = Some(now);
        true
    }
}

/// Czy węzeł aury odpowiedział, a jego odpowiedzi nie dało się wziąć.
fn aura_answered(failure: &ChainError) -> bool {
    match failure {
        ChainError::Call(call) => call_answered(call),
        ChainError::Node(node) => mirrorboards_answered(node),
        ChainError::Unreadable(_) | ChainError::Bound(_) => true,
    }
}

/// To samo dla węzła Mirrorboards i wpisów, które oba węzły dają tym samym klientem.
fn mirrorboards_answered(failure: &mirrorboards_chain::ChainError) -> bool {
    use mirrorboards_chain::ChainError;

    match failure {
        ChainError::Call(call) => call_answered(call),
        ChainError::Unreadable(_) | ChainError::Bound(_) => true,
        ChainError::Refused { .. } => false,
    }
}

/// Klient odmawia odpowiedzi ponad limit jednym z dwóch kodów: `internal`, gdy przekracza go trochę
/// i mieści się jeszcze w buforze, a `resource_exhausted`, gdy nie. Oba może też przysłać węzeł.
fn call_answered(failure: &ConnectError) -> bool {
    matches!(
        failure.code,
        ErrorCode::ResourceExhausted | ErrorCode::Internal
    )
}

/// Stan łańcucha Mirrorboards dla strażnika: widok na jednej wysokości na każde wywołanie.
pub trait Ledger: Send + Sync + 'static {
    /// Widok jednego wywołania.
    type View: View;

    /// Widok na świeżym stanie łańcucha.
    fn view(&self) -> impl Future<Output = Result<Self::View, LedgerError>> + Send;

    /// Na jakim stanie strażnik sprawdza teraz wywołania; błąd, gdy nie ma żywego korzenia.
    /// Bez pytania węzłów: to, co strażnik już ma.
    fn standing(&self) -> Result<Standing, LedgerError>;

    /// Bramka i koniec życia każdej nowej migawki; `None`, gdy migawki nie ma. Rejestr odpowiedzi
    /// w locie ocenia je na tym od nowa (FW-262).
    fn published(&self) -> watch::Receiver<Option<Published>>;
}

/// Bramka migawki z końcem jej życia na zegarze strażnika i wysokością stanu aury, z którego jest.
#[derive(Clone)]
pub struct Published {
    /// Bramka migawki.
    pub gate: Arc<Gate>,
    /// Koniec życia migawki.
    pub expires: Expiry,
    /// Zegar strażnika.
    pub clock: Clock,
    /// Wysokość stanu aury, z którego są dowody migawki ([`Anchor::state_height`]).
    pub state_height: u64,
}

impl Published {
    /// Czy koniec życia migawki minął. Odpowiedzi w locie (rejestr) patrzą tylko na to: próg stanu
    /// ich nie zamyka, bo przeszły na migawce, która w chwili wywołania była na progu.
    pub fn passed(&self) -> bool {
        self.expires.passed(self.now())
    }

    /// Teraz na zegarze strażnika, w nanosekundach od epoki.
    pub(crate) fn now(&self) -> i128 {
        nanos((self.clock)())
    }

    /// Czy migawka żyje przy progu stanu `floor` (FW-309): nie minął jej koniec życia, a jej stan
    /// jest co najmniej na progu.
    pub fn live(&self, floor: u64) -> Result<(), Stale> {
        liveness(&self.expires, self.state_height, floor, self.now())
    }
}

/// Czemu migawka nie żyje.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Stale {
    /// Minął koniec jej życia.
    #[error("the snapshot passed its age limit")]
    Passed,
    /// Jej stan aury jest poniżej progu, który wymagają sekrety (FW-309).
    #[error("the aura state at height {state} is below the height {floor} the secrets require")]
    Below {
        /// Wysokość stanu migawki.
        state: u64,
        /// Próg.
        floor: u64,
    },
}

/// Jedyna definicja żywej migawki: koniec życia `expires` nie minął w chwili `now`, a stan
/// `state` jest co najmniej na progu `floor`.
fn liveness(expires: &Expiry, state: u64, floor: u64, now: i128) -> Result<(), Stale> {
    if expires.passed(now) {
        return Err(Stale::Passed);
    }
    if state < floor {
        return Err(Stale::Below { state, floor });
    }
    Ok(())
}

/// Próg stanu aury (FW-309): najmniejsza wysokość stanu, z której strażnik ocenia nowe wywołania.
/// Zaczyna od 0 (bez dostawy) i tylko rośnie; kopie dzielą jeden próg.
#[derive(Debug, Clone)]
pub struct Floor(Arc<watch::Sender<u64>>);

impl Default for Floor {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }
}

impl Floor {
    /// Podnosi próg do `height`, gdy jest wyższa, i zwraca próg sprzed podniesienia; niższa
    /// niczego nie zmienia (`None`).
    pub fn raise(&self, height: u64) -> Option<u64> {
        let mut was = None;
        self.0.send_if_modified(|floor| {
            let higher = height > *floor;
            if higher {
                was = Some(*floor);
                *floor = height;
            }
            higher
        });
        was
    }

    /// Bieżący próg.
    pub fn height(&self) -> u64 {
        *self.0.borrow()
    }

    /// Próg i każde jego podniesienie.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

impl std::fmt::Debug for Published {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Published")
            .field("gate", &self.gate)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl<L: Ledger> Ledger for Arc<L> {
    type View = L::View;

    fn view(&self) -> impl Future<Output = Result<Self::View, LedgerError>> + Send {
        L::view(self)
    }

    fn standing(&self) -> Result<Standing, LedgerError> {
        L::standing(self)
    }

    fn published(&self) -> watch::Receiver<Option<Published>> {
        L::published(self)
    }
}

/// Stan, na którym strażnik sprawdza wywołania: jawne wysokości i czas, bez treści stanu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// Chain-id aury instalacji.
    pub installation: String,
    /// Wysokość stanu aury (nagłówek − 1), z którego jest bieżący korzeń.
    pub aura_height: u64,
    /// Chain-id łańcucha Mirrorboards.
    pub chain_id: String,
    /// Wysokość stanu Mirrorboards, który strażnik czyta (nagłówek korzenia − 1): wpis z wysokości
    /// h strażnik widzi, gdy ta wysokość jest nie mniejsza niż h.
    pub mirrorboards_height: u64,
    /// Czas nagłówka Mirrorboards korzenia, w nanosekundach od epoki Unix.
    pub mirrorboards_time: u64,
    /// Numer tożsamości usługi z wpisu o nazwie z koperty, przeczytany z dowodem na tym korzeniu;
    /// 0, gdy go nie ma (K18.7 §3).
    pub service: u64,
    /// Licznik wpisu przypięcia, według którego działa gotowa bramka polityki ([`policy_of`]);
    /// 0 bez gotowej bramki albo bez wpisu.
    pub pin_sequence: u64,
    /// Czy bramka polityki jest gotowa ([`policy_of`]): przypięcie albo odpięcie z dowodem, albo
    /// dowód, że wpisu nie ma ([`Unready::NotPinned`]).
    pub policy_ready: bool,
    /// Licznik wiązania usługi z tym strażnikiem w tej samej migawce, w której bramka wpuszcza
    /// wywołania ([`crate::gate::Bound::ours`]); `None`, gdy migawka wiąże usługę gdzie indziej
    /// albo wcale.
    pub ours: Option<u64>,
}

/// Licznik przypięcia i gotowość bramki polityki w stanie `state` dla widoku (K18.7 §3): gotowa
/// bramka podaje licznik swojego przypięcia, odpięcie z dowodem to bramka gotowa z licznikiem
/// odpięcia (wpis zostaje z `policy` 0), a udowodniony brak wpisu to bramka gotowa z licznikiem 0.
/// Każdy inny stan to bramka niegotowa.
pub fn policy_of(state: &GateState) -> (u64, bool) {
    match state {
        GateState::Ready(ready) => (ready.pin_sequence(), true),
        GateState::Unready(Unready::Unpinned { sequence }) => (*sequence, true),
        GateState::Unready(Unready::NotPinned) => (0, true),
        GateState::Unready(_) => (0, false),
    }
}

/// Odczyty stanu łańcucha na jednej wysokości. Odczyt, którego wynik strażnik już ma, kończy się
/// przy pierwszym odpytaniu, a każdy inny przy pierwszym odpytaniu niczego jeszcze nie zaczyna: kto nie
/// dostanie miejsca na czekanie (`waiting`), nie kosztuje pytania węzła.
pub trait View: Send + Sync + 'static {
    /// Podpis dzwoniącego przeszedł: od teraz to, co widok przeczytał, może zostać w pamięci.
    fn signed(&self) {}

    /// Polityka wpuszcza klucz `key` tożsamości `identity`: strażnik może czytać tego dzwoniącego na
    /// następnych korzeniach sam.
    fn admitted(&self, identity: u64, key: &[u8]) {
        let _ = (identity, key);
    }

    /// Tożsamość o numerze `number`.
    fn identity_by_number(
        &self,
        number: u64,
    ) -> impl Future<Output = Result<Option<Identity>, LedgerError>> + Send;

    /// Tożsamość o pełnej nazwie `name`.
    fn identity(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<Identity>, LedgerError>> + Send;

    /// Stan delegacji klucza `key` tożsamości o numerze `identity`.
    fn revocation(
        &self,
        identity: u64,
        key: &[u8],
    ) -> impl Future<Output = Result<Revocation, LedgerError>> + Send;

    /// Gdzie działa usługa o numerze `service`, której tożsamość ma bieżący klucz `key`, na wysokości
    /// aury z tej migawki, albo dowód, że nigdzie ([`aura_chain_sdk::serving`]).
    fn serving(
        &self,
        service: u64,
        key: &[u8],
    ) -> impl Future<Output = Result<Result<binding::Serving, Idle>, LedgerError>> + Send;

    /// Koniec życia widoku: po nim to, co widok przeczytał, już nie wystarcza do przepuszczenia
    /// wywołania.
    fn expires(&self) -> Expiry;

    /// Bramka polityki usługi z tej samej migawki co odczyty widoku.
    fn gate(&self) -> Arc<Gate>;
}

/// Koniec życia korzenia: chwila zegara strażnika (nanosekundy od epoki) i ten sam czas życia na
/// zegarze monotonicznym od pobrania. Mija, gdy minie na którymkolwiek: zegar strażnika cofnięty
/// po pobraniu (NTP, przywrócona maszyna) nie wydłuża życia korzenia. Mija też od razu, gdy aura
/// udowodni stan bez korzenia ([`Expiry::end`]), także dla widoków i wywołań w locie.
#[derive(Debug, Clone)]
pub struct Expiry {
    at: i128,
    since: Instant,
    life: Duration,
    ended: Arc<AtomicBool>,
}

impl Expiry {
    /// Koniec w chwili `at` zegara strażnika, który teraz wskazuje `now`.
    pub fn new(at: i128, now: i128) -> Self {
        let life = u64::try_from(at.saturating_sub(now).max(0)).unwrap_or(u64::MAX);
        Self {
            at,
            since: Instant::now(),
            life: Duration::from_nanos(life),
            ended: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Kończy życie teraz, dla każdej kopii.
    pub fn end(&self) {
        self.ended.store(true, Ordering::SeqCst);
    }

    /// Czy to koniec życia tej samej migawki.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.ended, &other.ended)
    }

    /// Chwila końca według zegara strażnika.
    pub fn at(&self) -> i128 {
        self.at
    }

    /// Chwila końca na zegarze monotonicznym; [`Self::passed`] może minąć wcześniej (zegar
    /// strażnika, [`Self::end`]).
    pub fn deadline(&self) -> Instant {
        self.since + self.life
    }

    /// Czy koniec minął, gdy zegar strażnika wskazuje `now`.
    pub fn passed(&self, now: i128) -> bool {
        now > self.at || self.since.elapsed() > self.life || self.ended.load(Ordering::SeqCst)
    }
}

/// Aura: najnowszy nagłówek, któremu ufa lekki klient strażnika, i wpisy magazynów aury
/// z dowodem od węzła.
pub trait Aura: Send + Sync + 'static {
    /// Najnowszy nagłówek aury, któremu ufa lekki klient strażnika.
    fn header(&self) -> impl Future<Output = Result<Header, LedgerError>> + Send;

    /// Nagłówki lekkiego klienta, gdy przychodzą: budzą odświeżenie ([`ProvenLedger::keep_fresh`]).
    fn latest(&self) -> Latest;

    /// Wpis pod kluczem `key` magazynu aury `store` na wysokości `height`, z dowodem, w odpowiedzi
    /// najwyżej [`AURA_MESSAGE_LIMIT`] bajtów.
    fn proven(
        &self,
        store: &str,
        key: &[u8],
        height: i64,
    ) -> impl Future<Output = Result<Proven, LedgerError>> + Send;

    /// Treść polityki `id` w magazynie `policy` na wysokości `height`, z dowodem, w odpowiedzi
    /// najwyżej [`AURA_CONTENT_MESSAGE_LIMIT`] bajtów.
    fn policy_content(
        &self,
        id: u64,
        height: i64,
    ) -> impl Future<Output = Result<Proven, LedgerError>> + Send;

    /// Wpis pod kluczem `key` magazynu `catalog` na wysokości `height`, z dowodem, w odpowiedzi
    /// najwyżej [`AURA_CATALOG_MESSAGE_LIMIT`] bajtów. Tyle trzeba na wpis typu usługi: niesie
    /// jego deskryptor, a dowód powtarza go drugi raz.
    fn catalog(
        &self,
        key: &[u8],
        height: i64,
    ) -> impl Future<Output = Result<Proven, LedgerError>> + Send;

    /// Strona numerów usług z wiązaniem od klucza `after`, bez dowodu, w odpowiedzi najwyżej
    /// [`AURA_CONTENT_MESSAGE_LIMIT`] bajtów (sto wiązań po kilkaset bajtów).
    fn bindings(&self, after: &[u8]) -> impl Future<Output = Result<Bindings, LedgerError>> + Send;
}

/// Węzeł Mirrorboards: wpisy magazynu tożsamości z dowodem. Strażnik mu nie ufa.
pub trait Mirrorboards: Send + Sync + 'static {
    /// Wpis pod kluczem `key` magazynu tożsamości na wysokości `height`, z dowodem.
    fn proven(
        &self,
        key: &[u8],
        height: i64,
    ) -> impl Future<Output = Result<Proven, LedgerError>> + Send;
}

/// Czemu strażnik służy: łańcuch Mirrorboards, instalacja i usługa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serving {
    /// Chain-id łańcucha Mirrorboards.
    pub chain_id: String,
    /// Chain-id aury instalacji.
    pub installation: String,
    /// Pełna nazwa tożsamości usługi za strażnikiem.
    pub service_identity: String,
    /// Typ usługi za strażnikiem.
    pub service_type: String,
    /// Wersja wpisu katalogu typu, którą strażnik obsługuje (FW-311).
    pub catalog_version: u64,
    /// Najem komórki z usługą jej manifestu i skrót konfiguracji strażnika: cel wiązania, które
    /// wskazuje ten strażnik (FW-316).
    pub target: Target,
}

/// Pierwsze, czym cel wiązania `bound` różni się od celu strażnika `own`; `None`, gdy to ten sam.
fn elsewhere(bound: &Target, own: &Target) -> Option<&'static str> {
    match (&bound.at, &own.at) {
        (At::Lease(bound), At::Lease(own)) if bound.lease != own.lease => return Some("lease"),
        (At::Lease(bound), At::Lease(own)) if bound.manifest_service != own.manifest_service => {
            return Some("manifest service");
        }
        // Strażnik komórki, której usługę przeniesiono do miejsca poza najmem, i odwrotnie.
        (At::Place(bound), At::Place(own)) if bound.place != own.place => return Some("place"),
        (At::Place(bound), At::Place(own)) if bound.address != own.address => {
            return Some("address");
        }
        // Koperty kluczy idą do klucza z wiązania, więc usługa kluczy ze starym kluczem już nie służy.
        (At::Place(bound), At::Place(own)) if bound.sealing_key != own.sealing_key => {
            return Some("sealing key");
        }
        (At::Lease(_), At::Place(_)) => return Some("lease"),
        (At::Place(_), At::Lease(_)) => return Some("place"),
        (At::Lease(_), At::Lease(_)) | (At::Place(_), At::Place(_)) => {}
    }
    (bound.guard_config_hash != own.guard_config_hash).then_some("guard configuration")
}

/// Stan łańcucha z kopii nagłówków w aurze i wpisów z dowodem z węzła Mirrorboards.
pub struct ProvenLedger<A, M> {
    aura: Arc<A>,
    desk: Arc<Desk<M>>,
    program: Program,
    /// Dzwoniący, których strażnik czyta na każdym nowym korzeniu sam.
    recent: Arc<Recent>,
    chain_id: String,
    installation: String,
    service_identity: String,
    service_type: String,
    catalog_version: u64,
    target: Target,
    /// Dowód, że katalog aury miał już wpis typu w wersji strażnika: wpis nie znika ani się nie
    /// zmienia, więc po pierwszym dowodzie bramka go nie czyta.
    cataloged: OnceLock<pinned::Cataloged>,
    ratchet: Arc<Ratchet>,
    refresh: Duration,
    clock: Clock,
    current: Mutex<Current>,
    /// Ostatnia przeczytana treść polityki z wynikiem, według głowy, z której jest: ta sama
    /// głowa to te same bajty (skrót), więc treść idzie z aury tylko przy nowej głowie i raz po
    /// starcie, także gdy wynik był odmową.
    content: Mutex<Option<ReadContent>>,
    /// Publikacja każdej migawki, pod blokadą `current`.
    published: watch::Sender<Option<Published>>,
    fetching: tokio::sync::Mutex<()>,
    /// Próg stanu aury z sekretów (FW-309).
    floor: Floor,
    /// Odświeżenie zdarzeniem: najwyżej jedno oczekujące.
    woken: Notify,
}

/// Węzeł Mirrorboards z tym, czego trzeba każdemu odczytowi, i miejsca na odczyty obu łańcuchów.
struct Desk<M> {
    mirrorboards: Arc<M>,
    clock: Clock,
    /// Najdłuższy odczyt klucza, na który czeka wielu.
    timeout: Duration,
    slots: Arc<Semaphore>,
}

impl<M> Desk<M> {
    /// Miejsce na jeden odczyt, do końca sprawdzenia jego dowodu: przechodzi do zadania, które go
    /// sprawdza, bo ono biegnie dalej także wtedy, gdy nikt już nie czeka.
    async fn slot(&self) -> OwnedSemaphorePermit {
        self.slots(1).await
    }

    /// `count` miejsc naraz na jeden większy odczyt. Kto trzyma już jakieś miejsce, nie bierze
    /// następnych: dwóch takich czekałoby na siebie.
    async fn slots(&self, count: usize) -> OwnedSemaphorePermit {
        let count = u32::try_from(count).expect("a read takes at most READS_AT_ONCE places");
        Arc::clone(&self.slots)
            .acquire_many_owned(count)
            .await
            .expect("the semaphore is never closed")
    }
}

/// Ostatnie, co strażnik wie z aury.
struct Current {
    /// Najwyższa wysokość nagłówka aury, z którego strażnik przyjął stan (korzeń albo jego brak);
    /// nie cofa się.
    aura_height: u64,
    /// Ostatni przyjęty korzeń: klient i wysokość nagłówka Mirrorboards; nie cofa się w tym samym
    /// kliencie, także po okresie bez korzenia.
    last_root: Option<(String, u64)>,
    /// Korzeń z bramką do odczytów albo powód, dla którego go nie ma.
    snapshot: Result<Arc<Snapshot>, String>,
    /// Licznik ostatniego wiązania usługi z tym strażnikiem i wysokość stanu aury, na której strażnik
    /// zobaczył je pierwszy raz.
    bound_since: Option<(u64, u64)>,
    /// Epoka bramki ostatniej migawki: rośnie przy każdej zmianie stanu bramki, także przy
    /// pierwszej migawce po okresie bez migawki.
    epoch: u64,
}

/// Przypięcie z rekordu, któremu strażnik służy.
struct Pinned {
    client_id: String,
    max_age_seconds: u64,
    root: Root,
}

/// Wynik pobrania z aury, które przeszło dowód: korzeń z bramką albo udowodniony stan bez
/// korzenia.
enum Fetched {
    Root {
        anchor: Arc<Anchor>,
        /// Numer tożsamości usługi z tego korzenia, gdy jest.
        service: Option<u64>,
        state: GateState,
        bound: Bound,
        /// Przypięcie, wersja i wiązanie do zapadki.
        marks: Box<Marks>,
    },
    /// Aura dowodzi stanu, z którego korzeń nie służy (klient nieaktywny albo przypięcie, które
    /// strażnik odrzuca): ostatni korzeń przestaje służyć od razu, a nie z limitem wieku.
    Gone { aura_height: u64, reason: String },
}

/// Co odświeżenie publikuje, gdy zapis zapadki się nie uda ([`ProvenLedger::closing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    /// Całą migawkę albo stan bez korzenia: nic nie otwiera.
    Whole,
    /// Migawkę z tym wiązaniem zamiast nowego wiązania z tym strażnikiem: bramka zamyka.
    Without(Bound),
    /// Nic: migawka otwiera.
    Not,
}

impl Fetched {
    /// To samo pobranie z wiązaniem `bound` zamiast przeczytanego.
    fn bound_as(self, bound: Bound) -> Self {
        match self {
            Self::Root {
                anchor,
                service,
                state,
                marks,
                ..
            } => Self::Root {
                anchor,
                service,
                state,
                bound,
                marks,
            },
            gone => gone,
        }
    }

    fn aura_height(&self) -> u64 {
        match self {
            Self::Root { anchor, .. } => anchor.aura_height,
            Self::Gone { aura_height, .. } => *aura_height,
        }
    }
}

impl<A, M> std::fmt::Debug for ProvenLedger<A, M> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvenLedger")
            .field("chain_id", &self.chain_id)
            .field("installation", &self.installation)
            .field("refresh", &self.refresh)
            .finish_non_exhaustive()
    }
}

/// Czy bramka `state` z wiązaniem `bound` to zmiana wobec migawki `snapshot` w chwili `now`: także wtedy,
/// gdy ta nie żyje albo jej nie ma.
fn changed(
    snapshot: &Result<Arc<Snapshot>, String>,
    state: &GateState,
    bound: Bound,
    now: i128,
) -> bool {
    snapshot.as_ref().map_or(true, |snapshot| {
        snapshot.anchor.expires.passed(now)
            || snapshot.gate.state() != state
            || snapshot.gate.bound() != bound
    })
}

/// Treść polityki przeczytana z głowy `head`: polityki albo powód, dla którego bramka nie jest
/// gotowa.
struct ReadContent {
    head: pinned::At,
    read: pinned::Read,
}

/// Źródło drogi do bramki ([`pinned::ready`]) dla jednego odświeżenia: wpisy aury z dowodem
/// z nagłówka `header`, zapadka strażnika (znaki idą do `marks`) i pamięć treści ledgera.
struct GateSource<'a, A, M> {
    ledger: &'a ProvenLedger<A, M>,
    header: &'a Header,
    marks: &'a mut Marks,
    /// Miejsca odczytu wpisu katalogu, póki strażnik trzyma jego bajty.
    places: Option<OwnedSemaphorePermit>,
}

impl<A: Aura, M: Mirrorboards> pinned::Source for GateSource<'_, A, M> {
    type Error = LedgerError;

    // Wpis katalogu wersji, którą strażnik obsługuje (FW-311): czytany przy każdym nagłówku,
    // dopóki aura go nie dowiedzie, bo wpis może wejść chwilę po komórce.
    fn known(&self, _type: &str, _version: u64) -> Option<&pinned::Cataloged> {
        self.ledger.cataloged.get()
    }

    async fn entry(&mut self, r#type: &str, version: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        let key = catalog::entry_key(r#type, version);
        let height = below(self.header)?;
        self.places = Some(self.ledger.desk.slots(CATALOG_PLACES).await);
        let proven = self.ledger.aura.catalog(&key, height).await?;
        checked_aura(self.header, catalog::STORE_KEY, &key, proven).await
    }

    fn cataloged(&mut self, cataloged: pinned::Cataloged) {
        let _first = self.ledger.cataloged.set(cataloged);
        drop(self.places.take());
    }

    async fn pin(&mut self, service: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        let key = catalog::pin_key(service);
        self.ledger
            .aura_entry(self.header, catalog::STORE_KEY, &key)
            .await
    }

    fn pin_seen(&mut self, service: u64, pin: &Pin) -> Result<(), Unready> {
        let mark = PinMark {
            sequence: pin.sequence,
            policy: pin.policy,
            key: pin.key.clone(),
            client_id: pin.client_id.clone(),
        };
        self.ledger
            .ratchet
            .check_pin(&self.ledger.installation, service, &mark)?;
        self.marks.pin = Some((service, mark));
        Ok(())
    }

    async fn head(&mut self, policy: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        let key = policy::head_key(policy);
        self.ledger
            .aura_entry(self.header, policy::STORE_KEY, &key)
            .await
    }

    fn head_seen(&mut self, service: u64, policy: u64, head: &pinned::Head) -> Result<(), Unready> {
        let mark = VersionMark {
            service,
            policy,
            version: head.version,
            hash: head.hash,
        };
        self.ledger
            .ratchet
            .check_version(&self.ledger.installation, &mark)?;
        self.marks.version = Some(mark);
        Ok(())
    }

    // Treść tylko przy nowej głowie: ta sama głowa to te same bajty (skrót).
    fn remembered(&mut self, at: &pinned::At) -> Option<pinned::Read> {
        self.ledger
            .content
            .lock()
            .expect("the content lock is not poisoned")
            .as_ref()
            .filter(|known| known.head == *at)
            .map(|known| known.read.clone())
    }

    async fn content(&mut self, policy: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        self.ledger.content(self.header, policy).await
    }

    fn remember(&mut self, at: pinned::At, read: &pinned::Read) {
        *self
            .ledger
            .content
            .lock()
            .expect("the content lock is not poisoned") = Some(ReadContent {
            head: at,
            read: read.clone(),
        });
    }
}

/// Przypięcie, wersja polityki i wiązanie, które odświeżenie udowodniło, do zapadki.
#[derive(Default)]
struct Marks {
    pin: Option<(u64, PinMark)>,
    version: Option<VersionMark>,
    binding: Option<(u64, BindingMark)>,
}

/// Migawka: korzeń z aury i bramka z tych samych wysokości, publikowane naraz.
struct Snapshot {
    anchor: Arc<Anchor>,
    gate: Arc<Gate>,
    /// Numer tożsamości usługi z tego korzenia, gdy jest.
    service: Option<u64>,
    /// Wysokość stanu aury, od której strażnik widzi wiązanie tej migawki; `None`, gdy nie wskazuje ono
    /// tego strażnika.
    bound_since: Option<u64>,
}

/// Korzeń z aury z odczytami sprawdzonymi na nim.
struct Anchor {
    /// Wysokość nagłówka aury, z którego jest korzeń.
    aura_height: u64,
    /// Nagłówek aury: dowodzi wpisów, o które pyta sąsiad strażnika.
    header: Header,
    /// Przypięty klient, z którego jest korzeń.
    client_id: String,
    /// Wysokość nagłówka Mirrorboards; dowody są z wysokości o jeden niższej.
    height: u64,
    /// Czas nagłówka Mirrorboards, w nanosekundach od epoki Unix.
    time: u64,
    root: Vec<u8>,
    /// Koniec życia: wcześniejszy z czasów nagłówków aury i Mirrorboards + limit wieku.
    expires: Expiry,
    /// Odczyty z tego korzenia; nagłówek aury z tym samym korzeniem bierze je bez zmian.
    reads: Arc<Reads>,
    /// Zasoby aury na nagłówku `header`: każdy czyta pierwsze pytanie o niego, a następne na nie
    /// czekają.
    resources: Mutex<HashMap<u64, Arc<ResourceRead>>>,
    /// Gdzie działają dzwoniące usługi, według numeru, na nagłówku `header` i korzeniu `root`.
    callers: Mutex<HashMap<u64, Result<binding::Serving, Idle>>>,
}

/// Jeden odczyt zasobu dla wszystkich, którzy o niego pytają; `None`, gdy zasobu nie ma.
type ResourceRead = OnceCell<Option<Arc<Resource>>>;

impl Anchor {
    /// Wysokość stanu aury, z którego są dowody: nagłówek − 1 (nagłówek ma co najmniej
    /// wysokość 2, `fetch`).
    fn state_height(&self) -> u64 {
        self.aura_height - 1
    }
}

impl<A: Aura, M: Mirrorboards> ProvenLedger<A, M> {
    /// Stan łańcucha Mirrorboards z bieżącego korzenia w aurze instalacji, której służy
    /// strażnik (`serving`), z węzła `aura` i z węzła `mirrorboards`, z zapadką `ratchet`
    /// i z zegarem strażnika `clock` ([`crate::clock`]); korzeń pobiera [`Self::keep_fresh`] co
    /// `refresh`, a jeden odczyt Mirrorboards trwa najwyżej `timeout`.
    pub fn new(
        aura: A,
        mirrorboards: M,
        serving: Serving,
        ratchet: Arc<Ratchet>,
        refresh: Duration,
        timeout: Duration,
        clock: Clock,
    ) -> Self {
        let Serving {
            chain_id,
            installation,
            service_identity,
            service_type,
            catalog_version,
            target,
        } = serving;
        // Wysokość nagłówka aury nie cofa się także po restarcie.
        let aura_height = ratchet.aura_height(&installation);
        Self {
            aura: Arc::new(aura),
            desk: Arc::new(Desk {
                mirrorboards: Arc::new(mirrorboards),
                clock: Arc::clone(&clock),
                timeout,
                slots: Arc::new(Semaphore::new(READS_AT_ONCE)),
            }),
            program: Program::new(),
            recent: Arc::new(Recent::default()),
            chain_id,
            installation,
            service_identity,
            service_type,
            catalog_version,
            target,
            cataloged: OnceLock::new(),
            ratchet,
            refresh,
            clock,
            current: Mutex::new(Current {
                aura_height,
                last_root: None,
                snapshot: Err("no root from aura yet".to_owned()),
                bound_since: None,
                epoch: 0,
            }),
            content: Mutex::new(None),
            published: watch::Sender::new(None),
            fetching: tokio::sync::Mutex::new(()),
            floor: Floor::default(),
            woken: Notify::new(),
        }
    }

    /// Próg stanu aury, z którego ledger ocenia nowe wywołania (FW-309).
    pub fn floor(&self) -> Floor {
        self.floor.clone()
    }

    /// Odstęp pobrań korzenia w tle.
    pub fn refresh(&self) -> Duration {
        self.refresh
    }

    fn now(&self) -> i128 {
        nanos((self.clock)())
    }

    /// Pobiera korzeń co [`Self::refresh`] (odstęp na zegarze monotonicznym, także po błędzie),
    /// każde pobranie najwyżej `timeout`, póki żyje; błędy idą do dziennika, a widoki odmawiają,
    /// gdy ostatni korzeń minie koniec życia. Wywołania korzenia nie pobierają: koszt aury nie
    /// zależy od dzwoniących. Zdarzenie ([`Self::wake_on_headers`]) pobiera od razu, a odstęp
    /// liczy się wtedy od nowa; zdarzenia w czasie pobrania dają jedno następne pobranie.
    pub async fn keep_fresh(self: Arc<Self>, timeout: Duration) {
        let mut ticks = tokio::time::interval(self.refresh);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let refreshing = async {
            loop {
                tokio::select! {
                    _ = ticks.tick() => {}
                    () = self.woken.notified() => ticks.reset(),
                }
                // Czytanie dzwoniących na nowym korzeniu ma własny czas, więc nie odbiera go pobraniu.
                let result = tokio::time::timeout(timeout + WARM_TIME, self.refresh_now())
                    .await
                    .unwrap_or_else(|_| Err(error(format!("aura did not answer in {timeout:?}"))));
                if let Err(failure) = result {
                    tracing::warn!(%failure, "no fresh root from aura");
                }
            }
        };
        tokio::join!(self.wake_on_headers(), refreshing);
    }

    /// Budzi odświeżenie przy każdym nowym nagłówku lekkiego klienta i każdym podniesieniu progu,
    /// gdy nagłówek dowodzi stanu na progu, a ostatnia migawka nie żyje albo jest poniżej progu
    /// (FW-309): strażnik nie czeka na odstęp, gdy wysokość z sekretów już jest w aurze.
    async fn wake_on_headers(&self) -> Infallible {
        let mut latest = self.aura.latest();
        let mut floor = self.floor.subscribe();
        loop {
            let height = latest
                .borrow_and_update()
                .as_ref()
                .ok()
                .map(|header| header.height);
            floor.mark_unchanged();
            if height.is_some_and(|height| self.behind(height)) {
                self.woken.notify_one();
            }
            tokio::select! {
                changed = latest.changed() => if changed.is_err() {
                    // Lekki klient skończył: zostaje odstęp.
                    return std::future::pending().await;
                },
                Ok(()) = floor.changed() => {}
            }
        }
    }

    /// Czy nagłówek lekkiego klienta `header` (wysokość) dowodzi stanu na progu, a ostatnia
    /// migawka nie żyje albo jest poniżej progu.
    fn behind(&self, header: u64) -> bool {
        let floor = self.floor.height();
        if header <= floor {
            return false;
        }
        let now = self.now();
        let current = self.current.lock().expect("the root lock is not poisoned");
        current.snapshot.as_ref().map_or(true, |snapshot| {
            liveness(
                &snapshot.anchor.expires,
                snapshot.anchor.state_height(),
                floor,
                now,
            )
            .is_err()
        })
    }

    /// Pobiera i sprawdza korzeń z bramką teraz; jedno pobranie naraz. Błąd pobrania (węzeł,
    /// czas, dowód, zapis zapadki) zostawia ostatnią migawkę do końca jej życia; udowodniony stan
    /// bez korzenia kończy ją od razu.
    pub async fn refresh_now(&self) -> Result<(), LedgerError> {
        let _fetching = self.fetching.lock().await;
        let fetched = self.fetch().await?;

        // Bieżący stan zmienia tylko to odświeżanie, a odświeżanie idzie jedno naraz: sprawdzenie
        // tutaj, zapis zapadki poza blokadą i publikacja niżej widzą ten sam stan.
        self.monotonic(&fetched)?;
        let raised = match &fetched {
            Fetched::Root { marks, .. } => Raised {
                aura_height: fetched.aura_height(),
                pin: marks.pin.clone(),
                version: marks.version.clone(),
                binding: marks.binding.clone(),
            },
            Fetched::Gone { aura_height, .. } => Raised {
                aura_height: *aura_height,
                ..Raised::default()
            },
        };
        let closing = self.closing(&fetched);
        let ratchet = Arc::clone(&self.ratchet);
        let installation = self.installation.clone();
        let saved = tokio::task::spawn_blocking(move || ratchet.save(&installation, raised))
            .await
            .map_err(|_| error("the write of the ratchet stopped"))
            .and_then(|saved| saved.map_err(|failure| error(failure.to_string())));
        if let Err(failure) = saved {
            // Błąd zapisu tylko zamyka: to, co zamyka, wchodzi i bez zapadki, a to, co otwiera,
            // czeka na zapis.
            match closing {
                Closing::Whole => {
                    let _ = self.publish(fetched);
                }
                Closing::Without(shown) => {
                    let _ = self.publish(fetched.bound_as(shown));
                }
                Closing::Not => {}
            }
            return Err(failure);
        }
        let anchor = match &fetched {
            Fetched::Root { anchor, .. } => Arc::clone(anchor),
            Fetched::Gone { .. } => return self.publish(fetched),
        };
        // Zmiana bramki albo wiązania nie czeka: wchodzi od razu, a dzwoniących strażnik czyta po niej.
        if self.changes(&fetched) {
            self.publish(fetched)?;
            self.warm(anchor).await;
            return Ok(());
        }
        self.warm(anchor).await;
        self.publish(fetched)
    }

    /// Czyta na korzeniu `anchor` tożsamości, odwołania i miejsca ostatnich dzwoniących, najdłużej
    /// [`WARM_TIME`]: nowy korzeń zaczyna z pustą pamięcią, a znany dzwoniący nie ma na nim czekać
    /// w jednej kolejce z obcymi. Czego nie zdąży albo nie przeczyta, przeczyta wywołanie.
    async fn warm(&self, anchor: Arc<Anchor>) {
        let reader = self.reader(anchor);
        let reading = futures::stream::iter(self.recent.list()).for_each_concurrent(
            WARM_AT_ONCE,
            async |(identity, key)| {
                let caller = reader.identity_by_number(identity).await;
                let _ = reader.revocation(identity, &key).await;
                if let Ok(Some(caller)) = caller
                    && caller.service.is_set()
                {
                    let _ = self.place_of(&reader, identity, &caller.key).await;
                }
            },
        );
        if tokio::time::timeout(WARM_TIME, reading).await.is_err() {
            tracing::debug!("the callers of the last root were not all read on the new one");
        }
    }

    /// Miejsce dzwoniącej usługi `service` z kluczem `key` ([`place`]).
    async fn place_of(
        &self,
        reader: &Reader<M>,
        service: u64,
        key: &[u8],
    ) -> Result<Result<binding::Serving, Idle>, LedgerError> {
        place(&*self.aura, reader, &self.chain_id, service, key).await
    }

    /// Czy `fetched` zmienia bramkę albo wiązanie bieżącej migawki albo ta już nie żyje.
    fn changes(&self, fetched: &Fetched) -> bool {
        let Fetched::Root { state, bound, .. } = fetched else {
            return true;
        };
        let now = self.now();
        let current = self.current.lock().expect("the root lock is not poisoned");
        changed(&current.snapshot, state, *bound, now)
    }

    /// Odczyty na korzeniu `anchor` w sprawie samego strażnika: zostają w pamięci od razu.
    fn reader(&self, anchor: Arc<Anchor>) -> Reader<M> {
        Reader {
            anchor,
            desk: Arc::clone(&self.desk),
            unsigned: Mutex::new(None),
        }
    }

    /// Co z `fetched` wchodzi także bez zapisu zapadki. Otwiera bramka gotowa i wiązanie z tym
    /// strażnikiem o liczniku innym niż w bieżącej migawce (nowa instancja strażnika, FW-321),
    /// więc oba czekają na zapis (przegląd zagrożeń K18.6, 2). Udowodniony stan bez korzenia
    /// i migawka, w której nic nie otwiera się na nowo, wchodzą całe. Bramka niegotowa z nowym
    /// wiązaniem z tym strażnikiem zamyka zawsze: wchodzi z wiązaniem bieżącej migawki (albo
    /// [`Bound::Unchecked`], gdy go nie ma), więc nowa instancja dalej czeka na zapis
    /// (przegląd kodu K18.6, 2).
    fn closing(&self, fetched: &Fetched) -> Closing {
        let (state, bound) = match fetched {
            Fetched::Gone { .. } => return Closing::Whole,
            Fetched::Root { state, bound, .. } => (state, bound),
        };
        let current = self.current.lock().expect("the root lock is not poisoned");
        let shown = current
            .snapshot
            .as_ref()
            .ok()
            .map(|snapshot| snapshot.gate.bound());
        let rebinds = bound
            .ours()
            .is_some_and(|sequence| shown.and_then(|shown| shown.ours()) != Some(sequence));
        let unready = matches!(state, GateState::Unready(_));
        match (rebinds, unready) {
            (false, true) => Closing::Whole,
            (false, false) if bound.ours().is_none() => Closing::Whole,
            (true, true) => Closing::Without(shown.unwrap_or(Bound::Unchecked)),
            _ => Closing::Not,
        }
    }

    /// Publikuje to, co odświeżenie przyjęło: migawkę z bramką albo stan bez korzenia.
    fn publish(&self, fetched: Fetched) -> Result<(), LedgerError> {
        let aura_height = fetched.aura_height();
        let mut current = self.current.lock().expect("the root lock is not poisoned");
        match fetched {
            Fetched::Gone { reason, .. } => {
                if let Ok(snapshot) = &current.snapshot {
                    snapshot.anchor.expires.end();
                }
                current.aura_height = aura_height;
                current.snapshot = Err(reason.clone());
                self.published.send_replace(None);
                Err(error(reason))
            }
            Fetched::Root {
                anchor,
                service,
                state,
                bound,
                ..
            } => {
                // Pierwsza migawka po okresie bez żywej migawki to zawsze zmiana, a zmiana
                // wiązania też (przegląd zagrożeń K18.6, 1).
                let now = self.now();
                if changed(&current.snapshot, &state, bound, now) {
                    current.epoch += 1;
                }
                match bound.ours() {
                    None => current.bound_since = None,
                    Some(sequence)
                        if current.bound_since.is_none_or(|(seen, _)| seen != sequence) =>
                    {
                        current.bound_since = Some((sequence, anchor.state_height()));
                    }
                    Some(_) => {}
                }
                let bound_since = current.bound_since.map(|(_, height)| height);
                current.aura_height = aura_height;
                current.last_root = Some((anchor.client_id.clone(), anchor.height));
                let gate = Arc::new(Gate::new(current.epoch, state, bound));
                self.published.send_replace(Some(Published {
                    gate: Arc::clone(&gate),
                    expires: anchor.expires.clone(),
                    clock: Arc::clone(&self.clock),
                    state_height: anchor.state_height(),
                }));
                current.snapshot = Ok(Arc::new(Snapshot {
                    anchor,
                    gate,
                    service,
                    bound_since,
                }));
                Ok(())
            }
        }
    }

    /// Nagłówek aury nie cofa się (niższy to węzeł, który się myli albo kłamie), a korzeń tego
    /// samego klienta też nie. Nowy klient (po odpięciu i przypięciu) zaczyna od swojej wysokości.
    fn monotonic(&self, fetched: &Fetched) -> Result<(), LedgerError> {
        let current = self.current.lock().expect("the root lock is not poisoned");
        let aura_height = fetched.aura_height();
        if aura_height < current.aura_height {
            return Err(error(format!(
                "aura gave the header of height {aura_height} after the header of height {}",
                current.aura_height
            )));
        }
        if let Fetched::Root { anchor, .. } = fetched
            && let Some((client_id, height)) = &current.last_root
            && *client_id == anchor.client_id
            && anchor.height < *height
        {
            return Err(error(format!(
                "aura gave the root of height {} of client {} after the root of height {height}",
                anchor.height, anchor.client_id
            )));
        }
        Ok(())
    }

    /// Ostatnia migawka, gdy żyje: jej korzeń nie minął końca życia, a jej stan aury jest co
    /// najmniej na progu (FW-309).
    fn snapshot(&self) -> Result<Arc<Snapshot>, LedgerError> {
        let now = self.now();
        let floor = self.floor.height();
        let current = self.current.lock().expect("the root lock is not poisoned");
        let snapshot = current
            .snapshot
            .as_ref()
            .map_err(|reason| error(reason.clone()))?;
        let anchor = &snapshot.anchor;
        match liveness(&anchor.expires, anchor.state_height(), floor, now) {
            Err(Stale::Passed) => Err(error(format!(
                "the last root from aura (Mirrorboards header {}) passed the age limit by the guard's clock",
                anchor.height
            ))),
            Err(below) => Err(error(below.to_string())),
            Ok(()) => Ok(Arc::clone(snapshot)),
        }
    }

    /// Pobiera nagłówek aury, bieżący korzeń i bramkę z dowodem i sprawdza je zegarem strażnika.
    async fn fetch(&self) -> Result<Fetched, LedgerError> {
        let header = self.aura.header().await?;
        if header.chain_id != self.installation {
            return Err(error(format!(
                "the aura node is of chain {:?}, not {:?}",
                header.chain_id, self.installation
            )));
        }
        if header.height < 2 {
            return Err(error(
                "the aura header is of a height without a proven height below it",
            ));
        }

        // Stan po bloku L−1, sprawdzany AppHashem nagłówka L.
        let height =
            i64::try_from(header.height - 1).map_err(|_| error("an aura height beyond i64"))?;
        let proven = self
            .aura
            .proven(
                mirrorlink::STORE_KEY,
                &mirrorlink::current_root_key(),
                height,
            )
            .await?;
        let app_hash = header.app_hash.clone();
        let record =
            tokio::task::spawn_blocking(move || mirrorlink::current_root(&app_hash, &proven))
                .await
                .map_err(|_| error("the check of a proof stopped"))?;
        let gone = |reason: &str| {
            Ok(Fetched::Gone {
                aura_height: header.height,
                reason: reason.to_owned(),
            })
        };
        let record = match record {
            Ok(Some(record)) => record,
            Ok(None) => return gone("aura has no active Mirrorboards client"),
            Err(CurrentRootError::Proof(invalid)) => {
                tracing::warn!(%invalid, height, "the aura node gave a current root its proof does not prove");
                return Err(error(format!(
                    "the aura node gave an invalid proof of the current root: {invalid}"
                )));
            }
            Err(CurrentRootError::Undecodable) => {
                return gone("aura holds a current root that does not decode");
            }
        };

        let pinned = match self.pinned(record) {
            Ok(pinned) => pinned,
            Err(reason) => return gone(&reason),
        };
        let anchor = Arc::new(self.fresh(&header, pinned)?);
        let mut marks = Marks::default();
        let reader = self.reader(Arc::clone(&anchor));
        let identity = reader.identity(&self.service_identity).await?;
        let service = identity.as_ref().map(|identity| identity.number);
        // Wiązanie tylko z tożsamością usługi z tego samego korzenia: bez niej strażnik nie zna
        // jej numeru ani bieżącego klucza, a dawne wiązanie nie obowiązuje.
        let bound = match &identity {
            Some(identity) => self.bound(&header, identity, &mut marks).await?,
            None => Bound::Unchecked,
        };
        let state = match self.gate(&header, &anchor, identity, &mut marks).await? {
            Ok(ready) => GateState::Ready(ready),
            Err(unready) => GateState::Unready(unready),
        };
        Ok(Fetched::Root {
            anchor,
            service,
            state,
            bound,
            marks: Box::new(marks),
        })
    }

    /// Wiązanie usługi `identity` z najmem z dowodem z L−1 względem AppHash nagłówka aury
    /// `header` (FW-316): sprawdzone zapadką, łańcuchem i bieżącym kluczem usługi, a potem
    /// porównane z celem tego strażnika. Błąd to błąd węzła albo dowodu; każdy fakt udowodniony,
    /// także wiązanie gdzie indziej albo jego brak, to [`Bound`]. `marks` dostaje wiązanie do
    /// zapadki, gdy zapadka je przyjmuje.
    async fn bound(
        &self,
        header: &Header,
        identity: &Identity,
        marks: &mut Marks,
    ) -> Result<Bound, LedgerError> {
        let height = below(header)?;
        let service = identity.number;
        let proven = self
            .aura
            .proven(catalog::STORE_KEY, &binding::key(service), height)
            .await?;
        let digest: [u8; 32] = Sha256::digest(&proven.value).into();
        let app_hash = header.app_hash.clone();
        let read =
            tokio::task::spawn_blocking(move || binding::proven(&app_hash, service, &proven))
                .await
                .map_err(|_| error("the check of a proof stopped"))?;
        let read = match read {
            Ok(read) => read,
            Err(BindingError::Proof(invalid)) => {
                tracing::warn!(%invalid, height, "the aura node gave a binding its proof does not prove");
                return Err(error(format!(
                    "the aura node gave an invalid proof of the binding: {invalid}"
                )));
            }
            Err(BindingError::Undecodable) => return Ok(Bound::Unreadable),
        };
        let mark = read.as_ref().map(|read| BindingMark {
            sequence: read.sequence(),
            digest,
        });
        if let Err(older) = self
            .ratchet
            .check_binding(&self.installation, service, mark.as_ref())
        {
            return Ok(older);
        }
        let (Some(read), Some(mark)) = (read, mark) else {
            return Ok(Bound::Never);
        };
        let sequence = mark.sequence;
        marks.binding = Some((service, mark));
        let serving = match read.serving(&self.chain_id, &identity.key) {
            Ok(serving) => serving,
            Err(why) => return Ok(Bound::NotServing { sequence, why }),
        };
        Ok(match elsewhere(serving.target(), &self.target) {
            Some(what) => Bound::Elsewhere { sequence, what },
            None => Bound::Ours { sequence },
        })
    }

    /// Bramka polityki usługi `identity` (z tego samego korzenia; `None`, gdy jej nie ma) na
    /// korzeniu `anchor` z nagłówka aury `header`: droga [`pinned::ready`] na wpisach z aury
    /// z dowodem, z zapadką strażnika i pamięcią treści. Zewnętrzny błąd to błąd węzła albo
    /// dowodu; wewnętrzny to fakt udowodniony. `marks` dostaje to, co trzeba zapisać w zapadce,
    /// także przy fakcie, który bramki nie otwiera.
    async fn gate(
        &self,
        header: &Header,
        anchor: &Anchor,
        identity: Option<Identity>,
        marks: &mut Marks,
    ) -> Result<Result<Ready, Unready>, LedgerError> {
        let asked = pinned::Asked {
            r#type: &self.service_type,
            version: self.catalog_version,
            chain_id: &self.chain_id,
            client_id: &anchor.client_id,
        };
        let service = identity.as_ref().map(|identity| Service {
            number: identity.number,
            owner: identity.owner,
            key: &identity.key,
        });
        let mut source = GateSource {
            ledger: self,
            header,
            marks,
            places: None,
        };
        pinned::ready(&asked, service, &mut source).await
    }

    /// Wpis `key` magazynu aury `store` z dowodem z L−1 względem AppHash nagłówka L; `None`, gdy
    /// dowód dowodzi braku.
    async fn aura_entry(
        &self,
        header: &Header,
        store: &'static str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let height = below(header)?;
        let proven = self.aura.proven(store, key, height).await?;
        checked_aura(header, store, key, proven).await
    }

    /// Treść polityki `id` z dowodem jak w [`Self::aura_entry`], w większym limicie odpowiedzi.
    async fn content(&self, header: &Header, id: u64) -> Result<Option<Vec<u8>>, LedgerError> {
        let height = below(header)?;
        let proven = self.aura.policy_content(id, height).await?;
        checked_aura(header, policy::STORE_KEY, &policy::content_key(id), proven).await
    }

    /// Klient i korzeń z rekordu, gdy przypięcie jest tym, któremu strażnik służy: inaczej
    /// powód, dla którego udowodniony rekord nie daje korzenia.
    fn pinned(&self, record: CurrentRoot) -> Result<Pinned, String> {
        let CurrentRoot {
            client_id,
            chain_id,
            max_age_seconds,
            root,
            ..
        } = record;
        let root = root.into_option().ok_or("a current root without a root")?;
        if client_id.is_empty() {
            return Err("aura pins no Mirrorboards client".to_owned());
        }
        if chain_id != self.chain_id {
            return Err(format!(
                "aura pins a client of chain {:?}, not {:?}",
                chain_id, self.chain_id
            ));
        }
        if max_age_seconds == 0 {
            return Err("the pin has no age limit".to_owned());
        }
        if root.revision_height < 2 {
            return Err("the root is of a height without a proven height below it".to_owned());
        }
        if root.root.len() != 32 {
            return Err("the root is not 32 bytes".to_owned());
        }
        Ok(Pinned {
            client_id,
            max_age_seconds,
            root,
        })
    }

    /// Korzeń, gdy oba nagłówki, aury i Mirrorboards, są świeże według zegara strażnika.
    fn fresh(&self, header: &Header, pinned: Pinned) -> Result<Anchor, LedgerError> {
        let Pinned {
            client_id,
            max_age_seconds,
            root,
        } = pinned;
        let now = self.now();
        let expires = mirrorlink::expires(
            now,
            max_age_seconds,
            &[
                Aged {
                    chain: "aura",
                    height: header.height,
                    time: header.time,
                },
                Aged {
                    chain: "Mirrorboards",
                    height: root.revision_height,
                    time: i128::from(root.timestamp),
                },
            ],
        )
        .map_err(|stale| error(stale.to_string()))?;

        let reads = {
            let current = self.current.lock().expect("the root lock is not poisoned");
            current
                .snapshot
                .as_ref()
                .ok()
                .map(|snapshot| &snapshot.anchor)
                .filter(|last| {
                    last.client_id == client_id
                        && last.height == root.revision_height
                        && last.root == root.root
                })
                .map_or_else(Arc::default, |last| Arc::clone(&last.reads))
        };
        Ok(Anchor {
            aura_height: header.height,
            header: header.clone(),
            client_id,
            height: root.revision_height,
            time: root.timestamp,
            root: root.root,
            expires: Expiry::new(expires, now),
            reads,
            resources: Mutex::new(HashMap::new()),
            callers: Mutex::new(HashMap::new()),
        })
    }
}

/// Stan aury, z którego jest odpowiedź dla sąsiada strażnika: nagłówek, który go dowodzi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Chain-id aury.
    pub aura_chain_id: String,
    /// Wysokość nagłówka.
    pub height: u64,
    /// Czas nagłówka w sekundach od epoki Unix.
    pub time: u64,
}

/// Zasób na stanie [`Seen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Numer zasobu.
    pub id: u64,
    /// Wpis; `None`, gdy dowód dowodzi, że takiego zasobu nie ma.
    pub resource: Option<Arc<Resource>>,
    /// Życie zasobu z wpisu. `None` przy wpisie z innego łańcucha Mirrorboards albo klienta niż
    /// dzisiejszy: nic nie mówi, dopóki właściciel go nie zapisze ponownie, więc danych nie wolno ani
    /// używać, ani kasować.
    pub life: Option<Life>,
    /// Czy wpis wskazuje usługę za tym strażnikiem.
    pub here: bool,
}

/// O którą usługę pyta sąsiad strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sought {
    /// Numer tożsamości.
    Number(u64),
    /// Pełna nazwa tożsamości.
    Name(String),
}

/// Wspólna usługa, która działa, na stanie `seen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// Stan, z którego jest odpowiedź.
    pub seen: Seen,
    /// Numer tożsamości usługi.
    pub number: u64,
    /// Jej pełna nazwa.
    pub name: String,
    /// Typ usługi z jej wpisu.
    pub r#type: String,
    /// Miejsce, `provider/nazwa`.
    pub place: String,
    /// Adres strażnika usługi.
    pub address: Endpoint,
    /// Licznik wiązania.
    pub sequence: u64,
    /// Wysokość stanu aury, od której ten strażnik widzi obecne wiązanie własnej usługi.
    pub bound_since: u64,
}

/// Czemu strażnik nie poda miejsca usługi.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotLocated {
    /// Stanu nie da się teraz przeczytać.
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    /// W tej aurze nie ma takiej usługi.
    #[error("no such service in this aura")]
    Unknown,
    /// Wpis usługi jest zapieczętowany: strażnik nie wie, w której instalacji ona działa.
    #[error("the entry of the service is sealed, and a guard reads only public entries")]
    Sealed,
    /// Usługi nic nie obsługuje pod adresem, na który strażnik może wskazać.
    #[error("nothing serves the service: {0}")]
    NotServing(String),
    /// Usługa za tym strażnikiem sama nie działa, więc nie ma w czyim imieniu wołać.
    #[error("the service behind this guard is not bound to it")]
    Unbound,
}

/// Najwięcej zasobów w jednym pytaniu.
pub const RESOURCES_PER_QUESTION: usize = 100;

/// Odczyty dla programu wspólnej usługi, który sam sprawdza dowody (`aura.guard.v1.Relay`,
/// [`crate::local`]). Każdy wymaga żywej migawki i nagłówka, któremu lekki klient nadal ufa; wpisy
/// i strony idą od węzłów bez sprawdzenia: sprawdza je wołający.
impl<A: Aura, M: Mirrorboards> ProvenLedger<A, M> {
    /// Najnowszy nagłówek lekkiego klienta, gdy żyje migawka i gdy lekki klient nadal ufa aurze
    /// tej instalacji. Lekki klient po odmowie publikuje błąd, więc odmowa przychodzi od razu, także
    /// przy żywej migawce.
    fn trusting(&self) -> Result<(Arc<Snapshot>, Header), LedgerError> {
        let snapshot = self.snapshot()?;
        let latest = self.aura.latest().borrow().clone().map_err(error)?;
        if latest.chain_id != self.installation {
            return Err(error(format!(
                "the light client trusts aura {}, not the installation",
                latest.chain_id
            )));
        }
        Ok((snapshot, latest))
    }

    /// Nagłówek aury żywej migawki: ten, z którego są `Resources` i `Locate`, z aury instalacji
    /// (sprawdza to pobranie korzenia).
    pub fn relay_header(&self) -> Result<Header, LedgerError> {
        let (snapshot, _) = self.trusting()?;
        Ok(snapshot.anchor.header.clone())
    }

    /// Wpis aury `asked` na wysokości stanu `height` z dowodem od węzła, bez
    /// sprawdzenia. Wysokość jest niższa niż najnowszy nagłówek lekkiego klienta: wyższego stanu
    /// żaden zaufany nagłówek jeszcze nie dowodzi.
    pub async fn relay_aura(
        &self,
        asked: &Asked,
        height: NonZeroU64,
    ) -> Result<Proven, LedgerError> {
        let (_, latest) = self.trusting()?;
        let height = height.get();
        if height >= latest.height {
            return Err(error(format!(
                "aura state {height} is not below the latest trusted header {}",
                latest.height
            )));
        }
        let height = i64::try_from(height).map_err(|_| error("an aura height beyond i64"))?;
        bounded(match asked {
            Asked::Catalog(key) => self.aura.catalog(key, height).await?,
            Asked::Entry(store, key) => self.aura.proven(store, key, height).await?,
        })
    }

    /// Wpis `key` magazynu tożsamości Mirrorboards na wysokości `height` z dowodem od węzła, bez
    /// sprawdzenia. Korzeń, który go dowodzi, wołający czyta z aury sam, więc górnej granicy tu
    /// nie ma.
    pub async fn relay_mirrorboards(
        &self,
        key: &[u8],
        height: NonZeroI64,
    ) -> Result<Proven, LedgerError> {
        self.trusting()?;
        bounded(self.desk.mirrorboards.proven(key, height.get()).await?)
    }

    /// Strona numerów usług z wiązaniem od klucza `after`, bez dowodu.
    pub async fn relay_bindings(&self, after: &[u8]) -> Result<Bindings, LedgerError> {
        self.trusting()?;
        self.aura.bindings(after).await
    }
}

/// Wpis aury, o który program obok pyta przez [`ProvenLedger::relay_aura`]. Wariant mówi, ile
/// może mieć odpowiedź węzła.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Wpis magazynu `catalog` pod kluczem wpisu typu albo jego najnowszej wersji. Dowód braku niesie
    /// sąsiednie wpisy, a przed najnowszymi wersjami leży ostatni wpis typu, więc odpowiedź o wersji,
    /// której nie ma, też może mieć jego rozmiar ([`Aura::catalog`]).
    Catalog(Vec<u8>),
    /// Wpis magazynu pod kluczem ([`Aura::proven`]).
    Entry(&'static str, Vec<u8>),
}

/// Dowód, który strażnik przekazuje dalej: ścieżka ma najwyżej `proof::MAX_DEPTH` operacji.
fn bounded(proven: Proven) -> Result<Proven, LedgerError> {
    if proven.ops.len() > proof::MAX_DEPTH {
        tracing::warn!(
            operations = proven.ops.len(),
            "a node gave a proof longer than any store has"
        );
        return Err(error(format!(
            "a proof of {} operations, more than {}",
            proven.ops.len(),
            proof::MAX_DEPTH
        )));
    }
    Ok(proven)
}

/// Miejsca programu obok, osobne dla każdego z jego pytań ([`PROGRAM_READS_OF_EACH`]) i brane
/// zawsze przed wspólnymi z [`Desk::slots`]. Kto je bierze, nie trzyma jeszcze żadnego wspólnego,
/// więc kolejka programu nie zajmuje miejsc dzwoniącym.
#[derive(Debug)]
struct Program {
    /// Odczyty zasobów: pytają tylko aurę.
    resources: Arc<Semaphore>,
    /// Pytania o miejsce usługi: zaczynają od węzła Mirrorboards.
    services: Arc<Semaphore>,
}

impl Program {
    fn new() -> Self {
        let places = || Arc::new(Semaphore::new(PROGRAM_READS_OF_EACH));
        Self {
            resources: places(),
            services: places(),
        }
    }

    /// Miejsce na odczyt zasobu.
    async fn resource(&self) -> OwnedSemaphorePermit {
        Self::place(&self.resources).await
    }

    /// Miejsce na pytanie o miejsce usługi.
    async fn service(&self) -> OwnedSemaphorePermit {
        Self::place(&self.services).await
    }

    async fn place(places: &Arc<Semaphore>) -> OwnedSemaphorePermit {
        Arc::clone(places)
            .acquire_owned()
            .await
            .expect("the semaphore is never closed")
    }
}

/// Odczyty aury dla tego, kto stoi obok strażnika ([`crate::local`]): każdy z jednej żywej migawki.
impl<A: Aura, M: Mirrorboards> ProvenLedger<A, M> {
    /// Zasoby o numerach `ids` w ich kolejności, wszystkie z jednego stanu. Jeden nieudany odczyt to
    /// błąd całej odpowiedzi.
    pub async fn resources(
        self: Arc<Self>,
        ids: &[u64],
    ) -> Result<(Seen, Vec<Found>), LedgerError> {
        let snapshot = self.snapshot()?;
        let seen = self.seen(&snapshot.anchor)?;
        let mut reading = tokio::task::JoinSet::new();
        for (index, id) in ids.iter().copied().enumerate() {
            let (ledger, anchor) = (Arc::clone(&self), Arc::clone(&snapshot.anchor));
            reading.spawn(async move { (index, ledger.resource(&anchor, id).await) });
        }
        let mut entries = vec![None; ids.len()];
        while let Some(read) = reading.join_next().await {
            let (index, read) = read.map_err(|_| error("the read of a resource stopped"))?;
            entries[index] = read?;
        }
        // Odczyty trwały: migawka mogła w tym czasie przestać żyć albo spaść poniżej progu.
        self.still(&snapshot.anchor)?;
        let found = ids
            .iter()
            .zip(entries)
            .map(|(&id, entry)| {
                let here = entry
                    .as_ref()
                    .is_some_and(|entry| Some(entry.entry().service) == snapshot.service);
                let life = entry.as_ref().and_then(|entry| {
                    entry
                        .life(&self.chain_id, &snapshot.anchor.client_id, seen.time)
                        .ok()
                });
                Found {
                    id,
                    resource: entry,
                    life,
                    here,
                }
            })
            .collect();
        Ok((seen, found))
    }

    /// Miejsce, w którym teraz działa wspólna usługa `sought` w aurze strażnika: tożsamość z korzenia
    /// Mirrorboards, wiązanie z jej bieżącego klucza i wysokość, od której widać własne wiązanie, wszystko
    /// z jednej migawki.
    ///
    /// Miejsce programu trzyma całe pytanie, a nie każdy jego odczyt: do odczytu tożsamości może
    /// dołączyć dzwoniący, a on w kolejce programu nie stoi.
    pub async fn locate(&self, sought: &Sought) -> Result<Located, NotLocated> {
        let _program = self.program.service().await;
        let snapshot = self.snapshot()?;
        let anchor = &snapshot.anchor;
        let seen = self.seen(anchor)?;
        let bound_since = snapshot.bound_since.ok_or(NotLocated::Unbound)?;
        let reader = self.reader(Arc::clone(anchor));
        let identity = match sought {
            Sought::Number(number) => reader.identity_by_number(*number).await?,
            Sought::Name(name) => reader.identity(name).await?,
        }
        .ok_or(NotLocated::Unknown)?;
        let public = match identity
            .service
            .as_option()
            .and_then(|service| service.entry.as_ref())
        {
            Some(Entry::Public(public)) if public.installation == self.installation => public,
            Some(Entry::Sealed(_)) => return Err(NotLocated::Sealed),
            Some(Entry::Public(_)) | None => return Err(NotLocated::Unknown),
        };
        let not_serving = |why: &str| NotLocated::NotServing(why.to_owned());
        let number = identity.number;
        let market = Market {
            aura: &*self.aura,
            header: &anchor.header,
            desk: &self.desk,
        };
        let serving = serving::serving(&market, &self.chain_id, number, &identity.key)
            .await?
            .map_err(|idle| not_serving(&idle.to_string()))?;
        let At::Place(placed) = &serving.target().at else {
            return Err(not_serving(
                "it runs on a lease, and a guard leads no calls there yet",
            ));
        };
        address::check_host(placed.address.host(), Reach::of(&self.installation))
            .map_err(|refused| not_serving(&refused.to_string()))?;
        self.still(anchor)?;
        Ok(Located {
            seen,
            number,
            name: identity.name,
            r#type: public.r#type.clone(),
            place: placed.place.to_string(),
            address: placed.address.clone(),
            sequence: serving.sequence(),
            bound_since,
        })
    }

    /// Zasób `id` na nagłówku migawki `anchor`, z dowodem; pytania o niego czekają na jeden odczyt.
    /// Po nieudanym próbuje następne z nich.
    async fn resource(
        &self,
        anchor: &Anchor,
        id: u64,
    ) -> Result<Option<Arc<Resource>>, LedgerError> {
        let read = {
            let mut reads = anchor
                .resources
                .lock()
                .expect("the resources lock is not poisoned");
            match reads.get(&id) {
                Some(read) => Arc::clone(read),
                None => {
                    let read = Arc::default();
                    if reads.len() < RESOURCES_PER_ROOT {
                        reads.insert(id, Arc::clone(&read));
                    }
                    read
                }
            }
        };
        read.get_or_try_init(|| self.read_resource(&anchor.header, id))
            .await
            .cloned()
    }

    /// Czyta z aury zasób `id` z dowodem na nagłówku `header`.
    async fn read_resource(
        &self,
        header: &Header,
        id: u64,
    ) -> Result<Option<Arc<Resource>>, LedgerError> {
        let height = below(header)?;
        let program = self.program.resource().await;
        let slot = self.desk.slot().await;
        let proven = self
            .aura
            .proven(resource::STORE_KEY, &resource::key(id), height)
            .await?;
        let app_hash = header.app_hash.clone();
        let read = tokio::task::spawn_blocking(move || {
            let _places = (program, slot);
            resource::proven(&app_hash, id, &proven)
        })
        .await
        .map_err(|_| error("the check of a proof stopped"))?;
        match read {
            Ok(resource) => Ok(resource.map(Arc::new)),
            Err(ResourceError::Proof(invalid)) => {
                tracing::warn!(%invalid, height, "the aura node gave a resource its proof does not prove");
                Err(error(format!(
                    "the aura node gave an invalid proof of a resource: {invalid}"
                )))
            }
            Err(failure @ ResourceError::Undecodable) => Err(error(failure.to_string())),
        }
    }

    /// Stan aury z nagłówka migawki.
    fn seen(&self, anchor: &Anchor) -> Result<Seen, LedgerError> {
        Ok(Seen {
            aura_chain_id: self.installation.clone(),
            height: anchor.aura_height,
            // W dół: moment w tej samej sekundzie, w której jest `delete_from`, jeszcze go nie minął.
            time: u64::try_from(anchor.header.time.div_euclid(1_000_000_000))
                .map_err(|_| error("an aura header from before 1970"))?,
        })
    }

    /// Błąd, gdy migawka `anchor` już nie żyje według [`liveness`].
    fn still(&self, anchor: &Anchor) -> Result<(), LedgerError> {
        liveness(
            &anchor.expires,
            anchor.state_height(),
            self.floor.height(),
            self.now(),
        )
        .map_err(|stale| error(stale.to_string()))
    }
}

impl<A: Aura, M: Mirrorboards> Ledger for ProvenLedger<A, M> {
    type View = ProvenView<A, M>;

    async fn view(&self) -> Result<ProvenView<A, M>, LedgerError> {
        let snapshot = self.snapshot()?;
        Ok(ProvenView {
            reader: Reader {
                unsigned: Mutex::new(Some(Vec::new())),
                ..self.reader(Arc::clone(&snapshot.anchor))
            },
            recent: Arc::clone(&self.recent),
            gate: Arc::clone(&snapshot.gate),
            aura: Arc::clone(&self.aura),
            chain_id: self.chain_id.clone(),
        })
    }

    fn standing(&self) -> Result<Standing, LedgerError> {
        let snapshot = self.snapshot()?;
        let (pin_sequence, policy_ready) = policy_of(snapshot.gate.state());
        let anchor = &snapshot.anchor;
        // Obie wysokości nagłówków są co najmniej 2 (`fetch`, `pinned`).
        Ok(Standing {
            installation: self.installation.clone(),
            aura_height: anchor.state_height(),
            chain_id: self.chain_id.clone(),
            mirrorboards_height: anchor.height - 1,
            mirrorboards_time: anchor.time,
            service: snapshot.service.unwrap_or(0),
            pin_sequence,
            policy_ready,
            ours: snapshot.gate.bound().ours(),
        })
    }

    fn published(&self) -> watch::Receiver<Option<Published>> {
        self.published.subscribe()
    }
}

/// Widok jednego wywołania na jednej migawce: korzeń z aury i bramka.
pub struct ProvenView<A, M> {
    reader: Reader<M>,
    recent: Arc<Recent>,
    gate: Arc<Gate>,
    aura: Arc<A>,
    /// Chain-id łańcucha Mirrorboards.
    chain_id: String,
}

impl<A, M> std::fmt::Debug for ProvenView<A, M> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvenView")
            .field("height", &self.reader.anchor.height)
            .field("epoch", &self.gate.epoch())
            .finish_non_exhaustive()
    }
}

impl<A, M: Mirrorboards> ProvenView<A, M> {
    /// Wysokość nagłówka, którego korzeniem widok sprawdza dowody.
    pub fn height(&self) -> u64 {
        self.reader.anchor.height
    }
}

/// Klucz magazynu tożsamości i jego sprawdzona wartość.
type Read = (Vec<u8>, Value);

/// Odczyty wpisów magazynu tożsamości z dowodem względem jednego korzenia z aury.
struct Reader<M> {
    anchor: Arc<Anchor>,
    desk: Arc<Desk<M>>,
    /// Odczyty sprzed podpisu dzwoniącego: zostają w pamięci dopiero, gdy podpis przejdzie
    /// ([`View::signed`]). `None`, gdy przeszedł albo czyta sam strażnik.
    unsigned: Mutex<Option<Vec<Read>>>,
}

impl<M: Mirrorboards> Reader<M> {
    /// Błąd, gdy nagłówek korzenia przekroczył limit wieku według zegara strażnika.
    fn alive(&self) -> Result<(), LedgerError> {
        if self.anchor.expires.passed(nanos((self.desk.clock)())) {
            return Err(error(format!(
                "the Mirrorboards header {} passed the age limit by the guard's clock",
                self.anchor.height
            )));
        }
        Ok(())
    }

    /// Odczyty widoku mogą od teraz zostać w pamięci.
    fn signed(&self) {
        let read = self.unsigned().take();
        for (key, value) in read.into_iter().flatten() {
            self.anchor.reads.keep(&key, &value);
        }
    }

    fn unsigned(&self) -> std::sync::MutexGuard<'_, Option<Vec<Read>>> {
        self.unsigned
            .lock()
            .expect("the unsigned reads lock is not poisoned")
    }

    /// Wartość klucza `key` magazynu tożsamości, sprawdzona dowodem; `None`, gdy klucza nie ma.
    async fn read(&self, key: &[u8]) -> Result<Value, LedgerError> {
        self.alive()?;
        let reads = &self.anchor.reads;
        if let Some(value) = reads.known(key) {
            return Ok(value);
        }
        // Do tego miejsca bez pytania węzła, żeby odmowa miejsca na czekanie nic nie kosztowała
        // (kontrakt [`View`]).
        tokio::task::yield_now().await;
        let value = reads
            .join(key, || {
                let (anchor, desk) = (Arc::clone(&self.anchor), Arc::clone(&self.desk));
                let key = key.to_vec();
                async move {
                    tokio::time::timeout(desk.timeout, desk.read(&anchor, key))
                        .await
                        .unwrap_or_else(|_| {
                            Err(error(format!("no answer within {:?}", desk.timeout)))
                        })
                }
                .boxed()
            })
            .await?;
        // Odczyt i sprawdzenie trwały: nagłówek mógł w tym czasie przekroczyć limit wieku.
        self.alive()?;
        // Następny wolny numer jest jeden na korzeń, więc zostaje bez względu na podpis.
        match &mut *self.unsigned() {
            Some(read) if key != numbers_key() => read.push((key.to_vec(), value.clone())),
            _ => reads.keep(key, &value),
        }
        Ok(value)
    }
}

impl<M: Mirrorboards> Desk<M> {
    /// Pyta węzeł o klucz `key` na korzeniu `anchor` i sprawdza dowód.
    async fn read(&self, anchor: &Anchor, key: Vec<u8>) -> Result<Value, LedgerError> {
        let height = i64::try_from(anchor.height - 1).map_err(|_| error("a height beyond i64"))?;
        let slot = self.slot().await;
        let proven = self.mirrorboards.proven(&key, height).await?;
        // Skróty dowodu liczą się poza wątkami asynchronicznymi: długi dowód nie wstrzymuje innych
        // wywołań.
        let root = anchor.root.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            if proven.value.is_empty() {
                proof::verify_non_membership(&root, STORE_KEY, &proven.ops, &key).map(|()| None)
            } else {
                proof::verify_membership(&root, STORE_KEY, &proven.ops, &key, &proven.value)
                    .map(|()| Some(Bytes::from(proven.value)))
            }
        })
        .await
        .map_err(|_| error("the check of a proof stopped"))?
        .map_err(|invalid| {
            tracing::warn!(%invalid, height, "the Mirrorboards node gave an entry its proof does not prove");
            error(format!("the Mirrorboards node gave an invalid proof: {invalid}"))
        })
    }
}

impl<M: Mirrorboards> Reader<M> {
    async fn identity_by_number(&self, number: u64) -> Result<Option<Identity>, LedgerError> {
        // Numer spoza łańcucha (niesprawdzony numer z delegacji) kosztuje jeden odczyt na korzeń,
        // wspólny dla wszystkich numerów, nie odczyt na numer.
        let next = match self.read(&numbers_key()).await? {
            None => 0,
            Some(value) => u64::from_be_bytes(
                value
                    .as_ref()
                    .try_into()
                    .map_err(|_| error("a proven next identity number that is not 8 bytes"))?,
            ),
        };
        if number >= next {
            return Ok(None);
        }

        let Some(value) = self.read(&identity_key(number)).await? else {
            return Ok(None);
        };

        Identity::decode_from_slice(&value)
            .map(Some)
            .map_err(|_| error("a proven identity that does not decode"))
    }

    async fn identity(&self, name: &str) -> Result<Option<Identity>, LedgerError> {
        let Some(value) = self.read(&name_key(name)).await? else {
            return Ok(None);
        };

        let number: [u8; 8] = value
            .as_ref()
            .try_into()
            .map_err(|_| error("a proven name whose number is not 8 bytes"))?;
        let identity = self.identity_by_number(u64::from_be_bytes(number)).await?;

        identity
            .map(Some)
            .ok_or_else(|| error("a proven name of an identity that is not on the chain"))
    }

    async fn revocation(&self, identity: u64, key: &[u8]) -> Result<Revocation, LedgerError> {
        match self.read(&revocation_key(identity, key)).await? {
            None => Ok(Revocation::NotRevoked),
            Some(value) if value.as_ref() == REVOKED_VALUE => Ok(Revocation::Revoked),
            Some(_) => Err(error("a proven revocation with an unknown value")),
        }
    }
}

impl<A: Aura, M: Mirrorboards> View for ProvenView<A, M> {
    fn signed(&self) {
        self.reader.signed();
    }

    fn admitted(&self, identity: u64, key: &[u8]) {
        self.recent.note(identity, key);
    }

    async fn identity_by_number(&self, number: u64) -> Result<Option<Identity>, LedgerError> {
        self.reader.identity_by_number(number).await
    }

    async fn identity(&self, name: &str) -> Result<Option<Identity>, LedgerError> {
        self.reader.identity(name).await
    }

    async fn revocation(&self, identity: u64, key: &[u8]) -> Result<Revocation, LedgerError> {
        self.reader.revocation(identity, key).await
    }

    async fn serving(
        &self,
        service: u64,
        key: &[u8],
    ) -> Result<Result<binding::Serving, Idle>, LedgerError> {
        place(&*self.aura, &self.reader, &self.chain_id, service, key).await
    }

    fn expires(&self) -> Expiry {
        self.reader.anchor.expires.clone()
    }

    fn gate(&self) -> Arc<Gate> {
        Arc::clone(&self.gate)
    }
}

/// Gdzie działa usługa `service` z kluczem `key` na korzeniu `reader`, z pamięci tego korzenia albo
/// z aury `aura`.
async fn place<A: Aura, M: Mirrorboards>(
    aura: &A,
    reader: &Reader<M>,
    chain_id: &str,
    service: u64,
    key: &[u8],
) -> Result<Result<binding::Serving, Idle>, LedgerError> {
    let anchor = &reader.anchor;
    let known = || {
        anchor
            .callers
            .lock()
            .expect("the callers lock is not poisoned")
    };
    if let Some(known) = known().get(&service) {
        return Ok(known.clone());
    }
    tokio::task::yield_now().await;
    let market = Market {
        aura,
        header: &anchor.header,
        desk: &reader.desk,
    };
    let found = serving::serving(&market, chain_id, service, key).await?;
    // Odczyty trwały: korzeń mógł w tym czasie przekroczyć limit wieku.
    reader.alive()?;
    let mut callers = known();
    if callers.len() < CALLERS_PER_ROOT {
        callers.insert(service, found.clone());
    }
    Ok(found)
}

/// Wiązania, najmy i depozyty aury z dowodem pod nagłówkiem `header`.
struct Market<'a, A, M> {
    aura: &'a A,
    header: &'a Header,
    desk: &'a Desk<M>,
}

impl<A: Aura, M: Mirrorboards> Market<'_, A, M> {
    /// Wpis `key` magazynu `store`, sprawdzony i przeczytany przez `check` poza wątkami
    /// asynchronicznymi.
    async fn read<T, E>(
        &self,
        what: &'static str,
        store: &'static str,
        key: &[u8],
        check: impl FnOnce(&[u8], &Proven) -> Result<T, E> + Send + 'static,
    ) -> Result<T, LedgerError>
    where
        T: Send + 'static,
        E: std::fmt::Display + Send + 'static,
    {
        let height = below(self.header)?;
        let slot = self.desk.slot().await;
        let proven = self.aura.proven(store, key, height).await?;
        let app_hash = self.header.app_hash.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            check(&app_hash, &proven)
        })
        .await
        .map_err(|_| error("the check of a proof stopped"))?
        .map_err(|failure| {
            tracing::warn!(%failure, what, height, "the guard cannot read an entry of aura");
            error(format!(
                "the aura node gave an invalid proof of {what}: {failure}"
            ))
        })
    }
}

impl<A: Aura, M: Mirrorboards> serving::Proofs for Market<'_, A, M> {
    type Error = LedgerError;

    fn height(&self) -> u64 {
        self.header.height
    }

    async fn binding(&self, service: u64) -> Result<Option<binding::Binding>, LedgerError> {
        self.read(
            "the binding",
            catalog::STORE_KEY,
            &binding::key(service),
            move |app_hash, proven| binding::proven(app_hash, service, proven),
        )
        .await
    }

    async fn lease(&self, lease: &Lease) -> Result<Option<market::Leased>, LedgerError> {
        let of = lease.clone();
        self.read(
            "a lease",
            market::MARKET_STORE,
            &market::lease_key(lease),
            move |app_hash, proven| market::proven_lease(app_hash, &of, proven),
        )
        .await
    }

    async fn escrow(&self, lease: &Lease) -> Result<Option<market::Escrow>, LedgerError> {
        let (owner, dseq) = (lease.owner().to_owned(), lease.dseq());
        let key = market::escrow_key(&owner, dseq).map_err(|failure| error(failure.to_string()))?;
        self.read(
            "the deposit of a deployment",
            market::ESCROW_STORE,
            &key,
            move |app_hash, proven| market::proven_escrow(app_hash, &owner, dseq, proven),
        )
        .await
    }
}

/// Wysokość stanu aury pod nagłówkiem `header` (L−1); nagłówek ma co najmniej wysokość 2.
fn below(header: &Header) -> Result<i64, LedgerError> {
    i64::try_from(header.height - 1).map_err(|_| error("an aura height beyond i64"))
}

/// Wartość wpisu `key` magazynu aury `store` z `proven`, sprawdzona AppHashem nagłówka `header`
/// poza wątkami asynchronicznymi; `None`, gdy dowód dowodzi braku.
async fn checked_aura(
    header: &Header,
    store: &'static str,
    key: &[u8],
    proven: Proven,
) -> Result<Option<Vec<u8>>, LedgerError> {
    let app_hash = header.app_hash.clone();
    let owned = key.to_vec();
    let value = proven.value.clone();
    let checked = tokio::task::spawn_blocking(move || {
        if value.is_empty() {
            proof::verify_non_membership(&app_hash, store, &proven.ops, &owned)
        } else {
            proof::verify_membership(&app_hash, store, &proven.ops, &owned, &value)
        }
    })
    .await
    .map_err(|_| error("the check of a proof stopped"))?;
    checked.map_err(|invalid| {
        tracing::warn!(%invalid, store, height = header.height, "the aura node gave an entry its proof does not prove");
        error(format!("the aura node gave an invalid proof of {store}: {invalid}"))
    })?;
    Ok((!proven.value.is_empty()).then_some(proven.value))
}

/// Najwięcej bajtów jednej odpowiedzi węzła aury: zwykłej, z treścią polityki i z wpisem katalogu
/// (te same stałe co `x`).
pub use aura_chain_sdk::chain::{
    CATALOG_MESSAGE_LIMIT as AURA_CATALOG_MESSAGE_LIMIT,
    CONTENT_MESSAGE_LIMIT as AURA_CONTENT_MESSAGE_LIMIT, MESSAGE_LIMIT as AURA_MESSAGE_LIMIT,
};

/// Aura: nagłówek z lekkiego klienta strażnika ([`crate::trust::Follower`]), wpisy z dowodem
/// od węzła przez gRPC.
#[derive(Debug)]
pub struct AuraNode {
    chain: aura_chain_sdk::chain::Chain<SharedHttp2Connection>,
    /// Ten sam węzeł i to samo połączenie z limitem odpowiedzi treści polityki.
    contents: aura_chain_sdk::chain::Chain<SharedHttp2Connection>,
    /// Ten sam węzeł i to samo połączenie z limitem odpowiedzi wpisu katalogu.
    entries: aura_chain_sdk::chain::Chain<SharedHttp2Connection>,
    latest: Latest,
    failures: Failures,
}

impl AuraNode {
    /// Węzeł pod adresem gRPC `uri` z nagłówkami lekkiego klienta `latest`; łączy się przy
    /// pierwszym wpisie i po zerwaniu.
    pub fn new(uri: http::Uri, latest: Latest) -> Self {
        let connection = node_connection(uri.clone());
        let config = |limit| node_config(uri.clone(), limit);
        Self {
            chain: aura_chain_sdk::chain::Chain::new(
                connection.clone(),
                config(AURA_MESSAGE_LIMIT),
            ),
            contents: aura_chain_sdk::chain::Chain::new(
                connection.clone(),
                config(AURA_CONTENT_MESSAGE_LIMIT),
            ),
            entries: aura_chain_sdk::chain::Chain::new(
                connection,
                config(AURA_CATALOG_MESSAGE_LIMIT),
            ),
            latest,
            failures: Failures::of("aura"),
        }
    }

    /// Błąd `failure` odczytu `read` z odpowiedzią najwyżej `limit` bajtów.
    fn failed(&self, read: &str, limit: usize, failure: ChainError) -> LedgerError {
        self.failures
            .failed(read, limit, aura_answered(&failure), failure)
    }
}

impl Aura for AuraNode {
    async fn header(&self) -> Result<Header, LedgerError> {
        self.latest.borrow().clone().map_err(error)
    }

    fn latest(&self) -> Latest {
        self.latest.clone()
    }

    async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.chain
            .proven(store, key, height)
            .await
            .map_err(|failure| self.failed(store, AURA_MESSAGE_LIMIT, failure))
    }

    async fn policy_content(&self, id: u64, height: i64) -> Result<Proven, LedgerError> {
        self.contents
            .proven(policy::STORE_KEY, &policy::content_key(id), height)
            .await
            .map_err(|failure| self.failed("policy content", AURA_CONTENT_MESSAGE_LIMIT, failure))
    }

    async fn catalog(&self, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.entries
            .proven(catalog::STORE_KEY, key, height)
            .await
            .map_err(|failure| self.failed("catalog entry", AURA_CATALOG_MESSAGE_LIMIT, failure))
    }

    async fn bindings(&self, after: &[u8]) -> Result<Bindings, LedgerError> {
        self.contents
            .bindings(after)
            .await
            .map_err(|failure| self.failed("bindings", AURA_CONTENT_MESSAGE_LIMIT, failure))
    }
}

/// Węzeł Mirrorboards przez gRPC.
#[derive(Debug)]
pub struct MirrorboardsNode {
    chain: mirrorboards_chain::Chain<SharedHttp2Connection>,
    failures: Failures,
}

impl MirrorboardsNode {
    /// Klient węzła pod adresem gRPC `uri`; łączy się przy pierwszym pytaniu i po zerwaniu.
    pub fn new(uri: http::Uri) -> Self {
        let connection = node_connection(uri.clone());
        Self {
            chain: mirrorboards_chain::Chain::new(
                connection,
                node_config(uri, MIRRORBOARDS_MESSAGE_LIMIT),
            ),
            failures: Failures::of("Mirrorboards"),
        }
    }
}

impl Mirrorboards for MirrorboardsNode {
    async fn proven(&self, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.chain
            .proven(STORE_KEY, key, height)
            .await
            .map_err(|failure| {
                let answered = mirrorboards_answered(&failure);
                self.failures
                    .failed(STORE_KEY, MIRRORBOARDS_MESSAGE_LIMIT, answered, failure)
            })
    }
}

/// Połączenie z węzłem łańcucha pod adresem gRPC `uri`; łączy się przy pierwszym pytaniu. Okna
/// (64 KiB na odpowiedź, 256 KiB na połączenie) ograniczają to, co węzeł wyśle, zanim ktoś to
/// przeczyta.
fn node_connection(uri: http::Uri) -> SharedHttp2Connection {
    Http2Connection::builder()
        .initial_stream_window_size(64 * 1024)
        .initial_connection_window_size(256 * 1024)
        .adaptive_window(false)
        .lazy_plaintext(uri)
        .shared(16)
}

/// Chwila w nanosekundach od epoki.
fn nanos(time: SystemTime) -> i128 {
    let since = time
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970");
    i128::try_from(since.as_nanos()).expect("the clock fits in i128")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pierwsza nieudana odpowiedź węzła ostrzega od razu, następna dopiero po [`WARN_EVERY`].
    #[test]
    fn a_node_is_warned_of_once_in_a_minute() {
        let failures = Failures::of("aura");
        let start = Instant::now();
        let due: Vec<bool> = [0, 1, 59, 60, 61, 119, 120]
            .into_iter()
            .map(|second| failures.due(start + Duration::from_secs(second)))
            .collect();
        assert_eq!(due, [true, false, false, true, false, false, true]);
    }

    /// Ostrzega odpowiedź, której nie dało się wziąć, a nie węzeł, który nie odpowiada albo odmawia.
    #[test]
    fn only_a_failed_answer_is_warned_of() {
        use mirrorboards_chain::ChainError as NodeError;

        for (code, answered) in [
            (ErrorCode::ResourceExhausted, true),
            (ErrorCode::Internal, true),
            (ErrorCode::Unavailable, false),
            (ErrorCode::DeadlineExceeded, false),
        ] {
            let call = || ConnectError::new(code, "a failed call");
            assert_eq!(aura_answered(&ChainError::Call(call())), answered);
            let node = NodeError::Call(call());
            assert_eq!(mirrorboards_answered(&node), answered);
            assert_eq!(aura_answered(&ChainError::Node(node)), answered);
        }
        let refused = NodeError::Refused {
            codespace: "sdk".to_owned(),
            code: 38,
            log: "no such height".to_owned(),
        };
        assert!(!aura_answered(&ChainError::Node(refused)));
        let unreadable = NodeError::Unreadable("another key");
        assert!(aura_answered(&ChainError::Node(unreadable)));
        assert!(aura_answered(&ChainError::Unreadable("another key")));
    }
}
