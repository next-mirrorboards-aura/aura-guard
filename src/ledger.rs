//! Stan łańcucha Mirrorboards, który czyta strażnik: tożsamość po numerze i po nazwie i odwołanie
//! delegacji, z kopii nagłówków Mirrorboards w aurze (FW-11, `mirrorlink`).
//!
//! [`ProvenLedger`] ufa tylko nagłówkowi aury L z węzła własnej instalacji (CometBFT `/commit`;
//! później sprawdzi go lekki klient, `open.typ`). Bieżący korzeń Mirrorboards z przypięciem
//! (rekord `mirrorlink`, KP3) bierze z magazynu aury z dowodem z wysokości L−1 względem AppHash
//! nagłówka L, a z węzła Mirrorboards wpisy magazynu tożsamości z dowodem z wysokości o jeden
//! niższej niż nagłówek Mirrorboards. Węzłowi Mirrorboards nie ufa: wpis bez dowodu względem
//! korzenia nie przechodzi.
//!
//! Wszystkie odczyty jednego wywołania idą przez jeden [`View`], czyli na jednej wysokości.
//! Korzeń pobiera tylko [`ProvenLedger::keep_fresh`] w tle co [`ProvenLedger::refresh`], nigdy
//! wywołanie; widok bierze ostatni korzeń, a odmawia, gdy go nie ma albo minął jego koniec życia:
//! `czas nagłówka + max_age` według zegara strażnika, dla nagłówka aury i dla nagłówka Mirrorboards
//! (limit instalacji z przypięcia, FW-11). Odczyty sprawdzone na korzeniu żyją razem z nim.
//! Wysokość nagłówka aury nigdy się nie cofa, a korzeń tego samego klienta też nie.
//!
//! Węzeł Mirrorboards, który kłamie, nie obciąża strażnika bez granic: odpowiedź ma najwyżej
//! [`MIRRORBOARDS_MESSAGE_LIMIT`] bajtów, ścieżka dowodu najwyżej `proof::MAX_DEPTH` operacji,
//! dowody liczą się poza wątkami asynchronicznymi, a o tożsamość o numerze spoza łańcucha
//! (nie mniejszym niż następny wolny numer) strażnik węzła nie pyta.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::header::{COMMIT_LIMIT, Header};
use aura_chain_sdk::mirrorlink::{self, Aged, CurrentRootError};
use aura_chain_sdk::proto::aura::mirrorlink::v1::{CurrentRoot, Root};
use buffa::Message;
use connectrpc::Protocol;
use connectrpc::client::{ClientConfig, Http2Connection, SharedHttp2Connection};
use mirrorboards_chain_sdk::chain::Proven;
use mirrorboards_chain_sdk::delegation::Revocation;
use mirrorboards_chain_sdk::identity::{
    REVOKED_VALUE, STORE_KEY, identity_key, name_key, numbers_key, revocation_key,
};
use mirrorboards_chain_sdk::proof;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity;

/// Domyślny odstęp pobrań korzenia z aury w tle: odstęp kroków updatera kopii na localnecie.
pub const ROOT_REFRESH: Duration = Duration::from_secs(3);

/// Najdalsza przyszłość czasu nagłówka (aury i Mirrorboards) według zegara strażnika:
/// `max_clock_drift` klienta Mirrorboards w aurze (E5), ta sama stała co w SDK.
pub use aura_chain_sdk::mirrorlink::MAX_CLOCK_DRIFT;

/// Najwięcej odczytów w pamięci jednego korzenia; kolejne idą do węzła bez zapisu.
pub const READS_PER_ROOT: usize = 4096;

/// Najwięcej bajtów jednej odpowiedzi węzła Mirrorboards. Wpis tożsamości z dowodem ma kilka
/// kilobajtów; więcej to węzeł, który kłamie.
pub const MIRRORBOARDS_MESSAGE_LIMIT: usize = 64 * 1024;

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

/// Stan łańcucha Mirrorboards dla strażnika: widok na jednej wysokości na każde wywołanie.
pub trait Ledger: Send + Sync + 'static {
    /// Widok jednego wywołania.
    type View: View;

    /// Widok na świeżym stanie łańcucha.
    fn view(&self) -> impl Future<Output = Result<Self::View, LedgerError>> + Send;

    /// Na jakim stanie strażnik sprawdza teraz wywołania; błąd, gdy nie ma żywego korzenia.
    /// Bez pytania węzłów: to, co strażnik już ma.
    fn standing(&self) -> Result<Standing, LedgerError>;
}

impl<L: Ledger> Ledger for Arc<L> {
    type View = L::View;

    fn view(&self) -> impl Future<Output = Result<Self::View, LedgerError>> + Send {
        L::view(self)
    }

    fn standing(&self) -> Result<Standing, LedgerError> {
        L::standing(self)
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
}

/// Odczyty stanu łańcucha na jednej wysokości.
pub trait View: Send + Sync + 'static {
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

    /// Koniec życia widoku: po nim to, co widok przeczytał, już nie wystarcza do przepuszczenia
    /// wywołania.
    fn expires(&self) -> Expiry;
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

    /// Chwila końca według zegara strażnika.
    pub fn at(&self) -> i128 {
        self.at
    }

    /// Czy koniec minął, gdy zegar strażnika wskazuje `now`.
    pub fn passed(&self, now: i128) -> bool {
        now > self.at || self.since.elapsed() > self.life || self.ended.load(Ordering::SeqCst)
    }
}

/// Węzeł aury: najnowszy nagłówek (strażnik mu ufa) i wpisy magazynów aury z dowodem.
pub trait Aura: Send + Sync + 'static {
    /// Najnowszy nagłówek aury.
    fn header(&self) -> impl Future<Output = Result<Header, LedgerError>> + Send;

    /// Wpis pod kluczem `key` magazynu aury `store` na wysokości `height`, z dowodem.
    fn proven(
        &self,
        store: &str,
        key: &[u8],
        height: i64,
    ) -> impl Future<Output = Result<Proven, LedgerError>> + Send;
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

/// Zegar strażnika.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Stan łańcucha z kopii nagłówków w aurze i wpisów z dowodem z węzła Mirrorboards.
pub struct ProvenLedger<A, M> {
    aura: A,
    mirrorboards: Arc<M>,
    chain_id: String,
    installation: String,
    refresh: Duration,
    clock: Clock,
    current: Mutex<Current>,
    fetching: tokio::sync::Mutex<()>,
}

/// Ostatnie, co strażnik wie z aury.
struct Current {
    /// Najwyższa wysokość nagłówka aury, z którego strażnik przyjął stan (korzeń albo jego brak);
    /// nie cofa się.
    aura_height: u64,
    /// Ostatni przyjęty korzeń: klient i wysokość nagłówka Mirrorboards; nie cofa się w tym samym
    /// kliencie, także po okresie bez korzenia.
    last_root: Option<(String, u64)>,
    /// Korzeń do odczytów albo powód, dla którego go nie ma.
    snapshot: Result<Arc<Snapshot>, String>,
}

/// Przypięcie z rekordu, któremu strażnik służy.
struct Pinned {
    client_id: String,
    max_age_seconds: u64,
    root: Root,
}

/// Wynik pobrania z aury, które przeszło dowód: korzeń albo udowodniony stan bez korzenia.
enum Fetched {
    Root(Snapshot),
    /// Aura dowodzi stanu, z którego korzeń nie służy (klient nieaktywny albo przypięcie, które
    /// strażnik odrzuca): ostatni korzeń przestaje służyć od razu, a nie z limitem wieku.
    Gone {
        aura_height: u64,
        reason: String,
    },
}

impl Fetched {
    fn aura_height(&self) -> u64 {
        match self {
            Self::Root(snapshot) => snapshot.aura_height,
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

/// Korzeń z aury z odczytami sprawdzonymi na nim.
struct Snapshot {
    /// Wysokość nagłówka aury, z którego jest korzeń.
    aura_height: u64,
    /// Przypięty klient, z którego jest korzeń.
    client_id: String,
    /// Wysokość nagłówka Mirrorboards; dowody są z wysokości o jeden niższej.
    height: u64,
    /// Czas nagłówka Mirrorboards, w nanosekundach od epoki Unix.
    time: u64,
    root: Vec<u8>,
    /// Koniec życia: wcześniejszy z czasów nagłówków aury i Mirrorboards + limit wieku.
    expires: Expiry,
    reads: Mutex<HashMap<Vec<u8>, Option<Vec<u8>>>>,
}

impl<A: Aura, M: Mirrorboards> ProvenLedger<A, M> {
    /// Stan łańcucha Mirrorboards `chain_id` z bieżącego korzenia w aurze instalacji
    /// `installation` (chain-id aury) z węzła `aura` i z węzła `mirrorboards`, z zegarem
    /// systemowym; korzeń pobiera [`Self::keep_fresh`] co `refresh`.
    pub fn new(
        aura: A,
        mirrorboards: M,
        chain_id: &str,
        installation: &str,
        refresh: Duration,
    ) -> Self {
        Self::with_clock(
            aura,
            mirrorboards,
            chain_id,
            installation,
            refresh,
            Arc::new(SystemTime::now),
        )
    }

    /// To samo z zegarem `clock`.
    pub fn with_clock(
        aura: A,
        mirrorboards: M,
        chain_id: &str,
        installation: &str,
        refresh: Duration,
        clock: Clock,
    ) -> Self {
        Self {
            aura,
            mirrorboards: Arc::new(mirrorboards),
            chain_id: chain_id.to_owned(),
            installation: installation.to_owned(),
            refresh,
            clock,
            current: Mutex::new(Current {
                aura_height: 0,
                last_root: None,
                snapshot: Err("no root from aura yet".to_owned()),
            }),
            fetching: tokio::sync::Mutex::new(()),
        }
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
    /// zależy od dzwoniących.
    pub async fn keep_fresh(self: Arc<Self>, timeout: Duration) {
        let mut ticks = tokio::time::interval(self.refresh);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let result = tokio::time::timeout(timeout, self.refresh_now())
                .await
                .unwrap_or_else(|_| Err(error(format!("aura did not answer in {timeout:?}"))));
            if let Err(failure) = result {
                tracing::warn!(%failure, "no fresh root from aura");
            }
        }
    }

    /// Pobiera i sprawdza korzeń teraz; jedno pobranie naraz. Błąd pobrania (węzeł, czas,
    /// dowód) zostawia ostatni korzeń do końca jego życia; udowodniony stan bez korzenia kończy go
    /// od razu.
    pub async fn refresh_now(&self) -> Result<(), LedgerError> {
        let _fetching = self.fetching.lock().await;
        let fetched = self.fetch().await?;
        let mut current = self.current.lock().expect("the root lock is not poisoned");

        // Nagłówek aury nie cofa się: niższy to węzeł, który się myli albo kłamie.
        let aura_height = fetched.aura_height();
        if aura_height < current.aura_height {
            return Err(error(format!(
                "aura gave the header of height {aura_height} after the header of height {}",
                current.aura_height
            )));
        }

        match fetched {
            Fetched::Gone { reason, .. } => {
                if let Ok(snapshot) = &current.snapshot {
                    snapshot.expires.end();
                }
                current.aura_height = aura_height;
                current.snapshot = Err(reason.clone());
                Err(error(reason))
            }
            Fetched::Root(snapshot) => {
                // Korzeń tego samego klienta nie cofa się. Nowy klient (po odpięciu i przypięciu)
                // zaczyna od swojej wysokości.
                if let Some((client_id, height)) = &current.last_root
                    && *client_id == snapshot.client_id
                    && snapshot.height < *height
                {
                    return Err(error(format!(
                        "aura gave the root of height {} of client {} after the root of height {height}",
                        snapshot.height, snapshot.client_id
                    )));
                }
                current.aura_height = aura_height;
                current.last_root = Some((snapshot.client_id.clone(), snapshot.height));
                current.snapshot = Ok(Arc::new(snapshot));
                Ok(())
            }
        }
    }

    /// Ostatni korzeń, gdy jeszcze żyje.
    fn snapshot(&self) -> Result<Arc<Snapshot>, LedgerError> {
        let now = self.now();
        let current = self.current.lock().expect("the root lock is not poisoned");
        match &current.snapshot {
            Err(reason) => Err(error(reason.clone())),
            Ok(snapshot) if snapshot.expires.passed(now) => Err(error(format!(
                "the last root from aura (Mirrorboards header {}) passed the age limit by the guard's clock",
                snapshot.height
            ))),
            Ok(snapshot) => Ok(Arc::clone(snapshot)),
        }
    }

    /// Pobiera nagłówek aury i bieżący korzeń z dowodem i sprawdza je zegarem strażnika.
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

        match self.pinned(record) {
            Ok(pinned) => self.fresh(&header, pinned).map(Fetched::Root),
            Err(reason) => gone(&reason),
        }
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
    fn fresh(&self, header: &Header, pinned: Pinned) -> Result<Snapshot, LedgerError> {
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

        Ok(Snapshot {
            aura_height: header.height,
            client_id,
            height: root.revision_height,
            time: root.timestamp,
            root: root.root,
            expires: Expiry::new(expires, now),
            reads: Mutex::new(HashMap::new()),
        })
    }
}

impl<A: Aura, M: Mirrorboards> Ledger for ProvenLedger<A, M> {
    type View = ProvenView<M>;

    async fn view(&self) -> Result<ProvenView<M>, LedgerError> {
        Ok(ProvenView {
            snapshot: self.snapshot()?,
            mirrorboards: Arc::clone(&self.mirrorboards),
            clock: Arc::clone(&self.clock),
        })
    }

    fn standing(&self) -> Result<Standing, LedgerError> {
        let snapshot = self.snapshot()?;
        // Obie wysokości nagłówków są co najmniej 2 (`fetch`, `pinned`).
        Ok(Standing {
            installation: self.installation.clone(),
            aura_height: snapshot.aura_height - 1,
            chain_id: self.chain_id.clone(),
            mirrorboards_height: snapshot.height - 1,
            mirrorboards_time: snapshot.time,
        })
    }
}

/// Widok jednego wywołania na jednym korzeniu z aury.
pub struct ProvenView<M> {
    snapshot: Arc<Snapshot>,
    mirrorboards: Arc<M>,
    clock: Clock,
}

impl<M> std::fmt::Debug for ProvenView<M> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvenView")
            .field("height", &self.snapshot.height)
            .finish_non_exhaustive()
    }
}

impl<M: Mirrorboards> ProvenView<M> {
    /// Wysokość nagłówka, którego korzeniem widok sprawdza dowody.
    pub fn height(&self) -> u64 {
        self.snapshot.height
    }

    /// Błąd, gdy nagłówek widoku przekroczył limit wieku według zegara strażnika.
    fn alive(&self) -> Result<(), LedgerError> {
        if self.snapshot.expires.passed(nanos((self.clock)())) {
            return Err(error(format!(
                "the Mirrorboards header {} passed the age limit by the guard's clock",
                self.snapshot.height
            )));
        }
        Ok(())
    }

    /// Wartość klucza `key` magazynu tożsamości, sprawdzona dowodem; `None`, gdy klucza nie ma.
    async fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, LedgerError> {
        let snapshot = &self.snapshot;
        self.alive()?;

        if let Some(value) = snapshot
            .reads
            .lock()
            .expect("the reads lock is not poisoned")
            .get(key)
        {
            return Ok(value.clone());
        }

        let height =
            i64::try_from(snapshot.height - 1).map_err(|_| error("a height beyond i64"))?;
        let proven = self.mirrorboards.proven(key, height).await?;
        // Skróty dowodu liczą się poza wątkami asynchronicznymi: długi dowód nie wstrzymuje innych
        // wywołań.
        let root = snapshot.root.clone();
        let owned = key.to_vec();
        let value = proven.value.clone();
        let checked = tokio::task::spawn_blocking(move || {
            if value.is_empty() {
                proof::verify_non_membership(&root, STORE_KEY, &proven.ops, &owned)
            } else {
                proof::verify_membership(&root, STORE_KEY, &proven.ops, &owned, &value)
            }
        })
        .await
        .map_err(|_| error("the check of a proof stopped"))?;
        checked.map_err(|invalid| {
            tracing::warn!(%invalid, height, "the Mirrorboards node gave an entry its proof does not prove");
            error(format!("the Mirrorboards node gave an invalid proof: {invalid}"))
        })?;
        // Odczyt i sprawdzenie trwały: nagłówek mógł w tym czasie przekroczyć limit wieku.
        self.alive()?;

        let value = (!proven.value.is_empty()).then_some(proven.value);
        let mut reads = snapshot
            .reads
            .lock()
            .expect("the reads lock is not poisoned");
        if reads.len() < READS_PER_ROOT {
            reads.insert(key.to_vec(), value.clone());
        }

        Ok(value)
    }
}

impl<M: Mirrorboards> View for ProvenView<M> {
    async fn identity_by_number(&self, number: u64) -> Result<Option<Identity>, LedgerError> {
        // Numer spoza łańcucha (niesprawdzony numer z delegacji) kosztuje jeden odczyt na korzeń,
        // wspólny dla wszystkich numerów, nie odczyt na numer.
        let next = match self.read(&numbers_key()).await? {
            None => 0,
            Some(value) => u64::from_be_bytes(
                value
                    .as_slice()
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
            .as_slice()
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
            Some(value) if value == REVOKED_VALUE => Ok(Revocation::Revoked),
            Some(_) => Err(error("a proven revocation with an unknown value")),
        }
    }

    fn expires(&self) -> Expiry {
        self.snapshot.expires.clone()
    }
}

/// Najwięcej bajtów jednej odpowiedzi gRPC węzła aury: bieżący korzeń z dowodem ma kilka
/// kilobajtów; więcej to węzeł, który się myli.
pub const AURA_MESSAGE_LIMIT: usize = 64 * 1024;

/// Węzeł aury: nagłówek przez CometBFT RPC (`/commit`, HTTP/1.1), wpisy z dowodem przez gRPC.
#[derive(Debug)]
pub struct AuraNode {
    chain: aura_chain_sdk::chain::Chain<SharedHttp2Connection>,
    rpc: std::net::SocketAddr,
}

impl AuraNode {
    /// Klient węzła pod adresem gRPC `uri` i adresem CometBFT RPC `rpc`; łączy się przy każdym
    /// nagłówku i przy pierwszym wpisie oraz po zerwaniu.
    pub fn new(uri: http::Uri, rpc: std::net::SocketAddr) -> Self {
        let connection = Http2Connection::lazy_plaintext(uri.clone()).shared(16);
        Self {
            chain: aura_chain_sdk::chain::Chain::new(
                connection,
                ClientConfig::new(uri)
                    .with_protocol(Protocol::Grpc)
                    .with_default_max_message_size(AURA_MESSAGE_LIMIT),
            ),
            rpc,
        }
    }

    /// Bajty odpowiedzi `GET /commit` węzła, najwyżej [`COMMIT_LIMIT`] (dłuższa jest odrzucana
    /// bez czytania reszty).
    async fn commit(&self) -> Result<Vec<u8>, LedgerError> {
        let failed = |text: &str, failure: &dyn std::fmt::Display| {
            error(format!("aura RPC {}: {text}: {failure}", self.rpc))
        };
        let stream = tokio::net::TcpStream::connect(self.rpc)
            .await
            .map_err(|failure| failed("connect", &failure))?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|failure| failed("handshake", &failure))?;
        // hyper kończy połączenie, gdy giną nadawca i odpowiedź: z tym wywołaniem, także przy
        // błędzie i przy limicie czasu, który porzuca wywołanie.
        tokio::spawn(connection);

        let request = http::Request::get("/commit")
            .header(http::header::HOST, self.rpc.to_string())
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("a static request");
        let response = sender
            .send_request(request)
            .await
            .map_err(|failure| failed("request", &failure))?;
        if response.status() != http::StatusCode::OK {
            return Err(error(format!(
                "aura RPC {}: status {}",
                self.rpc,
                response.status()
            )));
        }

        let body = http_body_util::Limited::new(response.into_body(), COMMIT_LIMIT);
        let bytes = http_body_util::BodyExt::collect(body)
            .await
            .map_err(|failure| failed("body", &failure))?
            .to_bytes();

        Ok(bytes.to_vec())
    }
}

impl Aura for AuraNode {
    async fn header(&self) -> Result<Header, LedgerError> {
        let body = self.commit().await?;
        aura_chain_sdk::header::parse_commit(&body).map_err(|failure| error(failure.to_string()))
    }

    async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.chain
            .proven(store, key, height)
            .await
            .map_err(|failure| error(format!("aura: {failure}")))
    }
}

/// Węzeł Mirrorboards przez gRPC.
#[derive(Debug)]
pub struct MirrorboardsNode {
    chain: mirrorboards_chain_sdk::chain::Chain<SharedHttp2Connection>,
}

impl MirrorboardsNode {
    /// Klient węzła pod adresem gRPC `uri`; łączy się przy pierwszym pytaniu i po zerwaniu.
    pub fn new(uri: http::Uri) -> Self {
        let connection = Http2Connection::lazy_plaintext(uri.clone()).shared(16);
        Self {
            chain: mirrorboards_chain_sdk::chain::Chain::new(
                connection,
                ClientConfig::new(uri)
                    .with_protocol(Protocol::Grpc)
                    .with_default_max_message_size(MIRRORBOARDS_MESSAGE_LIMIT),
            ),
        }
    }
}

impl Mirrorboards for MirrorboardsNode {
    async fn proven(&self, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.chain
            .proven(STORE_KEY, key, height)
            .await
            .map_err(|failure| error(format!("Mirrorboards: {failure}")))
    }
}

/// Chwila w nanosekundach od epoki.
fn nanos(time: SystemTime) -> i128 {
    let since = time
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970");
    i128::try_from(since.as_nanos()).expect("the clock fits in i128")
}
