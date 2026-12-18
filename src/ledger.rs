//! Stan łańcucha Mirrorboards, który czyta strażnik: tożsamość po numerze i po nazwie i odwołanie
//! delegacji, z kopii nagłówków Mirrorboards w aurze (FW-11, `mirrorlink`).
//!
//! [`ProvenLedger`] bierze z węzła aury korzeń najnowszego nagłówka Mirrorboards przypiętego
//! klienta i parametry przypięcia, a z węzła Mirrorboards wpisy magazynu tożsamości z dowodem
//! z wysokości o jeden niższej. Węzłowi aury ufa (węzeł własnej instalacji); węzłowi
//! Mirrorboards nie ufa: wpis bez dowodu względem korzenia z aury nie przechodzi.
//!
//! Wszystkie odczyty jednego wywołania idą przez jeden [`View`], czyli na jednej wysokości.
//! Korzeń żyje w pamięci najwyżej [`ProvenLedger::refresh`] od pobrania i nigdy po
//! `czas nagłówka + max_age` według zegara strażnika; odczyty sprawdzone na korzeniu żyją razem
//! z nim. Korzeń i przypięcie przychodzą z aury jedną odpowiedzią, a korzeń tego samego klienta
//! nigdy nie cofa się do niższej wysokości.
//!
//! Węzeł Mirrorboards, który kłamie, nie obciąża strażnika bez granic: odpowiedź ma najwyżej
//! [`MIRRORBOARDS_MESSAGE_LIMIT`] bajtów, ścieżka dowodu najwyżej `proof::MAX_DEPTH` operacji,
//! dowody liczą się poza wątkami asynchronicznymi, a o tożsamość o numerze spoza łańcucha
//! (nie mniejszym niż następny wolny numer) strażnik węzła nie pyta.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::chain::PinnedRoot;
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

/// Domyślny odstęp pobrań korzenia z aury: odstęp kroków updatera kopii na localnecie.
pub const ROOT_REFRESH: Duration = Duration::from_secs(3);

/// Najdalsza przyszłość czasu nagłówka według zegara strażnika: `max_clock_drift` klienta
/// Mirrorboards w aurze (E5). Nagłówek dalej w przyszłości byłby świeży dłużej niż limit wieku.
pub const MAX_CLOCK_DRIFT: Duration = Duration::from_secs(20);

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

    /// Koniec życia widoku w nanosekundach od epoki według zegara strażnika: po nim to, co widok
    /// przeczytał, już nie wystarcza do przepuszczenia wywołania.
    fn expires(&self) -> i128;
}

/// Węzeł aury: kopia nagłówków Mirrorboards. Strażnik mu ufa.
pub trait Aura: Send + Sync + 'static {
    /// Korzeń najnowszego nagłówka Mirrorboards przypiętego klienta z przypięciem, z jednej
    /// odpowiedzi.
    fn latest(&self) -> impl Future<Output = Result<PinnedRoot, LedgerError>> + Send;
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
    refresh: Duration,
    clock: Clock,
    current: Mutex<Option<Arc<Snapshot>>>,
    fetching: tokio::sync::Mutex<()>,
}

impl<A, M> std::fmt::Debug for ProvenLedger<A, M> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvenLedger")
            .field("chain_id", &self.chain_id)
            .field("refresh", &self.refresh)
            .finish_non_exhaustive()
    }
}

/// Korzeń z aury z odczytami sprawdzonymi na nim.
struct Snapshot {
    /// Przypięty klient, z którego jest korzeń.
    client_id: String,
    /// Wysokość nagłówka; dowody są z wysokości o jeden niższej.
    height: u64,
    root: Vec<u8>,
    /// Pobranie z aury, w nanosekundach zegara strażnika.
    fetched: i128,
    /// Koniec życia: czas nagłówka + limit wieku, w nanosekundach.
    expires: i128,
    reads: Mutex<HashMap<Vec<u8>, Option<Vec<u8>>>>,
}

impl<A: Aura, M: Mirrorboards> ProvenLedger<A, M> {
    /// Stan łańcucha `chain_id` z kopii w aurze `aura` i z węzła `mirrorboards`, z zegarem
    /// systemowym.
    pub fn new(aura: A, mirrorboards: M, chain_id: &str, refresh: Duration) -> Self {
        Self::with_clock(
            aura,
            mirrorboards,
            chain_id,
            refresh,
            Arc::new(SystemTime::now),
        )
    }

    /// To samo z zegarem `clock`.
    pub fn with_clock(
        aura: A,
        mirrorboards: M,
        chain_id: &str,
        refresh: Duration,
        clock: Clock,
    ) -> Self {
        Self {
            aura,
            mirrorboards: Arc::new(mirrorboards),
            chain_id: chain_id.to_owned(),
            refresh,
            clock,
            current: Mutex::new(None),
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    /// Odstęp pobrań korzenia.
    pub fn refresh(&self) -> Duration {
        self.refresh
    }

    fn now(&self) -> i128 {
        nanos((self.clock)())
    }

    /// Korzeń w pamięci, gdy jeszcze nie trzeba pobrać nowego.
    fn kept(&self) -> Option<Arc<Snapshot>> {
        let now = self.now();
        let current = self.current.lock().expect("the root lock is not poisoned");
        current
            .as_ref()
            .filter(|snapshot| {
                now < snapshot.fetched
                    + i128::try_from(self.refresh.as_nanos()).unwrap_or(i128::MAX)
                    && now <= snapshot.expires
            })
            .cloned()
    }

    async fn snapshot(&self) -> Result<Arc<Snapshot>, LedgerError> {
        if let Some(snapshot) = self.kept() {
            return Ok(snapshot);
        }

        // Jedno pobranie naraz: wywołania, które czekały, biorą korzeń z niego.
        let _fetching = self.fetching.lock().await;
        if let Some(snapshot) = self.kept() {
            return Ok(snapshot);
        }

        let snapshot = Arc::new(self.fetch().await?);
        let mut current = self.current.lock().expect("the root lock is not poisoned");
        // Korzeń tego samego klienta nie cofa się: niższy to węzeł aury, który się myli albo
        // kłamie. Nowy klient (po odpięciu i przypięciu) zaczyna od swojej wysokości.
        if let Some(previous) = current.as_ref()
            && previous.client_id == snapshot.client_id
            && snapshot.height < previous.height
        {
            return Err(error(format!(
                "aura gave the root of height {} of client {} after the root of height {}",
                snapshot.height, snapshot.client_id, previous.height
            )));
        }
        *current = Some(Arc::clone(&snapshot));

        Ok(snapshot)
    }

    /// Pobiera korzeń z przypięciem z aury i sprawdza go zegarem strażnika.
    async fn fetch(&self) -> Result<Snapshot, LedgerError> {
        let PinnedRoot { root, params } = self.aura.latest().await?;
        if params.client_id.is_empty() {
            return Err(error("aura pins no Mirrorboards client"));
        }
        if params.chain_id != self.chain_id {
            return Err(error(format!(
                "aura pins a client of chain {:?}, not {:?}",
                params.chain_id, self.chain_id
            )));
        }
        if params.max_age_seconds == 0 {
            return Err(error("the pin has no age limit"));
        }

        if root.revision_height < 2 {
            return Err(error(
                "the root is of a height without a proven height below it",
            ));
        }
        if root.root.len() != 32 {
            return Err(error("the root is not 32 bytes"));
        }

        let now = self.now();
        let time = i128::from(root.timestamp);
        let limit = i128::from(params.max_age_seconds) * 1_000_000_000;
        if time > now + i128::try_from(MAX_CLOCK_DRIFT.as_nanos()).expect("the drift fits") {
            return Err(error(format!(
                "the Mirrorboards header {} is from the future by the guard's clock",
                root.revision_height
            )));
        }
        if now - time > limit {
            return Err(error(format!(
                "the Mirrorboards header {} is older than the age limit by the guard's clock",
                root.revision_height
            )));
        }

        Ok(Snapshot {
            client_id: params.client_id,
            height: root.revision_height,
            root: root.root,
            fetched: now,
            expires: time + limit,
            reads: Mutex::new(HashMap::new()),
        })
    }
}

impl<A: Aura, M: Mirrorboards> Ledger for ProvenLedger<A, M> {
    type View = ProvenView<M>;

    async fn view(&self) -> Result<ProvenView<M>, LedgerError> {
        Ok(ProvenView {
            snapshot: self.snapshot().await?,
            mirrorboards: Arc::clone(&self.mirrorboards),
            clock: Arc::clone(&self.clock),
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
        if nanos((self.clock)()) > self.snapshot.expires {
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

    fn expires(&self) -> i128 {
        self.snapshot.expires
    }
}

/// Węzeł aury przez gRPC.
#[derive(Debug)]
pub struct AuraNode {
    chain: aura_chain_sdk::chain::Chain<SharedHttp2Connection>,
}

impl AuraNode {
    /// Klient węzła pod adresem gRPC `uri`; łączy się przy pierwszym pytaniu i po zerwaniu.
    pub fn new(uri: http::Uri) -> Self {
        let connection = Http2Connection::lazy_plaintext(uri.clone()).shared(16);
        Self {
            chain: aura_chain_sdk::chain::Chain::new(
                connection,
                ClientConfig::new(uri).with_protocol(Protocol::Grpc),
            ),
        }
    }
}

impl Aura for AuraNode {
    async fn latest(&self) -> Result<PinnedRoot, LedgerError> {
        self.chain
            .mirrorboards_root()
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
