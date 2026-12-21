//! Lekki klient aury strażnika (FW-296): nagłówek aury, względem którego strażnik dowodzi stanu,
//! jest sprawdzony podpisami walidatorów od punktu kontrolnego instalacji, a nie wzięty od węzła.
//!
//! [`Follower`] biegnie na własnym wątku z własnym runtime'em tokio (pobieranie, parsowanie
//! i podpisy nie zabierają wątków toru wywołań) i oddaje najnowszy zaufany [`Header`] przez kanał
//! [`Latest`]; ledger bierze z niego nagłówek L każdego odświeżenia korzenia.
//!
//! Wejście zawsze od punktu kontrolnego z koperty (składa ją `x deploy` z konfiguracji instalacji
//! sprawdzonej podpisem operatora, FW-298; na localnecie axmx; strażnik nie pobiera punktu sam):
//! nagłówek o skrócie punktu z podpisami, a okres zaufania z dowodu parametrów staking na h−1
//! względem AppHash punktu, zanim cokolwiek pójdzie w przód (W1: nigdy aktualizacja z okresem
//! domyślnym). Plik [`TRUST_FILE`] nie jest punktem zaufania (W2): niesie tylko wysokość i skrót
//! nagłówka, któremu strażnik już ufał, a gdy jest wyżej od punktu, łańcuch od punktu musi mieć
//! na tej wysokości ten sam skrót.
//!
//! Odświeżenie co [`Following::refresh`]: najnowsza wysokość węzła, aktualizacja z bisekcją
//! w terminie [`Following::timeout`] i budżecie [`TRUST_BUDGET`] (postęp zostaje po każdym
//! przyjętym bloku), potem dowód parametrów staking na L−1 względem AppHash nowego L: dopiero
//! z nim L idzie do ledgera i okres zaufania z tego dowodu obowiązuje następne odświeżenie (S5).
//! Po odmowie podpisów albo limitów odstęp rośnie do [`MAX_BACKOFF`]; odmowa podpisów to
//! ostrzeżenie (możliwy atak). Zaufanie, które wygasło, daje ledgerowi odmowę z poleceniem
//! nowego punktu. Stan idzie na dysk co [`SAVE_STEP`] bloków i przy zmianie zbioru walidatorów;
//! błąd zapisu nie zatrzymuje strażnika.

use std::cell::Cell;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use aura_chain_sdk::comet::{CometError, Fetch, Source};
use aura_chain_sdk::light::{
    Checkpoint, LightError, STAKING_PARAMS_KEY, STAKING_STORE, TrustPeriod, Trusted, UnbondingError,
};
use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use mirrorboards_chain_sdk::proof::Proven;
use serde::{Deserialize, Serialize};
use tendermint::Time;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::ledger::Clock;
use crate::state::{StateDir, StateError};

/// Nazwa pliku stanu zaufania w katalogu stanu strażnika.
pub const TRUST_FILE: &str = "trust.json";

/// Najwięcej bajtów odpowiedzi węzła na jedno odświeżenie lekkiego klienta strażnika; mniej niż
/// `comet::UPDATE_BUDGET`, bo postęp zostaje, a następne odświeżenie idzie dalej.
pub const TRUST_BUDGET: usize = 16 * 1024 * 1024;

/// Co ile bloków zaufany stan idzie na dysk (poza zmianą zbioru walidatorów).
pub const SAVE_STEP: u64 = 64;

/// Najdłuższy odstęp odświeżeń po odmowie podpisów albo limitów.
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Najwięcej bajtów pliku stanu zaufania (instalacja, wysokość i skrót mieszczą się z zapasem).
const MAX_TRUST_FILE_BYTES: u64 = 4096;

/// Nagłówek aury, któremu ufa lekki klient strażnika: to, czego ledger potrzebuje do dowodów.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Chain-id aury.
    pub chain_id: String,
    /// Wysokość nagłówka.
    pub height: u64,
    /// Czas nagłówka w nanosekundach od epoki Unix.
    pub time: i128,
    /// AppHash nagłówka: korzeń stanu po bloku o jeden niższym.
    pub app_hash: Vec<u8>,
}

impl Header {
    fn of(trusted: &Trusted) -> Self {
        Self {
            chain_id: trusted.chain_id().to_owned(),
            height: trusted.height(),
            time: trusted.time().unix_timestamp_nanos(),
            app_hash: trusted.app_hash().to_vec(),
        }
    }
}

/// Najnowszy zaufany nagłówek aury albo powód, dla którego go nie ma.
pub type Latest = watch::Receiver<Result<Header, String>>;

/// Dowód parametrów modułu staking aury na wysokości `height` (wpis [`STAKING_PARAMS_KEY`]
/// magazynu [`STAKING_STORE`] z dowodem).
pub trait Params: Send + Sync + 'static {
    /// Wpis parametrów z dowodem na wysokości `height`.
    fn params(&self, height: i64) -> impl Future<Output = Result<Proven, String>> + Send;
}

/// Węzeł aury przez gRPC: parametry staking z dowodem.
#[derive(Debug)]
pub struct ParamsNode {
    chain: aura_chain_sdk::chain::Chain<SharedHttp2Connection>,
}

impl ParamsNode {
    /// Klient węzła pod adresem gRPC `uri`; łączy się przy pierwszym pytaniu i po zerwaniu.
    pub fn new(uri: http::Uri) -> Self {
        let connection = Http2Connection::lazy_plaintext(uri.clone()).shared(4);
        Self {
            chain: aura_chain_sdk::chain::Chain::new(
                connection,
                mirrorboards_chain_sdk::chain::node_config(uri, crate::ledger::AURA_MESSAGE_LIMIT),
            ),
        }
    }
}

impl Params for ParamsNode {
    async fn params(&self, height: i64) -> Result<Proven, String> {
        self.chain
            .proven(STAKING_STORE, &STAKING_PARAMS_KEY, height)
            .await
            .map_err(|failure| format!("aura: {failure}"))
    }
}

/// Ustawienia lekkiego klienta strażnika.
#[derive(Debug, Clone)]
pub struct Following {
    /// Punkt kontrolny instalacji z koperty.
    pub checkpoint: Checkpoint,
    /// Odstęp odświeżeń.
    pub refresh: Duration,
    /// Termin jednej aktualizacji z bisekcją.
    pub timeout: Duration,
}

/// Lekki klient strażnika nie może dalej działać: strażnik nie wstaje albo kończy.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// Katalog stanu odmówił odczytu.
    #[error(transparent)]
    State(#[from] StateError),
    /// Plik stanu zaufania jest, ale nie jest stanem zaufania strażnika.
    #[error("the trust state {path} is damaged ({reason}); the guard does not start on it")]
    Damaged {
        /// Plik.
        path: std::path::PathBuf,
        /// Co jest nie tak.
        reason: String,
    },
    /// Punkt z koperty nie jest nagłówkiem swojej wysokości albo łańcuch od niego przeczy
    /// zapisanemu stanowi.
    #[error("the header of height {height} conflicts with what the guard trusts: {reason}")]
    Conflict {
        /// Wysokość nagłówka.
        height: u64,
        /// Co się nie zgadza.
        reason: String,
    },
    /// Punkt z koperty wyszedł z okresu zaufania (zapisany stan tego nie zmienia).
    #[error(
        "the checkpoint of height {height} is past its trust period; the guard needs a fresh checkpoint"
    )]
    Expired {
        /// Wysokość punktu.
        height: u64,
    },
}

/// Zaufany nagłówek z okresem zaufania z dowodu parametrów staking.
#[derive(Debug, Clone)]
struct Accepted {
    trusted: Trusted,
    period: TrustPeriod,
}

/// Plik stanu zaufania: instalacja, wysokość i skrót nagłówka, któremu strażnik już ufał. To nie
/// jest punkt zaufania (W2): zaufanie zawsze wychodzi od punktu z koperty, a plik tylko mówi, jaki
/// skrót łańcuch od punktu musi mieć na tej wysokości.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    installation: String,
    height: u64,
    #[serde(with = "hex::serde")]
    hash: [u8; 32],
}

/// Błąd jednego kroku lekkiego klienta, po którym klient próbuje dalej.
#[derive(Debug, thiserror::Error)]
enum Transient {
    #[error(transparent)]
    Comet(#[from] CometError),
    #[error(transparent)]
    Light(#[from] LightError),
    #[error("the staking params of aura at height {height}: {reason}")]
    Params { height: u64, reason: String },
    #[error("the staking params of aura at height {height}: {error}")]
    Unbonding { height: u64, error: UnbondingError },
}

impl Transient {
    /// Odmowa podpisów, dowodu albo limitów: odstęp rośnie, a odmowa treści to ostrzeżenie.
    fn refused(&self) -> bool {
        matches!(
            self,
            Self::Comet(
                CometError::Invalid { .. }
                    | CometError::TooLarge { .. }
                    | CometError::Budget { .. }
                    | CometError::Light(_)
            ) | Self::Light(_)
                | Self::Unbonding { .. }
        )
    }
}

/// Start się nie udał: błąd trwały albo taki, po którym klient próbuje znowu.
enum Start {
    Fatal(TrustError),
    Again(Transient),
}

impl From<TrustError> for Start {
    fn from(error: TrustError) -> Self {
        Self::Fatal(error)
    }
}

impl From<Transient> for Start {
    fn from(error: Transient) -> Self {
        Self::Again(error)
    }
}

/// Zapisany stan: wysokość i skrót zbioru następnego.
type Mark = (u64, tendermint::Hash);

/// Lekki klient strażnika.
pub struct Follower<F, P> {
    source: Source<F>,
    params: P,
    installation: String,
    following: Following,
    state: Arc<StateDir>,
    clock: Clock,
    latest: watch::Sender<Result<Header, String>>,
    /// Front bisekcji z aktualizacji, której skończył się termin albo budżet: następna celuje
    /// w niego, a nie od nowa w czubek (M3 przeglądu).
    frontier: Cell<Option<u64>>,
    /// Czas i okres zaufania punktu, od którego klient wszedł: ostrzeżenie, zanim restart będzie
    /// potrzebował nowego punktu.
    entry: Cell<Option<(Time, TrustPeriod)>>,
}

impl<F, P> std::fmt::Debug for Follower<F, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Follower")
            .field("installation", &self.installation)
            .field("following", &self.following)
            .finish_non_exhaustive()
    }
}

impl<F: Fetch, P: Params> Follower<F, P> {
    /// Lekki klient instalacji `installation` (chain-id aury) z nagłówkami od `fetch` (CometBFT
    /// RPC węzła aury, w produkcji `comet::HttpFetch`), parametrami od `params`, stanem w `state`
    /// i zegarem `clock`, który oddaje nagłówki do `latest`.
    pub fn new(
        fetch: F,
        params: P,
        installation: String,
        following: Following,
        state: Arc<StateDir>,
        clock: Clock,
        latest: watch::Sender<Result<Header, String>>,
    ) -> Self {
        Self {
            source: Source::new(fetch),
            params,
            installation,
            following,
            state,
            clock,
            latest,
            frontier: Cell::new(None),
            entry: Cell::new(None),
        }
    }

    /// Wchodzi do zaufania i odświeża je, póki może; wraca tylko z błędem, po którym strażnik
    /// kończy (stan, którego nie przyjmie, albo punkt, który przeczy znanemu łańcuchowi).
    pub async fn run(self) -> TrustError {
        let mut wait = self.following.refresh;
        let mut current = loop {
            match self.start().await {
                Ok(accepted) => break accepted,
                Err(Start::Fatal(fatal)) => {
                    self.refuse(fatal.to_string());
                    return fatal;
                }
                Err(Start::Again(transient)) => {
                    self.refuse(format!("no trusted aura header yet: {transient}"));
                    wait = self.pause(wait, &transient, false);
                    tokio::time::sleep(wait).await;
                }
            }
        };
        self.publish(&current);
        let mut saved = self.save(&current, None);
        let mut halfway = false;
        let mut checkpoint_old = false;
        wait = self.following.refresh;

        loop {
            tokio::time::sleep(wait).await;
            let (next, failure) = self.step(&current).await;
            let moved = self.moved(&next);
            if let Some(next) = next {
                current = next;
                self.publish(&current);
                saved = self.save(&current, saved);
            }
            wait = match failure {
                None => self.following.refresh,
                Some(
                    Transient::Light(LightError::Expired { height })
                    | Transient::Comet(CometError::Light(LightError::Expired { height })),
                ) => {
                    self.refuse(format!(
                        "the trust in the aura header {height} expired; the guard needs a fresh checkpoint above it"
                    ));
                    tracing::error!(height, "the trust in aura expired");
                    self.following.refresh
                }
                Some(failure) => self.pause(wait, &failure, moved),
            };
            let late = self.late(current.trusted.time(), current.period);
            if late && !halfway {
                tracing::warn!(
                    height = current.trusted.height(),
                    "the trusted aura header is older than half of its trust period"
                );
            }
            halfway = late;
            let old = self
                .entry
                .get()
                .is_some_and(|(time, period)| self.late(time, period));
            if old && !checkpoint_old {
                tracing::warn!(
                    height = self.following.checkpoint.height,
                    "the checkpoint is older than half of its trust period; a restart after its end needs a fresh checkpoint"
                );
            }
            checkpoint_old = old;
        }
    }

    /// Czy aktualizacja poszła naprzód: przyjęła nagłówek albo zostawiła front bisekcji.
    fn moved(&self, next: &Option<Accepted>) -> bool {
        next.is_some() || self.frontier.get().is_some()
    }

    /// Odstęp do następnej próby po błędzie `failure` po odstępie `wait`: po odmowie bez postępu
    /// (`moved`) podwojony, najwyżej do [`MAX_BACKOFF`] (albo odstępu odświeżeń, gdy jest
    /// dłuższy); aktualizacja, która poszła naprzód, wraca do odstępu odświeżeń.
    fn pause(&self, wait: Duration, failure: &Transient, moved: bool) -> Duration {
        if failure.refused() {
            tracing::warn!(%failure, "aura gave what the light client refuses");
        } else {
            tracing::warn!(%failure, "no fresh aura header");
        }
        if failure.refused() && !moved {
            wait.saturating_mul(2)
                .min(MAX_BACKOFF)
                .max(self.following.refresh)
        } else {
            self.following.refresh
        }
    }

    /// Czy nagłówek z czasu `time` jest starszy niż połowa okresu zaufania `period`.
    fn late(&self, time: Time, period: TrustPeriod) -> bool {
        (time + period.duration() / 2).is_ok_and(|halfway| self.now() > halfway)
    }

    fn now(&self) -> Time {
        let since = (self.clock)()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after 1970");
        Time::from_unix_timestamp(
            i64::try_from(since.as_secs()).expect("the clock fits in i64"),
            since.subsec_nanos(),
        )
        .expect("the clock is a valid time")
    }

    fn publish(&self, accepted: &Accepted) {
        let _previous = self.latest.send_replace(Ok(Header::of(&accepted.trusted)));
    }

    fn refuse(&self, reason: String) {
        let _previous = self.latest.send_replace(Err(reason));
    }

    /// Zaufanie na starcie, zawsze od punktu z koperty. Zapisany stan wyżej od punktu strażnik
    /// sprawdza zwykłą aktualizacją od punktu do jego wysokości: łańcuch musi mieć tam zapisany
    /// skrót, inaczej start się nie udaje. Zapisany stan nie niżej od punktu nic nie wnosi.
    /// Droga do zapisanej wysokości może trwać kilka aktualizacji: postęp zostaje między nimi,
    /// a od punktu wchodzi od nowa dopiero wygaśnięcie.
    async fn start(&self) -> Result<Accepted, Start> {
        let entered = self.enter().await?;
        self.entry
            .set(Some((entered.trusted.time(), entered.period)));
        let Some(saved) = self.load()? else {
            return Ok(entered);
        };
        if saved.height <= entered.trusted.height() {
            return Ok(entered);
        }
        let mut current = entered;
        let mut wait = self.following.refresh;
        while current.trusted.height() < saved.height {
            let (next, failure) = self.update(&current, saved.height).await;
            let moved = self.moved(&next);
            if let Some(next) = next {
                current = next;
            }
            match failure {
                Some(
                    expired @ (Transient::Light(LightError::Expired { .. })
                    | Transient::Comet(CometError::Light(LightError::Expired { .. }))),
                ) => return Err(expired.into()),
                Some(failure) if current.trusted.height() < saved.height => {
                    self.refuse(format!(
                        "no trusted aura header yet: on the way from the checkpoint to the saved header of height {}: {failure}",
                        saved.height
                    ));
                    wait = self.pause(wait, &failure, moved);
                    tokio::time::sleep(wait).await;
                }
                _ => wait = self.following.refresh,
            }
        }
        if current.trusted.hash().as_bytes() != saved.hash {
            return Err(Start::Fatal(TrustError::Conflict {
                height: saved.height,
                reason: format!(
                    "the chain from the checkpoint has the hash {}, the saved trust state {}",
                    current.trusted.hash(),
                    hex::encode_upper(saved.hash)
                ),
            }));
        }
        Ok(current)
    }

    /// Zaufanie z punktu: nagłówek o jego skrócie z podpisami, w oknie najdłuższego okresu, a zaraz
    /// potem okres z dowodu parametrów na h−1 względem jego AppHash.
    async fn enter(&self) -> Result<Accepted, Start> {
        let checkpoint = &self.following.checkpoint;
        let longest = TrustPeriod::of_unbonding(Duration::MAX);
        let trusted = match self.source.enter(checkpoint, longest, self.now()).await {
            Err(CometError::Light(LightError::Expired { height })) => {
                return Err(TrustError::Expired { height }.into());
            }
            Err(CometError::Light(LightError::NotTheCheckpoint(reason))) => {
                return Err(Start::Fatal(TrustError::Conflict {
                    height: checkpoint.height,
                    reason,
                }));
            }
            Err(error) => return Err(Transient::from(error).into()),
            Ok(trusted) => trusted,
        };
        match self.accept(trusted).await {
            Err(Transient::Light(LightError::Expired { height })) => {
                Err(TrustError::Expired { height }.into())
            }
            accepted => accepted.map_err(Start::from),
        }
    }

    /// Zapisany stan tej instalacji; `None`, gdy go nie ma albo jest innej instalacji.
    fn load(&self) -> Result<Option<Saved>, TrustError> {
        let path = self.state.path(TRUST_FILE);
        let damaged = |reason: String| TrustError::Damaged {
            path: path.clone(),
            reason,
        };
        let data = match self.state.read(TRUST_FILE, MAX_TRUST_FILE_BYTES) {
            Ok(None) => return Ok(None),
            Ok(Some(data)) => data,
            Err(StateError::Io { error, .. })
                if error.kind() == std::io::ErrorKind::InvalidData =>
            {
                return Err(damaged(error.to_string()));
            }
            Err(error) => return Err(error.into()),
        };
        let saved: Saved =
            serde_json::from_slice(&data).map_err(|error| damaged(error.to_string()))?;
        if saved.installation != self.installation {
            tracing::warn!(
                saved = saved.installation,
                "the trust state is of another installation; the guard does not use it"
            );
            return Ok(None);
        }
        Ok(Some(saved))
    }

    /// Zapisuje stan, gdy nic nie jest zapisane, gdy jest o [`SAVE_STEP`] bloków wyżej od
    /// zapisanego albo ma inny zbiór następny; wraca z tym, co jest na dysku. Błąd zapisu to tylko
    /// ostrzeżenie: następne odświeżenie spróbuje znowu.
    fn save(&self, accepted: &Accepted, saved: Option<Mark>) -> Option<Mark> {
        let header = &accepted.trusted.block().signed_header.header;
        let mark = (header.height.value(), header.next_validators_hash);
        if let Some((height, next)) = saved
            && mark.0 < height + SAVE_STEP
            && mark.1 == next
        {
            return saved;
        }
        let file = Saved {
            installation: self.installation.clone(),
            height: mark.0,
            hash: header
                .hash()
                .as_bytes()
                .try_into()
                .expect("a header hash has 32 bytes"),
        };
        let mut data = serde_json::to_vec(&file).expect("the trust state serializes");
        data.push(b'\n');
        match self.state.write(TRUST_FILE, &data) {
            Ok(()) => Some(mark),
            Err(failure) => {
                tracing::warn!(%failure, "the trust state is not saved");
                saved
            }
        }
    }

    /// Jedno odświeżenie: najnowsza wysokość węzła, aktualizacja i dowód okresu nowego nagłówka.
    async fn step(&self, current: &Accepted) -> (Option<Accepted>, Option<Transient>) {
        let latest = match self.source.latest().await {
            Ok(latest) => latest,
            Err(error) => {
                // Bez wysokości węzła odświeżenie idzie do frontu bisekcji, jeśli jest, a bez niego
                // i tak sprawdza, czy zaufanie nie wygasło.
                let height = current.trusted.height();
                let target = self
                    .frontier
                    .get()
                    .filter(|frontier| *frontier > height)
                    .unwrap_or(height);
                let (next, failure) = self.update(current, target).await;
                return (next, Some(failure.unwrap_or(error.into())));
            }
        };
        self.update(current, latest.max(current.trusted.height()))
            .await
    }

    /// Aktualizacja od `current` w stronę `target` w terminie i budżecie strażnika (najpierw do
    /// frontu bisekcji poprzedniej, gdy jest między nimi), a nowy nagłówek tylko z dowodem okresu:
    /// przyjęty stan (także postęp przed błędem) i błąd. Bez błędu nagłówek może być poniżej
    /// `target`, gdy aktualizacja szła do frontu.
    async fn update(
        &self,
        current: &Accepted,
        target: u64,
    ) -> (Option<Accepted>, Option<Transient>) {
        let aim = self
            .frontier
            .take()
            .filter(|frontier| *frontier > current.trusted.height() && *frontier < target)
            .unwrap_or(target);
        let deadline = Instant::now() + self.following.timeout;
        let result = self
            .source
            .update(
                current.trusted.clone(),
                aim,
                current.period,
                TRUST_BUDGET,
                || self.now(),
                || Instant::now() >= deadline,
            )
            .await;
        let (trusted, failure) = match result {
            Ok(trusted) => (trusted, None),
            Err(stopped) => {
                self.frontier.set(stopped.frontier);
                (stopped.trusted, Some(Transient::from(stopped.error)))
            }
        };
        if trusted.height() <= current.trusted.height() {
            return (None, failure);
        }
        match self.accept(trusted).await {
            Ok(accepted) => (Some(accepted), failure),
            Err(refused) => (None, Some(refused)),
        }
    }

    /// Nagłówek z okresem zaufania z dowodu parametrów staking na h−1 względem jego AppHash,
    /// w tym okresie w chwili teraz.
    async fn accept(&self, trusted: Trusted) -> Result<Accepted, Transient> {
        let height = trusted.height();
        let below = height
            .checked_sub(1)
            .filter(|below| *below > 0)
            .and_then(|below| i64::try_from(below).ok())
            .ok_or_else(|| Transient::Params {
                height,
                reason: "the header has no proven height below it".to_owned(),
            })?;
        let timeout = self.following.timeout;
        let params = tokio::time::timeout(timeout, self.params.params(below))
            .await
            .map_err(|_| Transient::Params {
                height,
                reason: format!("no answer in {timeout:?}"),
            })?
            .map_err(|reason| Transient::Params { height, reason })?;
        let period = TrustPeriod::proven(trusted.app_hash(), &params)
            .map_err(|error| Transient::Unbonding { height, error })?;
        trusted.check(period, self.now())?;
        Ok(Accepted { trusted, period })
    }
}
