//! Lekki klient aury strażnika (FW-296): nagłówek aury, względem którego strażnik dowodzi stanu,
//! jest sprawdzony podpisami walidatorów od punktu kontrolnego instalacji, a nie wzięty od węzła.
//!
//! [`Follower`] biegnie na własnym wątku z własnym runtime'em tokio (pobieranie, parsowanie
//! i podpisy nie zabierają wątków toru wywołań) i oddaje najnowszy zaufany [`Header`] przez kanał
//! [`Latest`]; ledger bierze z niego nagłówek L każdego odświeżenia korzenia.
//!
//! Strażnik zaczyna od własnego pliku zaufania, a bez niego od punktu kontrolnego z koperty (składa ją `x deploy` z konfiguracji instalacji
//! sprawdzonej podpisem operatora, FW-298; na localnecie axmx; strażnik nie pobiera punktu sam):
//! nagłówek o skrócie punktu z podpisami, a okres zaufania z dowodu parametrów staking na h−1
//! względem AppHash punktu, zanim cokolwiek pójdzie w przód (W1: nigdy aktualizacja z okresem
//! domyślnym).
//!
//! Plik [`TRUST_FILE`] (FW-302) niesie ostatni zapisany zaufany blok z dowodem jego okresu,
//! instalację i punkt z koperty, od którego strażnik zszedł, pod tagiem HMAC-SHA256 kluczem stanu
//! ([`StateKey`]). Plik z ważnym tagiem i tym samym punktem jest punktem wejścia: strażnik wstaje
//! z niego bez pobierania punktu, także gdy punkt wyszedł z okresu zaufania, po tych samych
//! sprawdzeniach podpisów i okresu co przy punkcie ([`light::restore`]). Plik z ważnym tagiem
//! i innym punktem tylko wskazuje wysokość do sprawdzenia od punktu z koperty, a inny skrót na
//! niej zatrzymuje start. Plik bez ważnego tagu (inny klucz, inna wersja, inna treść) strażnik
//! pomija: wchodzi od punktu i nadpisuje go przy pierwszym zapisie.
//!
//! Świeży punkt z dostawy sekretów (FW-332) strażnik sprawdza zwykłym krokiem: dochodzi od tego,
//! czemu ufa, do wysokości punktu i porównuje skrót; inny zatrzymuje start, a punkt niższy od
//! zaufania nic nie wnosi. Zaczyna od niego tylko wtedy, gdy plik i punkt z koperty wygasły: punkt nie
//! może być wtedy niższy od żadnego z nich ani mieć innego skrótu na ich wysokości, a poza localnetem
//! musi mieć podpis operatora instalacji ([`Following::operator`]).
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
use std::cmp::Ordering;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use aura_chain_sdk::cell::quote::LOCALNET_CHAIN_ID;
use aura_chain_sdk::checkpoint::{self, OperatorKey};
use aura_chain_sdk::comet::{CometError, Fetch, Source};
use aura_chain_sdk::light::{
    self, Checkpoint, LightError, MAX_VALIDATORS, STAKING_PARAMS_KEY, STAKING_STORE, TrustPeriod,
    Trusted, UnbondingError,
};
use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use mirrorboards_chain_sdk::at::At;
use mirrorboards_chain_sdk::proof::{Op, Proven};
use serde::{Deserialize, Serialize};
use tendermint::Time;
use tendermint_light_client_verifier::types::LightBlock;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::Here;
use crate::clock::Clock;
use crate::state::{StateDir, StateError, StateKey, TAG_BYTES};

/// Nazwa pliku stanu zaufania w katalogu stanu strażnika.
pub const TRUST_FILE: &str = "trust.state";

/// Początek pliku stanu zaufania i zarazem początek treści pod tagiem: wersja formatu. Plik
/// innej wersji nie ma ważnego tagu, więc strażnik go pomija.
pub const TRUST_LABEL: &[u8] = b"aura-guard trust state v4\0";

/// Strażnik, do którego należy stan zaufania: instalacja (chain-id aury), usługa i miejsce strażnika.
/// Wszystkie trzy leżą pod tagiem pliku, więc stan strażnika jednej usługi albo jednego miejsca nie
/// przejdzie za stan innego z tym samym kluczem stanu (L3 przeglądu planu K17 S3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Chain-id aury instalacji.
    pub installation: String,
    /// Pełna nazwa tożsamości usługi za strażnikiem.
    pub service_identity: String,
    /// Gdzie działa strażnik.
    pub here: Here,
}

/// Najwięcej bajtów jednego walidatora w JSON zbioru zapisanego bloku: adres, klucz z typem, moc
/// do 19 cyfr i priorytet do 20 znaków (193 bajty przy mocy z 15 cyframi w teście największego
/// stanu, 197 przy 19 cyfrach).
const VALIDATOR_JSON_BYTES: u64 = 208;

/// Najwięcej bajtów jednego podpisu w JSON commitu zapisanego bloku: znacznik, adres, czas
/// z nanosekundami i podpis (231 bajtów w teście największego stanu).
const SIGNATURE_JSON_BYTES: u64 = 240;

/// Najwięcej bajtów pliku stanu zaufania: etykieta, tag, nagłówek z zapasem, dwa zbiory i commit
/// po [`MAX_VALIDATORS`] oraz dowód parametrów w szesnastkowym (dwa razy limit wiadomości aury).
/// Strażnik nie zapisuje pliku, którego by nie otworzył; dłuższy plik pomija jak plik bez tagu.
pub const MAX_TRUST_FILE_BYTES: u64 = TRUST_LABEL.len() as u64
    + TAG_BYTES as u64
    + 16 * 1024
    + MAX_VALIDATORS as u64 * (2 * VALIDATOR_JSON_BYTES + SIGNATURE_JSON_BYTES)
    + 2 * crate::ledger::AURA_MESSAGE_LIMIT as u64;

// Zapis trzyma naraz stary i nowy plik, a operator daje katalogowi stanu 4 MiB.
const _: () = assert!(2 * MAX_TRUST_FILE_BYTES <= 4 << 20);

/// Najwięcej bajtów odpowiedzi węzła na jedno odświeżenie lekkiego klienta strażnika; mniej niż
/// `comet::UPDATE_BUDGET`, bo postęp zostaje, a następne odświeżenie idzie dalej.
pub const TRUST_BUDGET: usize = 16 * 1024 * 1024;

/// Co ile bloków zaufany stan idzie na dysk (poza zmianą zbioru walidatorów).
pub const SAVE_STEP: u64 = 64;

/// Najdłuższy odstęp odświeżeń po odmowie podpisów albo limitów.
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Nagłówek aury, któremu ufa lekki klient strażnika: to, czego ledger potrzebuje do dowodów.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Chain-id aury.
    pub chain_id: String,
    /// Wysokość nagłówka.
    pub height: u64,
    /// Czas nagłówka w nanosekundach od epoki Unix.
    pub time: i128,
    /// Skrót nagłówka, który sprawdził lekki klient.
    pub hash: [u8; 32],
    /// AppHash nagłówka: korzeń stanu po bloku o jeden niższym.
    pub app_hash: Vec<u8>,
}

impl Header {
    fn of(trusted: &Trusted) -> Self {
        Self {
            chain_id: trusted.chain_id().to_owned(),
            height: trusted.height(),
            time: trusted.time().unix_timestamp_nanos(),
            hash: trusted
                .hash()
                .as_bytes()
                .try_into()
                .expect("the light client checked a SHA-256 header hash"),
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
    /// Klucz operatora instalacji z koperty.
    pub operator: Option<OperatorKey>,
    /// Punkt kontrolny z dostawy sekretów.
    pub delivered: Option<checkpoint::Delivered>,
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
    /// Punkt z koperty nie jest nagłówkiem swojej wysokości albo łańcuch od niego przeczy
    /// zapisanemu stanowi.
    #[error("the header of height {height} conflicts with what the guard trusts: {reason}")]
    Conflict {
        /// Wysokość nagłówka.
        height: u64,
        /// Co się nie zgadza.
        reason: String,
    },
    /// Punkt z koperty wyszedł z okresu zaufania, a pliku stanu z tym punktem, z którego
    /// strażnik by wstał, nie ma.
    #[error(
        "the checkpoint of height {height} is past its trust period; the guard needs a fresh checkpoint"
    )]
    Expired {
        /// Wysokość punktu.
        height: u64,
    },
    /// Własne zaufanie strażnika i punkt z koperty wygasły, a punkt z dostawy nie ma podpisu operatora
    /// instalacji (FW-332).
    #[error(
        "checkpoint_unsigned: what the guard trusts expired, and the operator of the installation did not sign the delivered checkpoint of height {height}"
    )]
    Unsigned {
        /// Wysokość punktu z dostawy.
        height: u64,
    },
    /// Zaufanie do ostatniego zaufanego nagłówka wygasło, zanim przyszedł następny: lekki klient
    /// nie ma od czego iść dalej (M5 przeglądu planu K17 S3).
    #[error(
        "the trust in the aura header {height} expired; the guard needs a fresh checkpoint above it"
    )]
    Lapsed {
        /// Wysokość ostatniego zaufanego nagłówka.
        height: u64,
    },
}

/// Zaufany nagłówek z okresem zaufania i dowodem parametrów staking, z którego ten okres wynika.
#[derive(Debug, Clone)]
struct Accepted {
    trusted: Trusted,
    period: TrustPeriod,
    params: Proven,
}

/// Stan zaufania pod tagiem pliku [`TRUST_FILE`]: strażnik, do którego należy ([`Owner`];
/// z `lease` i `place` wypełnione jest dokładnie jedno), punkt z koperty tego strażnika,
/// i ostatni zapisany zaufany blok z dowodem parametrów staking na wysokości o jeden niższej.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    installation: String,
    service_identity: String,
    lease: String,
    place: String,
    checkpoint: Point,
    block: LightBlock,
    params: SavedProof,
}

/// Punkt kontrolny w pliku stanu: wysokość i skrót.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Point {
    height: u64,
    #[serde(with = "hex::serde")]
    hash: [u8; 32],
}

impl Point {
    fn of(checkpoint: &Checkpoint) -> Self {
        Self {
            height: checkpoint.height,
            hash: checkpoint.hash,
        }
    }
}

/// Dowód parametrów staking w pliku stanu.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedProof {
    #[serde(with = "hex::serde")]
    value: Vec<u8>,
    ops: Vec<SavedOp>,
}

/// Jedna operacja dowodu w pliku stanu.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedOp {
    kind: String,
    #[serde(with = "hex::serde")]
    key: Vec<u8>,
    #[serde(with = "hex::serde")]
    data: Vec<u8>,
}

impl From<&Proven> for SavedProof {
    fn from(proven: &Proven) -> Self {
        Self {
            value: proven.value.clone(),
            ops: proven
                .ops
                .iter()
                .map(|op| SavedOp {
                    kind: op.kind.clone(),
                    key: op.key.clone(),
                    data: op.data.clone(),
                })
                .collect(),
        }
    }
}

impl From<&SavedProof> for Proven {
    fn from(saved: &SavedProof) -> Self {
        Self {
            value: saved.value.clone(),
            ops: saved
                .ops
                .iter()
                .map(|op| Op {
                    kind: op.kind.clone(),
                    key: op.key.clone(),
                    data: op.data.clone(),
                })
                .collect(),
        }
    }
}

/// Zapisany stan nie wrócił do zaufania.
enum Restored {
    /// Zegar cofnięty poniżej czasu bloku: start próbuje znowu.
    Again(Transient),
    /// Strażnik wchodzi od punktu z koperty (zaufanie z pliku wygasło albo plik nie przeszedł
    /// sprawdzeń); `expired` mówi, czy to tylko upływ czasu.
    Skip { reason: String, expired: bool },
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
    #[error("the light timeout {timeout:?} runs past the end of the monotonic clock")]
    Deadline { timeout: Duration },
}

/// Termin aktualizacji, która zaczyna się w `now` i trwa najwyżej `timeout`. Czas z koperty,
/// który wyszedłby poza zegar monotoniczny, to błąd, nie panika, choć koperta i tak przyjmuje
/// najwyżej dobę.
fn deadline(now: Instant, timeout: Duration) -> Result<Instant, Transient> {
    now.checked_add(timeout)
        .ok_or(Transient::Deadline { timeout })
}

impl Transient {
    /// Odmowa podpisów, dowodu albo limitów: odstęp rośnie, a odmowa treści to ostrzeżenie.
    /// Budget jest tu dla dziennika (rozpoznanie przyczyny), nie dla odstępu: zawsze zostawia
    /// front bisekcji, więc liczy się jako postęp ([`Follower::moved`]).
    /// Zegar cofnięty to nie odmowa: winny jest zegar strażnika, nie aura.
    fn refused(&self) -> bool {
        if matches!(
            self,
            Self::Light(LightError::ClockBehind { .. })
                | Self::Comet(CometError::Light(LightError::ClockBehind { .. }))
        ) {
            return false;
        }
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
    owner: Owner,
    following: Following,
    state: Arc<StateDir>,
    clock: Clock,
    latest: watch::Sender<Result<Header, String>>,
    /// Front bisekcji z aktualizacji, której skończył się termin albo budżet: następna celuje
    /// w niego, a nie od nowa w czubek (M3 przeglądu).
    frontier: Cell<Option<u64>>,
    /// Klucz stanu: tag pliku [`TRUST_FILE`].
    key: StateKey,
    /// Czas i okres zaufania ostatniego zapisanego bloku: ostrzeżenie, zanim restart z pliku
    /// będzie potrzebował nowego punktu.
    stored: Cell<Option<(Time, TrustPeriod)>>,
}

impl<F, P> std::fmt::Debug for Follower<F, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Follower")
            .field("owner", &self.owner)
            .field("following", &self.following)
            .finish_non_exhaustive()
    }
}

impl<F: Fetch, P: Params> Follower<F, P> {
    /// Lekki klient strażnika `owner` z nagłówkami od `fetch` (CometBFT RPC węzła aury,
    /// w produkcji `comet::HttpFetch`), parametrami od `params`, stanem w `state` pod kluczem `key`
    /// i zegarem `clock`, który oddaje nagłówki do `latest`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        fetch: F,
        params: P,
        owner: Owner,
        following: Following,
        state: Arc<StateDir>,
        key: StateKey,
        clock: Clock,
        latest: watch::Sender<Result<Header, String>>,
    ) -> Self {
        Self {
            source: Source::new(fetch),
            params,
            owner,
            following,
            state,
            clock,
            latest,
            frontier: Cell::new(None),
            key,
            stored: Cell::new(None),
        }
    }

    /// Wchodzi do zaufania i odświeża je, póki może; wraca tylko z błędem, którego sam nie
    /// naprawi (stan, którego nie przyjmie, punkt, który przeczy znanemu łańcuchowi, albo
    /// zaufanie, które wygasło). Strażnik odmawia wtedy na zawsze ([`crate::stage::Stage::Refusing`]).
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
        let mut stored_old = false;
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
                    let lapsed = TrustError::Lapsed { height };
                    self.refuse(lapsed.to_string());
                    tracing::error!(height, "the trust in aura expired");
                    return lapsed;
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
                .stored
                .get()
                .is_some_and(|(time, period)| self.late(time, period));
            if old && !stored_old {
                tracing::warn!(
                    "the saved trust state is older than half of its trust period; a restart after its end needs a fresh checkpoint"
                );
            }
            stored_old = old;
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

    /// Zaufanie na starcie ([`Self::known`]) i sprawdzony nim punkt z dostawy (FW-332).
    async fn start(&self) -> Result<Accepted, Start> {
        let current = self.known().await?;
        match &self.following.delivered {
            Some(point) if point.height >= current.trusted.height() => {
                self.reach(
                    current,
                    point.height,
                    tendermint::Hash::Sha256(point.hash),
                    "the delivered checkpoint",
                )
                .await
            }
            _ => Ok(current),
        }
    }

    /// Zaufanie, które strażnik ma na starcie (FW-302). Zapisany stan z tym samym punktem co koperta wraca do
    /// zaufania sam ([`Self::restore`]); inaczej wejście od punktu z koperty. Zapisany stan z innym
    /// punktem albo taki, któremu skończył się okres, wskazuje wtedy tylko wysokość: na niej łańcuch
    /// od punktu musi mieć zapisany skrót, inaczej start się nie udaje; stan niżej od punktu nic nie
    /// wnosi. Zapisany stan z tym samym punktem, który nie przechodzi sprawdzeń bloku albo dowodu,
    /// strażnik pomija w całości (M1 przeglądu 4b). Gdy punkt z koperty też wygasł, zostaje punkt
    /// z dostawy ([`Self::enter_delivered`]).
    async fn known(&self) -> Result<Accepted, Start> {
        let mut saved = self.load()?;
        if let Some(same) = saved
            .as_ref()
            .filter(|saved| saved.checkpoint == Point::of(&self.following.checkpoint))
        {
            match self.restore(same) {
                Ok(restored) => return Ok(restored),
                Err(Restored::Again(transient)) => return Err(transient.into()),
                Err(Restored::Skip {
                    reason,
                    expired: true,
                }) => {
                    tracing::warn!(%reason, "the saved trust state expired; the guard enters at its checkpoint")
                }
                Err(Restored::Skip { reason, .. }) => {
                    tracing::error!(
                        %reason,
                        "the saved trust state does not restore; the guard skips it and enters at its checkpoint"
                    );
                    saved = None;
                }
            }
        }
        let entered = match self.enter(&self.following.checkpoint).await {
            Err(Start::Fatal(TrustError::Expired { height })) => {
                return self.enter_delivered(height, saved.as_ref()).await;
            }
            entered => entered?,
        };
        let Some(saved) = saved else {
            return Ok(entered);
        };
        let header = &saved.block.signed_header.header;
        let (height, hash) = (header.height.value(), header.hash());
        if height < entered.trusted.height() {
            return Ok(entered);
        }
        self.reach(entered, height, hash, "the saved trust state")
            .await
    }

    /// Droga od `current` do nagłówka wysokości `height`, który ma mieć skrót `hash`: tak mówi `source`.
    /// Może trwać kilka aktualizacji: postęp zostaje między nimi, a start wchodzi od nowa dopiero po
    /// wygaśnięciu.
    async fn reach(
        &self,
        mut current: Accepted,
        height: u64,
        hash: tendermint::Hash,
        source: &str,
    ) -> Result<Accepted, Start> {
        let mut wait = self.following.refresh;
        while current.trusted.height() < height {
            let (next, failure) = self.update(&current, height).await;
            let moved = self.moved(&next);
            if let Some(next) = next {
                current = next;
            }
            match failure {
                Some(
                    expired @ (Transient::Light(LightError::Expired { .. })
                    | Transient::Comet(CometError::Light(LightError::Expired { .. }))),
                ) => return Err(expired.into()),
                Some(failure) if current.trusted.height() < height => {
                    self.refuse(format!(
                        "no trusted aura header yet: on the way to the header of height {height} of {source}: {failure}"
                    ));
                    wait = self.pause(wait, &failure, moved);
                    tokio::time::sleep(wait).await;
                }
                _ => wait = self.following.refresh,
            }
        }
        if current.trusted.hash() != hash {
            return Err(Start::Fatal(TrustError::Conflict {
                height,
                reason: format!(
                    "the chain the guard follows has the hash {}, {source} {hash}",
                    current.trusted.hash(),
                ),
            }));
        }
        Ok(current)
    }

    /// Zaufanie z zapisanego stanu z tym samym punktem: okres z zapisanego dowodu parametrów
    /// względem AppHash zapisanego bloku, potem te same sprawdzenia co przy punkcie bez jego
    /// skrótu ([`light::restore`]) w chwili teraz.
    fn restore(&self, saved: &Saved) -> Result<Accepted, Restored> {
        let params = Proven::from(&saved.params);
        let app_hash = saved.block.signed_header.header.app_hash.as_bytes();
        let period = TrustPeriod::proven(app_hash, &params).map_err(|error| Restored::Skip {
            reason: format!("its staking params: {error}"),
            expired: false,
        })?;
        match light::restore(
            &self.owner.installation,
            saved.block.clone(),
            period,
            self.now(),
        ) {
            Ok(trusted) => Ok(Accepted {
                trusted,
                period,
                params,
            }),
            Err(behind @ LightError::ClockBehind { .. }) => {
                Err(Restored::Again(Transient::Light(behind)))
            }
            Err(error) => Err(Restored::Skip {
                expired: matches!(error, LightError::Expired { .. }),
                reason: error.to_string(),
            }),
        }
    }

    /// Zaufanie z punktu z dostawy, gdy własny stan `saved` i punkt z koperty o wysokości `expired`
    /// wygasły (FW-332): nie od niższego niż one ani od innego nagłówka ich wysokości, a poza localnetem
    /// tylko z podpisem operatora instalacji. Bez dostawy zostaje wygaśnięcie.
    async fn enter_delivered(
        &self,
        expired: u64,
        saved: Option<&Saved>,
    ) -> Result<Accepted, Start> {
        let Some(point) = &self.following.delivered else {
            return Err(TrustError::Expired { height: expired }.into());
        };
        let envelope = &self.following.checkpoint;
        let saved = saved.map(|saved| {
            let header = &saved.block.signed_header.header;
            (
                header.height.value(),
                header.hash(),
                "the saved trust state",
            )
        });
        let known = [Some((
            envelope.height,
            tendermint::Hash::Sha256(envelope.hash),
            "the checkpoint of the guard",
        ))]
        .into_iter()
        .chain([saved])
        .flatten();
        for (height, hash, source) in known {
            let reason = match point.height.cmp(&height) {
                Ordering::Less => format!("the delivered checkpoint is below {source} ({height})"),
                Ordering::Equal if hash != tendermint::Hash::Sha256(point.hash) => {
                    format!("the delivered checkpoint is another header than {source}")
                }
                Ordering::Equal | Ordering::Greater => continue,
            };
            let height = point.height;
            return Err(TrustError::Conflict { height, reason }.into());
        }
        let installation = &self.owner.installation;
        let signed = self
            .following
            .operator
            .is_some_and(|operator| operator.signed(installation, point));
        if installation != LOCALNET_CHAIN_ID && !signed {
            let height = point.height;
            return Err(TrustError::Unsigned { height }.into());
        }
        tracing::warn!(
            height = point.height,
            signed,
            "what the guard trusts expired; it enters at the delivered checkpoint"
        );
        self.enter(&point.on(installation)).await
    }

    /// Zaufanie z punktu `checkpoint`: nagłówek o jego skrócie z podpisami, w oknie najdłuższego okresu, a zaraz
    /// potem okres z dowodu parametrów na h−1 względem jego AppHash.
    async fn enter(&self, checkpoint: &Checkpoint) -> Result<Accepted, Start> {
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

    /// Zapisany stan tej instalacji z ważnym tagiem; `None`, gdy go nie ma, gdy plik nie ma
    /// ważnego tagu albo jest za długi (pominięty z błędem w dzienniku) albo gdy stan jest innej
    /// instalacji. Tylko błąd odczytu katalogu kończy start.
    fn load(&self) -> Result<Option<Saved>, TrustError> {
        let data = match self.state.read(TRUST_FILE, MAX_TRUST_FILE_BYTES) {
            Ok(None) => return Ok(None),
            Ok(Some(data)) => data,
            Err(StateError::Io { error, .. })
                if error.kind() == std::io::ErrorKind::InvalidData =>
            {
                tracing::error!(%error, "the trust state is too long; the guard enters at its checkpoint");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let Some(state) = self.open(&data) else {
            tracing::error!(
                "the trust state has no valid tag (another state key, another format or not a trust state of this guard); the guard enters at its checkpoint"
            );
            return Ok(None);
        };
        let saved: Saved = match serde_json::from_slice(state) {
            Ok(saved) => saved,
            Err(error) => {
                tracing::error!(%error, "the trust state has a valid tag but does not read; the guard enters at its checkpoint");
                return Ok(None);
            }
        };
        if saved.installation != self.owner.installation {
            tracing::warn!(
                saved = saved.installation,
                "the trust state is of another installation; the guard does not use it"
            );
            return Ok(None);
        }
        if saved.service_identity != self.owner.service_identity {
            tracing::error!(
                saved = saved.service_identity,
                "the trust state is of the guard of another service; the guard enters at its checkpoint"
            );
            return Ok(None);
        }
        if At::of(&saved.lease, &saved.place) != Some(self.owner.here.at()) {
            tracing::error!(
                lease = saved.lease,
                place = saved.place,
                "the trust state is of a guard that runs elsewhere; the guard enters at its checkpoint"
            );
            return Ok(None);
        }
        Ok(Some(saved))
    }

    /// Stan spod tagu pliku: [`TRUST_LABEL`], tag HMAC-SHA256 etykiety i stanu, stan. Bez ważnego
    /// tagu `None`; przed sprawdzeniem tagu nic nie jest czytane.
    fn open<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        let rest = data.strip_prefix(TRUST_LABEL)?;
        let (tag, state) = rest.split_at_checked(TAG_BYTES)?;
        self.key
            .verifies(&[TRUST_LABEL, state], tag)
            .then_some(state)
    }

    /// Zapisuje stan, gdy nic nie jest zapisane, gdy jest o [`SAVE_STEP`] bloków wyżej od
    /// zapisanego albo ma inny zbiór następny; wraca z tym, co jest na dysku. Błąd zapisu i stan
    /// dłuższy niż [`MAX_TRUST_FILE_BYTES`] to tylko ostrzeżenie: następne odświeżenie spróbuje
    /// znowu.
    fn save(&self, accepted: &Accepted, saved: Option<Mark>) -> Option<Mark> {
        let header = &accepted.trusted.block().signed_header.header;
        let mark = (header.height.value(), header.next_validators_hash);
        if let Some((height, next)) = saved
            && mark.0 < height + SAVE_STEP
            && mark.1 == next
        {
            return saved;
        }
        let (lease, place) = self.owner.here.at().fields();
        let state = Saved {
            installation: self.owner.installation.clone(),
            service_identity: self.owner.service_identity.clone(),
            lease: lease.to_owned(),
            place: place.to_owned(),
            checkpoint: Point::of(&self.following.checkpoint),
            block: accepted.trusted.block().clone(),
            params: SavedProof::from(&accepted.params),
        };
        let state = serde_json::to_vec(&state).expect("the trust state serializes");
        let tag = self.key.tag(&[TRUST_LABEL, &state]);
        let data = [TRUST_LABEL, &tag, &state].concat();
        // Dziś nieosiągalne: największy stan przy `light::MAX_VALIDATORS` to około 0,7 MB wobec
        // 4 MiB wolumenu. Zostaje na wypadek, gdyby limity bloku kiedyś urosły: plik dłuższy niż ten, który
        // strażnik czyta (`load`), byłby zapisany na próżno i zastąpiłby ostatni dobry.
        if data.len() as u64 > MAX_TRUST_FILE_BYTES {
            tracing::warn!(
                bytes = data.len(),
                "the trust state is longer than the guard would open; it is not saved"
            );
            return saved;
        }
        match self.state.write(TRUST_FILE, &data) {
            Ok(()) => {
                self.stored
                    .set(Some((accepted.trusted.time(), accepted.period)));
                Some(mark)
            }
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
        let deadline = match deadline(Instant::now(), self.following.timeout) {
            Ok(deadline) => deadline,
            Err(failure) => return (None, Some(failure)),
        };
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
        Ok(Accepted {
            trusted,
            period,
            params,
        })
    }
}

#[cfg(test)]
mod tests {
    use tendermint::block::{CommitSig, Round};
    use tendermint::validator::{Info, ProposerPriority, Set};
    use tendermint::{PublicKey, Signature, account, vote};
    use tendermint_testgen::Generator as _;

    use super::*;

    /// Termin aktualizacji to chwila plus czas z koperty; czas, który przepełniłby zegar
    /// monotoniczny, to błąd zamiast paniki.
    #[test]
    fn a_deadline_past_the_clock_is_an_error_not_a_panic() {
        let now = Instant::now();
        assert_eq!(
            deadline(now, Duration::from_secs(30)).ok(),
            Some(now + Duration::from_secs(30))
        );
        assert!(matches!(
            deadline(now, Duration::MAX),
            Err(Transient::Deadline { timeout }) if timeout == Duration::MAX
        ));
    }

    /// Największy stan, jaki strażnik może zapisać: [`MAX_VALIDATORS`] walidatorów w obu zbiorach
    /// i w commicie, liczby najdłuższe w swoich granicach i dowód parametrów o długości limitu
    /// odpowiedzi aury. Mieści się w [`MAX_TRUST_FILE_BYTES`], a limit nie jest dużo większy.
    #[test]
    fn the_largest_trust_state_fits_in_its_limit() {
        let key = ed25519_consensus::SigningKey::from([7; 32]);
        let pub_key = PublicKey::from_raw_ed25519(key.verification_key().as_bytes()).unwrap();
        let power = (i64::MAX / 8) as u64 / MAX_VALIDATORS as u64;
        let validators: Vec<Info> = (0..MAX_VALIDATORS)
            .map(|index| Info {
                address: account::Id::new([u8::try_from(index % 256).unwrap() | 0xa0; 20]),
                pub_key,
                power: vote::Power::try_from(power).unwrap(),
                name: None,
                proposer_priority: ProposerPriority::from(i64::MIN),
            })
            .collect();
        let set = Set::new(validators.clone(), validators.first().cloned());
        let raw = tendermint_testgen::LightBlock::new_default(1)
            .generate()
            .unwrap();
        let mut block = LightBlock::new(raw.signed_header, set.clone(), set, raw.provider);
        block.signed_header.commit.round = Round::try_from(i32::MAX).unwrap();
        block.signed_header.commit.signatures = validators
            .iter()
            .map(|validator| CommitSig::BlockIdFlagCommit {
                validator_address: validator.address,
                timestamp: Time::parse_from_rfc3339("9999-12-31T23:59:59.999999999Z").unwrap(),
                signature: Some(Signature::new(vec![0xff; 64]).unwrap().unwrap()),
            })
            .collect();
        let saved = Saved {
            installation: "a".repeat(50),
            // Najdłuższa nazwa usługi (FW-101): dwie etykiety po 32 znaki.
            service_identity: format!("{}/{}", "a".repeat(32), "a".repeat(32)),
            // Najdłuższy najem: adresy po 255 znaków i największe numery.
            lease: format!(
                "{}/{}/{}/{}/{}",
                "a".repeat(255),
                u64::MAX,
                u32::MAX,
                u32::MAX,
                "a".repeat(255)
            ),
            // Miejsce jest krótsze od najmu, a wypełnione jest tylko jedno z nich.
            place: String::new(),
            checkpoint: Point {
                height: i64::MAX as u64,
                hash: [0xff; 32],
            },
            block,
            params: SavedProof {
                value: Vec::new(),
                ops: vec![SavedOp {
                    kind: String::new(),
                    key: Vec::new(),
                    data: vec![0xff; crate::ledger::AURA_MESSAGE_LIMIT],
                }],
            },
        };
        let bytes =
            (TRUST_LABEL.len() + TAG_BYTES + serde_json::to_vec(&saved).unwrap().len()) as u64;
        assert!(
            bytes <= MAX_TRUST_FILE_BYTES,
            "{bytes} > {MAX_TRUST_FILE_BYTES}"
        );
        assert!(
            bytes * 5 > MAX_TRUST_FILE_BYTES * 4,
            "the limit {MAX_TRUST_FILE_BYTES} is far above {bytes}"
        );
    }
}
