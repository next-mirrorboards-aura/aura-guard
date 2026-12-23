//! Życie strażnika (plan K17 S3): od dostawy sekretów przez start do obsługi wywołań.
//!
//! 1. [`Stage::AwaitingSecrets`]: strażnik czeka na klucz stanu z pakietu sekretów, który
//!    otworzyła komórka (`serve`: `open_in_cell` i `Delivered::for_guard` z SDK; strażnik
//!    nie trzyma klucza HPKE ani nie widzi pakietu, FW-183). Pakiet podpisany później niż teraz
//!    na zegarze strażnika plus [`CLOCK_LAG`] to odmowa dostawy (FW-309). Odmowa wraca do
//!    komórki, a strażnik czeka dalej.
//! 2. Przyjęcie: zegar strażnika dostaje dolną granicę z czasu podpisu pakietu ([`crate::clock`]),
//!    a każda następna dostawa dostaje odpowiedź „już mam klucz” (jeden klucz na życie procesu).
//!    Przyjęcie i „już mam klucz” niosą dowód trzymania klucza stanu dla klucza HPKE tej dostawy
//!    (`aura_chain_sdk::secrets::held_proof`), który nadawca sprawdza swoim kluczem stanu.
//!    Wysokość z pakietu (wysokość stanu aury) podnosi próg ledgera ([`Floor`], FW-309) przy
//!    przyjęciu i przy każdej następnej dostawie dla tego strażnika; próg nie spada.
//! 3. [`Stage::Starting`]: lekki klient aury biegnie z kluczem stanu i punktem kontrolnym z dostawy
//!    (FW-332, [`crate::trust`]), a ledger odświeża korzeń.
//!    Do pierwszej żywej migawki ledgera ze stanem aury co najmniej na progu strażnik dalej
//!    wstaje (FW-309, przegląd zagrożeń K18.6, 3): stary pakiet nie cofa strażnika do aury sprzed
//!    swojego podpisu. Migawka poniżej progu to [`Stage::Starting`] z wysokością, bez względu na
//!    jej wiązanie.
//! 4. Obsługa za wiązaniem (FW-316, K18.6): strażnik słucha każdej migawki ledgera do końca
//!    życia. Wiązanie usługi z jego najmem, usługą manifestu i konfiguracją
//!    ([`Bound::Ours`]) to [`Stage::Serving`], każde inne to [`Stage::Unbound`], także przed
//!    pierwszą obsługą. Przy pierwszym wejściu w obsługę strażnik losuje token i zapisuje go do
//!    pliku, który czyta usługa; token i plik zostają do końca procesu, także bez wiązania.
//!    Każde wejście w obsługę z wyższym licznikiem wiązania niż licznik bieżącej instancji
//!    losuje nową 16-bajtową instancję (FW-321), także bez [`Stage::Unbound`] między nimi;
//!    ten sam licznik po chwili bez migawki zostawia instancję. Strażnik przyjmuje tylko
//!    wywołania podpisane dla bieżącej instancji, więc wywołanie poprzedniego procesu albo
//!    poprzedniego wiązania nie przechodzi mimo pustej pamięci nonce. Migawka bez życia (także
//!    poniżej progu, który podniosła późniejsza dostawa) nie zmienia stanu: odmawia wtedy ledger.
//! 5. [`Stage::Refusing`]: błąd, którego strażnik sam nie naprawi (stan zaufania, którego nie
//!    przyjmie, wygasłe zaufanie, plik tokenu, którego nie zapisze), to odmowa wszystkiego do
//!    końca procesu, bez wyjścia (M5). Proces kończy tylko awaria lekkiego klienta albo
//!    odświeżania korzenia ([`Ended`]).

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use aura_chain_sdk::binding::{At, Leased, Target};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::HPKE_KEY_BYTES;
use aura_chain_sdk::checkpoint;
use aura_chain_sdk::comet::HttpFetch;
use aura_chain_sdk::secrets::{DeliveredKey, SenderKey};
use korea::caller::GuardToken;
use mirrorboards_chain_sdk::call::INSTANCE_LENGTH;
use tokio::sync::{mpsc, oneshot, watch};

use crate::clock::{Clock, GuardClock};
use crate::config::{Common, Config, SharedConfig};
use crate::gate::Bound;
use crate::ledger::{
    AuraNode, Floor, Ledger, MirrorboardsNode, ProvenLedger, Published, Serving, Stale,
};
use crate::ratchet::Ratchet;
use crate::stage::Stage;
use crate::state::{StateDir, StateKey, own_dir};
use crate::trust::{Follower, Following, Header, Owner, ParamsNode, TrustError};
use crate::{BODY_BYTES_IN_FLIGHT, BODY_BYTES_PER_IDENTITY, Guard, Here, Settings, nonces};

/// Najwięcej, o ile zegar strażnika może być wcześniejszy niż podpisany czas pakietu (FW-309):
/// nadawca podpisuje dokładny czas, bez zaokrąglenia w dół, a zegar komórki może trochę odstawać.
/// Od przyjęcia zegar strażnika i tak nie schodzi poniżej tego czasu ([`crate::clock`]), więc
/// strażnik po restarcie nie wchodzi w obsługę przed końcem poprzedniego procesu (M1 przeglądu
/// kodu S3).
pub const CLOCK_LAG: Duration = Duration::from_secs(120);

/// Adresat pakietu sekretów, którym jest ten strażnik: z tego `serve` składa odbiorcę pakietu
/// (`aura_chain_sdk::secrets::Recipient`) i raport sekretów, a strażnik odmawia klucza z pakietu
/// otwartego dla kogoś innego (M1 przeglądu kodu S4: jedno źródło, sprawdzone po obu stronach).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addressee {
    /// Najem komórki (`AURA_CELL_LEASE`).
    pub lease: Lease,
    /// Pełna nazwa usługi za strażnikiem.
    pub service: String,
    /// Epoka klucza pakietów (`AURA_GUARD_EPOCH`).
    pub epoch: u64,
    /// Skrót jawnej konfiguracji strażnika.
    pub config: [u8; 32],
    /// Jedyny nadawca sekretów (`AURA_GUARD_SENDER`).
    pub sender: SenderKey,
}

impl Addressee {
    /// Adresat z konfiguracji strażnika.
    pub fn of(config: &Config) -> Self {
        Self {
            lease: config.lease.clone(),
            service: config.common.guard.service_identity.clone(),
            epoch: config.epoch,
            config: config.common.config_hash,
            sender: config.sender,
        }
    }

    /// Pierwsze pole dostawy `delivered`, które nie zgadza się z tym adresatem.
    fn differs(&self, delivered: &DeliveredKey) -> Option<&'static str> {
        let opened = &delivered.opened_for;
        if opened.lease != self.lease {
            Some("lease")
        } else if opened.service.as_str() != self.service {
            Some("service")
        } else if delivered.terms.epoch != self.epoch {
            Some("key epoch")
        } else if delivered.terms.config != self.config {
            Some("configuration")
        } else if opened.sender != self.sender {
            Some("sender")
        } else {
            None
        }
    }
}

/// Dostawa sekretów: klucz stanu z pakietu, który otworzyła komórka, klucz HPKE, którym go
/// otworzyła, i miejsce na odpowiedź dla komórki.
#[derive(Debug)]
pub struct Delivery {
    /// Klucz stanu z pakietu i warunki pakietu.
    pub key: DeliveredKey,
    /// Klucz HPKE komórki, dla którego nadawca zapieczętował pakiet: wiąże dowód trzymania
    /// klucza z tą dostawą.
    pub hpke: [u8; HPKE_KEY_BYTES],
    /// Odpowiedź strażnika.
    pub answer: oneshot::Sender<Result<Accepted, DeliveryRefused>>,
}

/// Dostawa przyjęta, z dowodem trzymania klucza stanu dla klucza HPKE dostawy
/// (`aura_chain_sdk::secrets::held_proof`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// Ten pakiet dał strażnikowi klucz stanu.
    Now {
        /// Dowód trzymania klucza stanu.
        held: [u8; 32],
    },
    /// Strażnik już ma klucz stanu z wcześniejszego pakietu, obsługuje i tego nie bierze; nadawca
    /// nie musi wysyłać dalej (L1), gdy dowód zgadza się z jego kluczem stanu.
    AlreadyHeld {
        /// Dowód trzymania klucza stanu.
        held: [u8; 32],
    },
}

/// Odmowa dostawy: strażnik czeka na następną.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeliveryRefused {
    /// Pakiet otwarty dla innego adresata niż ten strażnik ([`Addressee`]): innego najmu, usługi,
    /// epoki, konfiguracji albo nadawcy.
    #[error("the package was opened for another {what} than that of this guard")]
    NotForThisGuard {
        /// Pole adresata, które się nie zgadza.
        what: &'static str,
    },
    /// Pakiet podpisany później niż teraz na zegarze strażnika plus [`CLOCK_LAG`] (FW-309).
    #[error(
        "the package was signed at {issued_at} s, more than 120 s after the clock of the guard ({now} s; FW-309)"
    )]
    IssuedLater {
        /// Czas podpisu, sekundy Unix.
        issued_at: u64,
        /// Zegar strażnika, sekundy Unix.
        now: u64,
    },
    /// Strażnik ma już klucz stanu z wcześniejszego pakietu, ale nie obsługuje (L1 przeglądu
    /// S3): pakiet z wysokością, której aura nie osiąga, nie wisi jako sukces. Nowy klucz to nowy
    /// proces. Bez wiązania ([`Stage::Unbound`]) też, bez dowodu trzymania klucza (K18.6, C).
    #[error("the guard already holds a state key and does not serve: {stage}")]
    KeyHeld {
        /// Stan strażnika z powodem.
        stage: String,
    },
}

/// Koniec życia strażnika: awaria, po której proces kończy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Ended {
    /// Lekki klient aury skończył bez błędu trwałego (panika albo jego środowisko).
    #[error("the light client of aura failed: {0}")]
    Light(String),
    /// Odświeżanie korzenia z aury się skończyło (panika).
    #[error("the refresh of the root from aura ended: {0}")]
    Refresh(String),
}

/// Lekki klient i odświeżanie korzenia, które strażnik uruchamia po przyjęciu klucza stanu.
pub trait Start: Send + 'static {
    /// Próg stanu aury ledgera, z którego strażnik obsługuje (FW-309): strażnik podnosi go przed
    /// [`Self::start`].
    fn floor(&self) -> Floor;

    /// Uruchamia lekkiego klienta aury z kluczem `key` i punktem z dostawy `delivered` na zegarze
    /// `clock`, z nagłówkami do `latest`, i odświeżanie korzenia.
    fn start(
        self,
        key: StateKey,
        delivered: Option<checkpoint::Delivered>,
        clock: Clock,
        latest: watch::Sender<Result<Header, String>>,
    ) -> Running;
}

/// Lekki klient i odświeżanie korzenia w biegu.
pub struct Running {
    /// Koniec lekkiego klienta: błąd trwały (`Ok`) albo awaria (`Err`).
    pub light: Pin<Box<dyn Future<Output = Result<TrustError, String>> + Send>>,
    /// Koniec odświeżania korzenia: zawsze awaria.
    pub refresh: Pin<Box<dyn Future<Output = String> + Send>>,
    /// Migawki odświeżania z wiązaniem usługi ([`Ledger::published`]).
    pub published: watch::Receiver<Option<Published>>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Running").finish_non_exhaustive()
    }
}

/// Strażnik z łańcuchem z węzłów z konfiguracji.
pub type NodeGuard = Guard<Arc<ProvenLedger<AuraNode, MirrorboardsNode>>>;

/// Strażnik gotowy do obsługi i jego życie.
pub struct Started {
    /// Serwis strażnika: obsługuje od razu, a do [`Stage::Serving`] odmawia.
    pub guard: NodeGuard,
    /// Życie strażnika ([`live`]): kończy się tylko awarią.
    pub life: Pin<Box<dyn Future<Output = Ended> + Send>>,
    /// Stan strażnika, który komórka wypycha do `serve` (gotowość i `/info`).
    pub stage: watch::Receiver<Stage>,
    /// Adresat pakietu, którym jest ten strażnik: komórka wypycha go do `serve` razem ze stanem.
    pub addressee: Addressee,
    /// Czy strażnik obsługuje ([`Stage::Serving`]): gotowość sondy zdrowia
    /// (`korea::server::Server::ready_when`, N5 przeglądu kodu S3); bez wiązania
    /// ([`Stage::Unbound`]) strażnik nie jest gotowy. Idzie za stanem, dopóki biegnie `life`.
    pub serving: watch::Receiver<bool>,
}

impl std::fmt::Debug for Started {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Started")
            .field("guard", &self.guard)
            .finish_non_exhaustive()
    }
}

/// Strażnik z konfiguracji `config`, który czeka na sekrety z `deliveries`. Otwiera katalog stanu
/// z zapadką od razu: zajęty albo uszkodzony katalog to błąd przed obsługą. Wymaga środowiska
/// tokio.
pub fn start(config: Config, deliveries: mpsc::Receiver<Delivery>) -> Result<Started, String> {
    let addressee = Addressee::of(&config);
    let Config {
        common,
        lease,
        manifest_service,
        sender: _,
        epoch: _,
    } = config;
    let at = At::Lease(Leased {
        lease,
        manifest_service,
    });
    let Prepared {
        guard,
        stage,
        stage_seen,
        clock,
        latest,
        token_file,
        nodes,
    } = prepare(common, at)?;
    let (serving, serving_seen) = watch::channel(false);
    let following = follow_serving(stage_seen.clone(), serving);
    let life = live(
        deliveries,
        addressee.clone(),
        stage,
        clock,
        latest,
        token_file,
        nodes,
    );
    Ok(Started {
        guard,
        life: Box::pin(async move {
            tokio::select! {
                ended = life => ended,
                never = following => match never {},
            }
        }),
        stage: stage_seen,
        addressee,
        serving: serving_seen,
    })
}

/// Strażnik wspólnej usługi, gotowy do obsługi, i jego życie.
pub struct StartedShared {
    /// Serwis strażnika: obsługuje od razu, a do [`Stage::Serving`] odmawia.
    pub guard: NodeGuard,
    /// Odczyt aury dla serwera usługi ([`crate::local`]).
    pub ledger: Arc<ProvenLedger<AuraNode, MirrorboardsNode>>,
    /// Życie strażnika: kończy się tylko awarią.
    pub life: Pin<Box<dyn Future<Output = Ended> + Send>>,
    /// Czy strażnik obsługuje ([`Stage::Serving`]).
    pub serving: watch::Receiver<bool>,
}

impl std::fmt::Debug for StartedShared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StartedShared")
            .field("guard", &self.guard)
            .finish_non_exhaustive()
    }
}

/// Strażnik wspólnej usługi z konfiguracji `config`: klucz stanu ma od razu z pliku, więc nie czeka na
/// sekrety. Reszta jest jak przy [`start`].
pub fn start_shared(config: SharedConfig) -> Result<StartedShared, String> {
    let SharedConfig {
        common,
        placed,
        state_key_file,
        ledger_socket: _,
    } = config;
    let key = StateKey::from_file(&state_key_file)?;
    let Prepared {
        guard,
        stage,
        stage_seen,
        clock,
        latest,
        token_file,
        nodes,
    } = prepare(common, At::Place(placed))?;
    let ledger = Arc::clone(&nodes.ledger);
    let (serving, serving_seen) = watch::channel(false);
    let following = follow_serving(stage_seen, serving);
    let life = lead(
        key,
        None,
        stage,
        clock.as_clock(),
        latest,
        token_file,
        nodes,
        |_| std::future::pending(),
    );
    Ok(StartedShared {
        guard,
        ledger,
        life: Box::pin(async move {
            tokio::select! {
                ended = life => ended,
                never = following => match never {},
            }
        }),
        serving: serving_seen,
    })
}

/// Strażnik złożony z konfiguracji, zanim ma klucz stanu.
struct Prepared {
    guard: NodeGuard,
    stage: watch::Sender<Stage>,
    stage_seen: watch::Receiver<Stage>,
    clock: GuardClock,
    latest: watch::Sender<Result<Header, String>>,
    token_file: PathBuf,
    nodes: Nodes,
}

/// Strażnik z konfiguracji `common`, który działa w `at`: katalog stanu z zapadką, ledger na węzłach
/// i serwis, który do obsługi odmawia.
fn prepare(common: Common, at: At) -> Result<Prepared, String> {
    let Common {
        guard: envelope,
        checkpoint,
        operator,
        token_file,
        workload_digest: _,
        config_hash,
    } = common;
    let here = Here::of(&at);
    let uri = |address: SocketAddr| -> http::Uri {
        format!("http://{address}")
            .parse()
            .expect("a socket address makes a URI")
    };
    let state = StateDir::open(&envelope.state).map_err(|error| error.to_string())?;
    token_dir(&token_file, &envelope.state)?;
    forget_token(&token_file)?;
    let ratchet = Arc::new(Ratchet::open(Arc::clone(&state)).map_err(|error| error.to_string())?);
    let (max_calls, calls_per_identity) = (envelope.max_calls(), envelope.calls_per_identity());
    let settings = Settings {
        chain_id: envelope.chain_id,
        installation: envelope.installation,
        service_type: envelope.service_type,
        catalog_version: envelope.catalog_version,
        service_identity: envelope.service_identity,
        here: here.clone(),
        nonces_per_identity: nonces::PER_IDENTITY,
        chain_timeout: envelope.chain_timeout.get(),
        body_timeout: envelope.body_timeout.get(),
        stream_timeout: envelope.stream_timeout.get(),
        unary_timeout: envelope.unary_timeout.get(),
        max_calls,
        calls_per_identity,
        body_bytes_in_flight: BODY_BYTES_IN_FLIGHT,
        body_bytes_per_identity: BODY_BYTES_PER_IDENTITY,
    };

    let clock = GuardClock::new();
    let (latest, latest_seen) = watch::channel(Err("no trusted aura header yet".to_owned()));
    let ledger = Arc::new(ProvenLedger::new(
        AuraNode::new(uri(envelope.aura), latest_seen),
        MirrorboardsNode::new(uri(envelope.chain)),
        Serving {
            chain_id: settings.chain_id.clone(),
            installation: settings.installation.clone(),
            service_identity: settings.service_identity.clone(),
            service_type: settings.service_type.clone(),
            catalog_version: settings.catalog_version,
            target: Target {
                at,
                guard_config_hash: config_hash,
            },
        },
        ratchet,
        envelope.root_refresh.get(),
        clock.as_clock(),
    ));
    let (stage, stage_seen) = watch::channel(Stage::AwaitingSecrets);
    let nodes = Nodes {
        rpc: envelope.aura_rpc,
        aura: uri(envelope.aura),
        owner: Owner {
            installation: settings.installation.clone(),
            service_identity: settings.service_identity.clone(),
            here,
        },
        following: Following {
            checkpoint,
            operator,
            delivered: None,
            refresh: envelope.root_refresh.get(),
            timeout: envelope.light_timeout.get(),
        },
        chain_timeout: settings.chain_timeout,
        state,
        ledger: Arc::clone(&ledger),
    };
    let guard = Guard::new(
        settings,
        ledger,
        envelope.upstream,
        crate::listens::follow(envelope.upstream),
        stage_seen.clone(),
        clock.as_clock(),
    );
    Ok(Prepared {
        guard,
        stage,
        stage_seen,
        clock,
        latest,
        token_file,
        nodes,
    })
}

/// Pisze do `serving`, czy `stage` to [`Stage::Serving`]; po końcu stanu czeka bez końca.
pub async fn follow_serving(
    mut stage: watch::Receiver<Stage>,
    serving: watch::Sender<bool>,
) -> Infallible {
    loop {
        let now = matches!(*stage.borrow_and_update(), Stage::Serving { .. });
        serving.send_if_modified(|was| std::mem::replace(was, now) != now);
        if stage.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// Lekki klient i ledger na węzłach z konfiguracji.
struct Nodes {
    rpc: SocketAddr,
    aura: http::Uri,
    owner: Owner,
    following: Following,
    chain_timeout: Duration,
    state: Arc<StateDir>,
    ledger: Arc<ProvenLedger<AuraNode, MirrorboardsNode>>,
}

impl Start for Nodes {
    fn floor(&self) -> Floor {
        self.ledger.floor()
    }

    fn start(
        self,
        key: StateKey,
        delivered: Option<checkpoint::Delivered>,
        clock: Clock,
        latest: watch::Sender<Result<Header, String>>,
    ) -> Running {
        let Self {
            rpc,
            aura,
            owner,
            following,
            chain_timeout,
            state,
            ledger,
        } = self;
        let following = Following {
            delivered,
            ..following
        };
        // Lekki klient na własnym wątku z własnym runtime'em: pobieranie i podpisy nie zabierają
        // wątków toru wywołań. Jego koniec bez wyniku (panika) to awaria.
        let (ended, light) = oneshot::channel::<Result<TrustError, String>>();
        let spawned = std::thread::Builder::new()
            .name("aura-light".to_owned())
            .spawn(move || {
                let result = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Err(error) => Err(format!("the runtime of the light client: {error}")),
                    Ok(runtime) => Ok(runtime.block_on(
                        Follower::new(
                            HttpFetch::new(rpc, chain_timeout),
                            ParamsNode::new(aura),
                            owner,
                            following,
                            state,
                            key,
                            clock,
                            latest,
                        )
                        .run(),
                    )),
                };
                let _sent = ended.send(result);
            });
        let light: Pin<Box<dyn Future<Output = Result<TrustError, String>> + Send>> = match spawned
        {
            Err(error) => {
                let reason = format!("the thread of the light client: {error}");
                Box::pin(async move { Err(reason) })
            }
            Ok(_) => Box::pin(async move {
                light
                    .await
                    .unwrap_or_else(|_| Err("it ended without a reason".to_owned()))
            }),
        };
        let published = ledger.published();
        let refreshing = tokio::spawn(ledger.keep_fresh(chain_timeout));
        Running {
            published,
            light,
            refresh: Box::pin(async move {
                match refreshing.await {
                    Ok(()) => "it returned".to_owned(),
                    Err(error) => error.to_string(),
                }
            }),
        }
    }
}

/// Życie strażnika: dostawy z `deliveries`, stan do `stage`, zegar `clock`, nagłówki lekkiego
/// klienta do `latest`, token do `token_file`, lekki klient i odświeżanie z `start`. Kończy się
/// tylko awarią.
pub async fn live<S: Start>(
    mut deliveries: mpsc::Receiver<Delivery>,
    addressee: Addressee,
    stage: watch::Sender<Stage>,
    clock: GuardClock,
    latest: watch::Sender<Result<Header, String>>,
    token_file: PathBuf,
    start: S,
) -> Ended {
    stage.send_replace(Stage::AwaitingSecrets);
    let floor = start.floor();
    let (key, delivered, held) = loop {
        let Some(Delivery { key, hpke, answer }) = deliveries.recv().await else {
            stage.send_replace(Stage::Refusing {
                reason: "the cell closed the delivery of secrets before any came".to_owned(),
            });
            return std::future::pending().await;
        };
        match accept(&key, &addressee, &clock) {
            Ok((state_key, held)) => {
                // FW-309: wysokość z pakietu to wysokość stanu aury (stan po bloku), poniżej
                // której ledger nie ocenia wywołań, a strażnik nie wchodzi w obsługę; próg stoi,
                // zanim komórka dostanie odpowiedź i zanim ruszy odświeżanie. Przed startem
                // ledger nie ma migawki, więc nie ma stanu, nad który próg mógłby wyjść.
                raise(&floor, key.terms.min_height, None);
                let _answered = answer.send(Ok(Accepted::Now {
                    held: held.held(&hpke),
                }));
                break (state_key, key.checkpoint, held);
            }
            Err(refused) => {
                tracing::warn!(%refused, "the guard refused a delivery of secrets");
                let _answered = answer.send(Err(refused));
            }
        }
    };

    let clock_seen = clock.as_clock();
    let stage_seen = stage.subscribe();
    lead(
        key,
        Some(delivered),
        stage,
        clock_seen,
        latest,
        token_file,
        start,
        move |published| {
            answer_held(
                deliveries,
                stage_seen,
                held,
                Admission {
                    addressee,
                    clock,
                    floor,
                    published,
                },
            )
        },
    )
    .await
}

/// Życie strażnika z kluczem stanu `key` i punktem kontrolnym z dostawy `delivered` (wspólna usługa
/// dostaw nie ma): lekki klient i odświeżanie z `start`, stan do `stage`,
/// nagłówki do `latest`, token do `token_file`. `beside` biegnie obok do końca życia i dostaje migawki
/// ledgera: w komórce odpowiada na dalsze dostawy sekretów. Kończy się tylko awarią.
#[allow(clippy::too_many_arguments)]
async fn lead<S: Start, B: Future<Output = Infallible>>(
    key: StateKey,
    delivered: Option<checkpoint::Delivered>,
    stage: watch::Sender<Stage>,
    clock: Clock,
    latest: watch::Sender<Result<Header, String>>,
    token_file: PathBuf,
    start: S,
    beside: impl FnOnce(watch::Receiver<Option<Published>>) -> B,
) -> Ended {
    let floor = start.floor();
    let mut gate = latest.subscribe();
    stage.send_replace(Stage::Starting {
        reason: "no trusted aura header yet".to_owned(),
    });
    let Running {
        light,
        refresh,
        published,
    } = start.start(key, delivered, clock, latest);
    let mut light = light;
    let mut refresh = refresh;
    let mut beside = pin!(beside(published.clone()));

    let progress = pin!(async {
        // Do pierwszego zaufanego nagłówka powód daje lekki klient. Wysokości pilnuje próg
        // migawek, nie nagłówek.
        loop {
            let reason = match &*gate.borrow_and_update() {
                Ok(_) => break,
                Err(reason) => reason.clone(),
            };
            starting(&stage, reason);
            if gate.changed().await.is_err() {
                // Lekki klient skończył: jego koniec rozstrzyga gałąź `light`.
                return std::future::pending::<Infallible>().await;
            }
        }
        // Najem i skrót konfiguracji wiąże pakiet: `serve` otwiera go odbiorcą z najmu, usługi
        // i skrótu tego strażnika, więc klucz stanu przyszedł z pakietu dla tej komórki i tej
        // konfiguracji. Wywołania strażnik przyjmuje dopiero z wiązaniem usługi z tym najmem na
        // łańcuchu (FW-316), sprawdzonym dowodem w każdej migawce na progu stanu (FW-309).
        follow_binding(&stage, published, floor.subscribe(), &token_file).await
    });

    let lasting = tokio::select! {
        never = progress => match never {},
        never = &mut beside => match never {},
        ended = &mut light => match ended {
            Ok(error) => error,
            Err(reason) => return Ended::Light(reason),
        },
        reason = &mut refresh => return Ended::Refresh(reason),
    };
    refuse(&stage, lasting.to_string());
    tokio::select! {
        never = &mut beside => match never {},
        reason = &mut refresh => Ended::Refresh(reason),
    }
}

/// Stan strażnika za wiązaniem usługi z migawek `published` (K18.6), do końca życia: wiązanie
/// z tym strażnikiem to [`Stage::Serving`] z instancją jego licznika, każde inne
/// [`Stage::Unbound`]; przed pierwszą żywą migawką na progu stanu `floor` (FW-309)
/// [`Stage::Starting`]. Token powstaje i idzie do `token_file` przy pierwszej obsłudze; plik,
/// którego strażnik nie zapisze, to odmowa na zawsze.
async fn follow_binding(
    stage: &watch::Sender<Stage>,
    mut published: watch::Receiver<Option<Published>>,
    mut floor: watch::Receiver<u64>,
    token_file: &Path,
) -> Infallible {
    let mut token: Option<GuardToken> = None;
    // Instancja ostatniej obsługi i licznik jej wiązania.
    let mut serving: Option<([u8; INSTANCE_LENGTH], u64)> = None;
    loop {
        let required = *floor.borrow_and_update();
        // Żywość i próg przed wiązaniem: migawka poniżej progu nie mówi nic o wiązaniu.
        let bound = match published.borrow_and_update().as_ref() {
            None => Err(Stale::Passed),
            Some(published) => published.live(required).map(|()| published.gate.bound()),
        };
        match bound {
            // Migawka poniżej progu przed pierwszą obsługą: strażnik dalej wstaje, z wysokością.
            // Po obsłudze stan zostaje, a odmawia ledger.
            Err(below @ Stale::Below { .. }) => {
                if serving.is_none() {
                    starting(stage, below.to_string());
                }
            }
            // Bez żywej migawki stan zostaje (odmawia ledger), a przed pierwszą strażnik dalej
            // wstaje.
            Err(Stale::Passed) => {
                if serving.is_none() && matches!(*stage.borrow(), Stage::Starting { .. }) {
                    starting(stage, "no live snapshot of aura yet".to_owned());
                }
            }
            Ok(Bound::Ours { sequence }) => {
                let instance = match serving {
                    Some((instance, seen)) if seen == sequence => instance,
                    Some((_, seen)) if seen > sequence => {
                        // Zapadka ledgera nie przepuszcza niższego licznika; gdyby jednak, to nie
                        // jest wiązanie, którego instancja obsługuje.
                        unbound(stage, Bound::Older { sequence });
                        if published.changed().await.is_err() {
                            return std::future::pending().await;
                        }
                        continue;
                    }
                    _ => instance(),
                };
                let token = match &token {
                    Some(token) => token.clone(),
                    None => match write_token(token_file).await {
                        Ok(written) => token.insert(written).clone(),
                        Err(reason) => {
                            refuse(stage, reason);
                            return std::future::pending().await;
                        }
                    },
                };
                let shown = matches!(
                    &*stage.borrow(),
                    Stage::Serving { instance: shown, sequence: seen, .. }
                        if *shown == instance && *seen == sequence
                );
                if !shown {
                    stage.send_replace(Stage::Serving {
                        instance,
                        token,
                        sequence,
                    });
                    tracing::info!(binding = sequence, "the guard serves");
                }
                serving = Some((instance, sequence));
            }
            Ok(other) => unbound(stage, other),
        }
        tokio::select! {
            changed = published.changed() => if changed.is_err() {
                // Odświeżanie skończyło: jego koniec rozstrzyga gałąź `refresh`.
                return std::future::pending().await;
            },
            Ok(()) = floor.changed() => {}
        }
    }
}

/// Stan [`Stage::Starting`] z powodem `reason`, w dzienniku tylko przy zmianie.
fn starting(stage: &watch::Sender<Stage>, reason: String) {
    let changed =
        !matches!(&*stage.borrow(), Stage::Starting { reason: shown } if *shown == reason);
    if changed {
        tracing::info!(%reason, "the guard is starting");
        stage.send_replace(Stage::Starting { reason });
    }
}

/// Stan [`Stage::Unbound`] z wiązania `bound`, w dzienniku tylko przy zmianie.
fn unbound(stage: &watch::Sender<Stage>, bound: Bound) {
    let sequence = bound.sequence();
    let reason = bound.to_string();
    let changed = !matches!(
        &*stage.borrow(),
        Stage::Unbound { sequence: seen, reason: shown } if *seen == sequence && *shown == reason
    );
    if changed {
        tracing::warn!(%reason, "the guard is unbound");
        stage.send_replace(Stage::Unbound { sequence, reason });
    }
}

/// Nowy token zapisany do `token_file`; błąd to powód odmowy na zawsze (L6).
async fn write_token(token_file: &Path) -> Result<GuardToken, String> {
    let token = token();
    let path = token_file.to_owned();
    let written = {
        let token = token.clone();
        tokio::task::spawn_blocking(move || token.write(&path)).await
    };
    match written {
        Ok(Ok(())) => Ok(token),
        Ok(Err(error)) => Err(format!(
            "the guard could not write its token to {}: {error}",
            token_file.display()
        )),
        Err(error) => Err(format!("the guard could not write its token: {error}")),
    }
}

/// Sprawdza katalog pliku tokenu `token_file` (L4 przeglądu kodu S3): należy do strażnika, nikt
/// inny w nim nie pisze i nie leży w katalogu stanu `state`. Kto pisze w tym katalogu, ten może
/// zająć plik tymczasowy tokenu, a strażnik zapisuje token raz na życie (L6) i bez niego odmawia
/// wszystkiego; katalog stanu trzyma za to dostawca (FW-305), a nie usługa, która czyta token.
fn token_dir(token_file: &Path, state: &Path) -> Result<(), String> {
    let dir = token_file
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| format!("the token file {} has no directory", token_file.display()))?;
    let real = |path: &Path| {
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))
    };
    let (dir, state) = (real(dir)?, real(state)?);
    if dir.starts_with(&state) {
        return Err(format!(
            "the token file {} lies in the state directory {} of the guard",
            token_file.display(),
            state.display()
        ));
    }
    own_dir(&dir, "the token file", 0o022)
}

/// Usuwa token `token_file` poprzedniego procesu strażnika, zanim ten zacznie czekać na sekrety.
/// Restart samego strażnika nie przechodzi przez nadzorcę aura-cell, który czyści katalog przy
/// starcie kontenera, a token, który wyciekł, działałby u usługi, dopóki nowy strażnik nie zapisze
/// swojego. Plik tymczasowy zapisu usuwa sam zapis.
fn forget_token(token_file: &Path) -> Result<(), String> {
    match std::fs::remove_file(token_file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(format!(
            "the token file {} of a former guard: {error}",
            token_file.display()
        )),
        _ => Ok(()),
    }
}

/// Stan odmowy na zawsze z powodem `reason`.
fn refuse(stage: &watch::Sender<Stage>, reason: String) {
    // Powód zostaje w dzienniku i w stanie; dzwoniący dostaje tylko nazwę stanu (N2).
    tracing::error!(%reason, "the guard refuses all calls");
    stage.send_replace(Stage::Refusing { reason });
}

/// Sprawdzenie dostaw po przyjęciu: adresat i zegar strażnika jak przy przyjęciu i próg stanu,
/// który podnosi każda dostawa dla tego strażnika, z migawkami ledgera do dziennika.
struct Admission {
    addressee: Addressee,
    clock: GuardClock,
    floor: Floor,
    published: watch::Receiver<Option<Published>>,
}

/// Podnosi próg `floor` do wysokości `height` z dostawy. Gdy próg wychodzi ponad stan żywej
/// migawki `published`, ostrzega w dzienniku raz na to podniesienie: nowe wywołania czekają, aż
/// stan aury dojdzie do progu (FW-309).
fn raise(floor: &Floor, height: u64, published: Option<&Published>) {
    let Some(was) = floor.raise(height) else {
        return;
    };
    if let Some(published) = published.filter(|published| !published.passed())
        && published.state_height < height
    {
        tracing::warn!(
            was,
            floor = height,
            state = published.state_height,
            "the secrets require an aura state above the live snapshot: new calls wait for it"
        );
    }
}

/// Odpowiada na każdą dostawę po przyjęciu: dostawa, której strażnik nie przyjąłby jako pierwszej
/// (inny adresat, podpis z przyszłości), dostaje tę samą odmowę i nie rusza progu; każda inna
/// podnosi próg stanu do swojej wysokości (FW-309) i dostaje „już mam klucz” z dowodem z klucza
/// `held` w obsłudze, a poza nią odmowę ze stanem z `stage`. Po zamknięciu kanału czeka bez końca.
async fn answer_held(
    mut deliveries: mpsc::Receiver<Delivery>,
    stage: watch::Receiver<Stage>,
    held: StateKey,
    admission: Admission,
) -> Infallible {
    // Kopia klucza do dowodów żyje tylko do odmowy na zawsze: potem nikt nie dostaje dowodu (N4).
    let mut held = Some(held);
    while let Some(Delivery { key, hpke, answer }) = deliveries.recv().await {
        if matches!(*stage.borrow(), Stage::Refusing { .. }) {
            held = None;
        }
        if let Err(refused) = admitted(&key, &admission.addressee, &admission.clock) {
            tracing::warn!(%refused, "the guard refused a delivery of secrets");
            let _answered = answer.send(Err(refused));
            continue;
        }
        // Nadawca uznaje dostawę za skończoną po „już mam klucz”, więc jej wysokość obowiązuje:
        // nowe wywołania poniżej niej odmawia ledger, także w obsłudze. Próg podnosi tylko
        // dostawa, którą otworzyła komórka (`aura-cell` `secrets.rs`, `open_in_cell` z SDK):
        // otwarcie sprawdza klucz nadawcy z konfiguracji strażnika i jego podpis nad warunkami
        // pakietu z wysokością, a klucz HPKE oferty otwiera najwyżej jeden pakiet. Wysokość
        // pochodzi więc tylko od uprawnionego nadawcy; strażnik dodatkowo sprawdził wyżej
        // adresata ([`Addressee::differs`]), w tym klucz nadawcy w `opened_for`.
        raise(
            &admission.floor,
            key.terms.min_height,
            admission.published.borrow().as_ref(),
        );
        let answered = match (stage.borrow().reason(), &held) {
            (None, Some(held)) => Ok(Accepted::AlreadyHeld {
                held: held.held(&hpke),
            }),
            (reason, _) => Err(DeliveryRefused::KeyHeld {
                stage: reason.unwrap_or_else(|| "the guard serves".to_owned()),
            }),
        };
        let _answered = answer.send(answered);
    }
    std::future::pending().await
}

/// Odmowa dostawy `delivered`, której ten strażnik (`addressee`) nie przyjmuje: pakiet dla innego
/// adresata albo podpisany później niż teraz na zegarze `clock` plus [`CLOCK_LAG`] (FW-309).
/// Zegara nie zmienia.
fn admitted(
    delivered: &DeliveredKey,
    addressee: &Addressee,
    clock: &GuardClock,
) -> Result<(), DeliveryRefused> {
    if let Some(what) = addressee.differs(delivered) {
        return Err(DeliveryRefused::NotForThisGuard { what });
    }
    let now = clock
        .now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    let issued_at = delivered.terms.issued_at;
    if issued_at > now.saturating_add(CLOCK_LAG.as_secs()) {
        return Err(DeliveryRefused::IssuedLater { issued_at, now });
    }
    Ok(())
}

/// Klucz stanu z dostawy `delivered`, gdy go strażnik przyjmuje ([`admitted`]), dwa razy: dla
/// lekkiego klienta i dla dowodów trzymania. Przyjęcie ustala dolną granicę zegara `clock`.
fn accept(
    delivered: &DeliveredKey,
    addressee: &Addressee,
    clock: &GuardClock,
) -> Result<(StateKey, StateKey), DeliveryRefused> {
    admitted(delivered, addressee, clock)?;
    let issued = UNIX_EPOCH + Duration::from_secs(delivered.terms.issued_at);
    assert!(
        clock.floor_at(issued),
        "the guard takes one package in its life"
    );
    Ok((
        StateKey::from_array(&delivered.key),
        StateKey::from_array(&delivered.key),
    ))
}

/// Nowa instancja strażnika (FW-321): 16 losowych bajtów.
fn instance() -> [u8; INSTANCE_LENGTH] {
    let mut bytes = [0; INSTANCE_LENGTH];
    getrandom::fill(&mut bytes).expect("the system has randomness");
    bytes
}

/// Nowy token strażnika: 32 losowe bajty.
fn token() -> GuardToken {
    let mut bytes = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut_slice()).expect("the system has randomness");
    GuardToken::from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;
    use std::time::Duration;

    use aura_chain_sdk::binding::{At, Leased, ManifestService, Target};
    use aura_chain_sdk::cell::lease::Lease;
    use aura_chain_sdk::light::Checkpoint;
    use tokio::sync::watch;

    use super::{Nodes, Start, forget_token, token_dir};
    use crate::Here;
    use crate::clock::GuardClock;
    use crate::ledger::{AuraNode, Ledger as _, MirrorboardsNode, ProvenLedger, Serving};
    use crate::ratchet::Ratchet;
    use crate::state::StateDir;
    use crate::trust::{Following, Owner};

    const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

    /// Próg, który życie strażnika podnosi przez [`Start::floor`] węzłów z konfiguracji, to próg
    /// ledgera, który ocenia wywołania (FW-309): jeden próg, nie kopia.
    #[tokio::test]
    async fn the_floor_of_the_nodes_is_the_floor_of_their_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::open(dir.path()).unwrap();
        let ratchet = Arc::new(Ratchet::open(Arc::clone(&state)).unwrap());
        let lease = Lease::parse(LEASE).unwrap();
        let uri: http::Uri = "http://127.0.0.1:9".parse().unwrap();
        let (_latest, latest_seen) = watch::channel(Err("no trusted aura header yet".to_owned()));
        let ledger = Arc::new(ProvenLedger::new(
            AuraNode::new(uri.clone(), latest_seen),
            MirrorboardsNode::new(uri.clone()),
            Serving {
                chain_id: "mirrorboards-test".to_owned(),
                installation: "aura-test".to_owned(),
                service_identity: "mania/echo".to_owned(),
                service_type: "xboards.echo.v1.Echo".to_owned(),
                catalog_version: 1,
                target: Target {
                    at: At::Lease(Leased {
                        lease: lease.clone(),
                        manifest_service: ManifestService::parse("echo").unwrap(),
                    }),
                    guard_config_hash: [4; 32],
                },
            },
            ratchet,
            Duration::from_secs(3),
            GuardClock::new().as_clock(),
        ));
        let nodes = Nodes {
            rpc: "127.0.0.1:9".parse().unwrap(),
            aura: uri,
            owner: Owner {
                installation: "aura-test".to_owned(),
                service_identity: "mania/echo".to_owned(),
                here: Here::Lease(lease.to_string()),
            },
            following: Following {
                checkpoint: Checkpoint {
                    chain_id: "aura-test".to_owned(),
                    height: 3,
                    hash: [1; 32],
                },
                operator: None,
                delivered: None,
                refresh: Duration::from_secs(3),
                timeout: Duration::from_secs(3),
            },
            chain_timeout: Duration::from_secs(3),
            state,
            ledger: Arc::clone(&ledger),
        };

        assert_eq!(nodes.floor().raise(20), Some(0));
        assert_eq!(ledger.floor().height(), 20);
        let mut raised = ledger.floor().subscribe();
        raised.mark_unchanged();
        assert_eq!(nodes.floor().raise(30), Some(20));
        assert!(raised.has_changed().unwrap());
        assert_eq!(*raised.borrow(), 30);
        // Niższa wysokość przez ledger nie obniża progu węzłów.
        assert_eq!(ledger.floor().raise(10), None);
        assert_eq!(nodes.floor().height(), 30);
        // Bez migawki widok odmawia i tak; próg nie zastępuje korzenia.
        let refused = ledger.view().await.unwrap_err();
        assert!(refused.0.contains("no root from aura yet"), "{refused}");
    }

    #[test]
    fn the_token_of_a_former_guard_is_gone_before_the_guard_awaits_its_secrets() {
        let root = tempfile::tempdir().unwrap();
        let token = root.path().join("token");
        std::fs::write(&token, "a token that leaked").unwrap();
        forget_token(&token).unwrap();
        assert!(!token.exists());

        // Bez tokenu nie ma czego usuwać.
        forget_token(&token).unwrap();

        // Katalog w miejscu tokenu to błąd, a nie cisza.
        std::fs::create_dir(&token).unwrap();
        let error = forget_token(&token).unwrap_err();
        assert!(error.contains("former guard"), "{error}");
    }

    #[test]
    fn the_token_lies_outside_the_state_in_a_directory_only_the_guard_writes() {
        let root = tempfile::tempdir().unwrap();
        let (state, tokens) = (root.path().join("state"), root.path().join("tokens"));
        std::fs::create_dir(&state).unwrap();
        std::fs::create_dir(&tokens).unwrap();
        let mode = |path: &std::path::Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&tokens, 0o755);
        token_dir(&tokens.join("token"), &state).unwrap();

        for writable in [0o775, 0o757, 0o777] {
            mode(&tokens, writable);
            let error = token_dir(&tokens.join("token"), &state).unwrap_err();
            assert!(error.contains("may write"), "{error}");
        }
        mode(&tokens, 0o700);

        let error = token_dir(&state.join("token"), &state).unwrap_err();
        assert!(error.contains("state directory"), "{error}");
        let error = token_dir(&root.path().join("state/../state/token"), &state).unwrap_err();
        assert!(error.contains("state directory"), "{error}");
        let error = token_dir(std::path::Path::new("token"), &state).unwrap_err();
        assert!(error.contains("no directory"), "{error}");
        let error = token_dir(&root.path().join("missing/token"), &state).unwrap_err();
        assert!(error.contains("missing"), "{error}");
    }
}
