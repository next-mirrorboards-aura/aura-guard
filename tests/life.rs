//! Życie strażnika przez [`aura_guard::life::live`] (plan K17 S3, L5; S4): dostawa klucza stanu
//! z FW-309 i dowodem trzymania klucza, start do wysokości z pakietu, token w pliku przy wejściu
//! w obsługę, wywołania podpisane przed nią, odmowa na zawsze bez końca procesu i koniec tylko po
//! awarii. Lekkiego klienta i odświeżanie korzenia udaje [`FakeStart`], a łańcuch [`FakeChain`].

mod common;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::quote::{DEV_MAGIC, Isolation, LOCALNET_CHAIN_ID, Quote};
use aura_chain_sdk::cell::report_data::{self, Service};
use aura_chain_sdk::secrets::{
    self, Cell, DeliveredKey, HpkeSecret, Offer, OpenedFor, Recipient, STATE_KEY_SECRET, Secrets,
    SenderKey, ServiceBinding, SystemRandom, Terms, held_proof, verify_held,
};
use aura_guard::clock::{Clock, GuardClock};
use aura_guard::life::{
    self, Accepted, Addressee, Delivery, DeliveryRefused, Ended, Running as Life, Start,
};
use aura_guard::stage::Stage;
use aura_guard::state::StateKey;
use aura_guard::trust::{Header, TrustError};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use mirrorboards_chain_sdk::call;
use mirrorboards_chain_sdk::envelope::Suite;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

const BODY: &[u8] = "{\"text\":\"dzień dobry\"}".as_bytes();
const KEY: [u8; 32] = [0x5e; 32];
/// Klucz HPKE komórki z dostaw w testach, w których pakietu nie ma.
const HPKE: [u8; 32] = [0x4b; 32];

/// To, co strażnik dał lekkiemu klientowi.
struct Handed {
    key: StateKey,
    clock: Clock,
    latest: watch::Sender<Result<Header, String>>,
}

/// Lekki klient i odświeżanie, którymi steruje test.
struct FakeStart {
    handed: oneshot::Sender<Handed>,
    light: oneshot::Receiver<Result<TrustError, String>>,
    refresh: oneshot::Receiver<String>,
}

impl Start for FakeStart {
    fn start(
        self,
        key: StateKey,
        clock: Clock,
        latest: watch::Sender<Result<Header, String>>,
    ) -> Life {
        let _given = self.handed.send(Handed { key, clock, latest });
        let light = self.light;
        let refresh = self.refresh;
        Life {
            light: Box::pin(async move {
                light
                    .await
                    .unwrap_or_else(|_| Err("the test dropped the light client".to_owned()))
            }),
            refresh: Box::pin(async move {
                refresh
                    .await
                    .unwrap_or_else(|_| "the test dropped the refresh".to_owned())
            }),
        }
    }
}

/// Strażnik przed echo z życiem w tle.
struct World {
    deliver: Option<mpsc::Sender<Delivery>>,
    stage: watch::Receiver<Stage>,
    handed: Option<oneshot::Receiver<Handed>>,
    light: Option<oneshot::Sender<Result<TrustError, String>>>,
    refresh: Option<oneshot::Sender<String>>,
    life: tokio::task::JoinHandle<Ended>,
    token_file: PathBuf,
    guard: Running,
    _echo: Running,
    _files: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let files = tempfile::tempdir().unwrap();
        let token_file = files.path().join("guard-token");
        Self::with_token_file(files, token_file).await
    }

    async fn with_token_file(files: tempfile::TempDir, token_file: PathBuf) -> Self {
        let echo = echo_reading(token_file.clone()).await;
        let clock = GuardClock::new();
        let (stage, stage_seen) = watch::channel(Stage::AwaitingSecrets);
        let (latest, _) = watch::channel(Err("no trusted aura header yet".to_owned()));
        let guard = staged(
            settings(),
            FakeChain::new(),
            echo.uri(),
            stage_seen.clone(),
            clock.clone(),
        )
        .await;
        let (deliver, deliveries) = mpsc::channel(4);
        let (handed_to, handed) = oneshot::channel();
        let (light, light_end) = oneshot::channel();
        let (refresh, refresh_end) = oneshot::channel();
        let life = tokio::spawn(life::live(
            deliveries,
            addressee(),
            stage,
            clock,
            latest,
            token_file.clone(),
            FakeStart {
                handed: handed_to,
                light: light_end,
                refresh: refresh_end,
            },
        ));
        Self {
            deliver: Some(deliver),
            stage: stage_seen,
            handed: Some(handed),
            light: Some(light),
            refresh: Some(refresh),
            life,
            token_file,
            guard,
            _echo: echo,
            _files: files,
        }
    }

    /// Dostarcza klucz stanu z klucza HPKE [`HPKE`] i czeka na odpowiedź strażnika.
    async fn deliver(&self, key: DeliveredKey) -> Result<Accepted, DeliveryRefused> {
        self.deliver_for(key, HPKE).await
    }

    /// Dostarcza klucz stanu z pakietu dla klucza HPKE `hpke` i czeka na odpowiedź strażnika.
    async fn deliver_for(
        &self,
        key: DeliveredKey,
        hpke: [u8; 32],
    ) -> Result<Accepted, DeliveryRefused> {
        let answered = self.send(key, hpke).await;
        tokio::time::timeout(PATIENCE, answered)
            .await
            .expect("the guard answers in time")
            .unwrap()
    }

    /// Wysyła dostawę i zwraca jej odpowiedź do odebrania później.
    async fn send(
        &self,
        key: DeliveredKey,
        hpke: [u8; 32],
    ) -> oneshot::Receiver<Result<Accepted, DeliveryRefused>> {
        let (answer, answered) = oneshot::channel();
        self.deliver
            .as_ref()
            .unwrap()
            .send(Delivery { key, hpke, answer })
            .await
            .unwrap();
        answered
    }

    /// Pierwszy stan, który spełnia `what`.
    async fn until(&mut self, what: impl Fn(&Stage) -> bool) -> Stage {
        tokio::time::timeout(PATIENCE, self.stage.wait_for(|stage| what(stage)))
            .await
            .expect("the stage comes in time")
            .unwrap()
            .clone()
    }

    /// To, co strażnik dał lekkiemu klientowi po przyjęciu klucza.
    async fn handed(&mut self) -> Handed {
        tokio::time::timeout(PATIENCE, self.handed.take().unwrap())
            .await
            .expect("the guard starts the light client in time")
            .unwrap()
    }

    /// Przyjęty klucz i aura zaufana na wysokości `height`: strażnik w obsłudze.
    async fn serving(&mut self, height: u64) -> (Handed, [u8; call::INSTANCE_LENGTH]) {
        assert_eq!(
            self.deliver(delivered(KEY, ago(10), height)).await,
            Ok(now())
        );
        let handed = self.handed().await;
        let _previous = handed.latest.send_replace(Ok(header(height)));
        let Stage::Serving { instance, .. } = self
            .until(|stage| matches!(stage, Stage::Serving { .. }))
            .await
        else {
            unreachable!()
        };
        (handed, instance)
    }
}

/// Adresat strażnika w testach: ten sam najem, usługa, epoka, skrót i nadawca co pakiet
/// z [`the_state_key_of_a_real_package_comes_back_as_a_proof_the_sender_checks`].
fn addressee() -> Addressee {
    Addressee {
        lease: Lease::parse(LEASE).unwrap(),
        service: TARGET.to_owned(),
        epoch: 1,
        config: [4; 32],
        sender: sender_key(),
    }
}

fn sender_key() -> SenderKey {
    SenderKey::from_bytes(
        ed25519_consensus::SigningKey::from([9; 32])
            .verification_key()
            .to_bytes(),
    )
    .unwrap()
}

/// Zmiana jednego pola dostawy.
type Change = fn(&mut DeliveredKey);

/// Klucz `key` z pakietu podpisanego w `issued_at` z wysokością `min_height`, otwartego dla
/// adresata [`addressee`].
fn delivered(key: [u8; 32], issued_at: u64, min_height: u64) -> DeliveredKey {
    let addressee = addressee();
    DeliveredKey {
        key: Box::new(Zeroizing::new(key)),
        terms: Terms {
            epoch: addressee.epoch,
            issued_at,
            min_height,
            config: addressee.config,
        },
        opened_for: OpenedFor {
            lease: addressee.lease,
            service: Service::parse(&addressee.service).unwrap(),
            sender: addressee.sender,
        },
    }
}

/// Przyjęcie klucza [`KEY`] z dostawy dla [`HPKE`].
fn now() -> Accepted {
    Accepted::Now {
        held: held_proof(&KEY, &HPKE),
    }
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Sekundy Unix `seconds` temu.
fn ago(seconds: u64) -> u64 {
    seconds_now() - seconds
}

fn header(height: u64) -> Header {
    Header {
        chain_id: INSTALLATION.to_owned(),
        height,
        time: 0,
        app_hash: vec![0; 32],
    }
}

/// Odmowa Connect: kod i powód na początku komunikatu.
fn refused(answer: &Answer, code: &str, reason: &str) -> String {
    let (got_code, message) = answer.connect_error();
    assert_eq!(got_code, code, "{message}");
    assert!(
        message.starts_with(&format!("{reason}: ")),
        "want {reason}, got {message}"
    );
    message
}

/// Wywołanie podpisane w sekundzie Unix `seconds`.
/// Nagłówki poprawnego wywołania `Say` podpisanego dla instancji strażnika `instance`.
fn signed_for(instance: [u8; call::INSTANCE_LENGTH]) -> Vec<(&'static str, String)> {
    let delegation = delegation();
    vec![
        ("aura-delegation", call::encode_header(&delegation)),
        (
            "aura-signature",
            Signature {
                instance,
                ..Signature::new()
            }
            .header(SAY, &delegation, BODY),
        ),
    ]
}

/// Przed sekretami i przed zaufaną aurą na wysokości z pakietu strażnik odmawia, nie dotykając
/// łańcucha ani usługi; pakiet z przyszłości i pakiet bez samego klucza stanu to odmowy dostawy
/// (FW-309). Token powstaje dopiero przy wejściu w obsługę, a echo czyta go z pliku.
#[tokio::test(flavor = "multi_thread")]
async fn the_guard_serves_after_its_secrets_and_a_trusted_aura_of_their_height() {
    let mut world = World::new().await;
    let message = refused(
        &say_raw(&world.guard, BODY, &signed(BODY)).await,
        "unavailable",
        "not_serving",
    );
    assert!(message.contains("awaits its secrets"), "{message}");

    // FW-309: podpis pakietu później niż teraz na zegarze strażnika.
    let later = seconds_now() + 125;
    assert!(matches!(
        world.deliver(delivered(KEY, later, 5)).await,
        Err(DeliveryRefused::IssuedLater { issued_at, .. }) if issued_at == later
    ));
    // Pakiet otwarty dla innego adresata: każde pole osobno (M1 przeglądu kodu S4).
    let other = |change: Change| {
        let mut key = delivered(KEY, ago(10), 5);
        change(&mut key);
        key
    };
    let mismatched: [(Change, &str); 5] = [
        (
            |key| {
                key.opened_for.lease = Lease::parse(&LEASE.replace("/1/1/1/", "/2/1/1/")).unwrap()
            },
            "lease",
        ),
        (
            |key| key.opened_for.service = Service::parse("mania/other").unwrap(),
            "service",
        ),
        (|key| key.terms.epoch = 2, "key epoch"),
        (|key| key.terms.config = [5; 32], "configuration"),
        (
            |key| {
                key.opened_for.sender = SenderKey::from_bytes(
                    ed25519_consensus::SigningKey::from([8; 32])
                        .verification_key()
                        .to_bytes(),
                )
                .unwrap()
            },
            "sender",
        ),
    ];
    for (change, field) in mismatched {
        assert_eq!(
            world.deliver(other(change)).await,
            Err(DeliveryRefused::NotForThisGuard { what: field })
        );
    }
    assert!(matches!(*world.stage.borrow(), Stage::AwaitingSecrets));

    assert_eq!(world.deliver(delivered(KEY, ago(10), 5)).await, Ok(now()));
    let handed = world.handed().await;
    assert!(format!("{:?}", handed.key).contains(".."));
    // Każda następna dostawa przed obsługą: strażnik ma klucz, ale mówi, na co czeka (L1).
    let held = world
        .deliver(delivered([1; 32], ago(5), 9))
        .await
        .unwrap_err();
    assert!(
        matches!(&held, DeliveryRefused::KeyHeld { stage } if stage.contains("is starting")),
        "{held}"
    );

    let _previous = handed.latest.send_replace(Ok(header(4)));
    let Stage::Starting { reason } = world
        .until(|stage| {
            matches!(stage, Stage::Starting { reason } if reason.contains("below the height 5"))
        })
        .await
    else {
        unreachable!()
    };
    assert!(reason.contains("height 4"), "{reason}");
    assert!(
        !world.token_file.exists(),
        "the token comes only with serving"
    );
    let message = refused(
        &say_raw(&world.guard, BODY, &signed(BODY)).await,
        "unavailable",
        "not_serving",
    );
    assert!(message.contains("is starting"), "{message}");
    // Powód stanu (N2) idzie do dziennika, nie do dzwoniącego.
    assert!(!message.contains("height"), "{message}");

    let _previous = handed.latest.send_replace(Ok(header(5)));
    let Stage::Serving { instance, .. } = world
        .until(|stage| matches!(stage, Stage::Serving { .. }))
        .await
    else {
        unreachable!()
    };
    // Token w pliku: 64 małe litery szesnastkowe; że to token strażnika, mówi echo, które przyjmuje
    // wywołanie tylko z tym samym tokenem w nagłówku.
    let written = std::fs::read_to_string(&world.token_file).unwrap();
    assert_eq!(written.len(), 64);
    assert!(
        written
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(&world.token_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    let answer = say_raw(&world.guard, BODY, &signed_for(instance)).await;
    assert_eq!(
        answer.status,
        http::StatusCode::OK,
        "{:?}",
        answer.connect_error()
    );
    // W obsłudze następna dostawa to „już mam klucz” z dowodem trzymania klucza z pierwszej
    // dostawy, nie z tej, dla klucza HPKE tej dostawy (M5 przeglądu planu S4).
    let other_hpke = [0x4c; 32];
    let Ok(Accepted::AlreadyHeld { held }) = world
        .deliver_for(delivered([1; 32], ago(5), 9), other_hpke)
        .await
    else {
        panic!("the guard already holds a key")
    };
    assert!(verify_held(&KEY, &other_hpke, &held));
    assert!(!verify_held(&[1; 32], &other_hpke, &held));
    assert!(!verify_held(&KEY, &HPKE, &held));
}

/// Pakiet podpisany do 120 s po zegarze strażnika przechodzi (FW-309: nadawca nie zaokrągla
/// czasu), a od przyjęcia zegar strażnika nie schodzi poniżej czasu podpisu (M1 przeglądu kodu).
#[tokio::test(flavor = "multi_thread")]
async fn a_package_signed_a_little_after_the_guard_clock_lifts_it() {
    let mut world = World::new().await;
    let issued_at = seconds_now() + 60;
    assert_eq!(world.deliver(delivered(KEY, issued_at, 1)).await, Ok(now()));
    let handed = world.handed().await;
    let now = (handed.clock)()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        now >= issued_at,
        "the clock {now} is below the package {issued_at}"
    );
}

/// Każde uruchomienie strażnika losuje własną instancję (FW-321): wywołanie podpisane dla poprzedniego
/// uruchomienia nowe odrzuca przed łańcuchem, choć jego pamięć nonce jest pusta.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_signed_for_an_earlier_run_of_the_guard_is_refused() {
    let mut first = World::new().await;
    let (_handed, earlier) = first.serving(1).await;
    let call = signed_for(earlier);
    let answer = say_raw(&first.guard, BODY, &call).await;
    assert_eq!(
        answer.status,
        http::StatusCode::OK,
        "{:?}",
        answer.connect_error()
    );
    drop(first);

    let mut second = World::new().await;
    let (_handed, instance) = second.serving(1).await;
    assert_ne!(instance, earlier);
    refused(
        &say_raw(&second.guard, BODY, &call).await,
        "failed_precondition",
        "other_guard",
    );
    let answer = say_raw(&second.guard, BODY, &signed_for(instance)).await;
    assert_eq!(
        answer.status,
        http::StatusCode::OK,
        "{:?}",
        answer.connect_error()
    );
}

/// Błąd trwały lekkiego klienta (M5): strażnik odmawia wszystkiego z powodem, ale nie kończy
/// procesu; kończy go dopiero awaria odświeżania korzenia.
#[tokio::test(flavor = "multi_thread")]
async fn a_lasting_error_of_the_light_client_refuses_everything_without_ending() {
    let mut world = World::new().await;
    let (_handed, _) = world.serving(1).await;
    let _sent = world
        .light
        .take()
        .unwrap()
        .send(Ok(TrustError::Lapsed { height: 7 }));
    world
        .until(|stage| matches!(stage, Stage::Refusing { reason } if reason.contains("header 7 expired")))
        .await;
    let message = refused(
        &say_raw(&world.guard, BODY, &signed(BODY)).await,
        "unavailable",
        "not_serving",
    );
    assert!(message.contains("refuses all calls"), "{message}");
    assert!(!message.contains("header 7"), "{message}");
    // Plik tokenu zostaje (L6): usługa nie traci tokenu, który zna.
    assert!(world.token_file.exists());
    assert!(!world.life.is_finished());
    let held = world.deliver(delivered(KEY, ago(1), 1)).await.unwrap_err();
    assert!(
        matches!(&held, DeliveryRefused::KeyHeld { stage } if stage.contains("header 7 expired")),
        "{held}"
    );

    let _sent = world.refresh.take().unwrap().send("panicked".to_owned());
    let ended = tokio::time::timeout(PATIENCE, &mut world.life)
        .await
        .expect("the life ends in time")
        .unwrap();
    assert_eq!(ended, Ended::Refresh("panicked".to_owned()));
}

/// Awaria lekkiego klienta (bez błędu trwałego) kończy życie strażnika.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_light_client_ends_the_guard() {
    let mut world = World::new().await;
    assert_eq!(world.deliver(delivered(KEY, ago(10), 1)).await, Ok(now()));
    let _handed = world.handed().await;
    drop(world.light.take());
    let ended = tokio::time::timeout(PATIENCE, &mut world.life)
        .await
        .expect("the life ends in time")
        .unwrap();
    assert!(matches!(ended, Ended::Light(_)), "{ended}");
}

/// Token, którego strażnik nie zapisze, to odmowa na zawsze z powodem (L6).
#[tokio::test(flavor = "multi_thread")]
async fn a_token_the_guard_cannot_write_refuses_everything() {
    let files = tempfile::tempdir().unwrap();
    let token_file = files.path().join("missing").join("guard-token");
    let mut world = World::with_token_file(files, token_file).await;
    assert_eq!(world.deliver(delivered(KEY, ago(10), 1)).await, Ok(now()));
    let handed = world.handed().await;
    let _previous = handed.latest.send_replace(Ok(header(1)));
    world
        .until(|stage| {
            matches!(stage, Stage::Refusing { reason } if reason.contains("could not write its token"))
        })
        .await;
    assert!(!world.life.is_finished());
}

/// Komórka, która zamyka dostawę bez sekretów: strażnik odmawia na zawsze.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_closed_before_any_secrets_refuses_everything() {
    let mut world = World::new().await;
    drop(world.deliver.take());
    world
        .until(|stage| {
            matches!(stage, Stage::Refusing { reason } if reason.contains("closed the delivery"))
        })
        .await;
    assert!(!world.life.is_finished());
}

/// Start otwiera katalog stanu od razu: zajęty katalog to błąd przed obsługą. Tak samo plik
/// tokenu w katalogu stanu (L4).
#[tokio::test(flavor = "multi_thread")]
async fn start_opens_the_state_directory_before_serving() {
    let state = tempfile::tempdir().unwrap();
    let tokens = tempfile::tempdir().unwrap();
    let config = |token_file: &std::path::Path| {
        aura_guard::config::Config::read(&korea::envelope::Variables::from_pairs([
            ("AURA_GUARD_AURA", "127.0.0.1:9190"),
            ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
            ("AURA_GUARD_CHECKPOINT_HEIGHT", "3"),
            (
                "AURA_GUARD_CHECKPOINT_HASH",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", CHAIN_ID),
            ("AURA_GUARD_INSTALLATION", INSTALLATION),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", ECHO),
            ("AURA_GUARD_CATALOG_VERSION", "1"),
            ("AURA_GUARD_SERVICE_IDENTITY", TARGET),
            ("AURA_GUARD_STATE", state.path().to_str().unwrap()),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
            ("AURA_CELL_LEASE", LEASE),
            (
                "KOREA_CALLER_GUARD_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ]))
        .unwrap()
    };
    let held = aura_guard::state::StateDir::open(state.path()).unwrap();
    let (_deliver, deliveries) = mpsc::channel(1);
    let error = life::start(config(&tokens.path().join("token")), deliveries).unwrap_err();
    assert!(error.contains("held by another guard"), "{error}");
    drop(held);
    let (_deliver, deliveries) = mpsc::channel(1);
    let error = life::start(config(&state.path().join("token")), deliveries).unwrap_err();
    assert!(error.contains("state directory"), "{error}");
    let (_deliver, deliveries) = mpsc::channel(1);
    let started = life::start(config(&tokens.path().join("token")), deliveries).unwrap();
    assert!(matches!(*started.stage.borrow(), Stage::AwaitingSecrets));
    assert_eq!(
        (
            started.addressee.lease.to_string(),
            started.addressee.service.as_str(),
            started.addressee.epoch,
            hex::encode(started.addressee.sender.to_bytes())
        ),
        (LEASE.to_owned(), TARGET, 1, SENDER.to_owned())
    );
}

const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

/// Klucz nadawcy: publiczny klucz Ed25519 z ziarna `[9; 32]`.
const SENDER: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

/// Dwie dostawy naraz przed przyjęciem: strażnik bierze pierwszą, a druga dostaje odmowę „mam
/// klucz” ze stanem (M9 przeglądu planu S4).
#[tokio::test(flavor = "multi_thread")]
async fn of_two_deliveries_at_once_the_guard_takes_one() {
    let world = World::new().await;
    let first = world.send(delivered(KEY, ago(10), 1), HPKE).await;
    let second = world.send(delivered([1; 32], ago(10), 1), [0x4c; 32]).await;
    let answer = |answered: oneshot::Receiver<Result<Accepted, DeliveryRefused>>| async move {
        tokio::time::timeout(PATIENCE, answered)
            .await
            .expect("the guard answers in time")
            .unwrap()
    };
    assert_eq!(answer(first).await, Ok(now()));
    assert!(matches!(
        answer(second).await,
        Err(DeliveryRefused::KeyHeld { stage }) if stage.contains("is starting")
    ));
}

/// Cała droga klucza stanu z prawdziwym pakietem (M9): nadawca pieczętuje dla raportu komórki,
/// komórka otwiera pakiet swoim kluczem HPKE i wyjmuje klucz stanu, strażnik go przyjmuje,
/// a nadawca sprawdza dowód trzymania swoim kluczem stanu.
#[tokio::test(flavor = "multi_thread")]
async fn the_state_key_of_a_real_package_comes_back_as_a_proof_the_sender_checks() {
    let lease = Lease::parse(LEASE).unwrap();
    let service = Service::parse(TARGET).unwrap();
    let sender = ed25519_consensus::SigningKey::from([9; 32]);
    assert_eq!(hex::encode(sender.verification_key().to_bytes()), SENDER);
    let hpke = HpkeSecret::generate(&mut SystemRandom);
    let public = *hpke.public();
    let nonce = [3; 64];
    let terms = Terms {
        epoch: 1,
        issued_at: ago(10),
        min_height: 1,
        config: [4; 32],
    };
    let data = report_data::secrets_data(&lease, &service, Suite::One, &public, &nonce);
    let offer = Offer {
        quote: Quote {
            report: STANDARD.encode([&DEV_MAGIC[..], &data[..]].concat()),
            cert_chain: String::new(),
            tee_platform: "dev".to_owned(),
            auxblob: String::new(),
            tls_bound: false,
        },
        hpke_key: public,
    };
    let mut state_key = Secrets::new();
    state_key
        .insert(STATE_KEY_SECRET, Zeroizing::new(KEY.to_vec()))
        .unwrap();
    let package = secrets::seal_for_cell(
        &Cell {
            lease: &lease,
            service: &service,
            isolation: Isolation::Tee,
            chain_id: LOCALNET_CHAIN_ID,
        },
        &nonce,
        &offer,
        ServiceBinding::NotCheckedDevOrNone,
        &terms,
        &state_key,
        &sender,
        &mut SystemRandom,
    )
    .unwrap();

    let recipient = Recipient {
        lease: &lease,
        service: &service,
        epoch: terms.epoch,
        config: terms.config,
        sender: SenderKey::from_bytes(sender.verification_key().to_bytes()).unwrap(),
    };
    let key = secrets::open_in_cell(&package, &recipient, hpke)
        .unwrap()
        .into_state_key()
        .unwrap();
    let world = World::new().await;
    let Ok(Accepted::Now { held }) = world.deliver_for(key, public).await else {
        panic!("the guard takes the state key")
    };
    assert!(verify_held(&KEY, &public, &held));
    assert!(!verify_held(&[1; 32], &public, &held));
}

/// Gotowość sondy zdrowia idzie za stanem: tylko [`Stage::Serving`] to gotowość (N5 przeglądu
/// kodu S3), a odmowa ją zabiera.
#[tokio::test]
async fn the_guard_is_ready_only_while_it_serves() {
    let (stage, stage_seen) = watch::channel(Stage::AwaitingSecrets);
    let (serving, mut ready) = watch::channel(true);
    let following = tokio::spawn(life::follow_serving(stage_seen, serving));
    let mut until = async |want: bool| {
        tokio::time::timeout(PATIENCE, ready.wait_for(|ready| *ready == want))
            .await
            .expect("the readiness follows the stage in time")
            .unwrap();
    };
    until(false).await;
    stage.send_replace(Stage::Starting {
        reason: "no trusted aura header yet".to_owned(),
    });
    stage.send_replace(Stage::Serving {
        instance: [0; call::INSTANCE_LENGTH],
        token: korea::caller::GuardToken::from_bytes(&[7; 32]),
    });
    until(true).await;
    stage.send_replace(Stage::Refusing {
        reason: "lapsed".to_owned(),
    });
    until(false).await;
    following.abort();
}
