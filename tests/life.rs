//! Życie strażnika przez [`aura_guard::life::live`] (plan K17 S3, L5): dostawa sekretów
//! z FW-309, start do wysokości z pakietu, token w pliku przy wejściu w obsługę, wywołania
//! podpisane przed nią, odmowa na zawsze bez końca procesu i koniec tylko po awarii. Lekkiego
//! klienta i odświeżanie korzenia udaje [`FakeStart`], a łańcuch [`FakeChain`].

mod common;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aura_chain_sdk::secrets::{Delivered, Secrets};
use aura_guard::clock::{Clock, GuardClock};
use aura_guard::life::{
    self, Accepted, Delivery, DeliveryRefused, Ended, Running as Life, STATE_KEY_SECRET, Start,
};
use aura_guard::stage::Stage;
use aura_guard::state::StateKey;
use aura_guard::trust::{Header, TrustError};
use common::*;
use mirrorboards_chain_sdk::call;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

const BODY: &[u8] = "{\"text\":\"dzień dobry\"}".as_bytes();
const KEY: [u8; 32] = [0x5e; 32];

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

    /// Dostarcza pakiet i czeka na odpowiedź strażnika.
    async fn deliver(&self, delivered: Delivered) -> Result<Accepted, DeliveryRefused> {
        let (answer, answered) = oneshot::channel();
        self.deliver
            .as_ref()
            .unwrap()
            .send(Delivery { delivered, answer })
            .await
            .unwrap();
        tokio::time::timeout(PATIENCE, answered)
            .await
            .expect("the guard answers in time")
            .unwrap()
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
    async fn serving(&mut self, height: u64) -> (Handed, SystemTime) {
        assert_eq!(
            self.deliver(package(&[(STATE_KEY_SECRET, &KEY)], ago(10), height))
                .await,
            Ok(Accepted::Now)
        );
        let handed = self.handed().await;
        let _previous = handed.latest.send_replace(Ok(header(height)));
        let Stage::Serving { since, .. } = self
            .until(|stage| matches!(stage, Stage::Serving { .. }))
            .await
        else {
            unreachable!()
        };
        (handed, since)
    }
}

fn package(secrets: &[(&str, &[u8])], issued_at: u64, min_height: u64) -> Delivered {
    let mut all = Secrets::new();
    for (name, value) in secrets {
        all.insert(name, Zeroizing::new(value.to_vec())).unwrap();
    }
    Delivered {
        secrets: all,
        issued_at,
        min_height,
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
fn signed_at(seconds: i64) -> Vec<(&'static str, String)> {
    let delegation = delegation();
    vec![
        ("aura-delegation", call::encode_header(&delegation)),
        (
            "aura-signature",
            Signature {
                time: at(seconds),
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
        world.deliver(package(&[(STATE_KEY_SECRET, &KEY)], later, 5)).await,
        Err(DeliveryRefused::IssuedLater { issued_at, .. }) if issued_at == later
    ));
    // Tylko jeden sekret: klucz stanu o 32 bajtach; odmowa podaje nazwy, nie wartości.
    for secrets in [
        vec![(STATE_KEY_SECRET, &KEY[..31])],
        vec![("other", &KEY[..])],
        vec![(STATE_KEY_SECRET, &KEY[..]), ("other", &[0xab; 32][..])],
    ] {
        let refusal = world
            .deliver(package(&secrets, ago(10), 5))
            .await
            .unwrap_err();
        assert!(
            matches!(refusal, DeliveryRefused::NotAStateKey { .. }),
            "{refusal}"
        );
        assert!(!refusal.to_string().contains("5e5e"), "{refusal}");
    }
    assert!(matches!(*world.stage.borrow(), Stage::AwaitingSecrets));

    assert_eq!(
        world
            .deliver(package(&[(STATE_KEY_SECRET, &KEY)], ago(10), 5))
            .await,
        Ok(Accepted::Now)
    );
    let handed = world.handed().await;
    assert!(format!("{:?}", handed.key).contains(".."));
    // Każda następna dostawa przed obsługą: strażnik ma klucz, ale mówi, na co czeka (L1).
    let held = world
        .deliver(package(&[(STATE_KEY_SECRET, &[1; 32])], ago(5), 9))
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
    world
        .until(|stage| matches!(stage, Stage::Serving { .. }))
        .await;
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
    let answer = say_raw(&world.guard, BODY, &signed(BODY)).await;
    assert_eq!(
        answer.status,
        http::StatusCode::OK,
        "{:?}",
        answer.connect_error()
    );
    // W obsłudze następna dostawa to „już mam klucz”.
    assert_eq!(
        world
            .deliver(package(&[(STATE_KEY_SECRET, &[1; 32])], ago(5), 9))
            .await,
        Ok(Accepted::AlreadyHeld)
    );
}

/// Pakiet podpisany do 120 s po zegarze strażnika przechodzi (FW-309: nadawca nie zaokrągla
/// czasu), a od przyjęcia zegar strażnika nie schodzi poniżej czasu podpisu (M1 przeglądu kodu).
#[tokio::test(flavor = "multi_thread")]
async fn a_package_signed_a_little_after_the_guard_clock_lifts_it() {
    let mut world = World::new().await;
    let issued_at = seconds_now() + 60;
    assert_eq!(
        world
            .deliver(package(&[(STATE_KEY_SECRET, &KEY)], issued_at, 1))
            .await,
        Ok(Accepted::Now)
    );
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

/// Zegar strażnika od przyjęcia nie schodzi poniżej czasu podpisu pakietu (M1), a wywołanie
/// podpisane przed sekundą wejścia w obsługę to odmowa do ponowienia (M2).
#[tokio::test(flavor = "multi_thread")]
async fn a_call_signed_before_serving_is_refused_to_be_signed_again() {
    let mut world = World::new().await;
    let (handed, since) = world.serving(1).await;
    assert!((handed.clock)() >= since);
    let since = i64::try_from(since.duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();

    let message = refused(
        &say_raw(&world.guard, BODY, &signed_at(since - 1)).await,
        "unavailable",
        "signed_before_serving",
    );
    assert!(message.contains("sign it again"), "{message}");
    let answer = say_raw(&world.guard, BODY, &signed_at(since)).await;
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
    let held = world
        .deliver(package(&[(STATE_KEY_SECRET, &KEY)], ago(1), 1))
        .await
        .unwrap_err();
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
    assert_eq!(
        world
            .deliver(package(&[(STATE_KEY_SECRET, &KEY)], ago(10), 1))
            .await,
        Ok(Accepted::Now)
    );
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
    assert_eq!(
        world
            .deliver(package(&[(STATE_KEY_SECRET, &KEY)], ago(10), 1))
            .await,
        Ok(Accepted::Now)
    );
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
            ("AURA_GUARD_SERVICE_IDENTITY", TARGET),
            ("AURA_GUARD_STATE", state.path().to_str().unwrap()),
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
    life::start(config(&tokens.path().join("token")), deliveries).unwrap();
}
