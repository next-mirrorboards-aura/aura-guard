//! Stan łańcucha z kopii nagłówków w aurze (FW-11) na prawdziwych dowodach magazynu Cosmos SDK
//! z wektorów `mirrorboards-chain-sdk` (`testdata/proof/vectors.json`): atrapa aury daje korzeń
//! z wektorów, a atrapa węzła Mirrorboards wpisy z ich dowodami.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::chain::PinnedRoot;
use aura_chain_sdk::proto::aura::mirrorlink::v1::{Params, Root};
use aura_guard::ledger::{
    Aura, Clock, Ledger, LedgerError, MAX_CLOCK_DRIFT, Mirrorboards, ProvenLedger, View,
};
use mirrorboards_chain_sdk::chain::Proven;
use mirrorboards_chain_sdk::delegation::Revocation;
use mirrorboards_chain_sdk::identity::{REVOCATIONS_PREFIX, identity_key, name_key, numbers_key};
use mirrorboards_chain_sdk::proof::Op;
use serde::Deserialize;

const CHAIN_ID: &str = "mirrorboards-test";
/// Wysokość nagłówka z korzeniem wektorów; dowody są z wysokości o jeden niższej.
const HEIGHT: u64 = 10;
const MAX_AGE: u64 = 60;
const REFRESH: Duration = Duration::from_secs(3);
const SECOND: i64 = 1_000_000_000;

#[derive(Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    root: String,
    ops: Vec<VectorOp>,
    key: String,
    value: Option<String>,
}

#[derive(Deserialize)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

/// Wektory dowodów z repozytorium `mirrorboards-chain-sdk` w tym samym workspace'ie.
fn vectors() -> Vec<Case> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../mirrorboards/mirrorboards-chain/mirrorboards-chain-sdk/testdata/proof/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory dowodów");
    serde_json::from_slice::<Vectors>(&data)
        .expect("wektory dowodów")
        .cases
}

fn case(name: &str) -> Case {
    vectors()
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("no vector {name:?}"))
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn proven(case: &Case) -> Proven {
    Proven {
        value: case.value.as_deref().map(unhex).unwrap_or_default(),
        ops: case
            .ops
            .iter()
            .map(|op| Op {
                kind: op.kind.clone(),
                key: unhex(&op.key),
                data: unhex(&op.data),
            })
            .collect(),
    }
}

/// Klucz delegacji z klucza wpisu odwołania wektora: po przedrostku i numerze.
fn delegation_key(case: &Case) -> Vec<u8> {
    let key = unhex(&case.key);
    assert_eq!(key[0], REVOCATIONS_PREFIX);
    key[9..].to_vec()
}

/// Zegar testu: chwila w nanosekundach od epoki.
#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(AtomicI64::new(1_800_000_000 * SECOND)))
    }

    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    fn advance(&self, by: Duration) {
        self.0
            .fetch_add(i64::try_from(by.as_nanos()).unwrap(), Ordering::SeqCst);
    }

    fn clock(&self) -> Clock {
        let now = Arc::clone(&self.0);
        Arc::new(move || {
            UNIX_EPOCH + Duration::from_nanos(u64::try_from(now.load(Ordering::SeqCst)).unwrap())
        })
    }
}

/// Atrapa węzła aury: przypięcie i korzeń, które test zmienia; liczy pytania o korzeń i może
/// odpowiadać z opóźnieniem.
#[derive(Clone)]
struct FakeAura(Arc<AuraState>);

struct AuraState {
    params: Mutex<Params>,
    root: Mutex<Root>,
    roots: AtomicUsize,
    delay: Mutex<Duration>,
}

impl FakeAura {
    /// Kopia z korzeniem wektorów na wysokości `HEIGHT` z czasem `time`.
    fn new(time: i64) -> Self {
        Self(Arc::new(AuraState {
            params: Mutex::new(Params {
                client_id: "07-tendermint-0".to_owned(),
                chain_id: CHAIN_ID.to_owned(),
                max_age_seconds: MAX_AGE,
                ..Default::default()
            }),
            root: Mutex::new(Root {
                revision_number: 0,
                revision_height: HEIGHT,
                timestamp: u64::try_from(time).unwrap(),
                root: unhex(&case("identity by number").root),
                ..Default::default()
            }),
            roots: AtomicUsize::new(0),
            delay: Mutex::new(Duration::ZERO),
        }))
    }

    fn set_root(&self, change: impl FnOnce(&mut Root)) {
        change(&mut self.0.root.lock().unwrap());
    }

    fn set_params(&self, change: impl FnOnce(&mut Params)) {
        change(&mut self.0.params.lock().unwrap());
    }

    fn delay(&self, by: Duration) {
        *self.0.delay.lock().unwrap() = by;
    }

    fn roots(&self) -> usize {
        self.0.roots.load(Ordering::SeqCst)
    }
}

impl Aura for FakeAura {
    async fn latest(&self) -> Result<PinnedRoot, LedgerError> {
        self.0.roots.fetch_add(1, Ordering::SeqCst);
        let delay = *self.0.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        Ok(PinnedRoot {
            root: self.0.root.lock().unwrap().clone(),
            params: self.0.params.lock().unwrap().clone(),
        })
    }
}

/// Atrapa węzła Mirrorboards: wpisy z dowodami wektorów; zapisuje pytania (klucz, wysokość)
/// i może przy każdym pytaniu przesunąć zegar testu, jakby odpowiedź szła długo.
#[derive(Clone)]
struct FakeMirrorboards(Arc<NodeState>);

struct NodeState {
    entries: Mutex<HashMap<Vec<u8>, Proven>>,
    asked: Mutex<Vec<(Vec<u8>, i64)>>,
    slow: Mutex<Option<(TestClock, Duration)>>,
}

impl FakeMirrorboards {
    /// Węzeł z prawdziwymi wpisami wektorów.
    fn new() -> Self {
        let mut entries = HashMap::new();
        for name in [
            "identity by number",
            "number by name",
            "delegation key not revoked",
            "unknown name",
            "revoked delegation key",
            "next identity number",
        ] {
            let case = case(name);
            entries.insert(unhex(&case.key), proven(&case));
        }
        Self(Arc::new(NodeState {
            entries: Mutex::new(entries),
            asked: Mutex::new(Vec::new()),
            slow: Mutex::new(None),
        }))
    }

    /// Węzeł daje pod kluczem `key` wpis `entry`.
    fn answer(&self, key: Vec<u8>, entry: Proven) {
        self.0.entries.lock().unwrap().insert(key, entry);
    }

    fn asked(&self) -> Vec<(Vec<u8>, i64)> {
        self.0.asked.lock().unwrap().clone()
    }

    /// Każde pytanie przesuwa zegar `clock` o `by`.
    fn slow(&self, clock: &TestClock, by: Duration) {
        *self.0.slow.lock().unwrap() = Some((clock.clone(), by));
    }
}

impl Mirrorboards for FakeMirrorboards {
    async fn proven(&self, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.0.asked.lock().unwrap().push((key.to_vec(), height));
        if let Some((clock, by)) = self.0.slow.lock().unwrap().as_ref() {
            clock.advance(*by);
        }
        self.0
            .entries
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| LedgerError("the test node has no such entry".to_owned()))
    }
}

struct Setup {
    clock: TestClock,
    aura: FakeAura,
    node: FakeMirrorboards,
    ledger: ProvenLedger<FakeAura, FakeMirrorboards>,
}

/// Kopia z nagłówkiem sprzed `age` według zegara strażnika.
fn setup(age: Duration) -> Setup {
    let clock = TestClock::new();
    let aura = FakeAura::new(clock.now() - i64::try_from(age.as_nanos()).unwrap());
    let node = FakeMirrorboards::new();
    let ledger =
        ProvenLedger::with_clock(aura.clone(), node.clone(), CHAIN_ID, REFRESH, clock.clock());
    Setup {
        clock,
        aura,
        node,
        ledger,
    }
}

#[track_caller]
fn refused<T>(result: Result<T, LedgerError>, part: &str) {
    match result {
        Ok(_) => panic!("passed; want a refusal with {part:?}"),
        Err(LedgerError(text)) => assert!(text.contains(part), "{text:?} lacks {part:?}"),
    }
}

#[tokio::test]
async fn proven_entries_give_the_identity_its_name_and_its_revocations() {
    let s = setup(Duration::from_secs(5));
    let view = s.ledger.view().await.unwrap();
    assert_eq!(view.height(), HEIGHT);

    let identity = view.identity_by_number(7).await.unwrap().unwrap();
    assert_eq!((identity.number, identity.name.as_str()), (7, "mania/echo"));
    assert_eq!(
        view.identity("mania/echo").await.unwrap().unwrap().number,
        7
    );
    assert_eq!(view.identity("mania/nope").await.unwrap(), None);
    assert_eq!(
        view.revocation(7, &delegation_key(&case("revoked delegation key")))
            .await
            .unwrap(),
        Revocation::Revoked
    );
    assert_eq!(
        view.revocation(7, &delegation_key(&case("delegation key not revoked")))
            .await
            .unwrap(),
        Revocation::NotRevoked
    );

    // Każdy wpis z dowodem z wysokości o jeden niższej niż nagłówek z korzeniem.
    let asked = s.node.asked();
    assert!(!asked.is_empty());
    assert!(asked.iter().all(|(_, height)| *height == 9), "{asked:?}");
}

#[tokio::test]
async fn an_entry_its_proof_does_not_prove_is_refused() {
    let s = setup(Duration::from_secs(5));

    // Zmieniona wartość tożsamości z prawdziwym dowodem.
    let changed = case("value changed");
    s.node.answer(identity_key(7), proven(&changed));
    refused(
        s.ledger.view().await.unwrap().identity_by_number(7).await,
        "invalid proof",
    );

    // Odwołanie ukryte: pusta wartość z dowodem obecności.
    let hidden = case("revoked delegation key is not absent");
    s.node.answer(unhex(&hidden.key), proven(&hidden));
    let key = delegation_key(&hidden);
    refused(
        s.ledger.view().await.unwrap().revocation(7, &key).await,
        "invalid proof",
    );

    // Tożsamość 7 pod numerem 8: dowód nie dowodzi innego klucza.
    let moved = proven(&case("identity by number"));
    s.node.answer(identity_key(8), moved);
    refused(
        s.ledger.view().await.unwrap().identity_by_number(8).await,
        "invalid proof",
    );

    // Ścieżka dowodu dłuższa niż limit głębokości: odmowa bez liczenia skrótów.
    let deep = case("key proof deeper than the depth limit");
    s.node.answer(identity_key(7), proven(&deep));
    refused(
        s.ledger.view().await.unwrap().identity_by_number(7).await,
        "more than 64 operations",
    );

    // Prawdziwy dowód, ale aura ma korzeń nagłówka innej wysokości.
    let other = setup(Duration::from_secs(5));
    other
        .aura
        .set_root(|root| root.root = unhex(&case("root of an older height").root));
    refused(
        other
            .ledger
            .view()
            .await
            .unwrap()
            .identity_by_number(7)
            .await,
        "invalid proof",
    );
}

#[tokio::test]
async fn the_age_of_the_header_counts_by_the_guards_clock() {
    let limit = Duration::from_secs(MAX_AGE);

    // Na granicy limitu korzeń jeszcze przechodzi, a nanosekundę dalej już nie, choć aura go daje.
    assert!(setup(limit).ledger.view().await.is_ok());
    refused(
        setup(limit + Duration::from_nanos(1)).ledger.view().await,
        "older than the age limit",
    );

    // Nagłówek z przyszłości: do max_clock_drift przechodzi, dalej nie.
    let future = setup(Duration::ZERO);
    let ahead = |by: Duration| future.clock.now() + i64::try_from(by.as_nanos()).unwrap();
    future.aura.set_root(|root| {
        root.timestamp = u64::try_from(ahead(MAX_CLOCK_DRIFT)).unwrap();
    });
    assert!(future.ledger.view().await.is_ok());

    let further = setup(Duration::ZERO);
    let time = further.clock.now()
        + i64::try_from((MAX_CLOCK_DRIFT + Duration::from_nanos(1)).as_nanos()).unwrap();
    further
        .aura
        .set_root(|root| root.timestamp = u64::try_from(time).unwrap());
    refused(further.ledger.view().await, "from the future");
}

#[tokio::test]
async fn a_view_stops_reading_once_its_header_passes_the_age_limit() {
    let s = setup(Duration::from_secs(50));
    let view = s.ledger.view().await.unwrap();
    view.identity_by_number(7).await.unwrap();

    // Ten sam widok, także z odczytem w pamięci, po limicie wieku nagłówka nic nie daje.
    s.clock
        .advance(Duration::from_secs(10) + Duration::from_nanos(1));
    refused(view.identity_by_number(7).await, "passed the age limit");
}

#[tokio::test]
async fn the_root_and_its_reads_live_for_the_refresh_and_a_view_keeps_its_height() {
    let s = setup(Duration::from_secs(5));
    let first = s.ledger.view().await.unwrap();
    first.identity_by_number(7).await.unwrap();
    // Następny wolny numer i tożsamość.
    assert_eq!((s.aura.roots(), s.node.asked().len()), (1, 2));

    // W odstępie odświeżania: ten sam korzeń i odczyt z pamięci.
    s.clock.advance(REFRESH - Duration::from_nanos(1));
    let second = s.ledger.view().await.unwrap();
    second.identity_by_number(7).await.unwrap();
    assert_eq!((s.aura.roots(), s.node.asked().len()), (1, 2));

    // Po odstępie: nowy korzeń z aury, a odczyty od nowa, z jego wysokości.
    s.aura.set_root(|root| root.revision_height = HEIGHT + 3);
    s.clock.advance(Duration::from_nanos(1));
    let third = s.ledger.view().await.unwrap();
    assert_eq!((third.height(), s.aura.roots()), (HEIGHT + 3, 2));
    let _ = third.identity_by_number(7).await;
    assert_eq!(s.node.asked().last().unwrap().1, 12);

    // Widok sprzed odświeżenia czyta dalej na swojej wysokości.
    first.identity("mania/nope").await.unwrap();
    assert_eq!(s.node.asked().last().unwrap(), &(name_key("mania/nope"), 9));
}

#[tokio::test]
async fn a_root_past_its_age_is_not_kept_for_the_refresh() {
    let s = setup(Duration::from_secs(MAX_AGE) - Duration::from_secs(1));
    s.ledger.view().await.unwrap();

    // Wewnątrz odstępu odświeżania, ale po limicie wieku: korzeń z aury od nowa (i odmowa).
    s.clock
        .advance(Duration::from_secs(1) + Duration::from_nanos(1));
    refused(s.ledger.view().await, "older than the age limit");
    assert_eq!(s.aura.roots(), 2);
}

#[tokio::test]
async fn the_pin_must_be_of_this_chain_with_an_age_limit() {
    let s = setup(Duration::from_secs(5));
    s.aura.set_params(|params| params.client_id.clear());
    refused(s.ledger.view().await, "pins no Mirrorboards client");

    let s = setup(Duration::from_secs(5));
    s.aura
        .set_params(|params| params.chain_id = "mirrorboards-other".to_owned());
    refused(s.ledger.view().await, "a client of chain");

    let s = setup(Duration::from_secs(5));
    s.aura.set_params(|params| params.max_age_seconds = 0);
    refused(s.ledger.view().await, "no age limit");

    let s = setup(Duration::from_secs(5));
    s.aura.set_root(|root| root.revision_height = 1);
    refused(s.ledger.view().await, "without a proven height");

    let s = setup(Duration::from_secs(5));
    s.aura.set_root(|root| root.root.truncate(31));
    refused(s.ledger.view().await, "not 32 bytes");
}

#[tokio::test]
async fn the_system_clock_is_the_default_clock() {
    // Zegar systemowy też działa: domyślny konstruktor bierze SystemTime::now.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let aura = FakeAura::new(i64::try_from(now).unwrap() - 5 * SECOND);
    let ledger = ProvenLedger::new(aura.clone(), FakeMirrorboards::new(), CHAIN_ID, REFRESH);
    let view = ledger.view().await.unwrap();
    assert_eq!(
        view.identity_by_number(7).await.unwrap().unwrap().name,
        "mania/echo"
    );
    ledger.view().await.unwrap();
    assert_eq!(aura.roots(), 1);
}

/// Numer spoza łańcucha (przegląd K12, Ś2): niepodpisany dzwoniący podaje w delegacji dowolny
/// numer, a strażnik pyta węzeł tylko o następny wolny numer, raz na korzeń.
#[tokio::test]
async fn a_number_not_on_the_chain_costs_one_read_per_root() {
    let s = setup(Duration::from_secs(5));
    let view = s.ledger.view().await.unwrap();
    for number in [21, 22, 1_000_000, u64::MAX] {
        assert_eq!(view.identity_by_number(number).await.unwrap(), None);
    }
    assert_eq!(s.node.asked(), vec![(numbers_key(), 9)]);
}

/// Odczyt, który trwał, aż nagłówek przekroczył limit wieku, nie daje wyniku (przegląd K12, N2),
/// a widok mówi, kiedy jego korzeń kończy życie.
#[tokio::test]
async fn a_read_that_outlives_its_header_is_refused() {
    let s = setup(Duration::from_secs(50));
    let view = s.ledger.view().await.unwrap();
    assert_eq!(
        view.expires(),
        i128::from(s.clock.now()) + i128::from(10 * SECOND)
    );

    s.node
        .slow(&s.clock, Duration::from_secs(10) + Duration::from_nanos(1));
    refused(view.identity_by_number(7).await, "passed the age limit");
}

/// Korzeń tego samego klienta nie cofa się (przegląd K12, N4); nowy klient zaczyna od swojej
/// wysokości.
#[tokio::test]
async fn the_root_of_the_same_client_does_not_go_back() {
    let s = setup(Duration::from_secs(5));
    s.ledger.view().await.unwrap();

    s.aura.set_root(|root| root.revision_height = HEIGHT - 1);
    s.clock.advance(REFRESH);
    refused(s.ledger.view().await, "after the root of height");

    s.aura
        .set_params(|params| params.client_id = "07-tendermint-1".to_owned());
    assert_eq!(s.ledger.view().await.unwrap().height(), HEIGHT - 1);
}

/// Jedno pobranie korzenia naraz: współbieżne wywołania czekają na to samo pobranie.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_views_fetch_the_root_once() {
    let s = setup(Duration::from_secs(5));
    s.aura.delay(Duration::from_millis(100));

    let ledger = &s.ledger;
    let (a, b, c, d) = tokio::join!(ledger.view(), ledger.view(), ledger.view(), ledger.view());
    for view in [a, b, c, d] {
        assert_eq!(view.unwrap().height(), HEIGHT);
    }
    assert_eq!(s.aura.roots(), 1);
}
