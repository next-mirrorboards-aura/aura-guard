//! Stan łańcucha z bieżącego korzenia w aurze (FW-11, KP3) na prawdziwych dowodach magazynów
//! Cosmos SDK: atrapa aury daje nagłówki i rekordy bieżącego korzenia ze stanów
//! `aura-chain-sdk` (`testdata/mirrorlink/readers.json`), których korzeniem jest korzeń wektorów
//! tożsamości `mirrorboards-chain-sdk` (`testdata/proof/vectors.json`), a atrapa węzła
//! Mirrorboards wpisy z dowodami tych wektorów.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::header::Header;
use aura_chain_sdk::mirrorlink;
use aura_guard::ledger::{
    Aura, Clock, Ledger, LedgerError, MAX_CLOCK_DRIFT, Mirrorboards, ProvenLedger, View,
};
use mirrorboards_chain_sdk::chain::Proven;
use mirrorboards_chain_sdk::delegation::Revocation;
use mirrorboards_chain_sdk::identity::{REVOCATIONS_PREFIX, identity_key, name_key, numbers_key};
use mirrorboards_chain_sdk::proof::Op;
use serde::Deserialize;

const CHAIN_ID: &str = "mirrorboards-test";
/// Chain-id aury instalacji.
const INSTALLATION: &str = "aura-test";
/// Wysokość nagłówka Mirrorboards w rekordzie „current”; dowody są z wysokości o jeden niższej.
const HEIGHT: u64 = 10;
const MAX_AGE: u64 = 60;
/// Czas nagłówków Mirrorboards w rekordach (`ReaderTime` w `aura-chain-sdk`).
const ROOT_TIME: i64 = 1_800_000_000 * SECOND;
const REFRESH: Duration = Duration::from_secs(3);
const SECOND: i64 = 1_000_000_000;

#[derive(Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    ops: Vec<VectorOp>,
    key: String,
    value: Option<String>,
}

#[derive(Deserialize, Clone)]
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

/// Stan aury: rekord bieżącego korzenia (albo jego brak) zatwierdzony na wysokości `height`,
/// z dowodem; `app_hash` to AppHash nagłówka `height + 1`.
#[derive(Deserialize, Clone)]
struct State {
    name: String,
    height: i64,
    app_hash: String,
    value: Option<String>,
    ops: Vec<VectorOp>,
}

#[derive(Deserialize)]
struct Readers {
    states: Vec<State>,
}

fn state(name: &str) -> State {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../aura-chain-sdk/testdata/mirrorlink/readers.json"
    );
    let data = std::fs::read(path).expect("stany aury");
    serde_json::from_slice::<Readers>(&data)
        .expect("stany aury")
        .states
        .into_iter()
        .find(|state| state.name == name)
        .unwrap_or_else(|| panic!("no aura state {name:?}"))
}

fn ops(ops: &[VectorOp]) -> Vec<Op> {
    ops.iter()
        .map(|op| Op {
            kind: op.kind.clone(),
            key: unhex(&op.key),
            data: unhex(&op.data),
        })
        .collect()
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn proven(case: &Case) -> Proven {
    Proven {
        value: case.value.as_deref().map(unhex).unwrap_or_default(),
        ops: ops(&case.ops),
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
    fn at(now: i64) -> Self {
        Self(Arc::new(AtomicI64::new(now)))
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

/// Atrapa węzła aury: nagłówek `height + 1` stanu, który test wybiera, i wpis stanu z dowodem,
/// tylko na wysokości stanu; liczy pytania o nagłówek, zapisuje pytania o wpisy i może
/// odpowiadać z opóźnieniem.
#[derive(Clone)]
struct FakeAura(Arc<AuraState>);

struct AuraState {
    state: Mutex<State>,
    /// AppHash nagłówka, gdy test go podmienia.
    app_hash: Mutex<Option<Vec<u8>>>,
    /// Wysokość nagłówka, gdy test ją podmienia.
    height: Mutex<Option<u64>>,
    chain_id: Mutex<String>,
    time: AtomicI64,
    headers: AtomicUsize,
    asked: Mutex<Vec<(String, Vec<u8>, i64)>>,
    delay: Mutex<Duration>,
}

impl FakeAura {
    /// Aura w stanie „current” z nagłówkiem z czasu `time`.
    fn new(time: i64) -> Self {
        Self(Arc::new(AuraState {
            state: Mutex::new(state("current")),
            app_hash: Mutex::new(None),
            height: Mutex::new(None),
            chain_id: Mutex::new(INSTALLATION.to_owned()),
            time: AtomicI64::new(time),
            headers: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            delay: Mutex::new(Duration::ZERO),
        }))
    }

    /// Aura przechodzi do stanu `name`.
    fn to(&self, name: &str) {
        *self.0.state.lock().unwrap() = state(name);
    }

    fn time(&self, time: i64) {
        self.0.time.store(time, Ordering::SeqCst);
    }

    fn app_hash(&self, app_hash: Vec<u8>) {
        *self.0.app_hash.lock().unwrap() = Some(app_hash);
    }

    fn height(&self, height: u64) {
        *self.0.height.lock().unwrap() = Some(height);
    }

    fn chain_id(&self, chain_id: &str) {
        *self.0.chain_id.lock().unwrap() = chain_id.to_owned();
    }

    fn delay(&self, by: Duration) {
        *self.0.delay.lock().unwrap() = by;
    }

    fn headers(&self) -> usize {
        self.0.headers.load(Ordering::SeqCst)
    }

    fn asked(&self) -> Vec<(String, Vec<u8>, i64)> {
        self.0.asked.lock().unwrap().clone()
    }
}

impl Aura for FakeAura {
    async fn header(&self) -> Result<Header, LedgerError> {
        self.0.headers.fetch_add(1, Ordering::SeqCst);
        let delay = *self.0.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let state = self.0.state.lock().unwrap().clone();
        Ok(Header {
            chain_id: self.0.chain_id.lock().unwrap().clone(),
            height: self
                .0
                .height
                .lock()
                .unwrap()
                .unwrap_or(u64::try_from(state.height).unwrap() + 1),
            time: i128::from(self.0.time.load(Ordering::SeqCst)),
            app_hash: self
                .0
                .app_hash
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| unhex(&state.app_hash)),
        })
    }

    async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.0
            .asked
            .lock()
            .unwrap()
            .push((store.to_owned(), key.to_vec(), height));
        let state = self.0.state.lock().unwrap().clone();
        // Węzeł zna tylko stan na wysokości stanu: zapytanie na innej nie ma odpowiedzi.
        if height != state.height {
            return Err(LedgerError(format!(
                "the test aura has no state at height {height}"
            )));
        }
        Ok(Proven {
            value: state.value.as_deref().map(unhex).unwrap_or_default(),
            ops: ops(&state.ops),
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

impl Setup {
    /// Strażnik pobiera korzeń teraz, jak co odstęp w tle.
    async fn refresh(&self) -> Result<(), LedgerError> {
        self.ledger.refresh_now().await
    }
}

/// Korzeń Mirrorboards sprzed `age` według zegara strażnika, z nagłówkiem aury sprzed sekundy.
fn setup(age: Duration) -> Setup {
    let clock = TestClock::at(ROOT_TIME + nanos(age));
    let aura = FakeAura::new(clock.now() - SECOND);
    let node = FakeMirrorboards::new();
    let ledger = ProvenLedger::with_clock(
        aura.clone(),
        node.clone(),
        CHAIN_ID,
        INSTALLATION,
        REFRESH,
        clock.clock(),
    );
    Setup {
        clock,
        aura,
        node,
        ledger,
    }
}

/// To samo po pierwszym pobraniu korzenia.
async fn fetched(age: Duration) -> Setup {
    let s = setup(age);
    s.refresh().await.unwrap();
    s
}

fn nanos(by: Duration) -> i64 {
    i64::try_from(by.as_nanos()).unwrap()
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
    let s = fetched(Duration::from_secs(5)).await;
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

    // Każdy wpis z dowodem z wysokości o jeden niższej niż nagłówek Mirrorboards z korzeniem.
    let asked = s.node.asked();
    assert!(!asked.is_empty());
    assert!(asked.iter().all(|(_, height)| *height == 9), "{asked:?}");

    // Rekord korzenia z magazynu mirrorlink, z wysokości o jeden niższej niż nagłówek aury.
    let current = state("current");
    assert_eq!(
        s.aura.asked(),
        vec![(
            mirrorlink::STORE_KEY.to_owned(),
            mirrorlink::current_root_key().to_vec(),
            current.height
        )]
    );
}

#[tokio::test]
async fn an_entry_its_proof_does_not_prove_is_refused() {
    let s = fetched(Duration::from_secs(5)).await;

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

    // Prawdziwy dowód, ale bieżący korzeń w aurze jest korzeniem nagłówka innej wysokości.
    let other = setup(Duration::from_secs(5));
    other.aura.to("older root");
    other.refresh().await.unwrap();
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

/// Rekord bieżącego korzenia przechodzi tylko z dowodem z wysokości L−1 względem AppHash
/// nagłówka aury L.
#[tokio::test]
async fn a_current_root_its_aura_header_does_not_prove_is_refused() {
    // AppHash nagłówka innego stanu: dowód rekordu go nie dowodzi.
    let s = setup(Duration::from_secs(5));
    s.aura.app_hash(unhex(&state("higher").app_hash));
    refused(s.refresh().await, "invalid proof of the current root");
    refused(s.ledger.view().await, "no root from aura yet");

    // Nagłówek o jeden wyższy: zapytanie na L−1 nie trafia w wysokość, na której jest rekord.
    let s = setup(Duration::from_secs(5));
    s.aura
        .height(u64::try_from(state("current").height).unwrap() + 2);
    refused(s.refresh().await, "no state at height");

    // Dowód braku rekordu: aura nie ma aktywnego klienta.
    let s = setup(Duration::from_secs(5));
    s.aura.to("absent");
    refused(s.refresh().await, "no active Mirrorboards client");
}

/// Nagłówek aury z węzła innej sieci albo bez wysokości pod sobą nie daje korzenia.
#[tokio::test]
async fn the_aura_header_must_be_of_the_installation() {
    let s = setup(Duration::from_secs(5));
    s.aura.chain_id("aura-other");
    refused(s.refresh().await, "the aura node is of chain");

    let s = setup(Duration::from_secs(5));
    s.aura.height(1);
    refused(s.refresh().await, "without a proven height below it");
    assert!(s.aura.asked().is_empty());
}

#[tokio::test]
async fn the_age_of_the_headers_counts_by_the_guards_clock() {
    let limit = Duration::from_secs(MAX_AGE);

    // Na granicy limitu korzeń jeszcze przechodzi, a nanosekundę dalej już nie, choć aura go daje.
    assert!(setup(limit).refresh().await.is_ok());
    refused(
        setup(limit + Duration::from_nanos(1)).refresh().await,
        "the Mirrorboards header 10 is older than the age limit",
    );

    // Nagłówek Mirrorboards z przyszłości: do max_clock_drift przechodzi, dalej nie.
    let ahead = |by: Duration| {
        let s = setup(Duration::ZERO);
        s.clock.0.store(ROOT_TIME - nanos(by), Ordering::SeqCst);
        s.aura.time(s.clock.now());
        s
    };
    assert!(ahead(MAX_CLOCK_DRIFT).refresh().await.is_ok());
    refused(
        ahead(MAX_CLOCK_DRIFT + Duration::from_nanos(1))
            .refresh()
            .await,
        "the Mirrorboards header 10 is from the future",
    );

    // Nagłówek aury tak samo: limit wieku z przypięcia i max_clock_drift.
    let aura = |age: i64| {
        let s = setup(Duration::from_secs(5));
        s.aura.time(s.clock.now() - age);
        s
    };
    assert!(aura(nanos(limit)).refresh().await.is_ok());
    refused(
        aura(nanos(limit) + 1).refresh().await,
        "the aura header 2 is older than the age limit",
    );
    assert!(aura(-nanos(MAX_CLOCK_DRIFT)).refresh().await.is_ok());
    refused(
        aura(-nanos(MAX_CLOCK_DRIFT) - 1).refresh().await,
        "the aura header 2 is from the future",
    );
}

/// Aura stoi, a rekord bieżącego korzenia nadal jest w jej stanie: rekord mówi tylko, że klient był
/// aktywny w bloku L−1, więc strażnik liczy wiek także od nagłówka aury (KP3).
#[tokio::test]
async fn a_stalled_aura_stops_the_guard_while_its_record_is_still_there() {
    // Korzeń Mirrorboards sprzed 5 s, ostatni nagłówek aury sprzed 50 s.
    let s = setup(Duration::from_secs(5));
    s.aura.time(s.clock.now() - 50 * SECOND);
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    assert_eq!(
        view.expires(),
        i128::from(s.clock.now()) + i128::from(10 * SECOND)
    );

    // Po limicie wieku nagłówka aury: widok i nowe widoki odmawiają, choć korzeń Mirrorboards
    // ma jeszcze 55 s, a pobranie z tej samej aury daje ten sam rekord i ten sam nagłówek.
    s.clock
        .advance(Duration::from_secs(10) + Duration::from_nanos(1));
    refused(view.identity_by_number(7).await, "passed the age limit");
    refused(s.ledger.view().await, "passed the age limit");
    refused(
        s.refresh().await,
        "the aura header 2 is older than the age limit",
    );
}

#[tokio::test]
async fn a_view_stops_reading_once_its_header_passes_the_age_limit() {
    let s = fetched(Duration::from_secs(50)).await;
    let view = s.ledger.view().await.unwrap();
    view.identity_by_number(7).await.unwrap();

    // Ten sam widok, także z odczytem w pamięci, po limicie wieku nagłówka nic nie daje.
    s.clock
        .advance(Duration::from_secs(10) + Duration::from_nanos(1));
    refused(view.identity_by_number(7).await, "passed the age limit");
}

/// Wywołania nie pobierają korzenia: biorą ostatni, który pobrało odświeżanie.
#[tokio::test]
async fn views_take_the_last_root_and_never_ask_aura() {
    let s = setup(Duration::from_secs(5));
    refused(s.ledger.view().await, "no root from aura yet");
    assert_eq!(s.aura.headers(), 0);

    s.refresh().await.unwrap();
    for _ in 0..10 {
        s.ledger.view().await.unwrap();
    }
    s.clock.advance(Duration::from_secs(30));
    s.ledger.view().await.unwrap();
    assert_eq!(s.aura.headers(), 1);
}

#[tokio::test]
async fn the_root_and_its_reads_live_until_the_next_refresh_and_a_view_keeps_its_height() {
    let s = fetched(Duration::from_secs(5)).await;
    let first = s.ledger.view().await.unwrap();
    first.identity_by_number(7).await.unwrap();
    // Następny wolny numer i tożsamość.
    assert_eq!(s.node.asked().len(), 2);

    // Ten sam korzeń: odczyt z pamięci.
    let second = s.ledger.view().await.unwrap();
    second.identity_by_number(7).await.unwrap();
    assert_eq!(s.node.asked().len(), 2);

    // Po odświeżeniu: nowy korzeń z aury, a odczyty od nowa, z jego wysokości.
    s.aura.to("higher");
    s.refresh().await.unwrap();
    let third = s.ledger.view().await.unwrap();
    assert_eq!(third.height(), HEIGHT + 3);
    let _ = third.identity_by_number(7).await;
    assert_eq!(s.node.asked().last().unwrap().1, 12);

    // Widok sprzed odświeżenia czyta dalej na swojej wysokości.
    first.identity("mania/nope").await.unwrap();
    assert_eq!(s.node.asked().last().unwrap(), &(name_key("mania/nope"), 9));
}

/// Odświeżanie, które nie przechodzi, zostawia ostatni korzeń, a ten żyje do swojego końca.
#[tokio::test]
async fn a_failed_refresh_keeps_the_last_root_until_its_end() {
    let s = fetched(Duration::from_secs(50)).await;
    s.aura.chain_id("aura-other");
    refused(s.refresh().await, "the aura node is of chain");
    assert_eq!(s.ledger.view().await.unwrap().height(), HEIGHT);

    s.clock
        .advance(Duration::from_secs(10) + Duration::from_nanos(1));
    refused(s.ledger.view().await, "passed the age limit");
}

#[tokio::test]
async fn the_pin_must_be_of_this_chain_with_an_age_limit() {
    for (name, part) in [
        ("no client", "pins no Mirrorboards client"),
        ("other chain", "a client of chain"),
        ("no age limit", "no age limit"),
        ("height 1", "without a proven height"),
        ("short root", "not 32 bytes"),
    ] {
        let s = setup(Duration::from_secs(5));
        s.aura.to(name);
        refused(s.refresh().await, part);
    }
}

#[tokio::test]
async fn the_system_clock_is_the_default_clock() {
    // Domyślny konstruktor bierze SystemTime::now: nagłówek z epoki jest za stary, a z roku
    // 2200 z przyszłości, choć zegar testu na którymś z tych czasów przepuściłby go.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    assert!(now > 1_700_000_000 * 1_000_000_000);
    for (time, part) in [
        (0, "older than the age limit"),
        (7_258_118_400 * SECOND, "from the future"),
    ] {
        let aura = FakeAura::new(time);
        let ledger = ProvenLedger::new(
            aura,
            FakeMirrorboards::new(),
            CHAIN_ID,
            INSTALLATION,
            REFRESH,
        );
        refused(ledger.refresh_now().await, part);
    }
}

/// Numer spoza łańcucha (przegląd K12, Ś2): niepodpisany dzwoniący podaje w delegacji dowolny
/// numer, a strażnik pyta węzeł tylko o następny wolny numer, raz na korzeń.
#[tokio::test]
async fn a_number_not_on_the_chain_costs_one_read_per_root() {
    let s = fetched(Duration::from_secs(5)).await;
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
    let s = fetched(Duration::from_secs(50)).await;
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
/// wysokości. Nagłówek aury też się nie cofa.
#[tokio::test]
async fn neither_the_root_of_the_same_client_nor_the_aura_header_goes_back() {
    let s = fetched(Duration::from_secs(5)).await;

    s.aura.to("lower");
    refused(s.refresh().await, "after the root of height");
    assert_eq!(s.ledger.view().await.unwrap().height(), HEIGHT);

    s.aura.to("new client lower");
    s.refresh().await.unwrap();
    assert_eq!(s.ledger.view().await.unwrap().height(), HEIGHT - 1);

    // Nagłówek aury niższy niż ostatni przyjęty, choć z prawdziwym dowodem.
    s.aura.to("higher");
    refused(s.refresh().await, "aura gave the header of height 3 after");
    assert_eq!(s.ledger.view().await.unwrap().height(), HEIGHT - 1);
}

/// Odświeżanie w tle pobiera korzeń co odstęp, a pobranie, które wisi, kończy limit czasu.
#[tokio::test(flavor = "multi_thread")]
async fn the_root_is_kept_fresh_in_the_background() {
    let clock = TestClock::at(ROOT_TIME + 5 * SECOND);
    let aura = FakeAura::new(clock.now() - SECOND);
    let ledger = Arc::new(ProvenLedger::with_clock(
        aura.clone(),
        FakeMirrorboards::new(),
        CHAIN_ID,
        INSTALLATION,
        Duration::from_millis(20),
        clock.clock(),
    ));
    let task = tokio::spawn(Arc::clone(&ledger).keep_fresh(Duration::from_millis(50)));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while aura.headers() < 3 {
        assert!(tokio::time::Instant::now() < deadline, "no refreshes");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(ledger.view().await.unwrap().height(), HEIGHT);

    // Węzeł wisi: każde pobranie kończy limit czasu, a następne idą dalej.
    aura.delay(Duration::from_secs(3600));
    let hung = aura.headers();
    while aura.headers() < hung + 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a hung fetch stopped the refresh"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.abort();
}
