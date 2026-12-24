//! Stan łańcucha z bieżącego korzenia w aurze (FW-11, KP3) na dowodach w kształcie magazynów
//! Cosmos SDK: atrapa aury bierze rekordy bieżącego korzenia i wpisy bramki polityki usługi
//! `mania/echo` (7) ze stanów `aura-chain-sdk` (`testdata/mirrorlink/readers.json`), których
//! korzeniem jest korzeń wektorów tożsamości `mirrorboards-chain-sdk`
//! (`testdata/proof/vectors.json`), a atrapa węzła Mirrorboards daje wpisy z dowodami tych
//! wektorów. Stany Go nie mają wiązań usług (K18.6), więc atrapa aury układa każdy stan od nowa
//! w magazynach `aura_chain_testing::stores` z tymi samymi bajtami wpisów i wiązaniem, które
//! ustawia test, i dowodzi ich względem korzenia tych magazynów w nagłówku; zgodność dowodów
//! z węzłem trzymają wektory Go w `aura-chain-sdk`.

#[path = "common/logs.rs"]
mod logs;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::address::Endpoint;
use aura_chain_sdk::binding::{
    self, At, Leased, ManifestService, NotServing, Place, Placed, SealingKey, Target,
};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::chain::Bindings;
use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::mirrorlink;
use aura_chain_sdk::proto::akash::escrow::types::v1::{
    AccountState, Balance, State as EscrowState,
};
use aura_chain_sdk::proto::akash::market::v1::{self as market_v1, lease::State as LeaseState};
use aura_chain_sdk::proto::aura::catalog::v1::{
    Binding, QueryBindingsRequest, QueryBindingsResponse, ServiceBinding,
};
use aura_chain_sdk::proto::aura::guard::v1::__buffa::oneof::locate_request::Service as Asked;
use aura_chain_sdk::proto::aura::guard::v1::__buffa::oneof::mirrorboards_proven_request::Entry as AskedIdentity;
use aura_chain_sdk::proto::aura::guard::v1::__buffa::oneof::proven_request::Entry as AskedEntry;
use aura_chain_sdk::proto::aura::guard::v1::{
    BindingsRequest, CatalogEntry, DeploymentOf, GroupOf, HeaderRequest, LedgerClient,
    Life as Said, LocateRequest, MirrorboardsProvenRequest, MirrorlinkRoot, ProvenRequest,
    ProviderAttributes, ProviderCertificate, RelayClient, ResourcesRequest,
    Revocation as AskedRevocation, UncheckedEntry,
};
use aura_chain_sdk::proto::aura::resource::v1 as resource_v1;
use aura_chain_sdk::proto::cosmos::base::v1beta1::DecCoin;
use aura_chain_sdk::resource::{self, Life};
use aura_chain_sdk::serving::{Idle, Stopped};
use aura_chain_sdk::{catalog, market, policy};
use aura_chain_testing::stores::Stores;
use aura_guard::clock::{Clock, GuardClock};
use aura_guard::gate::{Bound, GateState};
use aura_guard::ledger::{
    AURA_CATALOG_MESSAGE_LIMIT, AURA_CONTENT_MESSAGE_LIMIT, AURA_MESSAGE_LIMIT, Aura, AuraNode,
    CALLERS_PER_ROOT, Expiry, Found, Ledger, LedgerError, Located, MAX_CLOCK_DRIFT,
    MIRRORBOARDS_MESSAGE_LIMIT, Mirrorboards, MirrorboardsNode, NotLocated, ProvenLedger,
    RESOURCES_PER_QUESTION, RESOURCES_PER_ROOT, Seen, Serving, Sought, Stale, Standing, View,
};
use aura_guard::local::relay::{CATALOG_READS, Installation, RELAY_READS};
use aura_guard::local::{CONNECTIONS, QUESTIONS, STREAMS};
use aura_guard::ratchet::Ratchet;
use aura_guard::reads::{CATALOG_PLACES, PROGRAM_READS_OF_EACH, READS_AT_ONCE};
use aura_guard::state::StateDir;
use aura_guard::trust::{Header, Latest};
use aura_policy::pinned::Unready;
use buffa::Message as _;
use connectrpc::ErrorCode;
use connectrpc::client::{ClientConfig, Http2Connection, SharedHttp2Connection};
use korea::envelope::{Envelope as _, Variables};
use korea::server::{Server, ServerEnvelope};
use logs::Logs;
use mirrorboards_chain_sdk::delegation::Revocation;
use mirrorboards_chain_sdk::identity::{
    REVOCATIONS_PREFIX, identity_key, name_key, numbers_key, revocation_key,
};
use mirrorboards_chain_sdk::proof::Op;
use mirrorboards_chain_sdk::proof::Proven;
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{
    ABCIQueryRequest, ABCIQueryResponse, ProofOp as StoreOp, ProofOps,
};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    Identity, PublicService, SealedService, Service,
};
use serde::Deserialize;
use tokio::sync::watch;

const CHAIN_ID: &str = "mirrorboards-test";
/// Usługa strażnika w testach bramki: tożsamość 7 wektorów (przestrzeń 5).
const ECHO: &str = "mania/echo";
/// Usługa strażnika w testach korzenia i odczytów: nazwa, której wektory dowodzą braku. Bramka
/// czyta wtedy tylko tę nazwę (niegotowa, bez usługi) i nie zapełnia pamięci odczytów korzenia
/// wpisami tożsamości 7, które te testy liczą.
const ABSENT: &str = "mania/nope";
/// Chain-id aury instalacji.
const INSTALLATION: &str = "aura-test";
/// Skrót nagłówka aury z atrapy lekkiego klienta.
const HEADER_HASH: [u8; 32] = [0x48; 32];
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

/// Stan aury: rekord bieżącego korzenia (albo jego brak) zatwierdzony na wysokości `height`
/// i wpisy bramki; dowody Go stanu atrapa układa od nowa ([`FakeAura::stores`]).
#[derive(Deserialize, Clone)]
struct State {
    name: String,
    height: i64,
    value: Option<String>,
    entries: Vec<GateEntry>,
}

/// Wpis bramki stanu aury.
#[derive(Deserialize, Clone)]
struct GateEntry {
    store: String,
    key: String,
    value: Option<String>,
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

/// Najem komórki strażnika w testach.
const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
/// Usługa manifestu komórki strażnika w testach.
const MANIFEST_SERVICE: &str = "echo";
/// Skrót konfiguracji strażnika w testach.
const CONFIG_HASH: [u8; 32] = [4; 32];

/// Nazwa „magazynu” dla [`FakeAura::corrupt`]: sam wpis wiązania usługi 7.
const BINDING: &str = "binding";

/// Cel wiązania, które wskazuje strażnika testów.
fn target() -> Target {
    target_at(LEASE, MANIFEST_SERVICE)
}

/// Cel wiązania z najmem `lease` i usługą manifestu `manifest_service`, ze skrótem konfiguracji
/// strażnika testów.
fn target_at(lease: &str, manifest_service: &str) -> Target {
    Target {
        at: At::Lease(Leased {
            lease: Lease::parse(lease).unwrap(),
            manifest_service: ManifestService::parse(manifest_service).unwrap(),
        }),
        guard_config_hash: CONFIG_HASH,
    }
}

/// Klucz tożsamości `mania/echo` (7) z wektorów Mirrorboards.
fn echo_key() -> Vec<u8> {
    let value = proven(&case("identity by number")).value;
    Identity::decode_from_slice(&value).unwrap().key
}

/// Bajty wpisu wiązania usługi 7 z licznikiem `sequence`, wskazującego `target` (`None` to
/// odwołanie), podpisanego kluczem `key` z łańcucha `chain_id`.
fn binding_of(sequence: u64, target: Option<&Target>, chain_id: &str, key: &[u8]) -> Vec<u8> {
    let leased = target.and_then(|target| target.at.leased());
    let placed = target.and_then(|target| target.at.placed());
    Binding {
        lease: leased
            .map(|leased| leased.lease.to_string())
            .unwrap_or_default(),
        manifest_service: leased
            .map(|leased| leased.manifest_service.as_str().to_owned())
            .unwrap_or_default(),
        place: placed
            .map(|placed| placed.place.to_string())
            .unwrap_or_default(),
        address: placed
            .map(|placed| placed.address.to_string())
            .unwrap_or_default(),
        sealing_key: placed
            .and_then(|placed| placed.sealing_key)
            .map(|key| key.to_bytes().to_vec())
            .unwrap_or_default(),
        guard_config_hash: target
            .map(|target| target.guard_config_hash.to_vec())
            .unwrap_or_default(),
        sequence,
        mirrorboards_chain_id: chain_id.to_owned(),
        client_id: "07-tendermint-0".to_owned(),
        key: key.to_vec(),
        min_identity_height: 1,
        ..Default::default()
    }
    .encode_to_vec()
}

/// Wiązanie usługi 7 z licznikiem `sequence`, które wskazuje strażnika testów.
fn ours(sequence: u64) -> Vec<u8> {
    binding_of(sequence, Some(&target()), CHAIN_ID, &echo_key())
}

/// Klucz wpisu katalogu, którego potrzebuje bramka strażnika testów: echo w wersji 1.
fn entry_key() -> Vec<u8> {
    catalog::entry_key("xboards.echo.v1.Echo", 1)
}

/// Wpis katalogu echo w wersji 1 z deskryptorem `bytes` bajtów.
fn entry_of(bytes: usize) -> Vec<u8> {
    catalog::Entry {
        r#type: "xboards.echo.v1.Echo".to_owned(),
        version: 1,
        publisher: "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr".to_owned(),
        descriptor_set: vec![1; bytes],
        ..Default::default()
    }
    .encode_to_vec()
}

/// Atrapa węzła aury: nagłówek `height + 1` stanu, który test wybiera, z korzeniem magazynów
/// stanu i wiązania testu, i wpis stanu z dowodem, tylko na wysokości stanu; liczy pytania
/// o nagłówek, zapisuje pytania o wpisy i może odpowiadać z opóźnieniem.
#[derive(Clone)]
struct FakeAura(Arc<AuraState>);

/// Wpisy magazynów rynku: (magazyn, klucz) i bajty wpisu.
type Market = HashMap<(&'static str, Vec<u8>), Vec<u8>>;

struct AuraState {
    state: Mutex<State>,
    /// Magazyny stanów, które aura ma już za sobą ([`FakeAura::advance`]), po wysokości.
    past: Mutex<HashMap<i64, Stores>>,
    /// Bajty wpisu wiązania usługi 7 w każdym stanie; bez nich stan dowodzi braku wiązania.
    binding: Mutex<Option<Vec<u8>>>,
    /// Bajty wpisów zasobów w każdym stanie, po numerze.
    resources: Mutex<HashMap<u64, Vec<u8>>>,
    /// Wpisy rynku najmów i depozytów w każdym stanie, po magazynie i kluczu.
    market: Mutex<Market>,
    /// AppHash nagłówka, gdy test go podmienia.
    app_hash: Mutex<Option<Vec<u8>>>,
    /// Wysokość nagłówka, gdy test ją podmienia.
    height: Mutex<Option<u64>>,
    chain_id: Mutex<String>,
    time: AtomicI64,
    headers: AtomicUsize,
    asked: Mutex<Vec<(String, Vec<u8>, i64)>>,
    delay: Mutex<Duration>,
    /// Ile razy strażnik pobrał treść polityki.
    contents: AtomicUsize,
    /// Magazyn, którego wpisy bramki węzeł daje ze zmienioną wartością.
    corrupt: Mutex<Option<String>>,
    /// Nagłówki lekkiego klienta, które budzą odświeżenie; bez nich żaden.
    latest: watch::Sender<Result<Header, String>>,
    /// Czy pytanie o nagłówek czeka, aż test je puści.
    hold: watch::Sender<bool>,
    /// Czy pytania o stronę wiązań czekają, aż test je puści, i ile ich teraz czeka.
    paging: watch::Sender<bool>,
    pages: AtomicUsize,
    /// Czy pytania o wpis katalogu czekają, aż test je puści, i ile ich teraz czeka.
    cataloging: watch::Sender<bool>,
    catalogs: AtomicUsize,
    /// Długość ścieżki każdego dowodu, gdy test ją podmienia.
    depth: Mutex<Option<usize>>,
}

impl FakeAura {
    /// Aura w stanie „current” z nagłówkiem z czasu `time`.
    fn new(time: i64) -> Self {
        Self(Arc::new(AuraState {
            state: Mutex::new(state("current")),
            past: Mutex::new(HashMap::new()),
            binding: Mutex::new(None),
            resources: Mutex::new(HashMap::new()),
            market: Mutex::new(HashMap::new()),
            app_hash: Mutex::new(None),
            height: Mutex::new(None),
            chain_id: Mutex::new(INSTALLATION.to_owned()),
            time: AtomicI64::new(time),
            headers: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            delay: Mutex::new(Duration::ZERO),
            contents: AtomicUsize::new(0),
            corrupt: Mutex::new(None),
            latest: watch::Sender::new(Err("no trusted aura header yet".to_owned())),
            hold: watch::Sender::new(false),
            paging: watch::Sender::new(false),
            pages: AtomicUsize::new(0),
            cataloging: watch::Sender::new(false),
            catalogs: AtomicUsize::new(0),
            depth: Mutex::new(None),
        }))
    }

    /// Lekki klient ufa nagłówkowi wysokości `height`.
    fn trust(&self, height: u64) {
        let _previous = self.0.latest.send_replace(Ok(Header {
            chain_id: INSTALLATION.to_owned(),
            height,
            time: i128::from(self.0.time.load(Ordering::SeqCst)),
            hash: [0; 32],
            app_hash: Vec::new(),
        }));
    }

    /// Pytania o nagłówek czekają (`true`), aż test je puści (`false`); liczą się od razu.
    fn hold(&self, held: bool) {
        self.0.hold.send_replace(held);
    }

    /// Aura przechodzi do stanu `name`.
    fn to(&self, name: &str) {
        *self.0.state.lock().unwrap() = state(name);
    }

    /// Każdy stan aury ma pod kluczem wiązania usługi 7 bajty `binding` (`None`: brak wpisu).
    fn bind(&self, binding: Option<Vec<u8>>) {
        *self.0.binding.lock().unwrap() = binding;
    }

    /// Bieżący stan aury ma pod kluczem wpisu katalogu echo w wersji 1 bajty `entry`.
    fn publish(&self, entry: &[u8]) {
        let key = hex::encode(entry_key());
        let mut state = self.0.state.lock().unwrap();
        let published = state
            .entries
            .iter_mut()
            .find(|entry| entry.store == catalog::STORE_KEY && entry.key == key)
            .expect("the state names the catalog entry of echo");
        published.value = Some(hex::encode(entry));
    }

    /// Aura jest o blok dalej, z tymi samymi wpisami; o poprzednim stanie dalej odpowiada.
    fn advance(&self) {
        let (state, stores) = self.stores();
        self.0.past.lock().unwrap().insert(state.height, stores);
        self.0.state.lock().unwrap().height += 1;
    }

    /// Każdy stan aury ma zasób `id` z bajtami `entry`.
    fn resource(&self, id: u64, entry: Vec<u8>) {
        self.0.resources.lock().unwrap().insert(id, entry);
    }

    /// Najem strażnika w każdym stanie aury: stan `state`, 5 uact za blok i konto z `funds` uact,
    /// rozliczone na wysokości `settled_at`.
    fn lease(&self, state: LeaseState, funds: u64, settled_at: i64) {
        let lease = Lease::parse(LEASE).unwrap();
        let coin = |amount: u64| DecCoin {
            denom: "uact".to_owned(),
            amount: format!("{amount}{}", "0".repeat(18)),
            ..Default::default()
        };
        let entry = market_v1::Lease {
            id: market_v1::LeaseID {
                owner: lease.owner().to_owned(),
                dseq: lease.dseq(),
                gseq: lease.gseq(),
                oseq: lease.oseq(),
                provider: lease.provider().to_owned(),
                ..Default::default()
            }
            .into(),
            state: state.into(),
            price: coin(5).into(),
            ..Default::default()
        };
        let account = AccountState {
            owner: lease.owner().to_owned(),
            state: EscrowState::open.into(),
            funds: vec![Balance {
                denom: "uact".to_owned(),
                amount: format!("{funds}{}", "0".repeat(18)),
                ..Default::default()
            }],
            settled_at,
            ..Default::default()
        };
        let mut market = self.0.market.lock().unwrap();
        market.insert(
            (market::MARKET_STORE, market::lease_key(&lease)),
            entry.encode_to_vec(),
        );
        let escrow = market::escrow_key(lease.owner(), lease.dseq()).unwrap();
        market.insert((market::ESCROW_STORE, escrow), account.encode_to_vec());
    }

    /// Magazyny bieżącego stanu: rekord korzenia, wpisy bramki, wiązanie i zasoby.
    fn stores(&self) -> (State, Stores) {
        let state = self.0.state.lock().unwrap().clone();
        let mut stores = Stores::of([
            mirrorlink::STORE_KEY,
            catalog::STORE_KEY,
            policy::STORE_KEY,
            resource::STORE_KEY,
            market::MARKET_STORE,
            market::ESCROW_STORE,
            market::DEPLOYMENT_STORE,
            market::PROVIDER_STORE,
            market::AUDIT_STORE,
            market::CERTIFICATE_STORE,
        ]);
        for ((store, key), entry) in &*self.0.market.lock().unwrap() {
            stores.store(store).insert(key.clone(), entry.clone());
        }
        for (id, entry) in &*self.0.resources.lock().unwrap() {
            stores
                .store(resource::STORE_KEY)
                .insert(resource::key(*id).to_vec(), entry.clone());
        }
        if let Some(value) = &state.value {
            stores
                .store(mirrorlink::STORE_KEY)
                .insert(mirrorlink::current_root_key().to_vec(), unhex(value));
        }
        for entry in &state.entries {
            if let Some(value) = &entry.value {
                stores
                    .store(&entry.store)
                    .insert(unhex(&entry.key), unhex(value));
            }
        }
        if let Some(value) = self.0.binding.lock().unwrap().clone() {
            stores
                .store(catalog::STORE_KEY)
                .insert(binding::key(7).to_vec(), value);
        }
        (state, stores)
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

    fn contents(&self) -> usize {
        self.0.contents.load(Ordering::SeqCst)
    }

    /// Węzeł daje wpisy bramki magazynu `store` (albo, przy `None`, prawdziwe) z wartością,
    /// której dowód nie dowodzi; [`BINDING`] to sam wpis wiązania.
    fn corrupt(&self, store: Option<&str>) {
        *self.0.corrupt.lock().unwrap() = store.map(str::to_owned);
    }
}

impl Aura for FakeAura {
    async fn header(&self) -> Result<Header, LedgerError> {
        self.0.headers.fetch_add(1, Ordering::SeqCst);
        let mut hold = self.0.hold.subscribe();
        drop(hold.wait_for(|held| !*held).await);
        let delay = *self.0.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let (state, stores) = self.stores();
        Ok(Header {
            chain_id: self.0.chain_id.lock().unwrap().clone(),
            height: self
                .0
                .height
                .lock()
                .unwrap()
                .unwrap_or(u64::try_from(state.height).unwrap() + 1),
            time: i128::from(self.0.time.load(Ordering::SeqCst)),
            hash: HEADER_HASH,
            app_hash: self
                .0
                .app_hash
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| stores.root()),
        })
    }

    fn latest(&self) -> Latest {
        self.0.latest.subscribe()
    }

    async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.0
            .asked
            .lock()
            .unwrap()
            .push((store.to_owned(), key.to_vec(), height));
        let delay = *self.0.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let (state, stores) = self.stores();
        // Węzeł zna tylko bieżący stan i te za sobą: zapytanie na innej wysokości nie ma odpowiedzi.
        let past = self.0.past.lock().unwrap();
        let stores = if height == state.height {
            &stores
        } else {
            past.get(&height).ok_or_else(|| {
                LedgerError(format!("the test aura has no state at height {height}"))
            })?
        };
        let mut proven = stores.proven(store, key);
        let bound = store == catalog::STORE_KEY && key == binding::key(7);
        let corrupt = match self.0.corrupt.lock().unwrap().as_deref() {
            Some(BINDING) => bound,
            Some(corrupt) => {
                corrupt == store
                    && !bound
                    && !(store == mirrorlink::STORE_KEY && key == mirrorlink::current_root_key())
            }
            None => false,
        };
        if corrupt {
            proven.value.push(0);
        }
        if let Some(depth) = *self.0.depth.lock().unwrap() {
            let op = proven.ops.first().cloned().expect("a proof has a path");
            proven.ops = vec![op; depth];
        }
        Ok(proven)
    }

    async fn policy_content(&self, id: u64, height: i64) -> Result<Proven, LedgerError> {
        self.0.contents.fetch_add(1, Ordering::SeqCst);
        self.proven(policy::STORE_KEY, &policy::content_key(id), height)
            .await
    }

    async fn catalog(&self, key: &[u8], height: i64) -> Result<Proven, LedgerError> {
        self.0.catalogs.fetch_add(1, Ordering::SeqCst);
        let mut cataloging = self.0.cataloging.subscribe();
        drop(cataloging.wait_for(|held| !*held).await);
        self.0.catalogs.fetch_sub(1, Ordering::SeqCst);
        self.proven(catalog::STORE_KEY, key, height).await
    }

    /// Strona z usługą 7, a jako klucz następnej strony to, od czego pytano.
    async fn bindings(&self, after: &[u8]) -> Result<Bindings, LedgerError> {
        self.0.pages.fetch_add(1, Ordering::SeqCst);
        let mut paging = self.0.paging.subscribe();
        drop(paging.wait_for(|held| !*held).await);
        self.0.pages.fetch_sub(1, Ordering::SeqCst);
        let delay = *self.0.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        Ok(Bindings {
            services: vec![7],
            next: after.to_vec(),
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
    silent: AtomicBool,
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
            silent: AtomicBool::new(false),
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
        if self.0.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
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
    ledger: Arc<ProvenLedger<FakeAura, FakeMirrorboards>>,
    /// Katalog stanu strażnika z zapadką.
    state: tempfile::TempDir,
}

fn serving(service: &str) -> Serving {
    Serving {
        chain_id: CHAIN_ID.to_owned(),
        installation: INSTALLATION.to_owned(),
        service_identity: service.to_owned(),
        service_type: "xboards.echo.v1.Echo".to_owned(),
        catalog_version: 1,
        target: target(),
    }
}

/// Zapadka w katalogu `dir`.
fn ratchet(dir: &std::path::Path) -> Arc<Ratchet> {
    Arc::new(Ratchet::open(StateDir::open(dir).unwrap()).unwrap())
}

impl Setup {
    /// Strażnik pobiera korzeń teraz, jak co odstęp w tle.
    async fn refresh(&self) -> Result<(), LedgerError> {
        self.ledger.refresh_now().await
    }
}

/// Korzeń Mirrorboards sprzed `age` według zegara strażnika, z nagłówkiem aury sprzed sekundy.
fn setup(age: Duration) -> Setup {
    setup_for(age, ABSENT)
}

/// To samo dla strażnika usługi `service`.
fn setup_for(age: Duration, service: &str) -> Setup {
    setup_with(age, serving(service))
}

/// To samo dla strażnika, który służy `serving`.
fn setup_with(age: Duration, serving: Serving) -> Setup {
    Logs::install();
    let clock = TestClock::at(ROOT_TIME + nanos(age));
    let aura = FakeAura::new(clock.now() - SECOND);
    let node = FakeMirrorboards::new();
    let state = tempfile::tempdir().unwrap();
    let ledger = Arc::new(ProvenLedger::new(
        aura.clone(),
        node.clone(),
        serving,
        ratchet(state.path()),
        REFRESH,
        aura_guard::CHAIN_TIMEOUT,
        clock.clock(),
    ));
    Setup {
        clock,
        aura,
        node,
        ledger,
        state,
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

    // Rekord korzenia z magazynu mirrorlink i wpis katalogu wersji strażnika (bramka widoku), z
    // wysokości o jeden niższej niż nagłówek aury.
    let current = state("current");
    assert_eq!(
        s.aura.asked(),
        vec![
            (
                mirrorlink::STORE_KEY.to_owned(),
                mirrorlink::current_root_key().to_vec(),
                current.height
            ),
            (
                catalog::STORE_KEY.to_owned(),
                catalog::entry_key("xboards.echo.v1.Echo", 1),
                current.height
            )
        ]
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

    // Prawdziwy dowód, ale bieżący korzeń w aurze jest korzeniem nagłówka innej wysokości: już
    // odczyt bramki przy odświeżeniu go nie przyjmuje, więc korzeń nie zostaje przyjęty.
    let other = setup(Duration::from_secs(5));
    other.aura.to("older root");
    refused(other.refresh().await, "invalid proof");
    refused(other.ledger.view().await, "no root from aura yet");
}

/// Rekord bieżącego korzenia przechodzi tylko z dowodem z wysokości L−1 względem AppHash
/// nagłówka aury L.
#[tokio::test]
async fn a_current_root_its_aura_header_does_not_prove_is_refused() {
    // AppHash nagłówka innego stanu: dowód rekordu go nie dowodzi.
    let s = setup(Duration::from_secs(5));
    let higher = FakeAura::new(0);
    higher.to("higher");
    s.aura.app_hash(higher.stores().1.root());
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

    // Przed granicą limitu korzeń przechodzi, a nanosekundę za nią już nie, choć aura go daje.
    // Na samej granicy korzeń ma zerowe życie: odczyt bramki przy odświeżeniu już go nie dostaje.
    assert!(
        setup(limit - Duration::from_secs(1))
            .refresh()
            .await
            .is_ok()
    );
    refused(setup(limit).refresh().await, "passed the age limit");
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
    assert!(aura(nanos(limit) - SECOND).refresh().await.is_ok());
    refused(aura(nanos(limit)).refresh().await, "passed the age limit");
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
        view.expires().at(),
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

/// Widok strażnika dla `x`: wysokości stanów (nagłówki − 1) i czas nagłówka Mirrorboards z ostatniego
/// korzenia, bez pytania węzłów; bez żywego korzenia odmowa z tym samym powodem co widok wywołania.
#[tokio::test]
async fn the_standing_tells_the_heights_of_the_last_root() {
    let s = setup(Duration::from_secs(5));
    refused(s.ledger.standing(), "no root from aura yet");

    s.refresh().await.unwrap();
    let asked = s.aura.asked();
    let aura_state = asked.last().unwrap().2;
    assert_eq!(
        s.ledger.standing().unwrap(),
        Standing {
            installation: INSTALLATION.to_owned(),
            aura_height: u64::try_from(aura_state).unwrap(),
            chain_id: CHAIN_ID.to_owned(),
            mirrorboards_height: HEIGHT - 1,
            mirrorboards_time: u64::try_from(ROOT_TIME).unwrap(),
            service: 0,
            pin_sequence: 0,
            policy_ready: false,
            ours: None,
        }
    );
    // Jedno pytanie aury o nagłówek i jedno węzła Mirrorboards: nazwa usługi dla bramki.
    assert_eq!(
        (s.aura.headers(), s.node.asked()),
        (1, vec![(name_key(ABSENT), 9)])
    );

    s.aura.to("higher");
    s.refresh().await.unwrap();
    assert_eq!(s.ledger.standing().unwrap().mirrorboards_height, HEIGHT + 2);

    s.clock.advance(Duration::from_secs(MAX_AGE));
    refused(s.ledger.standing(), "passed the age limit");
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
    // Nazwa usługi dla bramki, następny wolny numer i tożsamość.
    assert_eq!(s.node.asked().len(), 3);

    // Ten sam korzeń: póki podpis nie przeszedł, tożsamość nie zostaje w pamięci (każdy może podać
    // dowolny numer), a po nim już tak.
    let second = s.ledger.view().await.unwrap();
    second.identity_by_number(7).await.unwrap();
    assert_eq!(s.node.asked().len(), 4);
    second.signed();
    let next = s.ledger.view().await.unwrap();
    next.identity_by_number(7).await.unwrap();
    assert_eq!(s.node.asked().len(), 4);

    // Po odświeżeniu: nowy korzeń z aury, a odczyty od nowa, z jego wysokości.
    s.aura.to("higher");
    s.refresh().await.unwrap();
    let third = s.ledger.view().await.unwrap();
    assert_eq!(third.height(), HEIGHT + 3);
    let _ = third.identity_by_number(7).await;
    assert_eq!(s.node.asked().last().unwrap().1, 12);

    // Widok sprzed odświeżenia czyta dalej na swojej wysokości.
    let key = delegation_key(&case("delegation key not revoked"));
    first.revocation(7, &key).await.unwrap();
    assert_eq!(s.node.asked().last().unwrap().1, 9);
}

/// Nowy korzeń zaczyna z pustą pamięcią, więc strażnik sam czyta na nim ostatnich dzwoniących, których
/// podpis przeszedł: ich następne wywołanie nie czeka na łańcuch. O innych nie pyta.
#[tokio::test]
async fn the_last_callers_are_read_on_a_new_root_before_they_call() {
    let s = fetched(Duration::from_secs(5)).await;
    let key = delegation_key(&case("delegation key not revoked"));
    let view = s.ledger.view().await.unwrap();
    view.identity_by_number(7).await.unwrap();
    view.revocation(7, &key).await.unwrap();
    let on = |height: i64| {
        let asked = s.node.asked();
        asked.iter().filter(|(_, at)| *at == height).count()
    };

    // Dzwoniący bez podpisu nie zostaje w pamięci, więc na nowym korzeniu nikt o niego nie pyta.
    s.aura.to("higher");
    s.refresh().await.unwrap();
    let without = on(12);
    let s = fetched(Duration::from_secs(5)).await;
    let view = s.ledger.view().await.unwrap();
    view.admitted(7, &key);
    s.aura.to("higher");
    s.refresh().await.unwrap();
    let asked = s.node.asked();
    let warmed = asked.iter().filter(|(_, at)| *at == 12).count();
    assert_eq!(
        warmed,
        without + 3,
        "the next number, the identity and its revocation"
    );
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
async fn the_guard_clock_before_the_secrets_is_the_wall_clock() {
    // Zegar strażnika bez dolnej granicy to zegar ścienny: nagłówek z epoki jest za stary, a z roku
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
        let state = tempfile::tempdir().unwrap();
        let ledger = ProvenLedger::new(
            aura,
            FakeMirrorboards::new(),
            serving(ABSENT),
            ratchet(state.path()),
            REFRESH,
            aura_guard::CHAIN_TIMEOUT,
            GuardClock::new().as_clock(),
        );
        refused(ledger.refresh_now().await, part);
    }
}

/// Numer spoza łańcucha: niepodpisany dzwoniący podaje w delegacji dowolny
/// numer, a strażnik pyta węzeł tylko o następny wolny numer, raz na korzeń.
#[tokio::test]
async fn a_number_not_on_the_chain_costs_one_read_per_root() {
    let s = fetched(Duration::from_secs(5)).await;
    let view = s.ledger.view().await.unwrap();
    for number in [21, 22, 1_000_000, u64::MAX] {
        assert_eq!(view.identity_by_number(number).await.unwrap(), None);
    }
    assert_eq!(
        s.node.asked(),
        vec![(name_key(ABSENT), 9), (numbers_key(), 9)]
    );
}

/// Odczyt, na który węzeł nie odpowiada, kończy się dla wszystkich, którzy na niego czekają, po czasie od
/// pierwszego: kto dołącza, nie przedłuża go, a następne pytanie idzie do węzła od nowa.
#[tokio::test(start_paused = true)]
async fn a_read_the_node_never_answers_ends_for_everyone_who_joined_it() {
    let s = fetched(Duration::from_secs(5)).await;
    let before = s.node.asked().len();
    s.node.0.silent.store(true, Ordering::SeqCst);
    let view = s.ledger.view().await.unwrap();
    let read = async |after: Duration| {
        tokio::time::sleep(after).await;
        let ended = view.identity_by_number(7).await;
        (ended, tokio::time::Instant::now())
    };
    let started = tokio::time::Instant::now();
    let half = aura_guard::CHAIN_TIMEOUT / 2;
    let both = tokio::join!(read(Duration::ZERO), read(half));
    for (ended, at) in <[_; 2]>::from(both) {
        refused(ended, "no answer within");
        assert!(at - started < aura_guard::CHAIN_TIMEOUT + half / 2);
    }
    assert_eq!(s.node.asked().len(), before + 1);

    // Drugie pytanie: najpierw następny wolny numer jeszcze raz, potem sama tożsamość.
    s.node.0.silent.store(false, Ordering::SeqCst);
    assert!(view.identity_by_number(7).await.unwrap().is_some());
    assert_eq!(s.node.asked().len(), before + 3);
}

/// Odczyty obu łańcuchów mają jedną wspólną granicę: gdy oba milczą, węzły dostają razem
/// [`READS_AT_ONCE`] pytań, a reszta czeka, aż któreś się skończy.
#[tokio::test(start_paused = true)]
async fn the_reads_of_both_chains_share_one_bound() {
    const OF_EACH: usize = READS_AT_ONCE - 1;

    let s = fetched(Duration::from_secs(5)).await;
    let view = s.ledger.view().await.unwrap();
    let asked = || s.node.asked().len() + s.aura.asked().len();
    let before = asked();
    s.node.0.silent.store(true, Ordering::SeqCst);
    s.aura.delay(Duration::from_secs(2));
    let of_mirrorboards = futures::future::join_all((0..OF_EACH).map(|key| {
        let view = &view;
        async move { view.revocation(7, &key.to_be_bytes()).await }
    }));
    let ids: Vec<u64> = (1..=OF_EACH as u64).collect();
    let of_aura = Arc::clone(&s.ledger).resources(&ids);
    // Zegar rusza, gdy nikt nie ma już nic do zrobienia, więc pytają wtedy wszyscy, którzy mogą.
    let while_silent = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        asked() - before
    };
    let (_, _, at_once) = tokio::join!(of_mirrorboards, of_aura, while_silent);
    assert_eq!(at_once, READS_AT_ONCE);
    assert_eq!(asked() - before, 2 * OF_EACH, "the rest asks after them");
}

/// Program obok ma naraz najwyżej [`PROGRAM_READS_OF_EACH`] odczytów zasobów: gdy aura milczy, a on
/// pyta o ich tysiące, dzwoniący z sieci dostaje swój odczyt od razu.
#[tokio::test(start_paused = true)]
async fn the_resources_of_the_program_leave_the_callers_their_places() {
    let s = shared();
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    let before = s.aura.asked().len();
    s.aura.delay(Duration::from_secs(3600));
    let program = futures::future::join_all((0..64_u64).map(|question| {
        let ids: Vec<u64> = (1..=100).map(|id| question * 100 + id).collect();
        let ledger = Arc::clone(&s.ledger);
        async move { ledger.resources(&ids).await }
    }));
    let caller = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.aura.asked().len() - before, PROGRAM_READS_OF_EACH);
        tokio::time::timeout(Duration::from_secs(1), view.identity_by_number(8))
            .await
            .expect("a caller does not wait for the program")
            .unwrap()
    };
    tokio::select! {
        _ = program => panic!("aura is silent, so the program has no answer yet"),
        identity = caller => assert_eq!(identity.unwrap().name, SEALED),
    }
}

/// To samo dla pytań o miejsce: gdy węzeł Mirrorboards milczy, dostaje od programu
/// [`PROGRAM_READS_OF_EACH`] pytań, a dzwoniącym zostaje cała reszta miejsc.
#[tokio::test(start_paused = true)]
async fn the_questions_of_the_program_about_a_place_leave_the_callers_their_places() {
    let s = located();
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    let before = s.node.asked().len();
    s.node.0.silent.store(true, Ordering::SeqCst);
    let program = futures::future::join_all((0..64).map(|question| {
        let ledger = Arc::clone(&s.ledger);
        async move {
            ledger
                .locate(&Sought::Name(format!("mania/of-{question}")))
                .await
        }
    }));
    let asking = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        callers(&view, READS_AT_ONCE - PROGRAM_READS_OF_EACH).await;
    };
    let counting = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.node.asked().len() - before, PROGRAM_READS_OF_EACH);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(s.node.asked().len() - before, READS_AT_ONCE);
    };
    tokio::select! {
        _ = program => panic!("the node is silent, so the program has no answer yet"),
        () = asking => panic!("the node is silent, so no caller has an answer yet"),
        () = counting => {}
    }
}

/// Gdy węzeł Mirrorboards milczy, a pytania o miejsce zajęły wszystkie swoje miejsca, program dalej
/// czyta zasoby: pytają tylko aurę.
#[tokio::test(start_paused = true)]
async fn a_silent_mirrorboards_node_does_not_hold_the_resources_of_the_program() {
    let s = located();
    s.refresh().await.unwrap();
    let before = s.node.asked().len();
    s.node.0.silent.store(true, Ordering::SeqCst);
    let sought = Sought::Number(8);
    let places = futures::future::join_all((0..64).map(|_| s.ledger.locate(&sought)));
    let resources = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.node.asked().len() - before, 1, "one read of one service");
        tokio::time::timeout(
            Duration::from_secs(1),
            Arc::clone(&s.ledger).resources(&[1]),
        )
        .await
        .expect("the resources do not wait for the Mirrorboards node")
        .unwrap()
    };
    tokio::select! {
        _ = places => panic!("the node is silent, so no place is known yet"),
        (_, found) = resources => assert_eq!(found.len(), 1),
    }
}

/// Pytania programu, które czekają na jego miejsce, nie trzymają wspólnych: gdy aura milczy, a pytań
/// o miejsce usługi jest tyle, ile wspólnych miejsc, dzwoniący dostaje swój odczyt od razu.
#[tokio::test(start_paused = true)]
async fn the_waiting_questions_of_the_program_hold_no_shared_place() {
    let s = located();
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    s.aura.delay(Duration::from_secs(3600));
    let sought = Sought::Number(7);
    let places = futures::future::join_all((0..READS_AT_ONCE).map(|_| s.ledger.locate(&sought)));
    let caller = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), view.identity_by_number(8))
            .await
            .expect("a caller does not wait for the program")
            .unwrap()
    };
    tokio::select! {
        _ = places => panic!("aura is silent, so the program has no answer yet"),
        identity = caller => assert_eq!(identity.unwrap().name, SEALED),
    }
}

/// Wiele pytań naraz o ten sam zasób to jeden odczyt, a po nieudanym czyta następne z nich.
#[tokio::test(start_paused = true)]
async fn a_resource_is_read_once_for_everyone_who_waits_for_it() {
    let s = shared();
    s.aura.resource(1, resource_of(7, 0, CHAIN_ID, CLIENT));
    s.refresh().await.unwrap();
    let questions = || {
        futures::future::join_all((0..64).map(|_| {
            let ledger = Arc::clone(&s.ledger);
            async move { ledger.resources(&[1]).await }
        }))
    };
    let before = s.aura.asked().len();
    s.aura.delay(Duration::from_secs(1));
    for answer in questions().await {
        assert_eq!(answer.unwrap().1[0].life, Some(Life::Open));
    }
    assert_eq!(s.aura.asked().len() - before, 1);

    // Nowy nagłówek zaczyna od nowa; pierwszy odczyt na nim nie przechodzi.
    s.aura.delay(Duration::ZERO);
    s.aura.advance();
    s.refresh().await.unwrap();
    let before = s.aura.asked().len();
    s.aura.delay(Duration::from_secs(1));
    s.aura.corrupt(Some(resource::STORE_KEY));
    let honest = async {
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        s.aura.corrupt(None);
    };
    let (answers, ()) = tokio::join!(questions(), honest);
    let failed = answers.iter().filter(|answer| answer.is_err()).count();
    assert_eq!((failed, s.aura.asked().len() - before), (1, 2));
}

/// Pytanie porzucone w trakcie odczytów, bo skończył się jego termin, oddaje je i wszystkie miejsca
/// programu: kto czekał na ten sam zasób, czyta go sam i dostaje odpowiedź.
#[tokio::test(start_paused = true)]
async fn a_question_given_up_leaves_its_reads_to_those_who_wait() {
    let s = shared();
    s.aura.resource(1, resource_of(7, 0, CHAIN_ID, CLIENT));
    s.refresh().await.unwrap();
    let before = s.aura.asked().len();
    let asked = || s.aura.asked().len() - before;
    s.aura.delay(Duration::from_secs(3600));

    let ids: Vec<u64> = (1..=PROGRAM_READS_OF_EACH as u64).collect();
    let given_up = tokio::time::timeout(
        Duration::from_secs(1),
        Arc::clone(&s.ledger).resources(&ids),
    );
    let waiting = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(asked(), PROGRAM_READS_OF_EACH);
        s.aura.delay(Duration::ZERO);
        tokio::time::timeout(
            Duration::from_secs(2),
            Arc::clone(&s.ledger).resources(&[1]),
        )
        .await
        .expect("a question that waits reads what another gave up")
        .unwrap()
    };
    let (given_up, (_, found)) = tokio::join!(given_up, waiting);
    assert!(given_up.is_err(), "aura is silent for the first question");
    assert_eq!(found[0].life, Some(Life::Open));
    assert_eq!(asked(), PROGRAM_READS_OF_EACH + 1);
}

/// Strażnik pamięta na jednym nagłówku najwyżej [`RESOURCES_PER_ROOT`] zasobów: zapamiętany drugi raz
/// nie kosztuje nic, a następny ponad tę liczbę kosztuje odczyt za każdym razem.
#[tokio::test(start_paused = true)]
async fn the_memory_of_resources_has_a_bound() {
    let s = shared();
    s.refresh().await.unwrap();
    let before = s.aura.asked().len();
    let ask = async |ids: &[u64]| {
        Arc::clone(&s.ledger).resources(ids).await.unwrap();
        s.aura.asked().len() - before
    };
    let held: Vec<u64> = (1..=RESOURCES_PER_ROOT as u64).collect();
    for ids in held.chunks(RESOURCES_PER_QUESTION) {
        ask(ids).await;
    }
    let over = RESOURCES_PER_ROOT as u64 + 1;
    assert_eq!(ask(&[1, over - 1]).await, RESOURCES_PER_ROOT);
    assert_eq!(ask(&[over]).await, RESOURCES_PER_ROOT + 1);
    assert_eq!(ask(&[over]).await, RESOURCES_PER_ROOT + 2);
}

/// `Relay` ma własne miejsca: strona wiązań przychodzi także wtedy, gdy odczyty dzwoniących zajęły
/// wszystkie wspólne, a węzeł Mirrorboards milczy.
#[tokio::test(start_paused = true)]
async fn the_relay_reads_while_callers_hold_every_shared_place() {
    let s = fetched(Duration::from_secs(5)).await;
    trusted(&s, aura_state(&s) + 1);
    let view = s.ledger.view().await.unwrap();
    let before = s.node.asked().len();
    s.node.0.silent.store(true, Ordering::SeqCst);
    let callers = futures::future::join_all((0..READS_AT_ONCE).map(|key| {
        let view = &view;
        async move { view.revocation(7, &key.to_be_bytes()).await }
    }));
    let relay = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.node.asked().len() - before, READS_AT_ONCE);
        tokio::time::timeout(Duration::from_secs(1), s.ledger.relay_bindings(&[]))
            .await
            .expect("the relay does not wait for a shared place")
            .unwrap()
    };
    tokio::select! {
        _ = callers => panic!("the node is silent, so no caller has an answer yet"),
        page = relay => assert_eq!(page.services, [7]),
    }
}

/// Odczyt, który trwał, aż nagłówek przekroczył limit wieku, nie daje wyniku,
/// a widok mówi, kiedy jego korzeń kończy życie.
#[tokio::test]
async fn a_read_that_outlives_its_header_is_refused() {
    let s = fetched(Duration::from_secs(50)).await;
    let view = s.ledger.view().await.unwrap();
    assert_eq!(
        view.expires().at(),
        i128::from(s.clock.now()) + i128::from(10 * SECOND)
    );

    s.node
        .slow(&s.clock, Duration::from_secs(10) + Duration::from_nanos(1));
    refused(view.identity_by_number(7).await, "passed the age limit");
}

/// Korzeń tego samego klienta nie cofa się; nowy klient zaczyna od swojej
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
    let state = tempfile::tempdir().unwrap();
    let ledger = Arc::new(ProvenLedger::new(
        aura.clone(),
        FakeMirrorboards::new(),
        serving(ABSENT),
        ratchet(state.path()),
        Duration::from_millis(20),
        aura_guard::CHAIN_TIMEOUT,
        clock.clock(),
    ));
    // Limit pobrania z zapasem na obciążony serwer testów: przy 50 ms pobrania (z zapisem zapadki)
    // kończyły się limitem, zanim pierwsze dało korzeń (heavy 20261220T111803Z-efeb7d).
    let task = tokio::spawn(Arc::clone(&ledger).keep_fresh(Duration::from_millis(500)));

    // Kilka odświeżeń, z których co najmniej jedno skończone: licznik nagłówków liczy pobrania
    // rozpoczęte, a widok jest dopiero po skończonym.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while aura.headers() < 3 || ledger.view().await.is_err() {
        assert!(tokio::time::Instant::now() < deadline, "no refreshes");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(ledger.view().await.unwrap().height(), HEIGHT);

    // Węzeł wisi: każde pobranie kończy limit czasu, a następne idą dalej.
    aura.delay(Duration::from_secs(3600));
    let hung = aura.headers();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while aura.headers() < hung + 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a hung fetch stopped the refresh"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.abort();
}

/// Aura dowodzi, że klient Mirrorboards nie jest aktywny (zamrożony, wygasły, odpięty) albo że
/// przypięcie nie jest tym, któremu strażnik służy: ostatni korzeń przestaje służyć od razu, a nie
/// dopiero z limitem wieku.
#[tokio::test]
async fn a_proven_state_without_a_root_ends_the_last_root_at_once() {
    for (name, part) in [
        ("absent", "no active Mirrorboards client"),
        ("other chain", "a client of chain"),
        ("no age limit", "no age limit"),
        ("no client", "pins no Mirrorboards client"),
        ("short root", "not 32 bytes"),
    ] {
        let s = fetched(Duration::from_secs(5)).await;
        let view = s.ledger.view().await.unwrap();

        let expiry = view.expires();
        assert!(!expiry.passed(i128::from(s.clock.now())));

        s.aura.to(name);
        refused(s.refresh().await, part);
        refused(s.ledger.view().await, part);
        // Widok i wywołanie w locie (koniec życia wzięty przed stanem bez korzenia) też.
        refused(view.identity_by_number(7).await, "passed the age limit");
        assert!(expiry.passed(i128::from(s.clock.now())));
    }

    // Po stanie bez korzenia nagłówek aury dalej nie cofa się.
    let s = fetched(Duration::from_secs(5)).await;
    s.aura.to("other chain");
    refused(s.refresh().await, "a client of chain");
    s.aura.to("higher");
    refused(s.refresh().await, "aura gave the header of height 3 after");
}

/// Zegar strażnika cofnięty po pobraniu nie wydłuża życia korzenia: liczy się też czas od
/// pobrania na zegarze monotonicznym.
#[tokio::test]
async fn a_clock_set_back_does_not_extend_the_life_of_a_root() {
    // Zapas na pobranie pod obciążeniem testów równoległych: 100 ms bywało za mało.
    let s = fetched(Duration::from_secs(MAX_AGE) - Duration::from_secs(1)).await;
    let view = s.ledger.view().await.unwrap();

    s.clock.0.fetch_sub(30 * SECOND, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1050)).await;
    refused(s.ledger.view().await, "passed the age limit");
    refused(view.identity_by_number(7).await, "passed the age limit");
}

#[test]
fn an_expiry_passes_on_either_clock() {
    let expiry = Expiry::new(100 * SECOND as i128, 99 * SECOND as i128);
    let copy = expiry.clone();
    assert_eq!(expiry.at(), 100 * SECOND as i128);
    assert!(!expiry.passed(100 * SECOND as i128));
    assert!(expiry.passed(100 * SECOND as i128 + 1));
    assert!(!expiry.passed(0));
    copy.end();
    assert!(expiry.passed(0));

    // Koniec już minął przy utworzeniu: zero życia na zegarze monotonicznym.
    let gone = Expiry::new(SECOND as i128, 2 * SECOND as i128);
    std::thread::sleep(Duration::from_millis(1));
    assert!(gone.passed(0));
}

/// Węzeł aury daje nagłówek lekkiego klienta strażnika albo powód, dla którego go nie ma; sam
/// nagłówka od węzła nie bierze.
#[tokio::test]
async fn the_aura_node_gives_the_header_of_the_light_client() {
    let (sender, latest) =
        tokio::sync::watch::channel(Err("no trusted aura header yet".to_owned()));
    let node = AuraNode::new("http://127.0.0.1:1".parse().unwrap(), latest);
    refused(node.header().await, "no trusted aura header yet");
    let header = Header {
        chain_id: INSTALLATION.to_owned(),
        height: 12,
        time: 1_800_000_000_000_000_000,
        hash: [6; 32],
        app_hash: vec![7; 32],
    };
    let _previous = sender.send_replace(Ok(header.clone()));
    assert_eq!(node.header().await.unwrap(), header);
    let _previous = sender.send_replace(Err("the trust in the aura header 12 expired".to_owned()));
    refused(node.header().await, "expired");
}

/// Stronę wiązań węzeł aury czyta przez gRPC z limitem odpowiedzi z treścią: strona większa niż
/// [`AURA_MESSAGE_LIMIT`] przychodzi cała, a ponad [`AURA_CONTENT_MESSAGE_LIMIT`] to błąd i wiersz
/// dziennika.
#[tokio::test]
async fn the_aura_node_reads_a_page_of_bindings_up_to_the_limit_of_contents() {
    let page = |bytes_each: usize| QueryBindingsResponse {
        bindings: (1..=100)
            .map(|service| ServiceBinding {
                service,
                binding: Binding {
                    address: "a".repeat(bytes_each),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let (large, too_large) = (page(1_000), page(1_700));
    let limits = AURA_MESSAGE_LIMIT + 1..=AURA_CONTENT_MESSAGE_LIMIT;
    assert!(limits.contains(&large.encode_to_vec().len()));
    assert!(too_large.encode_to_vec().len() > AURA_CONTENT_MESSAGE_LIMIT);

    // Pierwsza strona mieści się w limicie, a po kluczu [1] już nie.
    let router = connectrpc::Router::new().route(
        "aura.catalog.v1.Query",
        "Bindings",
        connectrpc::handler_fn(
            move |_: connectrpc::RequestContext, request: QueryBindingsRequest| {
                let first = request
                    .pagination
                    .as_option()
                    .is_none_or(|page| page.key.is_empty());
                let answer = if first { &large } else { &too_large }.clone();
                async move { Ok(connectrpc::Response::new(answer)) }
            },
        ),
    );
    let node = Served::new(router).await;
    let served = node.aura(Err("no trusted aura header yet".to_owned()));
    let asked = |after: &'static [u8]| {
        tokio::time::timeout(Duration::from_secs(10), served.bindings(after))
    };
    let services = asked(&[])
        .await
        .expect("the node answers")
        .unwrap()
        .services;
    assert_eq!(services, (1..=100).collect::<Vec<u64>>());
    let logs = Logs::default();
    let _capture = logs.capture();
    refused(asked(&[1]).await.expect("the node answers"), "aura: ");
    assert_eq!(logs.count("a read of a node failed on its answer"), 1);
}

/// Węzeł łańcucha w procesie testu, z którym strażnik rozmawia przez gRPC jak z prawdziwym.
struct Served {
    uri: http::Uri,
    serving: tokio::task::JoinHandle<()>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

impl Served {
    async fn new(router: connectrpc::Router) -> Self {
        Logs::install();
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let serving = tokio::spawn(async move {
            server
                .serve(router, &[], std::future::pending())
                .await
                .unwrap();
        });
        Self { uri, serving }
    }

    /// Węzeł, który na pytanie o wpis magazynu daje `answer`.
    async fn of_stores(
        answer: impl Fn(ABCIQueryRequest) -> ABCIQueryResponse + Send + Sync + 'static,
    ) -> Self {
        let router = connectrpc::Router::new().route(
            "cosmos.base.tendermint.v1beta1.Service",
            "ABCIQuery",
            connectrpc::handler_fn(
                move |_: connectrpc::RequestContext, request: ABCIQueryRequest| {
                    let answer = answer(request);
                    async move { Ok(connectrpc::Response::new(answer)) }
                },
            ),
        );
        Self::new(router).await
    }

    /// Węzeł aury z wpisami bieżącego stanu atrapy `aura`.
    async fn of(aura: &FakeAura) -> Self {
        let aura = aura.clone();
        Self::of_stores(move |request| {
            let store = request
                .path
                .strip_prefix("/store/")
                .and_then(|path| path.strip_suffix("/key"))
                .expect("the path of an entry of a store");
            let proven = aura.stores().1.proven(store, &request.data);
            let ops = proven.ops.into_iter().map(|op| StoreOp {
                r#type: op.kind,
                key: op.key,
                data: op.data,
                ..Default::default()
            });
            ABCIQueryResponse {
                height: request.height,
                value: proven.value,
                proof_ops: ProofOps {
                    ops: ops.collect(),
                    ..Default::default()
                }
                .into(),
                key: request.data,
                ..Default::default()
            }
        })
        .await
    }

    /// Węzeł, którego odpowiedź o każdy wpis ma dokładnie `bytes` bajtów.
    async fn of_size(bytes: usize) -> Self {
        Self::of_stores(move |request| {
            let mut answer = ABCIQueryResponse {
                height: request.height,
                key: request.data,
                value: vec![1; bytes],
                ..Default::default()
            };
            let rest = answer.encode_to_vec().len() - bytes;
            answer.value.truncate(bytes - rest);
            assert_eq!(answer.encode_to_vec().len(), bytes);
            answer
        })
        .await
    }

    /// Klient strażnika do tego węzła aury z nagłówkiem lekkiego klienta `latest`.
    fn aura(&self, latest: Result<Header, String>) -> AuraNode {
        AuraNode::new(self.uri.clone(), watch::channel(latest).1)
    }

    /// Klient strażnika do tego węzła Mirrorboards.
    fn mirrorboards(&self) -> MirrorboardsNode {
        MirrorboardsNode::new(self.uri.clone())
    }
}

/// Każdy odczyt wpisu ma swój limit odpowiedzi: odpowiedź równa limitowi przechodzi, a o bajt
/// większa to błąd. Limit wpisu katalogu ma tylko [`Aura::catalog`].
#[tokio::test]
async fn every_read_of_an_entry_has_its_own_limit() {
    /// Który odczyt.
    #[derive(Debug, Clone, Copy)]
    enum Read {
        Proven,
        Content,
        Catalog,
        Mirrorboards,
    }
    let read = async |bytes: usize, read: Read| {
        let node = Served::of_size(bytes).await;
        let aura = node.aura(Err("no trusted aura header yet".to_owned()));
        let answer = async {
            match read {
                Read::Proven => aura.proven(catalog::STORE_KEY, &entry_key(), 9).await,
                Read::Content => aura.policy_content(1, 9).await,
                Read::Catalog => aura.catalog(&entry_key(), 9).await,
                Read::Mirrorboards => node.mirrorboards().proven(&identity_key(7), 9).await,
            }
        };
        tokio::time::timeout(Duration::from_secs(10), answer)
            .await
            .expect("the node answers")
    };
    for (asked, limit) in [
        (Read::Proven, AURA_MESSAGE_LIMIT),
        (Read::Content, AURA_CONTENT_MESSAGE_LIMIT),
        (Read::Catalog, AURA_CATALOG_MESSAGE_LIMIT),
        (Read::Mirrorboards, MIRRORBOARDS_MESSAGE_LIMIT),
    ] {
        assert!(!read(limit, asked).await.unwrap().value.is_empty());
        refused(read(limit + 1, asked).await, "resource_exhausted");
    }
}

/// Odpowiedź ponad limit trafia do dziennika, gdy przekracza go o bajt i gdy nie mieści się już
/// w buforze klienta (64 KiB i nagłówek ponad limit), z nazwą odczytu i limitem, ale z jednego węzła
/// tylko raz: następna odmowa, także innego odczytu, nie dopisuje wiersza.
#[tokio::test]
async fn an_answer_over_the_limit_is_warned_of_once() {
    let warnings = "a read of a node failed on its answer";
    for over in [1, 64 * 1024 + 6] {
        let logs = Logs::default();
        let _capture = logs.capture();
        let node = Served::of_size(AURA_CATALOG_MESSAGE_LIMIT + over).await;
        let aura = node.aura(Err("no trusted aura header yet".to_owned()));
        refused(aura.catalog(&entry_key(), 9).await, "aura: ");
        assert_eq!(logs.count(warnings), 1, "{over}");
        assert_eq!(logs.count("catalog entry"), 1, "{over}");
        assert_eq!(logs.count("limit=540672"), 1, "{over}");
        refused(aura.catalog(&entry_key(), 9).await, "aura: ");
        refused(aura.policy_content(1, 9).await, "aura: ");
        assert_eq!(logs.count(warnings), 1, "{over}");

        let node = Served::of_size(MIRRORBOARDS_MESSAGE_LIMIT + over).await;
        let mirrorboards = node.mirrorboards();
        for _ in 0..2 {
            let answer = mirrorboards.proven(&identity_key(7), 9).await;
            refused(answer, "Mirrorboards: ");
        }
        assert_eq!(logs.count(warnings), 2, "{over}");
    }

    // Odmowa węzła to jego odpowiedź, którą dało się przeczytać.
    let logs = Logs::default();
    let _capture = logs.capture();
    let node = Served::of_stores(|request| ABCIQueryResponse {
        height: request.height,
        code: 38,
        ..Default::default()
    })
    .await;
    let aura = node.aura(Err("no trusted aura header yet".to_owned()));
    refused(aura.catalog(&entry_key(), 9).await, "refused");
    assert_eq!(logs.count(warnings), 0);
}

/// Ledger strażnika `mania/echo`, który o aurę pyta przez gRPC węzeł `node` z bieżącym stanem
/// atrapy, a lekki klient ufa nagłówkowi tego stanu. Kopia stanu strażnika leży w `directory`.
async fn ledger_of(
    s: &Setup,
    node: &Served,
    directory: &tempfile::TempDir,
) -> Arc<ProvenLedger<AuraNode, FakeMirrorboards>> {
    let header = s.aura.header().await.unwrap();
    Arc::new(ProvenLedger::new(
        node.aura(Ok(header)),
        s.node.clone(),
        serving(ECHO),
        ratchet(directory.path()),
        REFRESH,
        aura_guard::CHAIN_TIMEOUT,
        s.clock.clock(),
    ))
}

/// Wpis katalogu z największym deskryptorem otwiera bramkę: strażnik czyta go z węzła aury przez gRPC,
/// choć odpowiedź z dowodem jest osiem razy większa od limitu zwykłego wpisu.
#[tokio::test]
async fn the_gate_reads_the_largest_catalog_entry_from_the_aura_node() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.aura.publish(&entry_of(catalog::MAX_DESCRIPTOR_SET_BYTES));
    let proven = s.aura.stores().1.proven(catalog::STORE_KEY, &entry_key());
    assert!(bytes_of(&proven) > 8 * AURA_MESSAGE_LIMIT);

    let node = Served::of(&s.aura).await;
    let directory = tempfile::tempdir().unwrap();
    let ledger = ledger_of(&s, &node, &directory).await;
    ledger.refresh_now().await.unwrap();
    ready(ledger.view().await.unwrap().gate().state());
}

/// Bajty wartości i operacji dowodu wpisu `proven`.
fn bytes_of(proven: &Proven) -> usize {
    proven.value.len() + proven.ops.iter().map(|op| op.data.len()).sum::<usize>()
}

/// Stan bramki ostatniej migawki i jej epoka.
async fn gate_of(s: &Setup) -> (GateState, u64) {
    let gate = s.ledger.view().await.unwrap().gate();
    (gate.state().clone(), gate.epoch())
}

#[track_caller]
fn ready(state: &GateState) -> &aura_policy::pinned::Ready {
    match state {
        GateState::Ready(ready) => ready,
        GateState::Unready(unready) => panic!("the gate is not ready: {unready}"),
    }
}

/// Bramka idzie za przypięciem, głową i treścią polityki usługi z dowodem z wysokości korzenia
/// (KP3): każdy fakt udowodniony od razu, treść tylko przy zmianie głowy, epoka przy każdej
/// zmianie stanu, a zapadka nie przyjmuje przypięcia ani wersji starszych niż widziane.
#[tokio::test]
async fn the_gate_follows_the_pin_head_and_content_of_the_service() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.refresh().await.unwrap();
    assert_eq!(
        gate_of(&s).await,
        (GateState::Unready(Unready::NotPinned), 1)
    );

    s.aura.to("pinned");
    s.refresh().await.unwrap();
    let (state, epoch) = gate_of(&s).await;
    let first = ready(&state).clone();
    assert_eq!(
        (
            first.service(),
            first.pin_sequence(),
            first.policy(),
            first.version()
        ),
        (7, 1, 1, 1)
    );
    assert_eq!(first.policies().policies()[0].owner(), 5);
    assert_eq!((epoch, s.aura.contents()), (2, 1));

    // Ta sama głowa: bez pobrania treści i bez nowej epoki.
    s.refresh().await.unwrap();
    assert_eq!(gate_of(&s).await, (GateState::Ready(first.clone()), 2));
    assert_eq!(s.aura.contents(), 1);

    s.aura.to("pinned version 2");
    s.refresh().await.unwrap();
    let (state, epoch) = gate_of(&s).await;
    assert_eq!(
        (ready(&state).version(), epoch, s.aura.contents()),
        (2, 3, 2)
    );

    s.aura.to("repinned");
    s.refresh().await.unwrap();
    let (state, epoch) = gate_of(&s).await;
    let repinned = ready(&state);
    assert_eq!(
        (
            repinned.policy(),
            repinned.version(),
            repinned.pin_sequence(),
            epoch
        ),
        (2, 1, 2, 4)
    );

    for (name, unready, epoch) in [
        ("unpinned", Unready::Unpinned { sequence: 3 }, 5),
        ("pinned with another key", Unready::PinOfAnotherKey, 6),
        ("older pin", Unready::OlderPin, 7),
        ("content of another hash", Unready::ContentOfAnotherHash, 8),
        ("older version", Unready::OlderVersion, 9),
    ] {
        s.aura.to(name);
        s.refresh().await.unwrap();
        assert_eq!(
            gate_of(&s).await,
            (GateState::Unready(unready), epoch),
            "{name}"
        );
    }
}

/// Zapadka trwa po restarcie: nagłówek aury niższy niż przyjęty i przypięcie starsze niż widziane
/// nie przechodzą także w nowym strażniku na tym samym katalogu stanu.
#[tokio::test]
async fn the_ratchet_holds_across_a_restart() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned with another key");
    s.refresh().await.unwrap();
    assert_eq!(
        gate_of(&s).await.0,
        GateState::Unready(Unready::PinOfAnotherKey)
    );
    // Restart: stary strażnik oddaje katalog stanu.
    let Setup {
        ledger,
        clock,
        state: dir,
        ..
    } = s;
    drop(ledger);

    let restarted = |state: &str| {
        let aura = FakeAura::new(clock.now() - SECOND);
        aura.to(state);
        ProvenLedger::new(
            aura,
            FakeMirrorboards::new(),
            serving(ECHO),
            ratchet(dir.path()),
            REFRESH,
            aura_guard::CHAIN_TIMEOUT,
            clock.clock(),
        )
    };

    let lower = restarted("pinned");
    refused(lower.refresh_now().await, "aura gave the header of height");
    refused(lower.view().await, "no root from aura yet");
    drop(lower);

    let older = restarted("older pin");
    older.refresh_now().await.unwrap();
    assert_eq!(
        *older.view().await.unwrap().gate().state(),
        GateState::Unready(Unready::OlderPin)
    );
}

/// Źródło drogi [`aura_policy::pinned::ready`] na wpisach bramki stanu aury, bez zapadki
/// i bez pamięci: tak samo, jak pyta `x`.
struct Entries(HashMap<(String, Vec<u8>), Vec<u8>>);

impl Entries {
    fn of(name: &str) -> Self {
        Self(
            state(name)
                .entries
                .into_iter()
                .filter_map(|entry| Some(((entry.store, unhex(&entry.key)), unhex(&entry.value?))))
                .collect(),
        )
    }

    fn get(&self, store: &str, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(&(store.to_owned(), key.to_vec())).cloned()
    }
}

impl aura_policy::pinned::Source for Entries {
    type Error = std::convert::Infallible;

    fn known(&self, _type: &str, _version: u64) -> Option<&aura_policy::pinned::Cataloged> {
        None
    }

    async fn entry(&mut self, r#type: &str, version: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.get(catalog::STORE_KEY, &catalog::entry_key(r#type, version)))
    }

    fn cataloged(&mut self, _cataloged: aura_policy::pinned::Cataloged) {}

    async fn pin(&mut self, service: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.get(catalog::STORE_KEY, &catalog::pin_key(service)))
    }

    fn pin_seen(
        &mut self,
        _service: u64,
        _pin: &aura_chain_sdk::proto::aura::catalog::v1::Pin,
    ) -> Result<(), Unready> {
        Ok(())
    }

    async fn head(&mut self, policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.get(policy::STORE_KEY, &policy::head_key(policy)))
    }

    fn head_seen(
        &mut self,
        _service: u64,
        _policy: u64,
        _head: &aura_policy::pinned::Head,
    ) -> Result<(), Unready> {
        Ok(())
    }

    fn remembered(&mut self, _at: &aura_policy::pinned::At) -> Option<aura_policy::pinned::Read> {
        None
    }

    async fn content(&mut self, policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.get(policy::STORE_KEY, &policy::content_key(policy)))
    }

    fn remember(&mut self, _at: aura_policy::pinned::At, _read: &aura_policy::pinned::Read) {}
}

/// Bramka strażnika bez wcześniejszych znaków zapadki to droga `aura_policy::pinned::ready` na
/// tych samych wpisach aury, ta sama, którą `x` sprawdza wpis zasobu: ten sam wynik w każdym
/// stanie wektorów, które czyta też test drogi w `aura-policy`.
#[tokio::test]
async fn the_gate_is_the_way_of_aura_policy_on_the_same_entries() {
    let key = [[2].as_slice(), &[7; 32]].concat();
    for name in [
        "current",
        "pinned",
        "pinned version 2",
        "repinned",
        "unpinned",
        "pinned with another key",
        "older pin",
        "content of another hash",
        "older version",
        "no catalog entry",
    ] {
        let s = setup_for(Duration::from_secs(5), ECHO);
        s.aura.to(name);
        s.refresh().await.unwrap();
        let asked = aura_policy::pinned::Asked {
            r#type: "xboards.echo.v1.Echo",
            version: 1,
            chain_id: CHAIN_ID,
            client_id: CLIENT,
        };
        let service = aura_policy::pinned::Service {
            number: 7,
            owner: 5,
            key: &key,
        };
        let way =
            match aura_policy::pinned::ready(&asked, Some(service), &mut Entries::of(name)).await {
                Ok(Ok(ready)) => GateState::Ready(ready),
                Ok(Err(unready)) => GateState::Unready(unready),
                Err(never) => match never {},
            };
        assert_eq!(gate_of(&s).await.0, way, "{name}");
    }
}

/// Bez wpisu katalogu wersji, którą strażnik obsługuje, bramka jest niegotowa z tym powodem, a nie
/// z powodem polityki (FW-311); strażnik pyta o wpis przy każdym nagłówku, dopóki go nie ma.
#[tokio::test]
async fn without_the_catalog_entry_of_its_version_the_gate_is_not_ready() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("no catalog entry");
    let entry = catalog::entry_key("xboards.echo.v1.Echo", 1);
    for asked in 1..=2 {
        s.refresh().await.unwrap();
        assert_eq!(
            gate_of(&s).await.0,
            GateState::Unready(Unready::NoCatalogEntry)
        );
        let reads = s
            .aura
            .asked()
            .into_iter()
            .filter(|(store, key, _)| store == catalog::STORE_KEY && *key == entry)
            .count();
        assert_eq!(reads, asked);
    }
}

/// Pytania o odwołania `count` różnych kluczy tożsamości 7, jak od tylu dzwoniących.
async fn callers(view: &impl View, count: usize) {
    let keys = 0..count;
    futures::future::join_all(
        keys.map(|key| async move { view.revocation(7, &key.to_be_bytes()).await }),
    )
    .await;
}

/// Odczyt wpisu katalogu zajmuje tyle wspólnych miejsc, ile kosztuje jego pamięć, więc dzwoniącym
/// zostaje reszta; po wpisie miejsca wracają, a bramka się otwiera.
#[tokio::test(start_paused = true)]
async fn a_catalog_entry_takes_its_share_of_the_places() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("no catalog entry");
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    s.aura.advance();
    s.aura.publish(&entry_of(1));
    s.aura.0.cataloging.send_replace(true);
    let refreshing = async {
        s.refresh().await.unwrap();
        // Bramka jest już otwarta, a dzwoniący nadal czekają na węzeł.
        std::future::pending::<()>().await;
    };
    let asking = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        callers(&view, READS_AT_ONCE).await;
    };
    let counting = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.aura.0.catalogs.load(Ordering::SeqCst), 1);
        s.node.0.silent.store(true, Ordering::SeqCst);
        let before = s.node.asked().len();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            s.node.asked().len() - before,
            READS_AT_ONCE - CATALOG_PLACES
        );
        s.aura.0.cataloging.send_replace(false);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(s.node.asked().len() - before, READS_AT_ONCE);
        ready(&gate_of(&s).await.0);
    };
    tokio::select! {
        () = refreshing => panic!("the refresh waits for the end of the test"),
        () = asking => panic!("the node is silent, so no caller has an answer yet"),
        () = counting => {}
    }
}

/// Odświeżenie, które nie doczekało się wpisu katalogu, oddaje wszystkie miejsca, a następne otwiera
/// bramkę.
#[tokio::test(start_paused = true)]
async fn a_catalog_entry_that_never_comes_gives_its_places_back() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("no catalog entry");
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    s.aura.advance();
    s.aura.publish(&entry_of(1));
    s.aura.0.cataloging.send_replace(true);
    tokio::time::timeout(Duration::from_secs(1), s.refresh())
        .await
        .expect_err("the entry never comes");

    let before = s.node.asked().len();
    s.node.0.silent.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(1), callers(&view, READS_AT_ONCE))
        .await
        .expect_err("the node is silent");
    assert_eq!(s.node.asked().len() - before, READS_AT_ONCE);

    s.node.0.silent.store(false, Ordering::SeqCst);
    s.aura.0.cataloging.send_replace(false);
    s.refresh().await.unwrap();
    ready(&gate_of(&s).await.0);
}

/// Wpis katalogu raz dowiedziony zostaje: wpis nie znika ani się nie zmienia, więc strażnik nie
/// pyta o niego więcej, a stan bez niego nie zamyka bramki.
#[tokio::test]
async fn a_proven_catalog_entry_is_read_once() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    ready(&gate_of(&s).await.0);
    s.aura.to("no catalog entry");
    s.refresh().await.unwrap();
    assert_eq!(ready(&gate_of(&s).await.0).version(), 4);
    let entry = catalog::entry_key("xboards.echo.v1.Echo", 1);
    let reads = s
        .aura
        .asked()
        .into_iter()
        .filter(|(store, key, _)| store == catalog::STORE_KEY && *key == entry)
        .count();
    assert_eq!(reads, 1);
}

/// Wpis bramki, którego dowód nie dowodzi, to błąd węzła, nie fakt: odświeżenie nie przechodzi,
/// a ostatnia migawka z bramką żyje dalej do swojego końca.
#[tokio::test]
async fn an_entry_of_the_gate_its_proof_does_not_prove_keeps_the_last_snapshot() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    let last = gate_of(&s).await;
    let height = s.ledger.standing().unwrap().aura_height;

    for store in [catalog::STORE_KEY, policy::STORE_KEY] {
        s.aura.to("pinned version 2");
        s.aura.corrupt(Some(store));
        refused(s.refresh().await, &format!("invalid proof of {store}"));
        assert_eq!(gate_of(&s).await, last, "{store}");
        assert_eq!(s.ledger.standing().unwrap().aura_height, height);
    }

    // Prawdziwe wpisy: odświeżenie przechodzi.
    s.aura.corrupt(None);
    s.refresh().await.unwrap();
    assert_eq!(ready(&gate_of(&s).await.0).version(), 2);
}

/// Treść polityki idzie z aury raz na głowę, także gdy jej wynik to bramka niegotowa.
#[tokio::test]
async fn the_content_of_a_head_is_read_once_also_when_it_does_not_serve() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("content of another hash");
    for _ in 0..3 {
        s.refresh().await.unwrap();
        assert_eq!(
            gate_of(&s).await.0,
            GateState::Unready(Unready::ContentOfAnotherHash)
        );
    }
    assert_eq!(s.aura.contents(), 1);
}

/// Migawka, która minęła limit wieku, to okres bez migawki: następna, choćby z tym samym stanem
/// bramki, ma nową epokę.
#[tokio::test]
async fn a_snapshot_after_one_that_passed_its_age_has_a_new_epoch() {
    let s = setup(Duration::from_secs(5));
    s.aura.time(s.clock.now() - 50 * SECOND);
    s.refresh().await.unwrap();
    assert_eq!(
        gate_of(&s).await,
        (GateState::Unready(Unready::ServiceUnknown), 1)
    );

    s.clock
        .advance(Duration::from_secs(10) + Duration::from_nanos(1));
    refused(s.ledger.view().await, "passed the age limit");
    s.aura.time(s.clock.now() - SECOND);
    s.aura.to("higher");
    s.refresh().await.unwrap();
    assert_eq!(
        gate_of(&s).await,
        (GateState::Unready(Unready::ServiceUnknown), 2)
    );
}

/// Zapadka, której nie da się zapisać, tylko zamyka: bramka niegotowa wchodzi od razu, a gotowa
/// czeka na zapis.
#[tokio::test]
async fn a_ratchet_that_cannot_be_written_only_closes_the_gate() {
    use std::os::unix::fs::PermissionsExt as _;

    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.bind(Some(ours(1)));
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    let pinned = gate_of(&s).await;
    ready(&pinned.0);

    let permissions = |mode: u32| {
        std::fs::set_permissions(s.state.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    permissions(0o500);
    // Nowa wersja otwiera: bez zapisu zostaje ostatnia migawka.
    s.aura.to("pinned version 2");
    refused(s.refresh().await, "the ratchet");
    assert_eq!(gate_of(&s).await, pinned);
    // Odpięcie zamyka: wchodzi bez zapisu.
    s.aura.to("unpinned");
    refused(s.refresh().await, "the ratchet");
    assert_eq!(
        gate_of(&s).await.0,
        GateState::Unready(Unready::Unpinned { sequence: 3 })
    );
    permissions(0o700);
}

/// Ledger publikuje rejestrowi odpowiedzi w locie każdą migawkę z bramką i końcem życia, a stan
/// bez korzenia jako brak migawki (FW-262).
#[tokio::test]
async fn the_ledger_publishes_each_snapshot_and_its_absence() {
    let s = setup(Duration::from_secs(5));
    let mut published = s.ledger.published();
    assert!(published.borrow_and_update().is_none());

    s.refresh().await.unwrap();
    assert!(published.has_changed().unwrap());
    let snapshot = published.borrow_and_update().clone().unwrap();
    let view = s.ledger.view().await.unwrap();
    assert!(std::sync::Arc::ptr_eq(&snapshot.gate, &view.gate()));
    assert_eq!(snapshot.expires.at(), view.expires().at());
    assert!(!snapshot.passed());

    s.aura.to("absent");
    refused(s.refresh().await, "no active Mirrorboards client");
    assert!(published.has_changed().unwrap());
    assert!(published.borrow_and_update().is_none());
}

/// Wiązanie ostatniej migawki i epoka jej bramki.
async fn bound_of(s: &Setup) -> (Bound, u64) {
    let gate = s.ledger.view().await.unwrap().gate();
    (gate.bound(), gate.epoch())
}

/// Wiązanie usługi z dowodem z wysokości korzenia (K18.6, FW-316): każdy fakt udowodniony daje
/// [`Bound`] od razu, a zmiana wiązania podbija epokę bramki. Wiązanie wskazuje tego strażnika
/// tylko z jego najmem, usługą manifestu i skrótem konfiguracji, z łańcucha strażnika i podpisane
/// bieżącym kluczem usługi.
#[tokio::test]
async fn the_binding_of_the_service_is_read_with_its_proof() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await, (Bound::Never, 1));
    // Wiązanie czyta się z dowodem z wysokości stanu aury, jak przypięcie.
    let height = state("pinned").height;
    assert!(s.aura.asked().contains(&(
        catalog::STORE_KEY.to_owned(),
        binding::key(7).to_vec(),
        height
    )));

    let key = echo_key();
    let other_lease = target_at(&LEASE.replace("/1/1/1/", "/2/1/1/"), MANIFEST_SERVICE);
    let other_service = target_at(LEASE, "other");
    let other_config = Target {
        guard_config_hash: [5; 32],
        ..target()
    };
    let provider = LEASE.rsplit('/').next().unwrap();
    let place = Target {
        at: At::Place(Placed {
            place: Place::parse(&format!("{provider}/echo")).unwrap(),
            address: Endpoint::parse("echo.provider.example:8443").unwrap(),
            sealing_key: None,
        }),
        guard_config_hash: CONFIG_HASH,
    };
    let mut other_key = key.clone();
    other_key[1] ^= 1;
    let cases = [
        (ours(1), Bound::Ours { sequence: 1 }),
        (
            binding_of(2, Some(&other_lease), CHAIN_ID, &key),
            Bound::Elsewhere {
                sequence: 2,
                what: "lease",
            },
        ),
        (
            binding_of(3, Some(&other_service), CHAIN_ID, &key),
            Bound::Elsewhere {
                sequence: 3,
                what: "manifest service",
            },
        ),
        (
            binding_of(4, Some(&other_config), CHAIN_ID, &key),
            Bound::Elsewhere {
                sequence: 4,
                what: "guard configuration",
            },
        ),
        (
            binding_of(5, None, CHAIN_ID, &key),
            Bound::NotServing {
                sequence: 5,
                why: NotServing::Revoked,
            },
        ),
        (
            binding_of(6, Some(&target()), CHAIN_ID, &other_key),
            Bound::NotServing {
                sequence: 6,
                why: NotServing::AnotherKey,
            },
        ),
        (
            binding_of(7, Some(&target()), "mirrorboards-other", &key),
            Bound::NotServing {
                sequence: 7,
                why: NotServing::AnotherChain,
            },
        ),
        (
            binding_of(8, Some(&place), CHAIN_ID, &key),
            Bound::Elsewhere {
                sequence: 8,
                what: "place",
            },
        ),
        (ours(9), Bound::Ours { sequence: 9 }),
        (vec![0xff, 0xff], Bound::Unreadable),
    ];
    for (epoch, (value, bound)) in (2..).zip(cases) {
        s.aura.bind(Some(value));
        s.refresh().await.unwrap();
        assert_eq!(bound_of(&s).await, (bound, epoch), "{bound}");
        // Bramka polityki idzie obok, bez zmian.
        ready(&gate_of(&s).await.0);
    }

    // Zapadka: niższy licznik, dowód braku i inna treść tego samego licznika po widzianym
    // wiązaniu 9 to nie wiązanie gdzie indziej.
    let mut conflicting = Binding::decode_from_slice(&ours(9)).unwrap();
    conflicting.min_identity_height = 2;
    for (value, bound) in [
        (Some(ours(8)), Bound::Older { sequence: 8 }),
        (None, Bound::Older { sequence: 0 }),
        (
            Some(conflicting.encode_to_vec()),
            Bound::Conflicting { sequence: 9 },
        ),
        (Some(ours(9)), Bound::Ours { sequence: 9 }),
    ] {
        s.aura.bind(value);
        s.refresh().await.unwrap();
        assert_eq!(bound_of(&s).await.0, bound, "{bound}");
    }
}

/// Bez tożsamości usługi strażnik nie ocenia wiązania i nie pyta o nie aury: dawne wiązanie nie
/// obowiązuje.
#[tokio::test]
async fn without_the_identity_of_the_service_no_binding_is_checked() {
    let s = setup(Duration::from_secs(5));
    s.aura.bind(Some(ours(1)));
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await.0, Bound::Unchecked);
    assert!(
        s.aura
            .asked()
            .iter()
            .all(|(_, key, _)| *key != binding::key(7)),
        "{:?}",
        s.aura.asked()
    );
}

/// Wiązanie, którego dowód nie dowodzi, to błąd węzła, nie fakt: odświeżenie nie przechodzi,
/// a ostatnia migawka żyje dalej do swojego końca.
#[tokio::test]
async fn a_binding_its_proof_does_not_prove_keeps_the_last_snapshot() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.aura.bind(Some(ours(1)));
    s.refresh().await.unwrap();
    let last = bound_of(&s).await;

    s.aura.bind(Some(ours(2)));
    s.aura.corrupt(Some(BINDING));
    refused(s.refresh().await, "invalid proof of the binding");
    assert_eq!(bound_of(&s).await, last);
    // Dowód obecności zamiast dowodu braku też.
    s.aura.bind(None);
    refused(s.refresh().await, "invalid proof of the binding");
    assert_eq!(bound_of(&s).await, last);

    s.aura.corrupt(None);
    s.aura.bind(Some(ours(2)));
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 2 });
}

/// Zapadka wiązania trwa po restarcie: nowy strażnik na tym samym katalogu stanu nie przyjmuje
/// niższego licznika.
#[tokio::test]
async fn the_binding_ratchet_holds_across_a_restart() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.aura.bind(Some(ours(5)));
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 5 });
    let Setup {
        ledger,
        clock,
        state: dir,
        ..
    } = s;
    drop(ledger);

    let aura = FakeAura::new(clock.now() - SECOND);
    aura.to("pinned version 2");
    aura.bind(Some(ours(4)));
    let restarted = ProvenLedger::new(
        aura,
        FakeMirrorboards::new(),
        serving(ECHO),
        ratchet(dir.path()),
        REFRESH,
        aura_guard::CHAIN_TIMEOUT,
        clock.clock(),
    );
    restarted.refresh_now().await.unwrap();
    assert_eq!(
        restarted.view().await.unwrap().gate().bound(),
        Bound::Older { sequence: 4 }
    );
}

/// Zapadka, której nie da się zapisać, nie wstrzymuje wiązania, które zamyka: wiązanie gdzie
/// indziej wchodzi od razu, a nowe wiązanie z tym strażnikiem (nowa instancja) czeka na zapis.
#[tokio::test]
async fn a_ratchet_that_cannot_be_written_holds_back_only_a_new_binding_of_this_guard() {
    use std::os::unix::fs::PermissionsExt as _;

    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.aura.bind(Some(ours(1)));
    s.refresh().await.unwrap();
    let first = bound_of(&s).await;
    assert_eq!(first.0, Bound::Ours { sequence: 1 });

    let permissions = |mode: u32| {
        std::fs::set_permissions(s.state.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    permissions(0o500);
    s.aura.bind(Some(ours(2)));
    refused(s.refresh().await, "the ratchet");
    assert_eq!(bound_of(&s).await, first);

    let elsewhere = binding_of(
        3,
        Some(&target_at(
            &LEASE.replace("/1/1/1/", "/2/1/1/"),
            MANIFEST_SERVICE,
        )),
        CHAIN_ID,
        &echo_key(),
    );
    s.aura.bind(Some(elsewhere));
    refused(s.refresh().await, "the ratchet");
    assert_eq!(
        bound_of(&s).await.0,
        Bound::Elsewhere {
            sequence: 3,
            what: "lease"
        }
    );
    s.aura.bind(None);
    refused(s.refresh().await, "the ratchet");
    assert_eq!(bound_of(&s).await.0, Bound::Older { sequence: 0 });

    s.aura.bind(Some(ours(4)));
    refused(s.refresh().await, "the ratchet");
    assert_eq!(bound_of(&s).await.0, Bound::Older { sequence: 0 });
    permissions(0o700);
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 4 });
}

/// Bramka niegotowa zamyka także wtedy, gdy ta sama migawka niesie nowe wiązanie z tym
/// strażnikiem, a zapadki nie da się zapisać: wchodzi od razu z wiązaniem pokazanej migawki,
/// a nowe wiązanie (nowa instancja) czeka na zapis.
#[tokio::test]
async fn a_closing_gate_with_a_new_binding_enters_without_the_ratchet() {
    use std::os::unix::fs::PermissionsExt as _;

    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.bind(Some(ours(5)));
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    ready(&gate_of(&s).await.0);
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 5 });

    let permissions = |mode: u32| {
        std::fs::set_permissions(s.state.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    permissions(0o500);
    s.aura.bind(Some(ours(7)));
    s.aura.to("unpinned");
    refused(s.refresh().await, "the ratchet");
    assert_eq!(
        gate_of(&s).await.0,
        GateState::Unready(Unready::Unpinned { sequence: 3 })
    );
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 5 });

    permissions(0o700);
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 7 });
}

/// Usługa, przypięcie i gotowość bramki polityki dla widoku (K18.7 §3): numer tożsamości usługi
/// z tego korzenia, licznik przypięcia gotowej bramki, odpięcie z dowodem to bramka gotowa
/// z licznikiem odpięcia, a udowodniony brak wpisu to bramka gotowa z licznikiem 0. Każdy inny
/// stan niegotowy to bramka niegotowa.
#[tokio::test]
async fn the_standing_tells_the_service_and_its_pin() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    let facts = |s: &Setup| {
        let standing = s.ledger.standing().unwrap();
        (
            standing.service,
            standing.pin_sequence,
            standing.policy_ready,
        )
    };
    s.refresh().await.unwrap();
    assert_eq!(facts(&s), (7, 0, true));
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    assert_eq!(facts(&s), (7, 1, true));
    s.aura.to("repinned");
    s.refresh().await.unwrap();
    let repinned = ready(&gate_of(&s).await.0).pin_sequence();
    assert!(repinned > 1);
    assert_eq!(facts(&s), (7, repinned, true));
    // Odpięcie zostawia wpis z `policy` 0 i podbitym licznikiem: bramka jest gotowa z licznikiem
    // odpięcia, nie jak brak wpisu.
    s.aura.to("unpinned");
    s.refresh().await.unwrap();
    assert_eq!(facts(&s), (7, 3, true));
    assert!(3 > repinned);

    let absent = setup(Duration::from_secs(5));
    absent.refresh().await.unwrap();
    assert_eq!(facts(&absent), (0, 0, false));
}

/// Wiązanie w stanie dla widoku to wiązanie z tym strażnikiem z tej samej migawki co bramka:
/// licznik, gdy migawka wiąże usługę z nim, inaczej nic.
#[tokio::test]
async fn the_standing_tells_the_binding_of_its_snapshot() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.refresh().await.unwrap();
    assert_eq!(
        s.ledger.standing().unwrap().ours,
        bound_of(&s).await.0.ours()
    );
    s.aura.bind(Some(ours(5)));
    s.refresh().await.unwrap();
    assert_eq!(bound_of(&s).await.0, Bound::Ours { sequence: 5 });
    assert_eq!(s.ledger.standing().unwrap().ours, Some(5));
    s.aura.bind(None);
    s.refresh().await.unwrap();
    assert_eq!(s.ledger.standing().unwrap().ours, None);
}

/// Próg stanu (FW-309) dotyczy stanu pod nagłówkiem, nie nagłówka: migawka z nagłówka L dowodzi
/// stanu L−1, więc próg L jej nie wpuszcza, a próg L−1 tak. Widok i stan strażnika poniżej progu
/// odmawiają, a migawka mówi, z jakiego stanu jest. Próg tylko rośnie.
#[tokio::test]
async fn the_floor_admits_the_state_under_the_header_not_the_header() {
    let s = setup(Duration::from_secs(5));
    let current = u64::try_from(state("current").height).unwrap();
    let floor = s.ledger.floor();
    floor.raise(current);
    s.refresh().await.unwrap();
    // Nagłówek current + 1 (stan current) przy progu current: wpuszcza.
    assert_eq!(s.aura.asked()[0].2, i64::try_from(current).unwrap());
    assert_eq!(s.ledger.view().await.unwrap().height(), HEIGHT);
    assert_eq!(s.ledger.standing().unwrap().aura_height, current);
    let published = s.ledger.published().borrow().clone().unwrap();
    assert_eq!(published.state_height, current);
    assert_eq!(published.live(current), Ok(()));

    // Próg równy nagłówkowi (current + 1): ta sama migawka odmawia.
    floor.raise(current + 1);
    let below = format!(
        "the aura state at height {current} is below the height {} the secrets require",
        current + 1
    );
    refused(s.ledger.view().await, &below);
    refused(s.ledger.standing(), &below);
    assert_eq!(
        published.live(current + 1),
        Err(Stale::Below {
            state: current,
            floor: current + 1
        })
    );

    // Niższy próg go nie obniża.
    floor.raise(current);
    assert_eq!(floor.height(), current + 1);
    refused(s.ledger.view().await, &below);

    // Stan na progu: wpuszcza.
    s.aura.to("higher");
    assert_eq!(state("higher").height, state("current").height + 1);
    s.refresh().await.unwrap();
    assert_eq!(s.ledger.standing().unwrap().aura_height, current + 1);
    s.ledger.view().await.unwrap();

    // Najwyższy próg typu: odmowa bez przepełnienia.
    floor.raise(u64::MAX);
    refused(
        s.ledger.view().await,
        &format!("below the height {} the secrets require", u64::MAX),
    );
    refused(s.ledger.standing(), "below the height");
}

/// Odświeżenie, którego zapadki nie da się zapisać, publikuje to, co zamyka (cała migawka albo
/// migawka z wiązaniem pokazanej), ze stanem aury swojego pobrania: poniżej progu ta migawka nie
/// żyje dla strażnika, a widok odmawia (FW-309).
#[tokio::test]
async fn a_closing_snapshot_without_the_ratchet_keeps_the_height_of_its_state() {
    use std::os::unix::fs::PermissionsExt as _;

    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.bind(Some(ours(5)));
    s.aura.to("pinned");
    s.refresh().await.unwrap();
    let mut published = s.ledger.published();
    published.borrow_and_update();

    let permissions = |mode: u32| {
        std::fs::set_permissions(s.state.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    permissions(0o500);
    let floor = 100;
    s.ledger.floor().raise(floor);
    let unpinned = u64::try_from(state("unpinned").height).unwrap();
    assert!(unpinned < floor);

    // Nowe wiązanie z bramką niegotową: wchodzi z wiązaniem pokazanej migawki.
    s.aura.bind(Some(ours(7)));
    s.aura.to("unpinned");
    refused(s.refresh().await, "the ratchet");
    assert!(published.has_changed().unwrap());
    let without = published.borrow_and_update().clone().unwrap();
    assert_eq!(without.gate.bound(), Bound::Ours { sequence: 5 });
    assert_eq!(without.state_height, unpinned);
    assert_eq!(
        without.live(floor),
        Err(Stale::Below {
            state: unpinned,
            floor
        })
    );
    refused(s.ledger.view().await, "below the height 100");

    // To samo wiązanie z bramką niegotową: cała migawka.
    s.aura.bind(Some(ours(5)));
    refused(s.refresh().await, "the ratchet");
    assert!(published.has_changed().unwrap());
    let whole = published.borrow_and_update().clone().unwrap();
    // Zapadka w pamięci zna już licznik 7.
    assert_eq!(whole.gate.bound(), Bound::Older { sequence: 5 });
    assert_eq!(whole.state_height, unpinned);
    assert!(matches!(whole.live(floor), Err(Stale::Below { .. })));
    refused(s.ledger.view().await, "below the height 100");
    permissions(0o700);
}

/// Czeka, aż `what`, oddając wątek runtime'u: zatrzymany czas testu nie rusza się sam, dopóki
/// test nie czeka bezczynnie.
async fn settle(what: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !what() {
        assert!(std::time::Instant::now() < deadline, "it did not settle");
        tokio::task::yield_now().await;
    }
}

/// Oddaje wątek runtime'u kilka razy: zadania obudzone zdarzeniem biegną.
async fn spin() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Nagłówek lekkiego klienta, który dowodzi stanu na progu, gdy ostatnia migawka jest poniżej
/// progu, pobiera korzeń od razu, a nie po odstępie (FW-309); nagłówek na samym progu nie.
/// Nagłówki w czasie pobrania dają jedno następne pobranie, a odstęp liczy się od pobrania
/// zdarzeniem.
#[tokio::test(start_paused = true)]
async fn a_header_above_the_floor_refreshes_at_once() {
    let clock = TestClock::at(ROOT_TIME + 5 * SECOND);
    let aura = FakeAura::new(clock.now() - SECOND);
    let dir = tempfile::tempdir().unwrap();
    let hour = Duration::from_secs(3600);
    let ledger = Arc::new(ProvenLedger::new(
        aura.clone(),
        FakeMirrorboards::new(),
        serving(ABSENT),
        ratchet(dir.path()),
        hour,
        aura_guard::CHAIN_TIMEOUT,
        clock.clock(),
    ));
    let (current, higher) = (
        u64::try_from(state("current").height).unwrap(),
        u64::try_from(state("higher").height).unwrap(),
    );
    ledger.floor().raise(higher);
    let published = ledger.published();
    let state_height = || published.borrow().as_ref().map(|shown| shown.state_height);
    let task = tokio::spawn(Arc::clone(&ledger).keep_fresh(Duration::from_secs(60)));

    // Pierwsze pobranie od razu: stan poniżej progu.
    settle(|| state_height() == Some(current)).await;
    assert_eq!(aura.headers(), 1);
    refused(ledger.view().await, "below the height");

    // Nagłówek na progu dowodzi stanu pod progiem: nie budzi.
    aura.trust(higher);
    spin().await;
    assert_eq!(aura.headers(), 1);

    // Po pół odstępu nagłówek nad progiem: pobranie od razu. Nagłówki w jego czasie dają jedno
    // następne.
    tokio::time::advance(hour / 2).await;
    aura.to("higher");
    aura.hold(true);
    aura.trust(higher + 1);
    settle(|| aura.headers() == 2).await;
    for height in higher + 2..higher + 6 {
        aura.trust(height);
        spin().await;
    }
    assert_eq!(aura.headers(), 2);
    aura.hold(false);
    settle(|| aura.headers() == 3).await;
    settle(|| state_height() == Some(higher)).await;
    spin().await;
    ledger.view().await.unwrap();
    assert_eq!(aura.headers(), 3);

    // Odstęp od pobrania zdarzeniem: tik z początku (po godzinie) nie przychodzi, przychodzi
    // godzina po zdarzeniu.
    tokio::time::advance(hour / 2 + Duration::from_secs(1)).await;
    spin().await;
    assert_eq!(aura.headers(), 3);
    tokio::time::advance(hour / 2).await;
    settle(|| aura.headers() == 4).await;
    settle(|| state_height() == Some(higher)).await;

    // Próg rośnie ponad żywą migawkę, a nagłówek już jest nad nowym progiem: pobranie od razu,
    // bez nowego nagłówka.
    spin().await;
    assert_eq!(aura.headers(), 4);
    ledger.floor().raise(higher + 1);
    settle(|| aura.headers() == 5).await;
    spin().await;
    assert_eq!(aura.headers(), 5);

    // Najwyższy próg i najwyższy nagłówek typu: nagłówek nie dowodzi stanu na progu, bez
    // przepełnienia i bez pobrania.
    ledger.floor().raise(u64::MAX);
    aura.trust(u64::MAX);
    spin().await;
    assert_eq!(aura.headers(), 5);
    assert!(!task.is_finished());
    task.abort();
}

/// Czas nagłówka aury testów zasobów, w sekundach od epoki Unix.
const HEADER_TIME: u64 = 1_800_000_004;

/// Bajty zasobu usługi `service`: otwartego albo, z `delete_from`, zamkniętego.
fn resource_of(service: u64, delete_from: u64, chain_id: &str, client_id: &str) -> Vec<u8> {
    resource_v1::Resource {
        owner: 41,
        payer: 41,
        r#type: "xboards.echo.v1.Room".to_owned(),
        service,
        state: if delete_from == 0 {
            resource_v1::State::STATE_OPEN
        } else {
            resource_v1::State::STATE_CLOSED
        }
        .into(),
        delete_from,
        description_version: 1,
        description_hash: vec![6; 32],
        sequence: 3,
        mirrorboards_chain_id: chain_id.to_owned(),
        client_id: client_id.to_owned(),
        key: echo_key(),
        ..Default::default()
    }
    .encode_to_vec()
}

const CLIENT: &str = "07-tendermint-0";

/// Miejsce wspólnej usługi testów pod adresem `address`.
fn placed_at(address: &str) -> Target {
    let provider = LEASE.rsplit('/').next().unwrap();
    Target {
        at: At::Place(Placed {
            place: Place::parse(&format!("{provider}/echo")).unwrap(),
            address: Endpoint::parse(address).unwrap(),
            sealing_key: None,
        }),
        guard_config_hash: CONFIG_HASH,
    }
}

const ADDRESS: &str = "echo.provider.example:8443";

/// Strażnik wspólnej usługi `mania/echo` w miejscu [`placed_at`], w stanie z jej wpisem.
fn shared() -> Setup {
    let s = setup_with(
        Duration::from_secs(5),
        Serving {
            target: placed_at(ADDRESS),
            ..serving(ECHO)
        },
    );
    s.aura.to("pinned");
    with_services(&s);
    s
}

/// Ten sam strażnik z wiązaniem, które go wskazuje: odpowiada na pytania o miejsce.
fn located() -> Setup {
    let s = shared();
    let bound = binding_of(1, Some(&placed_at(ADDRESS)), CHAIN_ID, &echo_key());
    s.aura.bind(Some(bound));
    s
}

/// Pełna nazwa usługi, której wpis jest zapieczętowany.
const SEALED: &str = "mania/sealed";
/// Pełna nazwa usługi innej instalacji.
const FAR: &str = "mania/far";

/// Mirrorboards z usługami, których wektory nie mają: `mania/echo` (7) w instalacji strażnika,
/// [`SEALED`] (8) i [`FAR`] (9). Korzeń bieżącego stanu aury jest korzeniem tego magazynu.
fn with_services(s: &Setup) {
    let public = |installation: &str| {
        Entry::from(PublicService {
            installation: installation.to_owned(),
            r#type: "xboards.echo.v1.Echo".to_owned(),
            ..Default::default()
        })
    };
    let mut stores = Stores::of([mirrorboards_chain_sdk::identity::STORE_KEY]);
    let store = stores.store(mirrorboards_chain_sdk::identity::STORE_KEY);
    store.insert(numbers_key(), 10_u64.to_be_bytes().to_vec());
    for (number, name, entry) in [
        (7_u64, ECHO, public(INSTALLATION)),
        (8, SEALED, Entry::from(SealedService::default())),
        (9, FAR, public("aura-elsewhere")),
    ] {
        let identity = Identity {
            number,
            name: name.to_owned(),
            key: echo_key(),
            service: Service {
                entry: Some(entry),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        };
        store.insert(identity_key(number), identity.encode_to_vec());
        store.insert(name_key(name), number.to_be_bytes().to_vec());
    }
    for key in [
        numbers_key(),
        identity_key(7),
        identity_key(8),
        identity_key(9),
        name_key(ECHO),
        name_key(SEALED),
        name_key(FAR),
        name_key(ABSENT),
    ] {
        let entry = stores.proven(mirrorboards_chain_sdk::identity::STORE_KEY, &key);
        s.node.answer(key, entry);
    }
    let mut state = s.aura.0.state.lock().unwrap();
    let mut current =
        mirrorlink::decode_current_root(&unhex(state.value.as_deref().unwrap())).unwrap();
    current.root.get_or_insert_default().root = stores.root();
    state.value = Some(hex::encode(current.encode_to_vec()));
}

/// Każde życie zasobu z jednego stanu, liczone czasem nagłówka, w kolejności pytania. Wpis z innego
/// łańcucha albo klienta nie ma życia, choć jego termin minął: nie wolno go ani używać, ani kasować.
#[tokio::test]
async fn resources_come_from_one_state_with_their_lives() {
    let s = shared();
    for (id, entry) in [
        (1, resource_of(7, 0, CHAIN_ID, CLIENT)),
        (2, resource_of(8, 0, CHAIN_ID, CLIENT)),
        (3, resource_of(7, HEADER_TIME + 1, CHAIN_ID, CLIENT)),
        (4, resource_of(7, HEADER_TIME, CHAIN_ID, CLIENT)),
        (5, resource_of(7, 1, "mirrorboards-other", CLIENT)),
        (6, resource_of(7, 1, CHAIN_ID, "07-tendermint-9")),
    ] {
        s.aura.resource(id, entry);
    }
    refused(
        Arc::clone(&s.ledger).resources(&[1]).await,
        "no root from aura yet",
    );
    s.refresh().await.unwrap();
    let (seen, found) = Arc::clone(&s.ledger)
        .resources(&[9, 6, 5, 4, 3, 2, 1])
        .await
        .unwrap();
    let height = state("pinned").height;
    assert_eq!(
        seen,
        Seen {
            aura_chain_id: INSTALLATION.to_owned(),
            height: u64::try_from(height).unwrap() + 1,
            time: HEADER_TIME,
        }
    );
    let summary: Vec<_> = found
        .iter()
        .map(|found: &Found| (found.id, found.resource.is_some(), found.life, found.here))
        .collect();
    assert_eq!(
        summary,
        [
            (9, false, None, false),
            (6, true, None, true),
            (5, true, None, true),
            (4, true, Some(Life::Deleted), true),
            (
                3,
                true,
                Some(Life::Closed {
                    delete_from: HEADER_TIME + 1
                }),
                true
            ),
            (2, true, Some(Life::Open), false),
            (1, true, Some(Life::Open), true),
        ]
    );
    // Wpis do podania dalej ma te same bajty, które udowodniono.
    assert_eq!(
        found[4].resource.as_ref().unwrap().stored().encode_to_vec(),
        resource_of(7, HEADER_TIME + 1, CHAIN_ID, CLIENT)
    );
    // Drugie pytanie na tej samej migawce nie idzie do węzła, także o zasób, którego nie ma.
    let asked = s.aura.asked().len();
    Arc::clone(&s.ledger).resources(&[1, 9]).await.unwrap();
    assert_eq!(s.aura.asked().len(), asked);
    // Następna migawka czyta na nowo.
    s.aura
        .resource(1, resource_of(7, HEADER_TIME, CHAIN_ID, CLIENT));
    s.refresh().await.unwrap();
    let (_, found) = Arc::clone(&s.ledger).resources(&[1]).await.unwrap();
    assert_eq!(found[0].life, Some(Life::Deleted));
}

/// Jeden wpis, którego dowód nie dowodzi, odbiera całą odpowiedź, a zły odczyt nie zostaje w pamięci.
/// Bez żywej migawki odpowiedzi nie ma. Wpis, który nie jest zasobem, to błąd, a nie brak zasobu.
#[tokio::test(start_paused = true)]
async fn resources_without_a_proof_or_a_live_state_are_refused() {
    let s = shared();
    s.aura.resource(1, resource_of(7, 0, CHAIN_ID, CLIENT));
    s.refresh().await.unwrap();
    s.aura.corrupt(Some(resource::STORE_KEY));
    refused(
        Arc::clone(&s.ledger).resources(&[1, 2]).await,
        "invalid proof of a resource",
    );
    s.aura.corrupt(None);
    Arc::clone(&s.ledger).resources(&[1, 2]).await.unwrap();

    s.aura.resource(3, vec![0xff]);
    s.refresh().await.unwrap();
    assert!(Arc::clone(&s.ledger).resources(&[3]).await.is_err());

    s.refresh().await.unwrap();
    s.clock.advance(Duration::from_secs(MAX_AGE));
    let asked = s.aura.asked().len();
    assert!(Arc::clone(&s.ledger).resources(&[1]).await.is_err());
    assert_eq!(s.aura.asked().len(), asked, "a dead state asks nothing");
}

/// Migawka, która przestaje żyć w trakcie odczytu, nie daje odpowiedzi ani o zasobach, ani o miejscu.
#[tokio::test(start_paused = true)]
async fn a_state_that_dies_during_a_read_gives_no_answer() {
    for located in [false, true] {
        let s = shared();
        s.aura.resource(1, resource_of(7, 0, CHAIN_ID, CLIENT));
        let bound = binding_of(1, Some(&placed_at(ADDRESS)), CHAIN_ID, &echo_key());
        s.aura.bind(Some(bound));
        s.refresh().await.unwrap();
        s.aura.delay(Duration::from_secs(1));
        let read = async {
            if located {
                match s.ledger.locate(&Sought::Number(7)).await {
                    Err(NotLocated::Ledger(error)) => Err(error),
                    other => panic!("{other:?}"),
                }
            } else {
                Arc::clone(&s.ledger).resources(&[1]).await.map(drop)
            }
        };
        let (read, ()) = tokio::join!(read, async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            s.ledger.floor().raise(1_000_000);
        });
        refused(read, "below the height");
    }
}

/// Wspólną usługę strażnik znajduje po numerze i po nazwie, z licznikiem jej wiązania i wysokością,
/// od której widzi własne wiązanie. Wysokość rośnie dopiero z nowym licznikiem.
#[tokio::test]
async fn a_shared_service_is_located_by_its_number_and_its_name() {
    let s = shared();
    let bound = |sequence| binding_of(sequence, Some(&placed_at(ADDRESS)), CHAIN_ID, &echo_key());
    s.refresh().await.unwrap();
    assert_eq!(
        s.ledger.locate(&Sought::Number(7)).await,
        Err(NotLocated::Unbound)
    );
    s.aura.bind(Some(bound(4)));
    s.refresh().await.unwrap();
    let located = s.ledger.locate(&Sought::Number(7)).await.unwrap();
    assert_eq!(
        s.ledger.locate(&Sought::Name(ECHO.to_owned())).await,
        Ok(located.clone())
    );
    let first = u64::try_from(state("pinned").height).unwrap();
    assert_eq!(
        (
            located.number,
            located.name.as_str(),
            located.r#type.as_str(),
            located.address.to_string(),
            located.sequence,
            located.bound_since,
            located.seen.height,
        ),
        (
            7,
            ECHO,
            "xboards.echo.v1.Echo",
            ADDRESS.to_owned(),
            4,
            first,
            first + 1
        )
    );
    assert_eq!(
        located.place,
        placed_at(ADDRESS).at.placed().unwrap().place.to_string()
    );
    // Brak i usługa innej instalacji mówią to samo; zapieczętowany wpis ma własną odmowę.
    for sought in [
        Sought::Name(ABSENT.to_owned()),
        Sought::Number(10),
        Sought::Number(9),
        Sought::Name(FAR.to_owned()),
    ] {
        assert_eq!(
            s.ledger.locate(&sought).await,
            Err(NotLocated::Unknown),
            "{sought:?}"
        );
    }
    for sought in [Sought::Name(SEALED.to_owned()), Sought::Number(8)] {
        assert_eq!(
            s.ledger.locate(&sought).await,
            Err(NotLocated::Sealed),
            "{sought:?}"
        );
    }

    // Ta sama aura z nowym nagłówkiem nie zmienia wysokości, od której widać wiązanie; nowy licznik
    // tak.
    s.aura.advance();
    s.refresh().await.unwrap();
    let located = s.ledger.locate(&Sought::Number(7)).await.unwrap();
    assert_eq!(
        (located.seen.height, located.bound_since),
        (first + 2, first)
    );
    s.aura.advance();
    s.aura.bind(Some(bound(5)));
    s.refresh().await.unwrap();
    let located = s.ledger.locate(&Sought::Number(7)).await.unwrap();
    assert_eq!((located.sequence, located.bound_since), (5, first + 2));
}

/// Odpowiedź o miejscu jest z jednej migawki także wtedy, gdy w trakcie jej odczytów wchodzi następna,
/// z nowym wiązaniem: licznik, wysokość stanu i wysokość, od której widać wiązanie, są z tej samej.
#[tokio::test(start_paused = true)]
async fn a_binding_that_changes_during_a_question_is_not_in_its_answer() {
    let s = shared();
    let bound = |sequence| binding_of(sequence, Some(&placed_at(ADDRESS)), CHAIN_ID, &echo_key());
    let first = u64::try_from(state("pinned").height).unwrap();
    s.aura.bind(Some(bound(4)));
    s.refresh().await.unwrap();
    // Pytanie czeka na wiązanie z pierwszego stanu, gdy strażnik przyjmuje już drugi.
    s.aura.delay(Duration::from_secs(1));
    let (located, ()) = tokio::join!(s.ledger.locate(&Sought::Number(7)), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        s.aura.delay(Duration::ZERO);
        s.aura.advance();
        s.aura.bind(Some(bound(5)));
        s.refresh().await.unwrap();
    });
    let said = |located: Located| (located.sequence, located.seen.height, located.bound_since);
    assert_eq!(said(located.unwrap()), (4, first + 1, first));
    let located = s.ledger.locate(&Sought::Number(7)).await.unwrap();
    assert_eq!(said(located), (5, first + 2, first + 1));
}

/// Punkt kontrolny instalacji w kopercie strażnika testów gniazda.
fn installation() -> Installation {
    Installation {
        mirrorboards_chain_id: CHAIN_ID.to_owned(),
        checkpoint: Checkpoint {
            chain_id: INSTALLATION.to_owned(),
            height: 3,
            hash: [0x33; 32],
        },
    }
}

/// Gniazdo w katalogu `directory`, na którym strażnik odpowiada z ledgera `s`, każde pytanie najwyżej
/// `timeout`: samym `Ledger` jak łącznikowi komórki albo, gdy `relay`, także `Relay` jak programowi
/// wspólnej usługi.
fn socket(
    directory: &tempfile::TempDir,
    s: &Setup,
    timeout: Duration,
    relay: bool,
) -> std::path::PathBuf {
    socket_of(directory, Arc::clone(&s.ledger), timeout, relay)
}

/// To samo z ledgerem `ledger`.
fn socket_of<A: Aura, M: Mirrorboards>(
    directory: &tempfile::TempDir,
    ledger: Arc<ProvenLedger<A, M>>,
    timeout: Duration,
    relay: bool,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let owner = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(directory.path(), owner).unwrap();
    let path = directory.path().join("guard.sock");
    let listener = aura_guard::local::listen(&path).unwrap();
    if relay {
        tokio::spawn(aura_guard::local::relay::serve(
            listener,
            ledger,
            installation(),
            timeout,
        ));
    } else {
        tokio::spawn(aura_guard::local::serve(listener, ledger, timeout));
    }
    path
}

/// Nowe połączenie z gniazdem `path`.
fn connect(path: &std::path::Path) -> (SharedHttp2Connection, ClientConfig) {
    let uri: http::Uri = "http://guard".parse().unwrap();
    (
        Http2Connection::lazy_unix(path, uri.clone()).shared(16),
        ClientConfig::new(uri),
    )
}

/// Klient `Ledger` gniazda bez `Relay`.
fn over_the_socket(
    directory: &tempfile::TempDir,
    s: &Setup,
    timeout: Duration,
) -> LedgerClient<SharedHttp2Connection> {
    let (connection, config) = connect(&socket(directory, s, timeout, false));
    LedgerClient::new(connection, config)
}

/// Klient `Relay` gniazda strażnika wspólnej usługi.
fn relay_over_the_socket(
    directory: &tempfile::TempDir,
    s: &Setup,
    timeout: Duration,
) -> RelayClient<SharedHttp2Connection> {
    let (connection, config) = connect(&socket(directory, s, timeout, true));
    RelayClient::new(connection, config)
}

/// Pytanie, na które aura nie odpowiada w terminie, kończy się odmową `unavailable`.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_over_the_socket_ends_at_its_deadline() {
    let s = shared();
    s.refresh().await.unwrap();
    s.aura.delay(Duration::from_secs(3600));
    let directory = tempfile::tempdir().unwrap();
    let client = over_the_socket(&directory, &s, Duration::from_millis(100));
    let question = client.resources(ResourcesRequest {
        ids: vec![1],
        ..Default::default()
    });
    let error = tokio::time::timeout(Duration::from_secs(10), question)
        .await
        .expect("the guard answers at its deadline")
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable);
}

/// Te same odczyty przez gniazdo: każde życie zasobu ma na drucie swoją wartość, a zgodę na
/// skasowanie danych (`LIFE_DELETED`) dostaje tylko zasób po czasie skasowania; usługa ma w odpowiedzi
/// swój numer, miejsce, adres i licznik wiązania, a obie odpowiedzi wysokość stanu, z którego są.
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_says_the_life_of_every_resource_and_the_place_of_a_service() {
    let s = shared();
    for (id, entry) in [
        (1, resource_of(7, 0, CHAIN_ID, CLIENT)),
        (2, resource_of(8, 0, CHAIN_ID, CLIENT)),
        (3, resource_of(7, HEADER_TIME + 1, CHAIN_ID, CLIENT)),
        (4, resource_of(7, HEADER_TIME, CHAIN_ID, CLIENT)),
        (5, resource_of(7, 1, "mirrorboards-other", CLIENT)),
    ] {
        s.aura.resource(id, entry);
    }
    let bound = binding_of(4, Some(&placed_at(ADDRESS)), CHAIN_ID, &echo_key());
    s.aura.bind(Some(bound));
    s.refresh().await.unwrap();

    let directory = tempfile::tempdir().unwrap();
    let client = over_the_socket(&directory, &s, Duration::from_secs(5));

    let request = ResourcesRequest {
        ids: vec![1, 2, 3, 4, 5, 9],
        ..Default::default()
    };
    let answer = client.resources(request).await.unwrap().into_owned();
    let said: Vec<_> = answer
        .found
        .iter()
        .map(|found| {
            let life = found.life.as_known().unwrap();
            (found.id, life, found.here, found.resource.is_set())
        })
        .collect();
    assert_eq!(
        said,
        [
            (1, Said::LIFE_OPEN, true, true),
            (2, Said::LIFE_OPEN, false, true),
            (3, Said::LIFE_CLOSED, true, true),
            (4, Said::LIFE_DELETED, true, true),
            (5, Said::LIFE_NOT_CURRENT, true, true),
            (9, Said::LIFE_ABSENT, false, false),
        ]
    );
    let height = s
        .ledger
        .locate(&Sought::Number(7))
        .await
        .unwrap()
        .seen
        .height;
    assert_eq!(answer.at.as_option().unwrap().height, height);

    let request = LocateRequest {
        service: Some(Asked::Name(ECHO.to_owned())),
        ..Default::default()
    };
    let located = client.locate(request).await.unwrap().into_owned();
    assert_eq!(
        (
            located.at.as_option().unwrap().height,
            located.number,
            located.name.as_str(),
            located.r#type.as_str(),
            located.address.as_str(),
            located.binding_sequence,
        ),
        (height, 7, ECHO, "xboards.echo.v1.Echo", ADDRESS, 4)
    );
    assert_eq!(
        located.place,
        placed_at(ADDRESS).at.placed().unwrap().place.to_string()
    );

    // Usługa, której nie ma, i usługa, której wpisu strażnik nie czyta, mają na drucie różne kody.
    for (name, code) in [
        (ABSENT, ErrorCode::NotFound),
        (SEALED, ErrorCode::FailedPrecondition),
    ] {
        let request = LocateRequest {
            service: Some(Asked::Name(name.to_owned())),
            ..Default::default()
        };
        let error = client.locate(request).await.unwrap_err();
        assert_eq!(error.code, code, "{name}: {error}");
    }
}

/// Usługa, na którą strażnik nie może wskazać: na najmie, bez ważnego wiązania albo pod adresem,
/// którego nie wolno wołać poza localnetem.
#[tokio::test]
async fn a_service_that_does_not_serve_in_a_place_is_not_located() {
    let key = echo_key();
    for (own, value, why) in [
        (target(), ours(1), "its lease has ended"),
        (
            placed_at("localhost:8443"),
            binding_of(1, Some(&placed_at("localhost:8443")), CHAIN_ID, &key),
            "localhost",
        ),
    ] {
        let s = setup_with(
            Duration::from_secs(5),
            Serving {
                target: own,
                ..serving(ECHO)
            },
        );
        s.aura.to("pinned");
        with_services(&s);
        s.aura.bind(Some(value));
        s.refresh().await.unwrap();
        match s.ledger.locate(&Sought::Number(7)).await {
            Err(NotLocated::NotServing(said)) => assert!(said.contains(why), "{said}"),
            other => panic!("{other:?}"),
        }
    }
    // Dowód wiązania, który nie dowodzi, to błąd odczytu, a nie „nie działa”.
    let s = shared();
    s.aura.bind(Some(binding_of(
        1,
        Some(&placed_at(ADDRESS)),
        CHAIN_ID,
        &key,
    )));
    s.refresh().await.unwrap();
    s.aura.corrupt(Some(BINDING));
    match s.ledger.locate(&Sought::Number(7)).await {
        Err(NotLocated::Ledger(error)) => {
            assert!(error.0.contains("invalid proof of the binding"), "{error}");
        }
        other => panic!("{other:?}"),
    }
}

/// Gdzie działa dzwoniąca usługa, strażnik czyta z dowodami wiązania, najmu i depozytu z jednej
/// migawki, raz na migawkę: usługa z najmem, za który nie ma już kto płacić, nie działa, choć najem
/// na łańcuchu dalej trwa (V3).
#[tokio::test]
async fn a_calling_service_runs_only_while_its_lease_goes_on_and_pays() {
    let s = fetched(Duration::from_secs(5)).await;
    s.aura.bind(Some(ours(3)));
    let ask = async || {
        s.refresh().await.unwrap();
        let view = s.ledger.view().await.unwrap();
        let answer = view.serving(7, &echo_key()).await.unwrap();
        let asked = s.aura.asked().len();
        assert_eq!(view.serving(7, &echo_key()).await.unwrap(), answer);
        assert_eq!(s.aura.asked().len(), asked, "one answer for a snapshot");
        answer
    };
    let stopped = |answer: Result<_, Idle>| match answer {
        Err(Idle::Lease { why, bound }) => {
            assert_eq!(bound.sequence(), 3);
            why
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(stopped(ask().await), Stopped::Ended);

    let height = s.aura.header().await.unwrap().height;
    let settled = i64::try_from(height).unwrap() - 2;
    s.aura.lease(LeaseState::active, 10, settled);
    assert_eq!(ask().await.unwrap().sequence(), 3);
    s.aura.lease(LeaseState::active, 9, settled);
    assert_eq!(stopped(ask().await), Stopped::Unfunded);
    s.aura.lease(LeaseState::closed, 10, settled);
    assert_eq!(stopped(ask().await), Stopped::Ended);

    // Dowód, który nie dowodzi, to błąd odczytu, a nie koniec najmu.
    s.aura.lease(LeaseState::active, 10, settled);
    s.refresh().await.unwrap();
    let view = s.ledger.view().await.unwrap();
    for store in [market::MARKET_STORE, market::ESCROW_STORE] {
        s.aura.corrupt(Some(store));
        view.serving(7, &echo_key()).await.unwrap_err();
    }
}

/// Miejsce usługi, która ostatnio dzwoniła, strażnik czyta na nowym korzeniu sam, a innej dopiero, gdy
/// zadzwoni.
#[tokio::test]
async fn the_place_of_a_recent_service_is_read_before_it_calls() {
    for recent in [true, false] {
        let s = shared();
        s.refresh().await.unwrap();
        if recent {
            let view = s.ledger.view().await.unwrap();
            view.admitted(7, b"a key");
        }
        s.refresh().await.unwrap();
        let view = s.ledger.view().await.unwrap();
        let asked = s.aura.asked().len();
        let _ = view.serving(7, &echo_key()).await.unwrap();
        assert_eq!(s.aura.asked().len() == asked, recent);
    }
}

/// Miejsc dzwoniących usług strażnik pamięta najwyżej [`CALLERS_PER_ROOT`] na migawkę; o następne
/// pyta za każdym razem.
#[tokio::test]
async fn the_places_of_calling_services_are_kept_up_to_a_limit() {
    let s = fetched(Duration::from_secs(5)).await;
    let view = s.ledger.view().await.unwrap();
    let last = 100 + u64::try_from(CALLERS_PER_ROOT).unwrap();
    let asked = async |service: u64| {
        let before = s.aura.asked().len();
        let answer = view.serving(service, &echo_key()).await.unwrap();
        assert_eq!(answer, Err(Idle::NeverBound));
        s.aura.asked().len() - before
    };
    for service in 100..=last {
        assert_eq!(asked(service).await, 1);
    }
    assert_eq!(asked(100).await, 0);
    assert_eq!(asked(last - 1).await, 0);
    assert_eq!(asked(last).await, 1);
}

/// Strażnik wspólnej usługi służy tylko wiązaniu ze swoim miejscem, adresem, kluczem pieczętowania
/// i skrótem konfiguracji; wiązanie do najmu nie jest jego.
#[tokio::test]
async fn a_shared_guard_serves_only_the_binding_of_its_place() {
    let key = |first: u8| {
        let mut bytes = [0; 32];
        (bytes[0], bytes[31]) = (first, 1);
        Some(SealingKey::from_bytes(&bytes).unwrap())
    };
    let with = |change: &dyn Fn(&mut Placed)| {
        let mut target = placed_at(ADDRESS);
        let At::Place(placed) = &mut target.at else {
            unreachable!()
        };
        change(placed);
        target
    };
    let own = with(&|placed| placed.sealing_key = key(9));
    let provider = LEASE.rsplit('/').next().unwrap();
    let s = setup_with(
        Duration::from_secs(5),
        Serving {
            target: own.clone(),
            ..serving(ECHO)
        },
    );
    s.aura.to("pinned");
    let cases = [
        (own.clone(), None),
        (
            with(&|placed| {
                placed.sealing_key = key(9);
                placed.place = Place::parse(&format!("{provider}/other")).unwrap();
            }),
            Some("place"),
        ),
        (
            with(&|placed| {
                placed.sealing_key = key(9);
                placed.address = Endpoint::parse("echo.provider.example:8444").unwrap();
            }),
            Some("address"),
        ),
        (
            with(&|placed| placed.sealing_key = key(8)),
            Some("sealing key"),
        ),
        (with(&|_| {}), Some("sealing key")),
        (
            Target {
                guard_config_hash: [5; 32],
                ..own.clone()
            },
            Some("guard configuration"),
        ),
        (target(), Some("lease")),
        (own, None),
    ];
    for (sequence, (target, what)) in (1..).zip(cases) {
        s.aura.bind(Some(binding_of(
            sequence,
            Some(&target),
            CHAIN_ID,
            &echo_key(),
        )));
        s.refresh().await.unwrap();
        let bound = match what {
            None => Bound::Ours { sequence },
            Some(what) => Bound::Elsewhere { sequence, what },
        };
        assert_eq!(bound_of(&s).await.0, bound, "{bound}");
    }
}

/// Nagłówek aury, któremu lekki klient ufa teraz, na wysokości `height`.
fn trusted(s: &Setup, height: u64) {
    let _previous = s.aura.0.latest.send_replace(Ok(Header {
        chain_id: INSTALLATION.to_owned(),
        height,
        time: 0,
        hash: [0; 32],
        app_hash: Vec::new(),
    }));
}

/// Wysokość bieżącego stanu atrapy aury.
fn aura_state(s: &Setup) -> u64 {
    u64::try_from(s.aura.0.state.lock().unwrap().height).unwrap()
}

/// `Relay.Header` daje nagłówek żywej migawki, któremu lekki klient nadal ufa, z chain-id obu
/// łańcuchów i punktem instalacji. Bez migawki, gdy lekki klient odmawia, gdy ufa innej aurze
/// i gdy migawka minęła swój koniec życia, odmawia `unavailable`, nigdy starym nagłówkiem.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_gives_the_header_of_the_live_snapshot_and_the_installation() {
    let s = shared();
    let directory = tempfile::tempdir().unwrap();
    let client = relay_over_the_socket(&directory, &s, Duration::from_secs(5));
    let header = || client.header(HeaderRequest::default());
    let refused = |answer: Result<_, connectrpc::ConnectError>| {
        assert_eq!(
            answer.map(|_| ()).unwrap_err().code,
            connectrpc::ErrorCode::Unavailable
        );
    };

    refused(header().await);
    s.refresh().await.unwrap();
    refused(header().await);
    let height = aura_state(&s) + 1;
    trusted(&s, height);
    let answer = header().await.unwrap().into_owned();
    let app_hash = s.aura.stores().1.root();
    assert_eq!(
        (
            answer.aura_chain_id.as_str(),
            answer.mirrorboards_chain_id.as_str(),
            answer.height,
            answer.time,
            answer.hash.as_slice(),
            answer.app_hash.as_slice(),
        ),
        (
            INSTALLATION,
            CHAIN_ID,
            height,
            u64::try_from(s.aura.0.time.load(Ordering::SeqCst) / SECOND).unwrap(),
            HEADER_HASH.as_slice(),
            app_hash.as_slice(),
        )
    );
    let checkpoint = answer.installation_checkpoint.as_option().unwrap();
    assert_eq!(
        (checkpoint.height, checkpoint.hash.as_slice()),
        (3, [0x33; 32].as_slice())
    );

    let _previous = s
        .aura
        .0
        .latest
        .send_replace(Err("the trust in the aura header expired".to_owned()));
    refused(header().await);
    let _previous = s.aura.0.latest.send_replace(Ok(Header {
        chain_id: "aura-elsewhere".to_owned(),
        height,
        time: 0,
        hash: [0; 32],
        app_hash: Vec::new(),
    }));
    refused(header().await);
    trusted(&s, height);
    header().await.unwrap();
    s.clock.advance(Duration::from_secs(MAX_AGE + 1));
    refused(header().await);
}

/// Każdy wariant zamkniętej listy idzie do węzła aury pod kluczem, który buduje SDK, na
/// wysokości z pytania, a odpowiedź to wpis z dowodem węzła tak, jak przyszedł: dowodzi go AppHash
/// nagłówka z `Header`.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_reads_an_entry_of_the_closed_list_under_the_key_of_the_sdk() {
    let s = shared();
    s.aura.resource(4, resource_of(7, 0, CHAIN_ID, CLIENT));
    s.refresh().await.unwrap();
    let state = aura_state(&s);
    trusted(&s, state + 1);
    let directory = tempfile::tempdir().unwrap();
    let client = relay_over_the_socket(&directory, &s, Duration::from_secs(5));

    let owner = "akash1s3x2yhc4qf59gf53hwsnhkh7gqa3eryxutp665";
    let lease = Lease::parse(LEASE).unwrap();
    let kind = "xboards.echo.v1.Echo";
    for (entry, store, key) in [
        (
            AskedEntry::Binding(7),
            catalog::STORE_KEY,
            binding::key(7).to_vec(),
        ),
        (
            AskedEntry::Lease(LEASE.to_owned()),
            market::MARKET_STORE,
            market::lease_key(&lease),
        ),
        (
            AskedEntry::Escrow(Box::new(DeploymentOf {
                owner: owner.to_owned(),
                dseq: 7,
                ..Default::default()
            })),
            market::ESCROW_STORE,
            market::escrow_key(owner, 7).unwrap(),
        ),
        (
            AskedEntry::Resource(4),
            resource::STORE_KEY,
            resource::key(4).to_vec(),
        ),
        (
            AskedEntry::CatalogLatest(kind.to_owned()),
            catalog::STORE_KEY,
            catalog::latest_key(kind),
        ),
        (
            AskedEntry::CatalogEntry(Box::new(CatalogEntry {
                r#type: kind.to_owned(),
                version: 2,
                ..Default::default()
            })),
            catalog::STORE_KEY,
            catalog::entry_key(kind, 2),
        ),
        (
            AskedEntry::Provider(owner.to_owned()),
            market::PROVIDER_STORE,
            market::provider_key(owner).unwrap(),
        ),
        (
            AskedEntry::Attributes(Box::new(ProviderAttributes {
                provider: owner.to_owned(),
                auditor: owner.to_owned(),
                ..Default::default()
            })),
            market::AUDIT_STORE,
            market::attributes_key(owner, owner).unwrap(),
        ),
        (
            AskedEntry::Certificate(Box::new(ProviderCertificate {
                owner: owner.to_owned(),
                serial: vec![1, 0],
                ..Default::default()
            })),
            market::CERTIFICATE_STORE,
            market::certificate_key(owner, &[1, 0]).unwrap(),
        ),
        (
            AskedEntry::Deployment(Box::new(DeploymentOf {
                owner: owner.to_owned(),
                dseq: 7,
                ..Default::default()
            })),
            market::DEPLOYMENT_STORE,
            market::deployment_key(owner, 7).unwrap(),
        ),
        (
            AskedEntry::MirrorlinkRoot(Box::<MirrorlinkRoot>::default()),
            mirrorlink::STORE_KEY,
            mirrorlink::current_root_key().to_vec(),
        ),
        (
            AskedEntry::Group(Box::new(GroupOf {
                owner: owner.to_owned(),
                dseq: 7,
                gseq: 1,
                ..Default::default()
            })),
            market::DEPLOYMENT_STORE,
            market::group_key(owner, 7, 1).unwrap(),
        ),
    ] {
        let request = ProvenRequest {
            height: state,
            entry: Some(entry),
            ..Default::default()
        };
        let answer = client.proven(request).await.unwrap().into_owned().entry;
        let asked = s.aura.asked();
        assert_eq!(
            asked.last().unwrap(),
            &(store.to_owned(), key.clone(), i64::try_from(state).unwrap()),
            "{store}"
        );
        let wanted = s.aura.stores().1.proven(store, &key);
        assert_eq!(answer.as_option(), Some(&unchecked(&wanted)), "{store}");
    }

    // Wpis z dowodem obecności i wpis z dowodem braku przechodzą sprawdzenie wołającego.
    let app_hash = s.aura.stores().1.root();
    for (id, present) in [(4, true), (5, false)] {
        let answer = client
            .proven(ProvenRequest {
                height: state,
                entry: Some(AskedEntry::Resource(id)),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_owned()
            .entry
            .into_option()
            .unwrap();
        let ops: Vec<Op> = answer
            .proof
            .iter()
            .map(|op| Op {
                kind: op.r#type.clone(),
                key: op.key.clone(),
                data: op.data.clone(),
            })
            .collect();
        let key = resource::key(id);
        let checked = if present {
            mirrorboards_chain_sdk::proof::verify_membership(
                &app_hash,
                resource::STORE_KEY,
                &ops,
                &key,
                &answer.value,
            )
        } else {
            mirrorboards_chain_sdk::proof::verify_non_membership(
                &app_hash,
                resource::STORE_KEY,
                &ops,
                &key,
            )
        };
        assert_eq!(
            (checked, answer.value.is_empty()),
            (Ok(()), !present),
            "{id}"
        );
    }
}

/// `UncheckedEntry` z wpisu z dowodem.
fn unchecked(proven: &Proven) -> UncheckedEntry {
    UncheckedEntry {
        value: proven.value.clone(),
        proof: proven
            .ops
            .iter()
            .map(|op| aura_chain_sdk::proto::aura::catalog::v1::ProofOp {
                r#type: op.kind.clone(),
                key: op.key.clone(),
                data: op.data.clone(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

/// Wysokość wpisu aury jest od 1 do najnowszego zaufanego nagłówka − 1. Pytanie spoza listy albo
/// spoza kształtu to `invalid_argument` bez pytania węzła, a wyższy stan, odmowa lekkiego klienta
/// i węzeł bez odpowiedzi w terminie to `unavailable`.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_refuses_an_entry_off_the_list_out_of_its_shape_or_above_the_trust() {
    let s = shared();
    s.refresh().await.unwrap();
    let state = aura_state(&s);
    trusted(&s, state + 1);
    let directory = tempfile::tempdir().unwrap();
    let client = relay_over_the_socket(&directory, &s, Duration::from_millis(500));
    let ask = |height: u64, entry: Option<AskedEntry>| {
        client.proven(ProvenRequest {
            height,
            entry,
            ..Default::default()
        })
    };
    let code = |answer: Result<_, connectrpc::ConnectError>| answer.map(|_| ()).unwrap_err().code;
    let owner = "akash1s3x2yhc4qf59gf53hwsnhkh7gqa3eryxutp665";
    let of = |owner: &str, dseq| {
        Box::new(DeploymentOf {
            owner: owner.to_owned(),
            dseq,
            ..Default::default()
        })
    };
    let group = |dseq, gseq| {
        Box::new(GroupOf {
            owner: owner.to_owned(),
            dseq,
            gseq,
            ..Default::default()
        })
    };
    let asked = s.aura.asked().len();
    for (name, height, entry) in [
        ("no entry", state, None),
        ("state 0", 0, Some(AskedEntry::Binding(7))),
        ("binding 0", state, Some(AskedEntry::Binding(0))),
        ("resource 0", state, Some(AskedEntry::Resource(0))),
        (
            "no lease",
            state,
            Some(AskedEntry::Lease("akash1owner/7".to_owned())),
        ),
        (
            "escrow of no account",
            state,
            Some(AskedEntry::Escrow(of("cosmos1x", 7))),
        ),
        ("escrow 0", state, Some(AskedEntry::Escrow(of(owner, 0)))),
        (
            "deployment 0",
            state,
            Some(AskedEntry::Deployment(of(owner, 0))),
        ),
        (
            "deployment of no account",
            state,
            Some(AskedEntry::Deployment(of("", 7))),
        ),
        (
            "not a type",
            state,
            Some(AskedEntry::CatalogLatest("Echo".to_owned())),
        ),
        (
            "version 0",
            state,
            Some(AskedEntry::CatalogEntry(Box::new(CatalogEntry {
                r#type: "xboards.echo.v1.Echo".to_owned(),
                version: 0,
                ..Default::default()
            }))),
        ),
        (
            "provider of no account",
            state,
            Some(AskedEntry::Provider("akash1".to_owned())),
        ),
        (
            "auditor of no account",
            state,
            Some(AskedEntry::Attributes(Box::new(ProviderAttributes {
                provider: owner.to_owned(),
                auditor: "akash1".to_owned(),
                ..Default::default()
            }))),
        ),
        (
            "serial of no bytes",
            state,
            Some(AskedEntry::Certificate(Box::new(ProviderCertificate {
                owner: owner.to_owned(),
                serial: Vec::new(),
                ..Default::default()
            }))),
        ),
        (
            "serial of 41 bytes",
            state,
            Some(AskedEntry::Certificate(Box::new(ProviderCertificate {
                owner: owner.to_owned(),
                serial: vec![1; 41],
                ..Default::default()
            }))),
        ),
        (
            "serial with a zero first",
            state,
            Some(AskedEntry::Certificate(Box::new(ProviderCertificate {
                owner: owner.to_owned(),
                serial: vec![0, 1],
                ..Default::default()
            }))),
        ),
        ("group 0", state, Some(AskedEntry::Group(group(7, 0)))),
        (
            "group of deployment 0",
            state,
            Some(AskedEntry::Group(group(0, 1))),
        ),
    ] {
        assert_eq!(
            code(ask(height, entry).await),
            connectrpc::ErrorCode::InvalidArgument,
            "{name}"
        );
    }
    assert_eq!(s.aura.asked().len(), asked, "the node is not asked");

    let binding = || Some(AskedEntry::Binding(7));
    let latest = || Some(AskedEntry::CatalogLatest("xboards.echo.v1.Echo".to_owned()));
    for height in [state + 1, u64::MAX] {
        for entry in [binding(), latest()] {
            assert_eq!(
                code(ask(height, entry).await),
                connectrpc::ErrorCode::Unavailable
            );
        }
    }
    assert_eq!(
        s.aura.asked().len(),
        asked,
        "no state at or above the header is asked"
    );
    ask(state, binding()).await.unwrap();
    let _previous = s
        .aura
        .0
        .latest
        .send_replace(Err("the trust in the aura header expired".to_owned()));
    assert_eq!(
        code(ask(state, binding()).await),
        connectrpc::ErrorCode::Unavailable
    );
    trusted(&s, state + 1);
    s.aura.delay(Duration::from_secs(3600));
    let late = tokio::time::timeout(Duration::from_secs(10), ask(state, binding()))
        .await
        .expect("the guard answers at its deadline");
    assert_eq!(code(late), connectrpc::ErrorCode::Unavailable);
}

/// Wpis tożsamości i odwołanie idą do węzła Mirrorboards pod kluczem SDK na wysokości z pytania,
/// bez górnej granicy; tożsamość 0, klucz pusty albo dłuższy niż 64 bajty i stan 0 to
/// `invalid_argument`.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_reads_an_identity_and_a_revocation_of_mirrorboards() {
    let s = shared();
    s.refresh().await.unwrap();
    trusted(&s, aura_state(&s) + 1);
    let directory = tempfile::tempdir().unwrap();
    let client = relay_over_the_socket(&directory, &s, Duration::from_secs(5));
    let ask = |height: u64, entry: Option<AskedIdentity>| {
        client.mirrorboards_proven(MirrorboardsProvenRequest {
            height,
            entry,
            ..Default::default()
        })
    };
    let revocation = |identity, key: Vec<u8>| {
        Some(AskedIdentity::Revocation(Box::new(AskedRevocation {
            identity,
            key,
            ..Default::default()
        })))
    };

    let height = 1 << 40;
    let answer = ask(height, Some(AskedIdentity::Identity(7)))
        .await
        .unwrap()
        .into_owned()
        .entry
        .into_option()
        .unwrap();
    assert_eq!(
        s.node.asked().last().unwrap(),
        &(identity_key(7), i64::try_from(height).unwrap())
    );
    let identity = Identity::decode_from_slice(&answer.value).unwrap();
    assert_eq!((identity.number, identity.name.as_str()), (7, ECHO));
    s.node.answer(
        revocation_key(7, &[5; 64]),
        Proven {
            value: Vec::new(),
            ops: Vec::new(),
        },
    );
    ask(height, revocation(7, vec![5; 64])).await.unwrap();
    assert_eq!(
        s.node.asked().last().unwrap(),
        &(revocation_key(7, &[5; 64]), i64::try_from(height).unwrap())
    );

    let asked = s.node.asked().len();
    for (name, height, entry) in [
        ("no entry", height, None),
        ("state 0", 0, Some(AskedIdentity::Identity(7))),
        (
            "state beyond i64",
            u64::MAX,
            Some(AskedIdentity::Identity(7)),
        ),
        ("identity 0", height, Some(AskedIdentity::Identity(0))),
        ("revocation of identity 0", height, revocation(0, vec![5])),
        ("no key", height, revocation(7, Vec::new())),
        ("a key of 65 bytes", height, revocation(7, vec![5; 65])),
    ] {
        let code = ask(height, entry).await.map(|_| ()).unwrap_err().code;
        assert_eq!(code, connectrpc::ErrorCode::InvalidArgument, "{name}");
    }
    assert_eq!(s.node.asked().len(), asked, "the node is not asked");

    // Bez nagłówka, któremu lekki klient ufa, strażnik nie czyta też Mirrorboards.
    let _previous = s
        .aura
        .0
        .latest
        .send_replace(Err("the trust in the aura header expired".to_owned()));
    let code = ask(height, Some(AskedIdentity::Identity(7)))
        .await
        .map(|_| ())
        .unwrap_err()
        .code;
    assert_eq!(code, connectrpc::ErrorCode::Unavailable);
    assert_eq!(s.node.asked().len(), asked, "the node is not asked");
    trusted(&s, aura_state(&s) + 1);

    // Dowodu dłuższego niż każdy magazyn strażnik nie przekazuje.
    let op = Op {
        kind: "ics23:iavl".to_owned(),
        key: vec![1],
        data: vec![2],
    };
    for (ops, passes) in [
        (mirrorboards_chain_sdk::proof::MAX_DEPTH, true),
        (mirrorboards_chain_sdk::proof::MAX_DEPTH + 1, false),
    ] {
        s.node.answer(
            identity_key(9),
            Proven {
                value: vec![3],
                ops: vec![op.clone(); ops],
            },
        );
        let answer = ask(height, Some(AskedIdentity::Identity(9))).await;
        match answer {
            Ok(answer) => {
                assert!(
                    passes && answer.into_owned().entry.as_option().unwrap().proof.len() == ops
                );
            }
            Err(error) => assert!(!passes && error.code == connectrpc::ErrorCode::Unavailable),
        }
    }
}

/// Strona wiązań idzie od węzła aury z kluczem z pytania; klucz dłuższy niż 64 bajty to
/// `invalid_argument`, a bez zaufanego nagłówka `unavailable`. Odczyty z sieci mają najwyżej
/// osiem miejsc, osobnych od pytań `Ledger`: zajęte nie wstrzymują odczytów strażnika.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_pages_the_bindings_in_its_own_places() {
    let s = shared();
    s.refresh().await.unwrap();
    trusted(&s, aura_state(&s) + 1);
    let directory = tempfile::tempdir().unwrap();
    let client = relay_over_the_socket(&directory, &s, Duration::from_secs(10));
    let (connection, config) = connect(&directory.path().join("guard.sock"));
    let ledger = LedgerClient::new(connection, config);
    let page = |after: Vec<u8>| {
        client.bindings(BindingsRequest {
            after,
            ..Default::default()
        })
    };

    let answer = page(vec![3; 64]).await.unwrap().into_owned();
    assert_eq!((answer.services, answer.next), (vec![7], vec![3; 64]));
    let code = page(vec![3; 65]).await.map(|_| ()).unwrap_err().code;
    assert_eq!(code, connectrpc::ErrorCode::InvalidArgument);
    let _previous = s
        .aura
        .0
        .latest
        .send_replace(Err("the trust in the aura header expired".to_owned()));
    let code = page(Vec::new()).await.map(|_| ()).unwrap_err().code;
    assert_eq!(code, connectrpc::ErrorCode::Unavailable);
    trusted(&s, aura_state(&s) + 1);

    const PLACES: usize = 8;
    assert_eq!(RELAY_READS, PLACES);
    s.aura.0.paging.send_replace(true);
    let waiting: Vec<_> = (0..=PLACES)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .bindings(BindingsRequest::default())
                    .await
                    .map(|answer| answer.into_owned().services)
            })
        })
        .collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while s.aura.0.pages.load(Ordering::SeqCst) < PLACES && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(s.aura.0.pages.load(Ordering::SeqCst), PLACES);
    let found = ledger
        .resources(ResourcesRequest {
            ids: vec![1],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(found.into_owned().found.len(), 1);
    s.aura.0.paging.send_replace(false);
    for waited in waiting {
        assert_eq!(waited.await.unwrap().unwrap(), vec![7]);
    }
}

/// Przez `Relay` przechodzi największy wpis katalogu i dowód, że typu nie ma. Typ mniejszy od
/// opublikowanych leży zaraz za wpisami, więc jego dowód braku niesie największy z nich; oba sprawdza
/// SDK, a żaden nie mieści się w limicie zwykłego wpisu.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_gives_the_largest_entry_and_the_absence_beside_it() {
    let s = setup_for(Duration::from_secs(5), ECHO);
    s.aura.to("pinned");
    s.aura.publish(&entry_of(catalog::MAX_DESCRIPTOR_SET_BYTES));
    let node = Served::of(&s.aura).await;
    let directory = tempfile::tempdir().unwrap();
    let kept = tempfile::tempdir().unwrap();
    let ledger = ledger_of(&s, &node, &kept).await;
    ledger.refresh_now().await.unwrap();
    let path = socket_of(&directory, ledger, Duration::from_secs(10), true);
    let (connection, config) = connect(&path);
    let client = RelayClient::new(connection, config);

    let app_hash = s.aura.stores().1.root();
    let absent = "aura.none.v1.None";
    let entry = AskedEntry::CatalogEntry(Box::new(CatalogEntry {
        r#type: "xboards.echo.v1.Echo".to_owned(),
        version: 1,
        ..Default::default()
    }));
    for (entry, key) in [
        (entry, entry_key()),
        (
            AskedEntry::CatalogLatest(absent.to_owned()),
            catalog::latest_key(absent),
        ),
    ] {
        let answer = client
            .proven(ProvenRequest {
                height: aura_state(&s),
                entry: Some(entry),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_owned()
            .entry
            .into_option()
            .unwrap();
        let ops = answer.proof.into_iter().map(|op| Op {
            kind: op.r#type,
            key: op.key,
            data: op.data,
        });
        let proven = Proven {
            value: answer.value,
            ops: ops.collect(),
        };
        assert!(bytes_of(&proven) > AURA_MESSAGE_LIMIT);
        let checked = if proven.value.is_empty() {
            mirrorboards_chain_sdk::proof::verify_non_membership(
                &app_hash,
                catalog::STORE_KEY,
                &proven.ops,
                &key,
            )
        } else {
            mirrorboards_chain_sdk::proof::verify_membership(
                &app_hash,
                catalog::STORE_KEY,
                &proven.ops,
                &key,
                &proven.value,
            )
        };
        assert_eq!(
            (checked, proven.value.is_empty()),
            (Ok(()), key != entry_key())
        );
    }
}

/// Odczyty katalogu przez `Relay` mają własne miejsce: idą po jednym, a w tym czasie osiem stron
/// wiązań i pytanie `Ledger` dostaje swoje.
///
/// Wszystko biegnie na jednym wątku i jednym połączeniu, które już stoi, więc pytania dochodzą do
/// strażnika w kolejności wysłania: gdy węzeł ma wszystkie strony, oba pytania o katalog już doszły.
#[tokio::test]
async fn the_relay_reads_the_catalog_in_a_place_of_its_own() {
    let s = shared();
    s.refresh().await.unwrap();
    let state = aura_state(&s);
    trusted(&s, state + 1);
    let directory = tempfile::tempdir().unwrap();
    let path = socket(&directory, &s, Duration::from_secs(10), true);
    let (connection, config) = connect(&path);
    let client = RelayClient::new(connection.clone(), config.clone());
    let ledger = LedgerClient::new(connection, config);
    let question = |id| {
        ledger.resources(ResourcesRequest {
            ids: vec![id],
            ..Default::default()
        })
    };
    question(1).await.unwrap();

    s.aura.0.cataloging.send_replace(true);
    s.aura.0.paging.send_replace(true);
    let entries: Vec<_> = (0..=CATALOG_READS)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .proven(ProvenRequest {
                        height: state,
                        entry: Some(AskedEntry::CatalogLatest("xboards.echo.v1.Echo".to_owned())),
                        ..Default::default()
                    })
                    .await
                    .map(drop)
            })
        })
        .collect();
    let pages: Vec<_> = (0..RELAY_READS)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .bindings(BindingsRequest::default())
                    .await
                    .map(|answer| answer.into_owned().services)
            })
        })
        .collect();
    let waiting = || {
        (
            s.aura.0.catalogs.load(Ordering::SeqCst),
            s.aura.0.pages.load(Ordering::SeqCst),
        )
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while waiting() != (CATALOG_READS, RELAY_READS) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let found = question(2).await.unwrap();
    assert_eq!(found.into_owned().found.len(), 1);
    assert_eq!(waiting(), (CATALOG_READS, RELAY_READS));

    s.aura.0.cataloging.send_replace(false);
    for entry in entries {
        entry.await.unwrap().unwrap();
    }
    s.aura.0.paging.send_replace(false);
    for page in pages {
        assert_eq!(page.await.unwrap().unwrap(), vec![7]);
    }
}

/// Ścieżkę dowodu aury dłuższą niż każdy magazyn strażnik odrzuca w `Proven`, zanim ją przekaże.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_refuses_an_aura_proof_deeper_than_any_store() {
    let s = shared();
    s.refresh().await.unwrap();
    let state = aura_state(&s);
    trusted(&s, state + 1);
    let directory = tempfile::tempdir().unwrap();
    let client = relay_over_the_socket(&directory, &s, Duration::from_secs(5));
    let most = mirrorboards_chain_sdk::proof::MAX_DEPTH;
    for (depth, passes) in [(most, true), (most + 1, false)] {
        *s.aura.0.depth.lock().unwrap() = Some(depth);
        let answer = client
            .proven(ProvenRequest {
                height: state,
                entry: Some(AskedEntry::Binding(7)),
                ..Default::default()
            })
            .await;
        match answer {
            Ok(answer) => {
                assert!(
                    passes && answer.into_owned().entry.as_option().unwrap().proof.len() == depth
                );
            }
            Err(error) => assert!(
                !passes && error.code == connectrpc::ErrorCode::Unavailable,
                "{error:?}"
            ),
        }
    }
}

/// Gniazdo łącznika komórki (`local::serve`) nie zna `Relay`: każda z jego czterech ścieżek to
/// `unimplemented`, a `Ledger` na tym samym gnieździe odpowiada.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_without_the_relay_answers_none_of_its_paths() {
    let s = shared();
    s.refresh().await.unwrap();
    let state = aura_state(&s);
    trusted(&s, state + 1);
    let directory = tempfile::tempdir().unwrap();
    let path = socket(&directory, &s, Duration::from_secs(5), false);
    let (connection, config) = connect(&path);
    let client = RelayClient::new(connection.clone(), config.clone());
    let answers = [
        client.header(HeaderRequest::default()).await.map(|_| ()),
        client
            .proven(ProvenRequest {
                height: state,
                entry: Some(AskedEntry::Binding(7)),
                ..Default::default()
            })
            .await
            .map(|_| ()),
        client
            .mirrorboards_proven(MirrorboardsProvenRequest {
                height: 1,
                entry: Some(AskedIdentity::Identity(7)),
                ..Default::default()
            })
            .await
            .map(|_| ()),
        client
            .bindings(BindingsRequest::default())
            .await
            .map(|_| ()),
    ];
    for answer in answers {
        assert_eq!(
            answer.unwrap_err().code,
            connectrpc::ErrorCode::Unimplemented
        );
    }
    let ledger = LedgerClient::new(connection, config);
    let found = ledger
        .resources(ResourcesRequest {
            ids: vec![1],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(found.into_owned().found.len(), 1);
}

/// Także na gnieździe milczący węzeł Mirrorboards nie wstrzymuje zasobów: `Resources` dostaje
/// odpowiedź, gdy tyle pytań `Locate`, ile strażnik bierze wszystkich naraz, czeka na ten węzeł.
///
/// Wszystko biegnie na jednym wątku i jednym połączeniu, które już stoi, więc pytania dochodzą do
/// strażnika w kolejności wysłania: pytanie o zasób przychodzi po wszystkich pytaniach o miejsce.
#[tokio::test]
async fn a_silent_mirrorboards_node_does_not_hold_the_resources_on_the_socket() {
    let s = located();
    s.refresh().await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = socket(&directory, &s, Duration::from_secs(30), false);
    let (connection, config) = connect(&path);
    let ledger = LedgerClient::new(connection, config);
    let resource = |id| {
        let ledger = ledger.clone();
        tokio::spawn(async move {
            let question = ResourcesRequest {
                ids: vec![id],
                ..Default::default()
            };
            ledger
                .resources(question)
                .await
                .map(|answer| answer.into_owned().found.len())
        })
    };
    assert_eq!(resource(1).await.unwrap().unwrap(), 1);

    let before = s.node.asked().len();
    s.node.0.silent.store(true, Ordering::SeqCst);
    let places: Vec<_> = (0..QUESTIONS)
        .map(|_| {
            let ledger = ledger.clone();
            tokio::spawn(async move {
                let question = LocateRequest {
                    service: Some(Asked::Number(8)),
                    ..Default::default()
                };
                ledger.locate(question).await.map(drop)
            })
        })
        .collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while s.node.asked().len() == before && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(s.node.asked().len() - before, 1, "one read of one service");
    let found = tokio::time::timeout(Duration::from_secs(5), resource(2))
        .await
        .expect("the resources do not wait for the Mirrorboards node");
    assert_eq!(found.unwrap().unwrap(), 1);
    assert!(places.iter().all(|place| !place.is_finished()));
    for place in places {
        place.abort();
    }
}

/// Strażnik mówi każdemu połączeniu gniazda, także bez `Relay`, ile pytań naraz na nim przyjmie.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_of_the_socket_takes_a_bounded_number_of_questions() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let s = shared();
    for relay in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = socket(&directory, &s, Duration::from_secs(5), relay);
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        // Początek klienta HTTP/2 z pustą ramką SETTINGS; serwer odpowiada najpierw swoją.
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        let settings = async {
            let mut head = [0; 9];
            stream.read_exact(&mut head).await.unwrap();
            assert_eq!(head[3], 4, "the first frame is SETTINGS");
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut settings = vec![0; usize::try_from(length).unwrap()];
            stream.read_exact(&mut settings).await.unwrap();
            settings
        };
        let settings = tokio::time::timeout(Duration::from_secs(5), settings)
            .await
            .expect("the guard sends its settings");
        // SETTINGS_MAX_CONCURRENT_STREAMS to ustawienie 3.
        let streams = settings
            .as_chunks::<6>()
            .0
            .iter()
            .find(|setting| setting[..2] == [0, 3])
            .map(|&[_, _, a, b, c, d]| u32::from_be_bytes([a, b, c, d]));
        assert_eq!(streams, Some(STREAMS), "relay: {relay}");
    }
}

/// Połączenie, które ktoś zamknął bez pytania, np. po sprawdzeniu, kto słucha na gnieździe, nie
/// zajmuje miejsca: następne pytanie dostaje odpowiedź.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_closed_without_a_question_leaves_its_place() {
    let s = shared();
    s.refresh().await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = socket(&directory, &s, Duration::from_secs(5), true);
    for _ in 0..4 * CONNECTIONS {
        drop(tokio::net::UnixStream::connect(&path).await.unwrap());
    }
    let (connection, config) = connect(&path);
    let ledger = LedgerClient::new(connection, config);
    let question = ledger.resources(ResourcesRequest {
        ids: vec![1],
        ..Default::default()
    });
    let found = tokio::time::timeout(Duration::from_secs(5), question)
        .await
        .expect("the closed connections leave their places")
        .unwrap();
    assert_eq!(found.into_owned().found.len(), 1);
}

/// Połączenia gniazda są wspólne dla `Ledger` i `Relay`. Program, który zajmie wszystkie długimi
/// odczytami `Relay`, dostaje dalej odpowiedzi `Ledger` na swoich połączeniach, a jego nowe
/// połączenie czeka na miejsce: szkodzi sobie. Odczyty strażnika dla wywołań z sieci idą w tym
/// czasie jak zwykle.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_holds_every_connection_harms_only_itself() {
    let s = shared();
    s.refresh().await.unwrap();
    trusted(&s, aura_state(&s) + 1);
    let directory = tempfile::tempdir().unwrap();
    let path = socket(&directory, &s, Duration::from_secs(30), true);
    let resources = || ResourcesRequest {
        ids: vec![1],
        ..Default::default()
    };

    // Każde połączenie dostało już odpowiedź, więc ma swoje miejsce.
    let connections: Vec<_> = (0..CONNECTIONS).map(|_| connect(&path)).collect();
    for (connection, config) in &connections {
        let ledger = LedgerClient::new(connection.clone(), config.clone());
        ledger.resources(resources()).await.unwrap();
    }
    s.aura.0.paging.send_replace(true);
    let held: Vec<_> = connections
        .iter()
        .cycle()
        .take(2 * RELAY_READS)
        .map(|(connection, config)| {
            let client = RelayClient::new(connection.clone(), config.clone());
            tokio::spawn(async move {
                client
                    .bindings(BindingsRequest::default())
                    .await
                    .map(|answer| answer.into_owned().services)
            })
        })
        .collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while s.aura.0.pages.load(Ordering::SeqCst) < RELAY_READS
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.aura.0.pages.load(Ordering::SeqCst), RELAY_READS);

    let (connection, config) = &connections[CONNECTIONS - 1];
    let ledger = LedgerClient::new(connection.clone(), config.clone());
    let found = tokio::time::timeout(Duration::from_secs(5), ledger.resources(resources()))
        .await
        .expect("Ledger answers on a connection the program holds")
        .unwrap();
    assert_eq!(found.into_owned().found.len(), 1);
    let (connection, config) = connect(&path);
    let late = LedgerClient::new(connection, config);
    let waited =
        tokio::time::timeout(Duration::from_millis(500), late.resources(resources())).await;
    assert!(
        waited.is_err(),
        "a connection past the limit waits for a place"
    );
    let view = tokio::time::timeout(Duration::from_secs(5), s.ledger.view())
        .await
        .expect("the guard reads for a call from the network")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), view.identity_by_number(7))
        .await
        .expect("the guard reads for a call from the network")
        .unwrap();

    s.aura.0.paging.send_replace(false);
    for waited in held {
        assert_eq!(waited.await.unwrap().unwrap(), vec![7]);
    }
    drop((ledger, connections));
    let found = tokio::time::timeout(Duration::from_secs(5), late.resources(resources()))
        .await
        .expect("a freed place takes the waiting connection")
        .unwrap();
    assert_eq!(found.into_owned().found.len(), 1);
}
