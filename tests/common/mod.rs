//! Strażnik w teście: prawdziwe echo, atrapa łańcucha Mirrorboards i klient, który podpisuje
//! wywołania jak `x`.

#![allow(dead_code)] // Nie każdy test używa każdej części.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::binding::Serving;
use aura_chain_sdk::serving::Idle;
use aura_guard::clock::GuardClock;
use aura_guard::gate::{Bound, Gate, GateState};
use aura_guard::ledger::{Expiry, Floor, Ledger, LedgerError, Published, Stale, Standing, View};
use aura_guard::stage::Stage;
use aura_guard::{Guard, Here, Settings};
use buffa_types::google::protobuf::Timestamp;
use bytes::Bytes;
use connectrpc::client::{BoxFuture, ClientBody, ClientTransport, HttpClient, full_body};
use futures::StreamExt;
use http::{HeaderMap, HeaderValue, Request};
use http_body_util::BodyExt;
use k256::ecdsa::SigningKey;
use korea::caller::{GuardToken, GuardTokenFile};
use korea::envelope::{Envelope, Variables};
use korea::server::{Server, ServerEnvelope, ServerError};
use mirrorboards_chain_sdk::call;
use mirrorboards_chain_sdk::delegation::{self, Revocation};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    DelegationContent, DelegationKind, Identity, PublicService, Service,
};
use tokio::sync::oneshot;

pub const PATIENCE: Duration = Duration::from_secs(10);

/// Najdłuższe czekanie na odpowiedź strażnika: mieści najdłuższe ciało ze sprawdzeniami.
const ANSWER: Duration = Duration::from_secs(60);
pub const CHAIN_ID: &str = "mirrorboards-test";
pub const INSTALLATION: &str = "aura-test";
pub const ECHO: &str = "xboards.echo.v1.Echo";
pub const SAY: &str = "/xboards.echo.v1.Echo/Say";
pub const TARGET: &str = "mania/echo";
/// Domyślny limit wywołań strażnika z SDK.
pub const MAX_CALLS: usize = aura_chain_sdk::cell::guard_envelope::DEFAULT_MAX_CALLS as usize;
/// Najem komórki strażnika w testach (`AURA_CELL_LEASE`).
pub const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
/// Wersja wpisu katalogu echo, którą obsługuje strażnik testów; inna niż numer dzwoniącego i niż 1.
pub const CATALOG_VERSION: u64 = 3;
/// Instancja strażnika testów (FW-321).
pub const INSTANCE: [u8; call::INSTANCE_LENGTH] = [0xa5; call::INSTANCE_LENGTH];
/// Token strażnika tylko do testów.
pub const TOKEN: &str = "9c3e5a7b1d2f4e6a8b0c1d3e5f7a9b2c4d6e8f0a1b3c5d7e9f2a4b6c8d0e1f3a";

// Klucze tylko do testów: żadna sieć ich nie zna.
pub const MANIA: [u8; 32] = [0x11; 32];
pub const ZOSIA: [u8; 32] = [0x22; 32];
pub const DEVICE: [u8; 32] = [0x33; 32];
pub const STRANGER: [u8; 32] = [0x44; 32];
pub const TEAM: [u8; 32] = [0x59; 32];
/// Klucz tożsamości `mania/other` (4), usługi, która dzwoni w testach.
pub const CALLER: [u8; 32] = [0x57; 32];
/// Najem komórki, w której działa dzwoniąca usługa.
pub const CALLER_LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/2/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

pub fn public(private: &[u8; 32]) -> Vec<u8> {
    SigningKey::from_slice(private)
        .unwrap()
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec()
}

pub fn now() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    at(i64::try_from(since.as_secs()).unwrap())
}

/// Bieżąca chwila w milisekundach od epoki Unix: czas podpisu wywołania.
pub fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u64::try_from(since.as_millis()).unwrap()
}

pub fn at(seconds: i64) -> Timestamp {
    Timestamp {
        seconds,
        ..Default::default()
    }
}

/// Atrapa łańcucha: `mania` (1) z usługą `mania/echo` (2) w tej instalacji, `mania/away` (3)
/// w innej, `mania/other` (4) innego typu, `zosia` (5) i `zosia/echo` (6), druga usługa tego
/// typu w tej instalacji, i `mania/team` (7), która nie jest usługą. Liczy pytania; może nie odpowiadać albo milczeć. Korzeń widoku żyje
/// bez końca, póki test nie ustawi mu końca życia. Bramka to polityka `mania/echo`, która
/// wpuszcza każdego ([`ALLOW_ANYONE`]), póki test nie ustawi innej; każda zmiana bramki albo końca
/// życia podnosi epokę i idzie do rejestru strażnika jak nowa migawka. Migawki są ze stanu aury
/// na wysokości, którą ustawia test (bez tego najwyższej), a widok poniżej progu stanu (FW-309)
/// odmawia jak ledger.
#[derive(Default)]
pub struct FakeChain {
    identities: Mutex<Vec<Identity>>,
    /// Gdzie działają usługi, które dzwonią; brak wpisu to usługa bez wiązania.
    places: Mutex<HashMap<u64, Result<Serving, Idle>>>,
    revoked: Mutex<HashSet<(u64, Vec<u8>)>>,
    down: AtomicBool,
    silent: AtomicBool,
    /// Tyle trwa odpowiedź węzła.
    slow: Mutex<Duration>,
    /// Tożsamości, o których widok wie bez pytania węzła: odpowiada od razu, także gdy łańcuch milczy.
    known: Mutex<HashSet<u64>>,
    /// Tożsamości z pamięci widoku, których odwołań w niej nie ma.
    unknown_keys: Mutex<HashSet<u64>>,
    wrong_numbers: AtomicBool,
    wrong_names: AtomicBool,
    queries: AtomicUsize,
    /// Odczyty o tożsamościach, które zostały w pamięci bieżącego korzenia; `None`, gdy każde pytanie idzie do
    /// węzła.
    kept: Mutex<Option<HashSet<Read>>>,
    /// Co się dzieje zaraz po następnym widoku.
    after_view: Mutex<Option<AfterView>>,
    /// Każda odpowiedź przychodzi z nowym korzeniem.
    restless: AtomicBool,
    root_expires: Mutex<Option<i128>>,
    standing: Mutex<Option<Standing>>,
    gate: Mutex<Option<GateState>>,
    /// Wiązanie usługi, gdy test je ustawia; bez tego [`Bound::Ours`] z licznikiem 1.
    bound: Mutex<Option<Bound>>,
    /// Zmiany bramki: epoka to 1 + ich liczba.
    changes: AtomicU64,
    published: tokio::sync::watch::Sender<Option<Published>>,
    /// Wysokość stanu aury migawek, gdy test ją ustawia; bez tego [`u64::MAX`].
    state_height: Mutex<Option<u64>>,
    /// Próg stanu aury (FW-309).
    floor: Floor,
}

/// Kanoniczna reguła: zgoda na wywołanie każdej metody dla każdego.
pub const ALLOW_ANYONE: &[u8] = &[0x08, 0x01, 0x2a, 0x00, 0x32, 0x02, 0x12, 0x00];

/// Kanoniczna reguła: zgoda na wywołanie każdej metody dla przestrzeni 99, której nie ma.
pub const ALLOW_NAMESPACE_99: &[u8] = &[
    0x08, 0x01, 0x1a, 0x03, 0x0a, 0x01, 99, 0x32, 0x02, 0x12, 0x00,
];

/// Gotowa bramka usługi o numerze `service`: polityka 1 przestrzeni `mania` (1) w wersji 1
/// z jedną regułą `rule`.
pub fn ready(service: u64, rule: &[u8]) -> GateState {
    GateState::Ready(ready_of(service, rule))
}

/// Źródło drogi do bramki z jedną polityką: wpis katalogu, przypięcie polityki 1 (licznik 1),
/// jej głowa w wersji 1 i treść `content` przestrzeni 1.
struct Fixed {
    content: Vec<u8>,
}

impl aura_policy::pinned::Source for Fixed {
    type Error = std::convert::Infallible;

    fn known(&self, _type: &str, _version: u64) -> Option<&aura_policy::pinned::Cataloged> {
        None
    }

    async fn entry(&mut self, r#type: &str, version: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        use buffa::Message;

        let entry = aura_chain_sdk::proto::aura::catalog::v1::Entry {
            r#type: r#type.to_owned(),
            version,
            publisher: "akash1publisher".to_owned(),
            ..Default::default()
        };
        Ok(Some(entry.encode_to_vec()))
    }

    fn cataloged(&mut self, _cataloged: aura_policy::pinned::Cataloged) {}

    async fn pin(&mut self, _service: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        use buffa::Message;

        let pin = aura_chain_sdk::proto::aura::catalog::v1::Pin {
            policy: 1,
            sequence: 1,
            mirrorboards_chain_id: FIXED_CHAIN.to_owned(),
            client_id: FIXED_CLIENT.to_owned(),
            key: FIXED_KEY.to_vec(),
            ..Default::default()
        };
        Ok(Some(pin.encode_to_vec()))
    }

    fn pin_seen(
        &mut self,
        _service: u64,
        _pin: &aura_chain_sdk::proto::aura::catalog::v1::Pin,
    ) -> Result<(), aura_policy::pinned::Unready> {
        Ok(())
    }

    async fn head(&mut self, _policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        use buffa::Message;
        use sha2::Digest;

        let head = aura_chain_sdk::proto::aura::policy::v1::PolicyHead {
            admin: "akash1admin".to_owned(),
            owner: 1,
            version: 1,
            hash: sha2::Sha256::digest(&self.content).to_vec(),
            ..Default::default()
        };
        Ok(Some(head.encode_to_vec()))
    }

    fn head_seen(
        &mut self,
        _service: u64,
        _policy: u64,
        _head: &aura_policy::pinned::Head,
    ) -> Result<(), aura_policy::pinned::Unready> {
        Ok(())
    }

    fn remembered(&mut self, _at: &aura_policy::pinned::At) -> Option<aura_policy::pinned::Read> {
        None
    }

    async fn content(&mut self, _policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(Some(self.content.clone()))
    }

    fn remember(&mut self, _at: aura_policy::pinned::At, _read: &aura_policy::pinned::Read) {}
}

const FIXED_TYPE: &str = "xboards.fixed.v1.Fixed";
const FIXED_CHAIN: &str = "mirrorboards-fixed";
const FIXED_CLIENT: &str = "07-tendermint-0";
const FIXED_KEY: [u8; 33] = [2; 33];

/// Gotowa polityka usługi o numerze `service` w przestrzeni 1: polityka 1 przestrzeni 1
/// w wersji 1 z jedną regułą `rule`, złożona drogą strażnika i `x` (`pinned::ready`).
fn ready_of(service: u64, rule: &[u8]) -> aura_policy::pinned::Ready {
    use futures::FutureExt as _;

    let mut content = vec![
        0x08,
        0x01,
        0x10,
        0x01,
        0x18,
        0x01,
        0x22,
        u8::try_from(rule.len()).unwrap(),
    ];
    content.extend_from_slice(rule);
    let asked = aura_policy::pinned::Asked {
        r#type: FIXED_TYPE,
        version: 1,
        chain_id: FIXED_CHAIN,
        client_id: FIXED_CLIENT,
    };
    let identity = aura_policy::pinned::Service {
        number: service,
        owner: 1,
        key: &FIXED_KEY,
    };
    let mut source = Fixed { content };
    match aura_policy::pinned::ready(&asked, Some(identity), &mut source)
        .now_or_never()
        .expect("a source in memory does not wait")
    {
        Ok(read) => read.expect("the fixed policy is ready"),
        Err(never) => match never {},
    }
}

fn identity(number: u64, name: &str, key: &[u8], service: Option<(&str, &str)>) -> Identity {
    Identity {
        number,
        name: name.to_owned(),
        owner: if name.contains('/') { 1 } else { 0 },
        key: key.to_vec(),
        service: service
            .map(|(installation, r#type)| Service {
                entry: Some(
                    PublicService {
                        installation: installation.to_owned(),
                        r#type: r#type.to_owned(),
                        ..Default::default()
                    }
                    .into(),
                ),
                ..Default::default()
            })
            .into(),
        ..Default::default()
    }
}

impl FakeChain {
    pub fn new() -> Arc<Self> {
        let chain = Arc::new(Self {
            identities: Mutex::new(vec![
                identity(1, "mania", &public(&MANIA), None),
                identity(
                    2,
                    "mania/echo",
                    &public(&[0x55; 32]),
                    Some((INSTALLATION, ECHO)),
                ),
                identity(
                    3,
                    "mania/away",
                    &public(&[0x56; 32]),
                    Some(("aura-other", ECHO)),
                ),
                identity(
                    4,
                    "mania/other",
                    &public(&[0x57; 32]),
                    Some((INSTALLATION, "xboards.other.v1.Other")),
                ),
                identity(5, "zosia", &public(&ZOSIA), None),
                identity(
                    6,
                    "zosia/echo",
                    &public(&[0x58; 32]),
                    Some((INSTALLATION, ECHO)),
                ),
                identity(7, "mania/team", &public(&TEAM), None),
            ]),
            ..Default::default()
        });
        chain.publish();
        chain
    }

    /// Korzeń widoków kończy życie w chwili `at` od teraz.
    pub fn root_expires_in(&self, at: Duration) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + at;
        *self.root_expires.lock().unwrap() = Some(i128::try_from(now.as_nanos()).unwrap());
        self.publish();
    }

    /// Bramka widoków jest w stanie `state`, w nowej epoce.
    pub fn gate(&self, state: GateState) {
        *self.gate.lock().unwrap() = Some(state);
        self.changes.fetch_add(1, Ordering::SeqCst);
        self.publish();
    }

    /// Wiązanie usługi w migawkach jest `bound`, w nowej epoce.
    pub fn bind(&self, bound: Bound) {
        *self.bound.lock().unwrap() = Some(bound);
        self.changes.fetch_add(1, Ordering::SeqCst);
        self.publish();
    }

    /// Migawki są ze stanu aury na wysokości `height`; nowa migawka bez zmiany epoki.
    pub fn state(&self, height: u64) {
        *self.state_height.lock().unwrap() = Some(height);
        self.publish();
    }

    /// To samo, ale ten, kto czeka na wieść o nowej migawce, jeszcze jej nie dostał: widzi ją tylko ten,
    /// kto o nią pyta.
    pub fn state_untold(&self, height: u64) {
        *self.state_height.lock().unwrap() = Some(height);
        self.published.send_if_modified(|published| {
            *published = Some(self.snapshot());
            false
        });
    }

    /// Robi `then` zaraz po tym, jak strażnik weźmie następny widok: widok jest jeszcze sprzed zmiany.
    pub fn after_view(&self, then: impl FnOnce(&Self) + Send + 'static) {
        *self.after_view.lock().unwrap() = Some(Box::new(then));
    }

    /// Od teraz odczyty dzwoniących, których podpis przeszedł, zostają w pamięci korzenia, jak w ledgerze.
    pub fn keep_reads(&self) {
        *self.kept.lock().unwrap() = Some(HashSet::new());
    }

    fn keep(&self, reads: impl IntoIterator<Item = Read>) {
        if let Some(kept) = &mut *self.kept.lock().unwrap() {
            kept.extend(reads);
        }
    }

    /// Od teraz przed każdą odpowiedzią węzła przychodzi nowy korzeń.
    pub fn root_with_every_answer(&self) {
        self.restless.store(true, Ordering::SeqCst);
    }

    /// Próg stanu aury, który podnosi życie strażnika.
    pub fn floor(&self) -> Floor {
        self.floor.clone()
    }

    fn state_height(&self) -> u64 {
        self.state_height.lock().unwrap().unwrap_or(u64::MAX)
    }

    /// Migawki nie ma: aura udowodniła stan bez korzenia.
    pub fn gone(&self) {
        self.published.send_replace(None);
    }

    fn current_gate(&self) -> Arc<Gate> {
        let state = self
            .gate
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| ready(2, ALLOW_ANYONE));
        let bound = self
            .bound
            .lock()
            .unwrap()
            .unwrap_or(Bound::Ours { sequence: 1 });
        Arc::new(Gate::new(
            1 + self.changes.load(Ordering::SeqCst),
            state,
            bound,
        ))
    }

    fn expiry(&self) -> Expiry {
        let now = i128::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap();
        Expiry::new(self.root_expires.lock().unwrap().unwrap_or(i128::MAX), now)
    }

    fn publish(&self) {
        if let Some(kept) = &mut *self.kept.lock().unwrap() {
            kept.clear();
        }
        self.published.send_replace(Some(self.snapshot()));
    }

    fn snapshot(&self) -> Published {
        Published {
            gate: self.current_gate(),
            expires: self.expiry(),
            clock: Arc::new(SystemTime::now),
            state_height: self.state_height(),
        }
    }

    /// Strażnik stoi na stanie `standing`; bez tego nie ma korzenia.
    pub fn stand(&self, standing: Standing) {
        *self.standing.lock().unwrap() = Some(standing);
    }

    /// Tożsamość `number` zmieniona przez `change`; strażnik widzi ją od następnej migawki.
    pub fn change(&self, number: u64, change: impl FnOnce(&mut Identity)) {
        let mut identities = self.identities.lock().unwrap();
        change(identities.iter_mut().find(|i| i.number == number).unwrap());
    }

    /// Usługa `service` działa tam, gdzie mówi `place`, od następnej migawki.
    pub fn place(&self, service: u64, place: Result<Serving, Idle>) {
        self.places.lock().unwrap().insert(service, place);
    }

    pub fn revoke(&self, identity: u64, key: &[u8]) {
        self.revoked
            .lock()
            .unwrap()
            .insert((identity, key.to_vec()));
    }

    pub fn go_down(&self) {
        self.down.store(true, Ordering::SeqCst);
    }

    /// Łańcuch przestaje odpowiadać: pytania wiszą.
    pub fn go_silent(&self) {
        self.silent.store(true, Ordering::SeqCst);
    }

    /// Łańcuch znów odpowiada, także na pytania, które wiszą.
    pub fn speak(&self) {
        self.silent.store(false, Ordering::SeqCst);
    }

    /// Węzeł odpowiada na każde pytanie po `after`.
    pub fn answer_after(&self, after: Duration) {
        *self.slow.lock().unwrap() = after;
    }

    /// Widok ma tożsamość `identity` i jej odwołania w pamięci.
    pub fn know(&self, identity: u64) {
        self.known.lock().unwrap().insert(identity);
    }

    /// Widok ma w pamięci samą tożsamość `identity`: o odwołanie jej klucza pyta węzeł.
    pub fn know_without_keys(&self, identity: u64) {
        self.know(identity);
        self.unknown_keys.lock().unwrap().insert(identity);
    }

    /// Odpowiedź o tożsamości `identity`: z pamięci widoku albo z węzła.
    async fn answer_of<T>(&self, identity: u64, value: T) -> Result<T, LedgerError> {
        if self.known.lock().unwrap().contains(&identity) {
            return Ok(value);
        }
        self.answer(value).await
    }

    /// Węzeł odpowiada o tożsamości z innym numerem, niż o który pytano.
    pub fn answer_wrong_numbers(&self) {
        self.wrong_numbers.store(true, Ordering::SeqCst);
    }

    /// Węzeł odpowiada o tożsamości z inną nazwą, niż o którą pytano: usługą `zosia/echo`
    /// tej instalacji i tego typu.
    pub fn answer_wrong_names(&self) {
        self.wrong_names.store(true, Ordering::SeqCst);
    }

    /// Ile pytań dostał łańcuch.
    pub fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }

    async fn answer<T>(&self, value: T) -> Result<T, LedgerError> {
        // Jak ledger: pierwsze odpytanie niczego nie wysyła (`View`).
        tokio::task::yield_now().await;
        self.queries.fetch_add(1, Ordering::SeqCst);
        let slow = *self.slow.lock().unwrap();
        if !slow.is_zero() {
            tokio::time::sleep(slow).await;
        }
        while self.silent.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if self.restless.load(Ordering::SeqCst) {
            self.publish();
        }
        if self.down.load(Ordering::SeqCst) {
            Err(LedgerError("the test chain is down".to_owned()))
        } else {
            Ok(value)
        }
    }
}

/// Łańcuch strażnika w teście: wspólna atrapa.
#[derive(Clone)]
pub struct SharedChain(pub Arc<FakeChain>);

/// Odczyt widoku: o co pytał i o którą tożsamość.
type Read = (&'static str, u64);

/// Co atrapa robi zaraz po następnym widoku.
type AfterView = Box<dyn FnOnce(&FakeChain) + Send>;

/// Widok atrapy: bramka i koniec życia migawki, na której powstał, jak w ledgerze. Tożsamości, odwołania
/// i miejsca czyta z atrapy, więc widzi je takie, jakie są w chwili pytania.
pub struct FakeView {
    chain: Arc<FakeChain>,
    expires: Expiry,
    gate: Arc<Gate>,
    /// Odczyty sprzed podpisu dzwoniącego; `None`, gdy przeszedł.
    unsigned: Mutex<Option<Vec<Read>>>,
}

impl FakeView {
    /// Odpowiedź na odczyt `read`; jak w ledgerze zostaje w pamięci korzenia, gdy podpis przeszedł.
    async fn read<T>(&self, read: Read, value: T) -> Result<T, LedgerError> {
        let kept = |kept: &Option<HashSet<Read>>| kept.as_ref().is_some_and(|k| k.contains(&read));
        if kept(&self.chain.kept.lock().unwrap()) {
            return Ok(value);
        }
        let value = self.chain.answer_of(read.1, value).await?;
        match &mut *self.unsigned.lock().unwrap() {
            Some(unsigned) => unsigned.push(read),
            None => self.chain.keep([read]),
        }
        Ok(value)
    }
}

impl Ledger for SharedChain {
    type View = FakeView;

    async fn view(&self) -> Result<FakeView, LedgerError> {
        let (state, floor) = (self.0.state_height(), self.0.floor.height());
        if state < floor {
            return Err(LedgerError(Stale::Below { state, floor }.to_string()));
        }
        let published = self.0.published.borrow().clone();
        let published = published
            .ok_or_else(|| LedgerError("the state of the test aura has no root".to_owned()))?;
        let after = self.0.after_view.lock().unwrap().take();
        if let Some(after) = after {
            after(&self.0);
        }
        Ok(FakeView {
            chain: Arc::clone(&self.0),
            expires: published.expires,
            gate: published.gate,
            unsigned: Mutex::new(Some(Vec::new())),
        })
    }

    fn standing(&self) -> Result<Standing, LedgerError> {
        self.0
            .standing
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| LedgerError("the test chain has no root".to_owned()))
    }

    fn published(&self) -> tokio::sync::watch::Receiver<Option<Published>> {
        self.0.published.subscribe()
    }
}

impl View for FakeView {
    fn signed(&self) {
        let read = self.unsigned.lock().unwrap().take();
        self.chain.keep(read.into_iter().flatten());
    }

    async fn identity_by_number(&self, number: u64) -> Result<Option<Identity>, LedgerError> {
        let found = self
            .chain
            .identities
            .lock()
            .unwrap()
            .iter()
            .find(|i| i.number == number)
            .cloned()
            .map(|mut identity| {
                if self.chain.wrong_numbers.load(Ordering::SeqCst) {
                    identity.number += 100;
                }
                identity
            });
        self.read(("identity", number), found).await
    }

    async fn identity(&self, name: &str) -> Result<Option<Identity>, LedgerError> {
        let asked = if self.chain.wrong_names.load(Ordering::SeqCst) {
            "zosia/echo"
        } else {
            name
        };
        let found = self
            .chain
            .identities
            .lock()
            .unwrap()
            .iter()
            .find(|i| i.name == asked)
            .cloned();
        let number = found.as_ref().map_or(0, |identity| identity.number);
        self.chain.answer_of(number, found).await
    }

    async fn revocation(&self, identity: u64, key: &[u8]) -> Result<Revocation, LedgerError> {
        let revoked = self
            .chain
            .revoked
            .lock()
            .unwrap()
            .contains(&(identity, key.to_vec()));
        let revocation = if revoked {
            Revocation::Revoked
        } else {
            Revocation::NotRevoked
        };
        if self.chain.unknown_keys.lock().unwrap().contains(&identity) {
            return self.chain.answer(revocation).await;
        }
        self.read(("revocation", identity), revocation).await
    }

    async fn serving(
        &self,
        service: u64,
        key: &[u8],
    ) -> Result<Result<Serving, Idle>, LedgerError> {
        let known = self
            .chain
            .identities
            .lock()
            .unwrap()
            .iter()
            .any(|i| i.number == service && i.key == key);
        assert!(known, "the guard asks with the key of the identity");
        let place = self.chain.places.lock().unwrap().get(&service).cloned();
        self.chain
            .answer(place.unwrap_or(Err(Idle::NeverBound)))
            .await
    }

    fn expires(&self) -> Expiry {
        self.expires.clone()
    }

    fn gate(&self) -> Arc<Gate> {
        Arc::clone(&self.gate)
    }
}

/// Delegacja klucza urządzenia od tożsamości `identity` z kluczem `issuer`, ważna od
/// `not_before` do `not_after`.
pub fn delegation_of(identity: u64, issuer: &[u8; 32], not_before: i64, not_after: i64) -> Vec<u8> {
    let content = DelegationContent {
        chain_id: CHAIN_ID.to_owned(),
        identity,
        kind: DelegationKind::DELEGATION_KIND_CLIENT.into(),
        key: public(&DEVICE),
        not_before: at(not_before).into(),
        not_after: at(not_after).into(),
        ..Default::default()
    };
    delegation::sign(&content, issuer).unwrap()
}

/// Wiązanie usługi 4 o liczniku `sequence` z najmem `lease`.
pub fn runs_on(lease: &str, sequence: u64) -> Serving {
    let key = public(&CALLER);
    let entry = aura_chain_sdk::proto::aura::catalog::v1::Binding {
        lease: lease.to_owned(),
        manifest_service: "other".to_owned(),
        guard_config_hash: vec![9; 32],
        sequence,
        mirrorboards_chain_id: CHAIN_ID.to_owned(),
        key: key.clone(),
        ..Default::default()
    };
    aura_chain_sdk::binding::unproven(4, &buffa::Message::encode_to_vec(&entry))
        .unwrap()
        .serving(CHAIN_ID, &key)
        .unwrap()
}

/// Delegacja działającej usługi: tożsamość `identity` z kluczem `issuer`, aura `installation`,
/// najem `lease`, klucz [`DEVICE`].
pub fn service_delegation(
    identity: u64,
    issuer: &[u8; 32],
    installation: &str,
    lease: &str,
) -> Vec<u8> {
    let content = DelegationContent {
        chain_id: CHAIN_ID.to_owned(),
        identity,
        kind: DelegationKind::DELEGATION_KIND_SERVICE.into(),
        key: public(&DEVICE),
        installation: installation.to_owned(),
        lease: lease.to_owned(),
        ..Default::default()
    };
    delegation::sign(&content, issuer).unwrap()
}

/// Ważna delegacja `mania` na klucz urządzenia: godzina wokół teraz.
pub fn delegation() -> Vec<u8> {
    let now = now().seconds;
    delegation_of(1, &MANIA, now - 3600, now + 3600)
}

pub fn random_nonce() -> [u8; call::NONCE_LENGTH] {
    let mut nonce = [0u8; call::NONCE_LENGTH];
    getrandom::fill(&mut nonce).unwrap();
    nonce
}

/// Podpis wywołania.
#[derive(Clone)]
pub struct Signature {
    pub chain_id: String,
    pub target: String,
    pub here: Here,
    pub service_type: String,
    pub catalog_version: u64,
    pub instance: [u8; call::INSTANCE_LENGTH],
    pub method: Option<String>,
    pub delegation: Option<Vec<u8>>,
    pub body: Option<Vec<u8>>,
    /// Czas podpisu w milisekundach od epoki Unix.
    pub time_ms: u64,
    pub nonce: [u8; call::NONCE_LENGTH],
    pub key: [u8; 32],
}

impl Signature {
    pub fn new() -> Self {
        Self {
            chain_id: CHAIN_ID.to_owned(),
            target: TARGET.to_owned(),
            here: Here::Lease(LEASE.to_owned()),
            service_type: ECHO.to_owned(),
            catalog_version: CATALOG_VERSION,
            instance: INSTANCE,
            method: None,
            delegation: None,
            body: None,
            time_ms: now_ms(),
            nonce: random_nonce(),
            key: DEVICE,
        }
    }

    /// Wartość nagłówka `Aura-Signature` dla ścieżki `method`, delegacji `delegation` i ciała
    /// `body` (o ile podpis nie podaje innych).
    pub fn header(&self, method: &str, delegation: &[u8], body: &[u8]) -> String {
        let request = call::Request {
            chain_id: &self.chain_id,
            target: &self.target,
            at: self.here.at(),
            service_type: &self.service_type,
            guard: call::Guard {
                catalog_version: self.catalog_version,
                instance: self.instance,
            },
            method: self.method.as_deref().unwrap_or(method),
            delegation: self.delegation.as_deref().unwrap_or(delegation),
        };
        let content = call::content(
            &request,
            self.body.as_deref().unwrap_or(body),
            self.time_ms,
            &self.nonce,
        );
        call::encode_header(&call::sign(&content, &self.key).unwrap())
    }
}

/// Transport, który podpisuje każde wywołanie jak `x`: świeży nonce i czas, cel `target`,
/// klucz urządzenia `key`.
#[derive(Clone)]
pub struct Signing<T> {
    pub inner: T,
    pub delegation: Vec<u8>,
    pub chain_id: String,
    pub target: String,
    pub catalog_version: u64,
    pub instance: [u8; call::INSTANCE_LENGTH],
    pub key: [u8; 32],
    pub extra: HeaderMap,
}

impl<T> Signing<T> {
    /// Podpis łańcuchem `CHAIN_ID`, celem `TARGET` i kluczem `DEVICE` atrapy.
    pub fn new(inner: T, delegation: Vec<u8>) -> Self {
        Self {
            inner,
            delegation,
            chain_id: CHAIN_ID.to_owned(),
            target: TARGET.to_owned(),
            catalog_version: CATALOG_VERSION,
            instance: INSTANCE,
            key: DEVICE,
            extra: HeaderMap::new(),
        }
    }
}

impl<T: ClientTransport> ClientTransport for Signing<T> {
    type ResponseBody = T::ResponseBody;
    type Error = T::Error;

    fn send(
        &self,
        request: Request<ClientBody>,
    ) -> BoxFuture<'static, Result<http::Response<Self::ResponseBody>, Self::Error>> {
        let inner = self.inner.clone();
        let delegation = self.delegation.clone();
        let extra = self.extra.clone();
        let signature = Signature {
            chain_id: self.chain_id.clone(),
            target: self.target.clone(),
            catalog_version: self.catalog_version,
            instance: self.instance,
            key: self.key,
            ..Signature::new()
        };
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            let body = body.collect().await.expect("the request body").to_bytes();
            let signature = signature.header(parts.uri.path(), &delegation, &body);
            parts.headers.insert(
                "aura-delegation",
                HeaderValue::from_str(&call::encode_header(&delegation)).unwrap(),
            );
            parts
                .headers
                .insert("aura-signature", HeaderValue::from_str(&signature).unwrap());
            for (name, value) in &extra {
                parts.headers.append(name, value.clone());
            }
            inner
                .send(Request::from_parts(parts, full_body(body)))
                .await
        })
    }
}

/// Serwer w teście; upuszczenie `stop` zamyka go łagodnie.
pub struct Running {
    pub address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    served: tokio::task::JoinHandle<Result<(), ServerError>>,
    /// Katalog plików serwera (np. tokenu strażnika), usuwany razem z nim.
    _files: Option<tempfile::TempDir>,
}

impl Running {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn uri(&self) -> http::Uri {
        format!("http://{}", self.address).parse().unwrap()
    }

    pub async fn stop(mut self) {
        drop(self.stop.take());
        tokio::time::timeout(PATIENCE, &mut self.served)
            .await
            .expect("the server stops in time")
            .unwrap()
            .expect("the server stops without an error");
    }
}

pub async fn bound() -> Server {
    let envelope = ServerEnvelope::read(&Variables::from_pairs([
        ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
        ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
    ]))
    .unwrap();
    Server::bind(&envelope).await.unwrap()
}

/// Echo na wolnym porcie z tokenem [`token`] w pliku.
pub async fn echo() -> Running {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("guard-token");
    token().write(&path).unwrap();
    let mut running = echo_reading(path).await;
    running._files = Some(files);
    running
}

/// Echo na wolnym porcie, które czyta token strażnika z pliku `path`.
pub async fn echo_reading(path: std::path::PathBuf) -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let router =
        xboards_echo_server::Echo::new(server.stopping(), GuardTokenFile::new(path)).router();
    let served = tokio::spawn(server.serve(router, &[ECHO], async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Usługa, która odpowiada ścieżką (`:path: ścieżka`) i nagłówkami żądania, po jednym
/// `nazwa: wartość` w wierszu, i ciałem.
#[derive(Clone)]
pub struct Headers;

impl<B> tower_service::Service<Request<B>> for Headers
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::fmt::Debug,
{
    type Response = http::Response<String>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let mut lines: Vec<String> = parts
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
                .collect();
            lines.push(format!(":path: {}", parts.uri.path()));
            lines.sort();
            let body = body.collect().await.unwrap().to_bytes();
            lines.push(String::from_utf8(body.to_vec()).unwrap());
            Ok(http::Response::new(lines.join("\n")))
        })
    }
}

/// Usługa, która przyjmuje żądanie i nigdy nie odpowiada.
#[derive(Clone)]
pub struct Silent;

impl<B: Send + 'static> tower_service::Service<Request<B>> for Silent {
    type Response = http::Response<String>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<B>) -> Self::Future {
        Box::pin(std::future::pending())
    }
}

/// Usługa, która czyta całe ciało, liczy je w `bodies` i odpowiada `{}` po `delay`: wolna
/// akcja bez strumienia.
#[derive(Clone)]
pub struct Slow {
    pub delay: Duration,
    pub bodies: Arc<AtomicUsize>,
}

impl<B> tower_service::Service<Request<B>> for Slow
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::fmt::Debug,
{
    type Response = http::Response<String>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let slow = self.clone();
        Box::pin(async move {
            request.into_body().collect().await.unwrap();
            slow.bodies.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(slow.delay).await;
            Ok(http::Response::builder()
                .header("content-type", "application/json")
                .body("{}".to_owned())
                .unwrap())
        })
    }
}

/// Usługa `Slow` na wolnym porcie.
pub async fn slow_service(slow: Slow) -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_http(slow, SERVICE_LIMITS, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Usługa `Silent` na wolnym porcie.
pub async fn silent_service() -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_http(Silent, SERVICE_LIMITS, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Usługa, która na każde wywołanie odpowiada tym samym: status 200, nagłówki `headers`
/// i ciało `body` z jego długością w `content-length`.
#[derive(Clone)]
pub struct Canned {
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: &'static [u8],
}

impl<B: Send + 'static> tower_service::Service<Request<B>> for Canned {
    type Response = http::Response<String>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<B>) -> Self::Future {
        let canned = self.clone();
        Box::pin(async move {
            let body = String::from_utf8(canned.body.to_vec()).expect("a canned body is text");
            let mut response = http::Response::builder()
                .header(http::header::CONTENT_LENGTH, body.len().to_string());
            for (name, value) in canned.headers {
                response = response.header(name, value);
            }
            Ok(response.body(body).expect("a canned answer is valid"))
        })
    }
}

/// Usługa, która odpowiada `body` z nagłówkami `headers` bez `Content-Length`: ciało idzie
/// strumieniem bez rozmiaru.
#[derive(Clone)]
pub struct Unsized {
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: &'static [u8],
}

type UnsizedBody = http_body_util::StreamBody<
    futures::stream::Iter<
        std::vec::IntoIter<Result<http_body::Frame<Bytes>, std::convert::Infallible>>,
    >,
>;

impl<B: Send + 'static> tower_service::Service<Request<B>> for Unsized {
    type Response = http::Response<UnsizedBody>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<B>) -> Self::Future {
        let mut response = http::Response::builder();
        for (name, value) in &self.headers {
            response = response.header(*name, *value);
        }
        let frames = vec![Ok(http_body::Frame::data(Bytes::from_static(self.body)))];
        std::future::ready(Ok(response
            .body(http_body_util::StreamBody::new(futures::stream::iter(
                frames,
            )))
            .expect("an unsized answer is valid")))
    }
}

/// Usługa, która odpowiada nagłówkami `headers` bez ciała i bez `Content-Length`: koniec
/// strumienia przychodzi z nagłówkami.
#[derive(Clone)]
pub struct Bodiless {
    pub headers: Vec<(&'static str, &'static str)>,
}

impl<B: Send + 'static> tower_service::Service<Request<B>> for Bodiless {
    type Response = http::Response<http_body_util::Empty<Bytes>>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<B>) -> Self::Future {
        let mut response = http::Response::builder();
        for (name, value) in &self.headers {
            response = response.header(*name, *value);
        }
        std::future::ready(Ok(response
            .body(http_body_util::Empty::new())
            .expect("a bodiless answer is valid")))
    }
}

/// Usługa `Bodiless` na wolnym porcie.
pub async fn bodiless_service(answer: Bodiless) -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_http(answer, SERVICE_LIMITS, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Usługa `Unsized` na wolnym porcie.
pub async fn unsized_service(answer: Unsized) -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_http(answer, SERVICE_LIMITS, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Usługa `Canned` na wolnym porcie.
pub async fn canned_service(canned: Canned) -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_http(canned, SERVICE_LIMITS, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Usługa `Headers` na wolnym porcie.
pub async fn headers_service() -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_http(Headers, SERVICE_LIMITS, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

pub fn token() -> GuardToken {
    let mut bytes = [0; 32];
    hex::decode_to_slice(TOKEN, &mut bytes).unwrap();
    GuardToken::from_bytes(&bytes)
}

/// Granice atrap usług za strażnikiem: szerokie, żeby nie zastąpiły granic strażnika.
pub const SERVICE_LIMITS: korea::server::Limits = korea::server::Limits {
    connections: 64,
    wait: Duration::from_secs(1),
    streams: std::num::NonZeroU32::new(1024).unwrap(),
    stream_window: 1 << 20,
    connection_window: 16 << 20,
    header_list: 64 * 1024,
    socket_buffer: 256 * 1024,
    preface: Duration::from_secs(10),
    idle: Duration::from_secs(300),
};

/// Pamięć najmniejszego strażnika.
pub fn plan() -> aura_guard::memory::Plan {
    aura_guard::memory::Plan::of(aura_guard::memory::SMALLEST, MAX_CALLS).unwrap()
}

/// Strumienie, które strażnik przyjmuje na jednym połączeniu.
pub const STREAMS: usize = aura_guard::memory::STREAMS as usize;

/// Surowe ramki HTTP/2: żądania, których żaden porządny klient nie wyśle.
pub mod frames {
    /// Wstęp połączenia z pustymi ustawieniami.
    pub fn preface() -> Vec<u8> {
        [
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            &frame(4, 0, 0, &[]),
        ]
        .concat()
    }

    pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let stream = stream.to_be_bytes();
        [&length[1..], &[kind, flags], &stream, payload].concat()
    }

    /// Blok nagłówków żądania `POST` na `path` z polami `fields`, bez kompresji.
    pub fn head(path: &str, fields: &[(String, String)]) -> Vec<u8> {
        let mut block = Vec::new();
        let own = [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", path),
            (":authority", "a"),
            ("content-type", "application/json"),
        ];
        let fields = fields.iter().map(|(name, value)| (&**name, &**value));
        for (name, value) in own.into_iter().chain(fields) {
            block.push(0);
            text(&mut block, name);
            text(&mut block, value);
        }
        block
    }

    /// Długość z przedrostkiem siedmiu bitów i napis (RFC 7541 §5).
    fn text(block: &mut Vec<u8>, text: &str) {
        let short = u8::try_from(text.len()).ok().filter(|length| *length < 127);
        if let Some(length) = short {
            block.push(length);
        } else {
            block.push(127);
            let mut rest = text.len() - 127;
            while rest >= 128 {
                block.push(u8::try_from(rest % 128).unwrap() | 128);
                rest /= 128;
            }
            block.push(u8::try_from(rest).unwrap());
        }
        block.extend(text.as_bytes());
    }

    /// Ramki nagłówków `block` strumienia `stream`, po najwyżej 16 KiB; strumień zostaje otwarty.
    pub fn headers(stream: u32, block: &[u8]) -> Vec<u8> {
        let mut chunks = block.chunks(16 << 10).peekable();
        let (mut out, mut kind) = (Vec::new(), 1);
        while let Some(chunk) = chunks.next() {
            let flags = if chunks.peek().is_none() { 4 } else { 0 };
            out.extend(frame(kind, flags, stream, chunk));
            kind = 9;
        }
        out
    }

    /// Najwięcej krótkich pól, przy których lista nagłówków z [`head`] na `path` jest jeszcze poniżej
    /// `limit` bajtów: tyle strażnik przyjmuje, a w pamięci zajmują najwięcej.
    pub fn short_fields(path: &str, limit: usize) -> Vec<(String, String)> {
        let own = "POST:methodhttp:schemea:authority:pathcontent-typeapplication/json".len()
            + path.len()
            + 5 * 32;
        (0..(limit - 1 - own) / 35)
            .map(|index| (format!("x{index:02x}"), String::new()))
            .collect()
    }

    /// Następna ramka z `stream`: rodzaj, strumień i treść; `None`, gdy połączenie się skończyło.
    pub async fn next(stream: &mut tokio::net::TcpStream) -> Option<(u8, u32, Vec<u8>)> {
        use tokio::io::AsyncReadExt as _;
        let mut head = [0; 9];
        stream.read_exact(&mut head).await.ok()?;
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await.ok()?;
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        Some((head[3], id, payload))
    }
}

pub fn settings() -> Settings {
    Settings {
        chain_id: CHAIN_ID.to_owned(),
        installation: INSTALLATION.to_owned(),
        service_type: ECHO.to_owned(),
        catalog_version: CATALOG_VERSION,
        service_identity: TARGET.to_owned(),
        here: Here::Lease(LEASE.to_owned()),
        chain_timeout: aura_guard::CHAIN_TIMEOUT,
        body_timeout: aura_guard::BODY_TIMEOUT,
        stream_timeout: aura_guard::STREAM_TIMEOUT,
        unary_timeout: aura_guard::UNARY_TIMEOUT,
        max_calls: MAX_CALLS,
        calls_per_identity: aura_chain_sdk::cell::guard_envelope::DEFAULT_CALLS_PER_IDENTITY
            as usize,
        memory: plan(),
    }
}

/// Strażnik usługi `service` z łańcuchem `chain` na wolnym porcie, w obsłudze instancją
/// [`INSTANCE`] wiązania o liczniku 1 (domyślne wiązanie [`FakeChain`]) z tokenem [`token`], na
/// zegarze ściennym.
pub async fn guard(settings: Settings, chain: Arc<FakeChain>, service: http::Uri) -> Running {
    let (_serving, stage) = tokio::sync::watch::channel(Stage::Serving {
        instance: INSTANCE,
        token: token(),
        sequence: 1,
    });
    staged(settings, chain, service, stage, GuardClock::new()).await
}

/// Strażnik jak w [`guard`], na zegarze `clock` zamiast ściennego.
pub async fn clocked(
    settings: Settings,
    chain: Arc<FakeChain>,
    service: http::Uri,
    clock: aura_guard::clock::Clock,
) -> Running {
    let (_serving, stage) = tokio::sync::watch::channel(Stage::Serving {
        instance: INSTANCE,
        token: token(),
        sequence: 1,
    });
    on_clock(settings, chain, service, stage, clock).await
}

/// Strażnik usługi `service` z łańcuchem `chain` na wolnym porcie, w stanie ze `stage`, na
/// zegarze `clock`.
pub async fn staged(
    settings: Settings,
    chain: Arc<FakeChain>,
    service: http::Uri,
    stage: tokio::sync::watch::Receiver<Stage>,
    clock: GuardClock,
) -> Running {
    on_clock(settings, chain, service, stage, clock.as_clock()).await
}

/// Adres usługi `service`.
fn upstream(service: &http::Uri) -> std::net::SocketAddr {
    service
        .authority()
        .expect("the service has an address")
        .as_str()
        .parse()
        .expect("the service is at a socket address")
}

async fn on_clock(
    settings: Settings,
    chain: Arc<FakeChain>,
    service: http::Uri,
    stage: tokio::sync::watch::Receiver<Stage>,
    clock: aura_guard::clock::Clock,
) -> Running {
    let listens = aura_guard::listens::follow(upstream(&service));
    with_listens(settings, chain, service, listens, stage, clock).await
}

/// Strażnik usługi `service`, którego widok podaje `listens` zamiast prób strażnika.
pub async fn with_listens(
    settings: Settings,
    chain: Arc<FakeChain>,
    service: http::Uri,
    listens: tokio::sync::watch::Receiver<bool>,
    stage: tokio::sync::watch::Receiver<Stage>,
    clock: aura_guard::clock::Clock,
) -> Running {
    let server = bound().await;
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let guard = Guard::new(
        settings,
        SharedChain(chain),
        upstream(&service),
        listens,
        stage,
        clock,
    );
    let limits = guard.limits();
    let served = tokio::spawn(server.serve_http(guard, limits, async move {
        let _ = stopped.await;
    }));
    Running {
        address,
        stop: Some(stop),
        served,
        _files: None,
    }
}

/// Odpowiedź na surowe żądanie.
pub struct Answer {
    pub status: http::StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    /// Kod i komunikat błędu Connect z ciała JSON.
    pub fn connect_error(&self) -> (String, String) {
        let text = String::from_utf8_lossy(&self.body);
        let field = |name: &str| {
            let start = text
                .find(&format!("\"{name}\":\""))
                .unwrap_or_else(|| panic!("no {name} in {text}"))
                + name.len()
                + 4;
            text[start..][..text[start..].find('"').unwrap()].to_owned()
        };
        (field("code"), field("message"))
    }
}

/// Wywołanie Connect JSON `Say` z nagłówkami `headers`.
pub async fn say_raw(guard: &Running, body: &[u8], headers: &[(&str, String)]) -> Answer {
    send_raw(guard, SAY, "application/json", body, headers).await
}

pub async fn send_raw(
    guard: &Running,
    path: &str,
    content_type: &str,
    body: &[u8],
    headers: &[(&str, String)],
) -> Answer {
    send_request(
        guard,
        http::Method::POST,
        path,
        content_type,
        full_body(Bytes::copy_from_slice(body)),
        headers,
    )
    .await
}

/// Żądanie metodą `method` na ścieżkę `path` (może mieć zapytanie) z ciałem `body`.
pub async fn send_request(
    guard: &Running,
    method: http::Method,
    path: &str,
    content_type: &str,
    body: ClientBody,
    headers: &[(&str, String)],
) -> Answer {
    send_request_with(
        &HttpClient::plaintext_http2_only(),
        guard,
        method,
        path,
        content_type,
        body,
        headers,
    )
    .await
}

/// [`send_request`] przez `transport`, np. HTTP/2, w którym odpowiedź przed końcem ciała
/// (odmowa po `Content-Length`) nie zrywa żądania, jak w HTTP/1.
pub async fn send_request_with<T: ClientTransport>(
    transport: &T,
    guard: &Running,
    method: http::Method,
    path: &str,
    content_type: &str,
    body: ClientBody,
    headers: &[(&str, String)],
) -> Answer
where
    T::ResponseBody: http_body::Body<Data = Bytes>,
    <T::ResponseBody as http_body::Body>::Error: std::fmt::Debug,
{
    let mut request = Request::builder()
        .method(method)
        .uri(format!("{}{}", guard.uri(), &path[1..]))
        .header("content-type", content_type)
        .body(body)
        .unwrap();
    for (name, value) in headers {
        request.headers_mut().append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    let response = tokio::time::timeout(ANSWER, transport.send(request))
        .await
        .expect("the guard answers in time")
        .expect("the guard answers");
    let (parts, body) = response.into_parts();
    Answer {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes(),
    }
}

/// Nagłówki poprawnego wywołania `Say` z ciałem `body`.
pub fn signed(body: &[u8]) -> Vec<(&'static str, String)> {
    signed_with(&delegation(), body)
}

/// Nagłówki poprawnego wywołania `Say` z delegacją `delegation` i ciałem `body`.
pub fn signed_with(delegation: &[u8], body: &[u8]) -> Vec<(&'static str, String)> {
    vec![
        ("aura-delegation", call::encode_header(delegation)),
        (
            "aura-signature",
            Signature::new().header(SAY, delegation, body),
        ),
    ]
}

/// Ciało, które nigdy się nie kończy: wysyła `first` i czeka.
pub fn endless_body(first: &'static [u8]) -> ClientBody {
    let chunks = futures::stream::iter([Ok::<_, connectrpc::ConnectError>(
        http_body::Frame::data(Bytes::from_static(first)),
    )])
    .chain(futures::stream::pending());
    BodyExt::boxed(http_body_util::StreamBody::new(chunks))
}

/// Ciało `body`, które dochodzi, gdy przyjdzie znak z `go`.
pub fn gated_body(body: &'static [u8], go: tokio::sync::oneshot::Receiver<()>) -> ClientBody {
    let chunks = futures::stream::once(async move {
        go.await.expect("the test lets the body go");
        Ok::<_, connectrpc::ConnectError>(http_body::Frame::data(Bytes::from_static(body)))
    });
    BodyExt::boxed(http_body_util::StreamBody::new(chunks))
}

/// Ciało `body`, które dochodzi po `delay`.
pub fn late_body(body: &'static [u8], delay: Duration) -> ClientBody {
    let chunks = futures::stream::once(async move {
        tokio::time::sleep(delay).await;
        Ok::<_, connectrpc::ConnectError>(http_body::Frame::data(Bytes::from_static(body)))
    });
    BodyExt::boxed(http_body_util::StreamBody::new(chunks))
}

/// Ciało `body` w `parts` równych częściach, po jednej co `each`, pierwsza od razu.
pub fn paced_body(body: &'static [u8], parts: usize, each: Duration) -> ClientBody {
    let part = body.len().div_ceil(parts);
    let chunks = futures::stream::iter(body.chunks(part).enumerate()).then(move |(index, data)| {
        let wait = if index == 0 { Duration::ZERO } else { each };
        async move {
            tokio::time::sleep(wait).await;
            Ok::<_, connectrpc::ConnectError>(http_body::Frame::data(Bytes::from_static(data)))
        }
    });
    BodyExt::boxed(http_body_util::StreamBody::new(chunks))
}

/// Adres, z którym połączenie kończy się błędem od razu: port 0 na 127.0.0.1. Nikt na nim nie
/// słucha ani go nie zwiąże (związanie portu 0 daje inny port), więc nie trzeba go trzymać; jądro
/// odmawia od razu (Linux: connection refused, macOS: can't assign requested address).
pub fn refusing_address() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// Odmowa Connect: kod i powód na początku komunikatu.
pub fn refused(answer: &Answer, code: &str, reason: &str) {
    let (got_code, message) = answer.connect_error();
    assert_eq!(got_code, code, "{message}");
    assert!(
        message.starts_with(&format!("{reason}: ")),
        "want {reason}, got {message}"
    );
}

pub fn zosia_delegation() -> Vec<u8> {
    let now = now().seconds;
    delegation_of(5, &ZOSIA, now - 60, now + 3600)
}

/// Nagłówki z jawnym `Content-Length`.
pub fn with_length(
    mut headers: Vec<(&'static str, String)>,
    length: usize,
) -> Vec<(&'static str, String)> {
    headers.push(("content-length", length.to_string()));
    headers
}

/// Delegacja usługi 4 z jej najmu.
pub fn calling() -> Vec<u8> {
    service_delegation(4, &CALLER, INSTALLATION, CALLER_LEASE)
}
