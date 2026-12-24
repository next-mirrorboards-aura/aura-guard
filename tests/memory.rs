//! Strażnik mieści się w limicie, z którego policzył swoje granice (`src/memory.rs`): osobny proces
//! ze strażnikiem, na jednym wątku jak w komórce i na wielu jak przy usłudze wspólnej, z lekkim
//! klientem na własnym wątku jak w programie (`src/life.rs`), dostaje najpierw zryw nagłówków na
//! wszystkich strumieniach, z ciałem w jednej ramce i w wielu małych, potem największe ciała na
//! wszystkich połączeniach i w tym czasie śledzi aurę ze zbiorami po [`MAX_VALIDATORS`] walidatorów.
//! Test sprawdza, że nagłówki doszły, a strażnik w czasie obciążenia przeszedł przez kolejne bloki.
//! Ile pamięci zajął, mówi jądro, więc samą granicę sprawdza tylko Linux; gdzie indziej test pilnuje,
//! że strażnik przeżył i odpowiadał.
//!
//! Czas niczego tu nie rozstrzyga: zajęta maszyna robi to samo wolniej, więc test czeka na kolejne
//! kroki, a nie przez umówioną chwilę. Kończy go tylko strażnik, który przez [`STUCK`] stoi.
//!
//! Obciążenie biegnie tylko w budowie `--release` ([`UNOPTIMIZED`]):
//! `cargo test --release -p aura-guard --test memory`.

mod common;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use aura_chain_sdk::comet::{Fetch as _, HttpFetch};
use aura_chain_sdk::light::{Checkpoint, MAX_VALIDATORS};
use aura_chain_testing::blocks::{Chain, checkpoint};
use aura_chain_testing::node::Node;
use aura_chain_testing::vectors::staking;
use aura_guard::memory::{HEADERS, Plan, SMALLEST, STREAMS as MOST_STREAMS};
use aura_guard::state::{StateDir, StateKey};
use aura_guard::trust::{Follower, Following, Owner, Params};
use aura_guard::{Guard, Here, Settings};
use bytes::Bytes;
use connectrpc::client::{ClientTransport as _, HttpClient, full_body};
use ed25519_consensus::SigningKey;
use http::StatusCode;
use http_body_util::{BodyExt as _, Full};
use mirrorboards_chain_sdk::call;
use mirrorboards_chain_sdk::proof::Proven;
use tendermint::PublicKey;
use tendermint::block::CommitSig;
use tendermint::validator::{Info, Set};
use tendermint::vote::{self, Vote};
use tendermint_light_client_verifier::types::LightBlock;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use common::*;

/// Który proces testu to jest; bez tej zmiennej to zwykły przebieg testów.
const PROCESS: &str = "AURA_GUARD_TEST_MEMORY";
/// Najkrótszy czas obciążenia; trwa też, aż strażnik przejdzie pod nim kolejne bloki.
const LOAD: Duration = Duration::from_secs(5);
/// Punkt wejścia strażnika.
const ENTRY: u64 = 3;
/// Najwyższy blok; każdy zmienia cały zbiór walidatorów.
const BLOCKS: u64 = 48;
/// Tyle bloków powstaje przed obciążeniem; następne czekają na jego początek ([`LOADED`]), więc długi
/// zryw ich nie zużyje.
const BEFORE_LOAD: u64 = BLOCKS / 2;
/// Tym pytaniem test mówi węzłowi aury, że obciążenie trwa.
const LOADED: &str = "/loaded";
/// Po tylu bez następnego kroku test uznaje, że strażnik stanął.
const STUCK: Duration = Duration::from_secs(600);
/// Odstęp między blokami.
const BLOCK_TIME: Duration = Duration::from_millis(500);
/// Pamięć, którą plan zostawia na procesy z bibliotekami i wolumeny; pomiar zaczyna się po starcie
/// strażnika, więc jej nie obejmuje.
const STARTED: usize = 12 << 20;

/// Usługa, która trzyma całe ciało przez chwilę i odsyła je z powrotem. Liczy żądania, które dostała.
#[derive(Clone, Default)]
struct Slow(Arc<AtomicUsize>);

impl<B> tower_service::Service<http::Request<B>> for Slow
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::fmt::Debug,
{
    type Response = http::Response<Full<Bytes>>;
    type Error = std::convert::Infallible;
    type Future =
        std::pin::Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            let body = request
                .into_body()
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(http::Response::builder()
                .header("content-type", "application/proto")
                .body(Full::new(body))
                .unwrap())
        })
    }
}

/// Dowód parametrów staking, ten sam na każdej wysokości.
struct Staked(Proven);

impl Params for Staked {
    async fn params(&self, _: i64) -> Result<Proven, String> {
        Ok(self.0.clone())
    }
}

/// Klucze zbioru [`MAX_VALIDATORS`] walidatorów, innego dla parzystych i nieparzystych wysokości.
fn largest(height: u64) -> Vec<SigningKey> {
    (0..u16::try_from(MAX_VALIDATORS).unwrap())
        .map(|index| {
            let mut seed = [u8::try_from(height % 2).unwrap(); 32];
            seed[..2].copy_from_slice(&index.to_be_bytes());
            SigningKey::from(seed)
        })
        .collect()
}

/// Klucz publiczny walidatora z kluczem `key`.
fn public(key: &SigningKey) -> PublicKey {
    PublicKey::from_raw_ed25519(key.verification_key().as_bytes()).unwrap()
}

/// Zbiór walidatorów z kluczami `keys`.
fn set(keys: &[SigningKey]) -> Set {
    let validators = keys
        .iter()
        .map(|key| Info::new(public(key), vote::Power::from(50_u32)))
        .collect();
    Set::without_proposer(validators)
}

/// Blok `height` zbioru `keys` z następnym `next`, podpisany przez wszystkich. Testgen liczy klucze
/// od nowa przy każdym głosie, więc zbioru tej wielkości nie policzy.
fn block(
    aura: &Chain,
    height: u64,
    keys: &[SigningKey],
    next: &[SigningKey],
    app_hash: &[u8],
) -> LightBlock {
    let mut block = aura
        .blocks([height], |_| app_hash.to_vec())
        .remove(&height)
        .unwrap();
    let (now, next) = (set(keys), set(next));
    let header = &mut block.signed_header.header;
    header.validators_hash = now.hash();
    header.next_validators_hash = next.hash();
    let (chain, time) = (header.chain_id.clone(), header.time);
    let id = tendermint::block::Id {
        hash: header.hash(),
        part_set_header: tendermint::block::parts::Header::new(1, header.hash()).unwrap(),
    };
    let keys: HashMap<_, _> = keys
        .iter()
        .map(|key| (tendermint::account::Id::from(public(key)), key))
        .collect();
    let commit = &mut block.signed_header.commit;
    commit.block_id = id;
    commit.signatures = now
        .validators()
        .iter()
        .enumerate()
        .map(|(index, validator)| {
            let vote = Vote {
                vote_type: vote::Type::Precommit,
                height: commit.height,
                round: commit.round,
                block_id: Some(id),
                timestamp: Some(time),
                validator_address: validator.address,
                validator_index: vote::ValidatorIndex::try_from(u32::try_from(index).unwrap())
                    .unwrap(),
                // Bajty do podpisu go nie obejmują.
                signature: tendermint::Signature::new(vec![0; 64]).unwrap(),
                extension: vec![],
                extension_signature: None,
            };
            let bytes = vote::SignedVote::from_vote(vote, chain.clone())
                .unwrap()
                .sign_bytes();
            CommitSig::BlockIdFlagCommit {
                validator_address: validator.address,
                timestamp: time,
                signature: Some(keys[&validator.address].sign(&bytes).into()),
            }
        })
        .collect();
    LightBlock::new(block.signed_header, now, next, block.provider)
}

/// Proces węzła aury albo strażnika: uruchamia go [`Process::start`] z tej samej binarki. Zwykły
/// przebieg testów go pomija.
#[test]
fn a_process_of_the_test() {
    let Ok(given) = std::env::var(PROCESS) else {
        return;
    };
    let given: Vec<_> = given.split(' ').collect();
    let runtime = |mut threads: tokio::runtime::Builder| threads.enable_all().build().unwrap();
    let (one, many) = (
        tokio::runtime::Builder::new_current_thread,
        tokio::runtime::Builder::new_multi_thread,
    );
    match given[..] {
        ["aura"] => runtime(one()).block_on(answering()),
        ["one", ref rest @ ..] => runtime(one()).block_on(guarding(rest)),
        ["many", ref rest @ ..] => runtime(many()).block_on(guarding(rest)),
        _ => panic!("a process {given:?}"),
    }
}

/// Węzeł aury ze zbiorami po [`MAX_VALIDATORS`] walidatorów, innymi w każdym następnym bloku.
/// Następny blok ma [`BLOCK_TIME`] po tym, jak strażnik wziął ostatni, a od [`BEFORE_LOAD`] także
/// dopiero, gdy trwa obciążenie. Jest w osobnym procesie, bo sam zajmuje więcej niż strażnik.
async fn answering() {
    let staking = staking("unbonding of 21 days: the cap of 14 days");
    let aura = Chain::new(INSTALLATION, 1_800_000_000);
    let sets = [largest(0), largest(1)];
    let keys = |height: u64| &sets[usize::try_from(height % 2).unwrap()];
    let blocks: BTreeMap<_, _> = (ENTRY..=BLOCKS)
        .map(|height| {
            let (now, next) = (keys(height), keys(height + 1));
            (height, block(&aura, height, now, next, &staking.root))
        })
        .collect();
    let hash = hex::encode(checkpoint(&blocks[&ENTRY]).hash);
    let now = aura.after(BLOCKS, 1).unix_timestamp();
    let node = Rc::new(Node::new(aura, blocks, ENTRY));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("\nready {} {hash} {now}", listener.local_addr().unwrap());

    let loaded = Rc::new(Cell::new(false));
    let rising = async {
        for height in ENTRY..BLOCKS {
            let commit = format!("/commit?height={height}");
            while !node.asked().contains(&commit) || (height >= BEFORE_LOAD && !loaded.get()) {
                tokio::time::sleep(BLOCK_TIME / 20).await;
            }
            tokio::time::sleep(BLOCK_TIME).await;
            node.top.set(height + 1);
        }
        std::future::pending().await
    };
    let serving = async {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::task::spawn_local(answer(node.clone(), loaded.clone(), stream));
        }
    };
    tokio::task::LocalSet::new()
        .run_until(async {
            tokio::select! {
                () = rising => {}
                () = serving => {}
            }
        })
        .await;
}

/// Odpowiada na zapytania HTTP z `stream` jak CometBFT RPC węzła `node`; [`LOADED`] ustawia `loaded`.
async fn answer(node: Rc<Node>, loaded: Rc<Cell<bool>>, stream: TcpStream) {
    use tokio::io::AsyncBufReadExt as _;

    let mut stream = tokio::io::BufReader::new(stream);
    loop {
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if !matches!(stream.read_line(&mut request).await, Ok(1..)) {
                return;
            }
        }
        let path = request.split(' ').nth(1).unwrap();
        if path == LOADED {
            loaded.set(true);
            return;
        }
        let answer = (&*node).get(path, usize::MAX).await.unwrap();
        let head = format!(
            "HTTP/1.1 {} -\r\ncontent-length: {}\r\n\r\n",
            answer.status,
            answer.body.len()
        );
        let whole = [head.as_bytes(), &answer.body].concat();
        if stream.write_all(&whole).await.is_err() {
            return;
        }
    }
}

/// Strażnik: limit pamięci, adres usługi i to, co powiedział o sobie węzeł aury.
async fn guarding(given: &[&str]) {
    let [limit, upstream, aura, hash, now] = given[..] else {
        panic!("a guard with {given:?}");
    };
    let upstream = upstream.parse().unwrap();
    let aura = aura.parse().unwrap();
    let hash = hex::decode(hash).unwrap().try_into().unwrap();
    let now = Duration::from_secs(now.parse().unwrap());
    let state = tempfile::tempdir().unwrap();
    let (sender, mut latest) = tokio::sync::watch::channel(Err("not yet".to_owned()));
    // Jak w programie: lekki klient ma własny wątek i runtime, więc pobieranie i podpisy bloków nie
    // stoją w kolejce z wywołaniami.
    let (ended, light) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("aura-light".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let follower = Follower::new(
                HttpFetch::new(aura, PATIENCE),
                Staked(staking("unbonding of 21 days: the cap of 14 days").proven),
                Owner {
                    installation: INSTALLATION.to_owned(),
                    service_identity: TARGET.to_owned(),
                    here: Here::Lease(LEASE.to_owned()),
                },
                Following {
                    checkpoint: Checkpoint {
                        chain_id: INSTALLATION.to_owned(),
                        height: ENTRY,
                        hash,
                    },
                    operator: None,
                    delivered: None,
                    refresh: Duration::from_millis(50),
                    timeout: Duration::from_secs(30),
                },
                StateDir::open(state.path()).unwrap(),
                StateKey::new([0x5a; 32]),
                Arc::new(move || UNIX_EPOCH + now),
                sender,
            );
            let _ = ended.send(runtime.block_on(follower.run()).to_string());
        })
        .unwrap();

    let (_serving, stage) = tokio::sync::watch::channel(aura_guard::stage::Stage::Serving {
        instance: INSTANCE,
        token: token(),
        sequence: 1,
    });
    let guard = Guard::new(
        Settings {
            memory: Plan::of(limit.parse().unwrap(), MAX_CALLS).unwrap(),
            ..settings()
        },
        SharedChain(FakeChain::new()),
        upstream,
        aura_guard::listens::follow(upstream),
        stage,
        aura_guard::clock::GuardClock::new().as_clock(),
    );
    let server = bound().await;
    println!("\nready {}", server.local_addr());
    let limits = guard.limits();
    let serving = tokio::spawn(server.serve_http(guard, limits, std::future::pending()));
    let telling = async {
        loop {
            latest.changed().await.unwrap();
            if let Ok(header) = &*latest.borrow_and_update() {
                println!("at {}", header.height);
            }
        }
    };
    tokio::select! {
        ended = serving => panic!("the guard ended: {ended:?}"),
        ended = light => panic!("the light client ended: {ended:?}"),
        () = telling => {}
    }
}

/// Osobny proces testu; ginie razem z wartością.
struct Process {
    child: Child,
    /// Co powiedział o sobie, gdy był gotowy.
    ready: String,
    /// Wysokość aury, na której jest strażnik.
    height: Arc<AtomicU64>,
}

impl Process {
    /// Proces z `given` ([`a_process_of_the_test`]), gdy jest gotowy.
    fn start(given: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_process_of_the_test", "--nocapture"])
            .env(PROCESS, given)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok);
        let ready = lines
            .find_map(|line| line.strip_prefix("ready ").map(str::to_owned))
            .expect("the process ended before it was ready");
        let height = Arc::new(AtomicU64::new(0));
        let seen = height.clone();
        std::thread::spawn(move || {
            for line in lines {
                if let Some(at) = line.strip_prefix("at ") {
                    seen.store(at.parse().unwrap(), Ordering::Relaxed);
                }
            }
        });
        Self {
            child,
            ready,
            height,
        }
    }

    fn uri(&self) -> http::Uri {
        format!("http://{}", self.ready).parse().unwrap()
    }

    /// Wysyła procesowi sygnał `name`.
    fn signal(&self, name: &str) {
        let id = self.child.id().to_string();
        let sent = Command::new("kill")
            .args([&format!("-{name}"), &id])
            .status();
        assert!(sent.unwrap().success());
    }

    /// Pamięć procesu, której jądro nie może oddać; poza Linuksem nieznana.
    fn held(&self) -> Option<usize> {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).ok()?;
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix("RssAnon:"))?;
        let kib: usize = line.trim().strip_suffix(" kB")?.parse().ok()?;
        Some(kib * 1024)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Na każdym z `connections` połączeń z `guard` wszystkie strumienie naraz: krótkie nagłówki przy
/// granicy i początek ciała w ramkach `body` po tyle bajtów, bez podpisu. Strażnik w tym czasie stoi, jak przy wyczerpanym czasie
/// procesora, więc budzi się z całym zrywem. Oddaje, ile żądań sam odrzucił: tyle nagłówków
/// przyjął, bo za duże odrzuca biblioteka HTTP, bez treści odmowy. Żądania, o których strażnik powiedział,
/// że ich nie przyjął, idą jeszcze raz nowym połączeniem.
async fn burst(guard: &Process, connections: usize, body: (usize, usize)) -> usize {
    let open: Vec<_> = futures::future::join_all((0..connections).map(|_| connection(guard))).await;
    let head = frames::head(SAY, &frames::short_fields(SAY, HEADERS));
    let requests = |count: u32| -> Vec<u8> {
        (0..count)
            .flat_map(|index| {
                let stream = 1 + 2 * index;
                let body = frames::frame(0, 0, stream, &vec![b' '; body.1]).repeat(body.0);
                [frames::headers(stream, &head), body].concat()
            })
            .collect()
    };
    let all = requests(MOST_STREAMS);
    guard.signal("STOP");
    let sent: Vec<_> = open
        .into_iter()
        .map(|stream| {
            let mut stream = stream.into_std().unwrap();
            stream.set_nonblocking(false).unwrap();
            let all = all.clone();
            std::thread::spawn(move || {
                stream.write_all(&all).unwrap();
                stream
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    guard.signal("CONT");
    let requests = &requests;
    let answered = sent.into_iter().map(|sent| async move {
        let stream = tokio::task::spawn_blocking(|| sent.join().unwrap())
            .await
            .unwrap();
        stream.set_nonblocking(true).unwrap();
        let stream = TcpStream::from_std(stream).unwrap();
        let refused = refusals(stream, MOST_STREAMS).await;
        let left = MOST_STREAMS - refused;
        if left == 0 {
            return refused;
        }
        let mut stream = connection(guard).await;
        stream.write_all(&requests(left)).await.unwrap();
        refused + refusals(stream, left).await
    });
    let refused: u32 = futures::future::join_all(answered).await.into_iter().sum();
    refused as usize
}

/// Połączenie z `guard`, na którym strażnik powiększył już okno: ciała wysłane wcześniej mogłyby się
/// nie zmieścić w tym, od którego HTTP/2 zaczyna (RFC 9113, 6.9.2).
async fn connection(guard: &Process) -> TcpStream {
    // Połączenie, które nie doczekało się miejsca, strażnik kończy, a następne czeka od nowa.
    let ready = async {
        loop {
            let mut stream = TcpStream::connect(&guard.ready).await.unwrap();
            let _ = stream.write_all(&frames::preface()).await;
            while let Some((kind, ..)) = frames::next(&mut stream).await {
                if kind == 8 {
                    return stream;
                }
            }
        }
    };
    tokio::time::timeout(STUCK, ready)
        .await
        .expect("the guard opens a connection")
}

/// Ile z `count` żądań wysłanych połączeniem `stream` strażnik odrzucił.
///
/// Strażnik może w tym czasie poprosić o zamknięcie, bo między odmowami połączenie jest bezczynne,
/// a na miejsce czeka inne. Prosi ramką `GOAWAY` bez granicy i ramką `PING`, a po odpowiedzi na nią
/// drugą ramką `GOAWAY` podaje ostatnie żądanie, które przyjął (RFC 9113, 6.8). Każde do tego numeru
/// musi dostać odpowiedź, a połączenie wolno zamknąć tylko bez błędu.
async fn refusals(mut stream: TcpStream, count: u32) -> u32 {
    let mut waiting: BTreeSet<u32> = (0..count).map(|index| 1 + 2 * index).collect();
    let mut goodbyes = Vec::new();
    while !waiting.is_empty() || !goodbyes.is_empty() {
        let next = tokio::time::timeout(STUCK, frames::next(&mut stream)).await;
        let Some((kind, id, payload)) = next.expect("the guard answers") else {
            break;
        };
        match kind {
            0 if payload.starts_with(b"{\"code\"") => {
                waiting.remove(&id);
            }
            6 => {
                // Połączenie, które się już skończyło, pokaże następny odczyt.
                let _ = stream.write_all(&frames::frame(6, 1, 0, &payload)).await;
            }
            7 => {
                let number =
                    |at: usize| u32::from_be_bytes(payload[at..at + 4].try_into().unwrap());
                let (last, code) = (number(0), number(4));
                println!("GOAWAY: last stream {last}, code {code}, no answer yet: {waiting:?}");
                assert_eq!(code, 0, "the guard ends a connection with an error");
                goodbyes.push(last);
            }
            _ => {}
        }
    }
    assert!(
        goodbyes.first().is_none_or(|last| *last == u32::MAX >> 1),
        "the first GOAWAY already has a bound: {goodbyes:?}"
    );
    let accepted = goodbyes.last().copied().unwrap_or(u32::MAX);
    assert!(
        waiting.iter().all(|stream| *stream > accepted),
        "no answer to {waiting:?}, GOAWAY {goodbyes:?}"
    );
    count - u32::try_from(waiting.len()).unwrap()
}

/// Jeden dzwoniący: do końca obciążenia (`over`) w kółko wywołuje `Say` z największym ciałem i czyta
/// odpowiedź po `wait`. Liczy w `passed`, ile razy przeszedł.
async fn call(
    uri: http::Uri,
    delegation: Option<Vec<u8>>,
    wait: Duration,
    over: Arc<AtomicBool>,
    passed: Arc<AtomicUsize>,
) {
    let client = HttpClient::plaintext_http2_only();
    let body = Bytes::from(vec![7; aura_guard::MAX_MESSAGE_BYTES]);
    while !over.load(Ordering::Relaxed) {
        let mut request = http::Request::post(format!("{uri}{}", &SAY[1..]))
            .header("content-type", "application/proto")
            .header("connect-protocol-version", "1")
            .header("x-long", "a".repeat(HEADERS / 4));
        if let Some(delegation) = &delegation {
            request = request
                .header("aura-delegation", call::encode_header(delegation))
                .header(
                    "aura-signature",
                    Signature::new().header(SAY, delegation, &body),
                );
        }
        let request = request.body(full_body(body.clone())).unwrap();
        let answer = tokio::time::timeout(PATIENCE, client.send(request)).await;
        if let Ok(Ok(answer)) = answer
            && answer.status() == StatusCode::OK
        {
            tokio::time::sleep(wait).await;
            if let Ok(whole) = answer.into_body().collect().await
                && whole.to_bytes() == body
            {
                passed.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            // Kto po odmowie ponawia bez przerwy, na zajętej maszynie zabiera czas tym, którzy przeszli.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Najwięcej pamięci, którą strażnik z limitem `limit` zajął pod obciążeniem ponad to, z czym
/// wystartował.
async fn loaded(threads: &'static str, limit: usize) {
    let server = bound().await;
    let upstream = server.local_addr();
    let slow = Slow::default();
    let done = slow.0.clone();
    let service = tokio::spawn(server.serve_http(slow, SERVICE_LIMITS, std::future::pending()));
    let (aura, guard) = tokio::task::spawn_blocking(move || {
        let aura = Process::start("aura");
        let guard = Process::start(&format!("{threads} {limit} {upstream} {}", aura.ready));
        (aura, Arc::new(guard))
    })
    .await
    .unwrap();
    let before = guard.held();
    let entered = async {
        while guard.height.load(Ordering::Relaxed) < ENTRY {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(STUCK, entered)
        .await
        .expect("the guard enters aura");
    let peak = Arc::new(AtomicUsize::new(0));
    let watching = {
        let (guard, peak) = (guard.clone(), peak.clone());
        tokio::spawn(async move {
            while let Some(held) = guard.held() {
                peak.fetch_max(held, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };

    let connections = Plan::of(limit, MAX_CALLS).unwrap().connections;
    // Ciało w jednej ramce, a potem w tylu najkrótszych i w tylu 128-bajtowych, ile znosi połączenie:
    // ostatnie zajmują w bibliotece HTTP/2 najwięcej.
    for body in [
        (1, 16 << 10),
        (1_000 / MOST_STREAMS as usize, 1),
        (126, 128),
    ] {
        let refused = burst(&guard, connections, body).await;
        assert_eq!(refused, connections * MOST_STREAMS as usize);
        assert_eq!(
            done.load(Ordering::Relaxed),
            0,
            "the service does no request without a signature"
        );
        if let Some(before) = before {
            let most = peak.load(Ordering::Relaxed) - before;
            println!(
                "a burst of {refused} requests held {} bytes each",
                most / refused
            );
        }
        // Zamknięte połączenia oddają miejsca.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    let entered = guard.height.load(Ordering::Relaxed);
    let over = Arc::new(AtomicBool::new(false));
    let now = now().seconds;
    let known = [(1, MANIA), (5, ZOSIA), (7, TEAM)]
        .map(|(identity, key)| delegation_of(identity, &key, now - 60, now + 3600));
    // Dwa połączenia zostają na zapas.
    let connections = connections.min(112);
    // Przy pełnych pulach pojedynczy dzwoniący może dostać same odmowy, ale tożsamość nie.
    let by_identity: [Arc<AtomicUsize>; 4] = std::array::from_fn(|_| Arc::default());
    let callers = (0..connections - 2).map(|index| {
        let wait = Duration::from_millis(if index % 2 == 0 { 0 } else { 300 });
        let delegation = (index % 4 != 3).then(|| known[index % 4].clone());
        let passed = by_identity[index % 4].clone();
        tokio::spawn(call(guard.uri(), delegation, wait, over.clone(), passed))
    });
    let callers: Vec<_> = callers.collect();
    let node = aura.ready.split(' ').next().unwrap();
    let mut told = TcpStream::connect(node).await.unwrap();
    let request = format!("GET {LOADED} HTTP/1.1\r\n\r\n");
    told.write_all(request.as_bytes()).await.unwrap();
    // Zajęta maszyna potrzebuje więcej czasu na te same bloki i wywołania, więc obciążenie na nie
    // czeka.
    tokio::time::sleep(LOAD).await;
    let follows = async {
        while guard.height.load(Ordering::Relaxed) < entered + 3
            || by_identity[..3]
                .iter()
                .any(|passed| passed.load(Ordering::Relaxed) == 0)
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    if tokio::time::timeout(STUCK, follows).await.is_err() {
        panic!(
            "the guard follows aura and serves every identity under the load: block {} after {entered}, \
             passed {by_identity:?}",
            guard.height.load(Ordering::Relaxed)
        );
    }
    over.store(true, Ordering::Relaxed);
    for caller in callers {
        caller.await.unwrap();
    }
    watching.abort();
    let _ = watching.await;
    service.abort();

    drop(aura);
    let mut guard = Arc::into_inner(guard).expect("only the test holds the guard");
    assert!(
        guard.child.try_wait().unwrap().is_none(),
        "the guard still runs"
    );
    assert_eq!(
        by_identity[3].load(Ordering::Relaxed),
        0,
        "nobody passes without a signature"
    );
    if let Some(before) = before {
        let peak = peak.load(Ordering::Relaxed);
        let plan = Plan::of(limit, MAX_CALLS).unwrap();
        println!(
            "a guard of {limit} bytes on {threads}: {before} at start, {peak} at most, {plan:?}"
        );
        // Bufory gniazd trzyma jądro, więc nie ma ich w pamięci procesu.
        let sockets = plan.connections * 4 * SOCKET;
        let most = limit / 100 * 85 - STARTED - sockets;
        assert!(peak - before <= most, "{} over {most}", peak - before);
    }
}

/// Bufor gniazda z `src/memory.rs`.
const SOCKET: usize = 32 << 10;

/// Dlaczego obciążenie nie biegnie bez `--release`: skróty i podpisy bez optymalizacji są tak wolne,
/// że o wyniku decyduje procesor, a nie pamięć strażnika.
const UNOPTIMIZED: &str = "without --release the hashes and signatures of the guard are so slow that \
    the load measures the processor, not the memory: \
    cargo test --release -p aura-guard --test memory";

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(
    debug_assertions,
    ignore = "needs --release: cargo test --release -p aura-guard --test memory"
)]
async fn the_guard_stays_within_the_memory_it_was_given() {
    let optimized = !cfg!(debug_assertions);
    assert!(optimized, "{UNOPTIMIZED}");
    for threads in ["one", "many"] {
        loaded(threads, SMALLEST).await;
        loaded(threads, 4 * SMALLEST).await;
    }
}
