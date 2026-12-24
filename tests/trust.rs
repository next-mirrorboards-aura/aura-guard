//! Lekki klient strażnika (FW-296) na łańcuchu z tendermint-testgen, podpisanym prawdziwymi
//! kluczami ed25519, z AppHash z wektorów parametrów staking (`aura-chain-sdk`,
//! `testdata/light/staking.json`), na atrapie CometBFT RPC; czas tokio jest wstrzymany, więc
//! odstępy odświeżeń mijają od razu.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, UNIX_EPOCH};

use aura_chain_sdk::checkpoint::{self as delivery, Delivered, OperatorKey};
use aura_chain_sdk::light::Checkpoint;
use aura_chain_testing::blocks::{Chain, checkpoint, corrupt, validators};
use aura_chain_testing::node::Node;
use aura_chain_testing::vectors::staking;
use aura_guard::Here;
use aura_guard::clock::Clock;
use aura_guard::state::{StateDir, StateKey};
use aura_guard::trust::{
    Follower, Following, Header, Latest, MAX_TRUST_FILE_BYTES, Owner, Params, SAVE_STEP,
    TRUST_FILE, TRUST_LABEL, TrustError,
};
use hmac::{Hmac, Mac as _};
use mirrorboards_chain_sdk::proof::Proven;
use serde_json::json;
use sha2::Sha256;
use tendermint::Time;
use tendermint_light_client_verifier::types::LightBlock;
use tendermint_testgen::Validator;

const CHAIN: &str = "aura-guard-test";
const SERVICE: &str = "mania/echo";
const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
/// Czas bloku 1 w sekundach od epoki; kolejne bloki co 5 s.
const START: i64 = 1_800_000_000;
const DAY: i64 = 24 * 60 * 60;
const REFRESH: Duration = Duration::from_secs(3);
/// Okres odwiązania 21 dni: okres zaufania 14 dni.
const DAYS_21: &str = "unbonding of 21 days: the cap of 14 days";
/// Okres odwiązania 6 dni: okres zaufania 4 dni.
const DAYS_6: &str = "unbonding of 6 days: 4 days";

fn aura() -> Chain {
    Chain::new(CHAIN, START)
}

fn time(height: u64) -> Time {
    aura().time(height)
}

/// Chwila `seconds` po bloku `height`.
fn after(height: u64, seconds: i64) -> Time {
    aura().after(height, seconds)
}

/// Blok `height` zbioru `vals` z następnym `next` i AppHash `app_hash`, podpisany przez
/// `signers`.
fn block(
    height: u64,
    vals: &[Validator],
    next: &[Validator],
    signers: &[Validator],
    app_hash: &[u8],
) -> LightBlock {
    aura().block(height, vals, next, signers, Some(app_hash))
}

/// Bloki `heights` jednego zbioru trzech walidatorów, wszystkie z AppHash `root`.
fn chain(heights: impl IntoIterator<Item = u64>, root: &[u8]) -> BTreeMap<u64, LightBlock> {
    aura().blocks(heights, |_| root.to_vec())
}

/// Parametry staking aury: dowód, który daje węzeł, i wysokości, o które pytano.
#[derive(Clone)]
struct Staked(Arc<Mutex<Asked>>);

/// Odpowiedź węzła o parametry i wysokości, o które pytano.
struct Asked {
    proof: Result<Proven, String>,
    heights: Vec<i64>,
    /// Węzeł nie odpowiada wcale.
    hangs: bool,
}

impl Staked {
    fn give(&self, proof: Result<Proven, String>) {
        self.0.lock().unwrap().proof = proof;
    }

    fn asked(&self) -> Vec<i64> {
        self.0.lock().unwrap().heights.clone()
    }
}

impl Params for Staked {
    async fn params(&self, height: i64) -> Result<Proven, String> {
        let (proof, hangs) = {
            let mut state = self.0.lock().unwrap();
            state.heights.push(height);
            (state.proof.clone(), state.hangs)
        };
        if hangs {
            std::future::pending::<()>().await;
        }
        proof
    }
}

/// Zegar strażnika w sekundach od epoki, ustawiany przez test.
#[derive(Clone)]
struct Now(Arc<AtomicI64>);

impl Now {
    fn set(&self, time: Time) {
        self.0.store(
            i64::try_from(time.unix_timestamp_nanos() / 1_000_000_000).unwrap(),
            Ordering::SeqCst,
        );
    }

    fn clock(&self) -> Clock {
        let now = Arc::clone(&self.0);
        Arc::new(move || {
            UNIX_EPOCH + Duration::from_secs(u64::try_from(now.load(Ordering::SeqCst)).unwrap())
        })
    }
}

struct Test {
    node: Node,
    staked: Staked,
    now: Now,
    root: Vec<u8>,
    /// Dowód parametrów staking względem `root`.
    proven: Proven,
    /// Klucz stanu strażnika.
    key: [u8; 32],
    /// Klucz operatora z koperty i punkt z dostawy; bez nich, póki test ich nie ustawi.
    operator: Option<OperatorKey>,
    delivered: Option<Delivered>,
    dir: tempfile::TempDir,
}

/// Tag HMAC-SHA256 pliku stanu kluczem `key`: etykieta i stan, liczony tu niezależnie od strażnika.
fn tag(key: &[u8; 32], state: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(TRUST_LABEL);
    mac.update(state);
    mac.finalize().into_bytes().to_vec()
}

/// Plik stanu: etykieta, tag kluczem `key`, stan.
fn sealed(key: &[u8; 32], state: &serde_json::Value) -> Vec<u8> {
    let state = serde_json::to_vec(state).unwrap();
    [TRUST_LABEL, &tag(key, &state), &state].concat()
}

/// Punkt kontrolny w pliku stanu.
fn point(checkpoint: &Checkpoint) -> serde_json::Value {
    json!({"height": checkpoint.height, "hash": hex::encode(checkpoint.hash)})
}

/// Punkt kontrolny, którego nie ma na żadnym łańcuchu testu: plik z nim tylko wskazuje wysokość.
fn elsewhere() -> Checkpoint {
    Checkpoint {
        chain_id: CHAIN.to_owned(),
        height: 1,
        hash: [0xee; 32],
    }
}

impl Test {
    /// Łańcuch `blocks` (AppHash z wektora `unbonding`) do wysokości `top`; zegar sekundę po
    /// bloku `top`.
    fn new(blocks: BTreeMap<u64, LightBlock>, top: u64, unbonding: &str) -> Self {
        Logs::install();
        let staking = staking(unbonding);
        let proven = staking.proven.clone();
        let now = Now(Arc::new(AtomicI64::new(0)));
        now.set(after(top, 1));
        Self {
            node: Node::new(aura(), blocks, top),
            staked: Staked(Arc::new(Mutex::new(Asked {
                proof: Ok(staking.proven),
                heights: Vec::new(),
                hangs: false,
            }))),
            now,
            root: staking.root,
            proven,
            key: [0x5a; 32],
            operator: None,
            delivered: None,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn checkpoint(&self, height: u64) -> Checkpoint {
        checkpoint(&self.node.blocks.borrow()[&height])
    }

    /// Lekki klient instalacji z punktem `checkpoint` i jego kanał nagłówków.
    fn follower(&self, checkpoint: Checkpoint) -> (Follower<&Node, Staked>, Latest) {
        self.follower_within(checkpoint, Duration::from_secs(30))
    }

    /// Lekki klient z terminem aktualizacji `timeout`.
    fn follower_within(
        &self,
        checkpoint: Checkpoint,
        timeout: Duration,
    ) -> (Follower<&Node, Staked>, Latest) {
        let (sender, latest) = tokio::sync::watch::channel(Err("not yet".to_owned()));
        let follower = Follower::new(
            &self.node,
            self.staked.clone(),
            Owner {
                installation: self.node.chain.id.clone(),
                service_identity: SERVICE.to_owned(),
                here: Here::Lease(LEASE.to_owned()),
            },
            Following {
                checkpoint,
                operator: self.operator,
                delivered: self.delivered.clone(),
                refresh: REFRESH,
                timeout,
            },
            StateDir::open(self.dir.path()).unwrap(),
            StateKey::new(self.key),
            self.now.clock(),
            sender,
        );
        (follower, latest)
    }

    fn header(&self, height: u64) -> Header {
        Header {
            chain_id: CHAIN.to_owned(),
            height,
            time: time(height).unix_timestamp_nanos(),
            hash: self.checkpoint(height).hash,
            app_hash: self.root.clone(),
        }
    }

    /// Stan spod tagu pliku stanu; tag musi być ważny kluczem testu.
    fn file(&self) -> serde_json::Value {
        let data = std::fs::read(self.dir.path().join(TRUST_FILE)).unwrap();
        let rest = data
            .strip_prefix(TRUST_LABEL)
            .expect("the label of the trust state");
        let (sealed, state) = rest.split_at(32);
        assert_eq!(sealed, tag(&self.key, state), "the tag of the trust state");
        serde_json::from_slice(state).unwrap()
    }

    /// Plik stanu `state` z tagiem kluczem testu.
    fn write_file(&self, state: &serde_json::Value) {
        self.write_bytes(&sealed(&self.key, state));
    }

    fn write_bytes(&self, data: &[u8]) {
        std::fs::write(self.dir.path().join(TRUST_FILE), data).unwrap();
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.dir.path().join(TRUST_FILE)).unwrap()
    }

    /// Wysokość bloku w pliku stanu; jego skrót to skrót bloku tej wysokości na łańcuchu węzła.
    fn saved(&self) -> u64 {
        let block: LightBlock = serde_json::from_value(self.file()["block"].clone()).unwrap();
        let point = checkpoint(&block);
        assert_eq!(point.hash, self.checkpoint(point.height).hash);
        point.height
    }

    /// Stan tej instalacji z blokiem `block` zapisany przy punkcie `checkpoint`, z dowodem
    /// parametrów testu.
    fn state(&self, block: &LightBlock, checkpoint: &Checkpoint) -> serde_json::Value {
        json!({
            "installation": CHAIN,
            "service_identity": SERVICE,
            "lease": LEASE,
            "place": "",
            "checkpoint": point(checkpoint),
            "block": block,
            "params": {
                "value": hex::encode(&self.proven.value),
                "ops": self.proven.ops.iter().map(|op| json!({
                    "kind": op.kind,
                    "key": hex::encode(&op.key),
                    "data": hex::encode(&op.data),
                })).collect::<Vec<_>>(),
            },
        })
    }

    /// Plik stanu tej instalacji z blokiem `block` zapisany przy innym punkcie ([`elsewhere`]):
    /// tylko wskazuje wysokość.
    fn save(&self, block: &LightBlock) {
        self.write_file(&self.state(block, &elsewhere()));
    }
}

/// Biegnie `follower`, aż skończy `script`; koniec klienta przed nim to błąd testu.
async fn with<T>(follower: Follower<&Node, Staked>, script: impl Future<Output = T>) -> T {
    let run = pin!(follower.run());
    let script = pin!(script);
    tokio::select! {
        biased;
        done = script => done,
        fatal = run => panic!("the light client ended: {fatal}"),
    }
}

/// `script` obok klienta, który biegnie dalej po nim.
async fn with_running<T>(
    run: &mut std::pin::Pin<&mut impl Future<Output = TrustError>>,
    script: impl Future<Output = T>,
) -> T {
    let script = pin!(script);
    tokio::select! {
        biased;
        done = script => done,
        fatal = run.as_mut() => panic!("the light client ended: {fatal}"),
    }
}

/// Błąd, z którym klient kończy (w godzinie wstrzymanego czasu).
async fn fatal(follower: Follower<&Node, Staked>) -> TrustError {
    tokio::time::timeout(Duration::from_secs(3600), follower.run())
        .await
        .expect("the light client ends")
}

/// Pierwszy stan kanału, który spełnia `what`.
async fn until(
    latest: &mut Latest,
    what: impl Fn(&Result<Header, String>) -> bool,
) -> Result<Header, String> {
    tokio::time::timeout(Duration::from_secs(3600), async {
        loop {
            {
                let now = latest.borrow_and_update();
                if what(&now) {
                    return now.clone();
                }
            }
            latest.changed().await.unwrap();
        }
    })
    .await
    .expect("the light client reaches the state")
}

/// Czeka, aż ledger dostanie nagłówek wysokości `height`.
async fn reach(latest: &mut Latest, height: u64) -> Header {
    until(latest, at(height)).await.unwrap()
}

fn at(height: u64) -> impl Fn(&Result<Header, String>) -> bool {
    move |latest| matches!(latest, Ok(header) if header.height == height)
}

fn trusted(latest: &Result<Header, String>) -> bool {
    latest.is_ok()
}

#[tokio::test(start_paused = true)]
async fn the_guard_enters_at_its_checkpoint_and_follows_aura() {
    let t = Test::new(chain(1..=12, &staking(DAYS_21).root), 5, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(3)));
        assert_eq!(until(&mut latest, at(5)).await, Ok(t.header(5)));
        t.node.top.set(12);
        t.now.set(after(12, 1));
        assert_eq!(until(&mut latest, at(12)).await, Ok(t.header(12)));
    })
    .await;
    // Okres zaufania z dowodu na h−1 każdego nagłówka, który poszedł do ledgera.
    assert_eq!(t.staked.asked(), [2, 4, 11]);
    assert_eq!(t.node.asked()[0], "/commit?height=3");
    // Na dysku punkt wejścia: 12 to mniej niż SAVE_STEP bloków wyżej.
    assert_eq!(t.saved(), 3);
}

/// Restart z tym samym punktem wstaje z zapisanego stanu (FW-302): bez bloku punktu i bez pytania
/// o parametry, z okresem z zapisanego dowodu.
#[tokio::test(start_paused = true)]
async fn a_restart_with_the_same_checkpoint_comes_back_from_its_saved_state() {
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &staking(DAYS_21).root), top, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;
    assert_eq!(t.saved(), top);
    assert_eq!(t.file()["checkpoint"], point(&t.checkpoint(3)));

    t.node.forget();
    let params = t.staked.asked().len();
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(top)));
    })
    .await;
    let asked = t.node.asked();
    assert!(
        asked.iter().all(|path| !path.starts_with("/commit")),
        "{asked:?}"
    );
    assert_eq!(t.staked.asked().len(), params);
}

/// Restart z innym punktem wchodzi od niego, a zapisany stan tylko wskazuje wysokość: zwykła
/// aktualizacja od punktu musi dojść tam do zapisanego skrótu.
#[tokio::test(start_paused = true)]
async fn a_restart_with_another_checkpoint_enters_at_it_and_finds_the_saved_header_on_its_chain() {
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &staking(DAYS_21).root), top, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;
    assert_eq!(t.saved(), top);

    t.node.forget();
    let (follower, mut latest) = t.follower(t.checkpoint(4));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(top)));
    })
    .await;
    let asked = t.node.asked();
    assert_eq!(asked[0], "/commit?height=4");
    assert!(
        asked.contains(&format!("/commit?height={top}")),
        "{asked:?}"
    );
    // Zapis zaraz po wejściu niesie nowy punkt.
    assert_eq!(t.file()["checkpoint"], point(&t.checkpoint(4)));
    assert_eq!(t.saved(), top);
}

/// Plik z innym punktem na tej samej wysokości co punkt koperty (inny skrót) nie jest punktem
/// wejścia: punkt porównuje się w całości, nie samą wysokością.
#[tokio::test(start_paused = true)]
async fn a_saved_state_of_another_checkpoint_at_the_same_height_only_names_a_height() {
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &staking(DAYS_21).root), top, DAYS_21);
    let other = Checkpoint {
        hash: [0xee; 32],
        ..t.checkpoint(3)
    };
    t.write_file(&t.state(&t.node.blocks.borrow()[&top], &other));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(top)));
    })
    .await;
    let asked = t.node.asked();
    assert_eq!(asked[0], "/commit?height=3");
    assert!(
        asked.contains(&format!("/commit?height={top}")),
        "{asked:?}"
    );
    assert_eq!(t.file()["checkpoint"], point(&t.checkpoint(3)));
}

/// Okres zaufania pliku to okres z zapisanego dowodu względem AppHash zapisanego bloku: dowód
/// odwiązania 6 dni daje 4 dni, więc plik 5 dni po bloku wygasa (i punkt razem z nim), a dowód
/// innego korzenia nie przechodzi i plik jest pominięty.
#[tokio::test(start_paused = true)]
async fn the_trust_period_of_a_saved_state_is_that_of_its_saved_proof() {
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &staking(DAYS_6).root), top, DAYS_6);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;
    assert_eq!(t.saved(), top);
    t.now.set(after(top, 5 * DAY));
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Expired { height: 3 }),
        "{error}"
    );

    // Dowód innego korzenia: plik pominięty, wejście od punktu, nowy zapis.
    let mut state = t.file();
    let other = staking(DAYS_21).proven;
    state["params"] = json!({
        "value": hex::encode(&other.value),
        "ops": other.ops.iter().map(|op| json!({
            "kind": op.kind,
            "key": hex::encode(&op.key),
            "data": hex::encode(&op.data),
        })).collect::<Vec<_>>(),
    });
    t.write_file(&state);
    t.now.set(after(top, 1));
    t.node.forget();
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;
    assert_eq!(t.node.asked()[0], "/commit?height=3");
    assert_eq!(
        t.file()["params"]["value"],
        json!(hex::encode(&t.proven.value))
    );
}
/// Plik stanu nigdy nie jest punktem zaufania (W2): nagłówek z pliku, którego nie ma na łańcuchu od
/// punktu, zatrzymuje start, choć jego blok jest podpisany przez swój zbiór.
#[tokio::test(start_paused = true)]
async fn a_saved_header_that_is_not_on_the_chain_of_the_checkpoint_stops_the_guard() {
    let root = staking(DAYS_21).root;
    let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
    let others = validators(&["x", "y", "z"]);
    t.save(&block(5, &others, &others, &others, &root));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(&error, TrustError::Conflict { height: 5, reason } if reason.contains("the saved trust state")),
        "{error}"
    );
    let refusal = until(&mut latest, |latest| latest.is_err())
        .await
        .unwrap_err();
    assert!(refusal.contains("conflicts"), "{refusal}");

    // Plik wyżej niż łańcuch węzła: bez zaufania, z powodem, aż węzeł dojdzie do tej wysokości.
    t.save(&block(9, &others, &others, &others, &root));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.contains("/commit?height=9"))
        })
        .await
        .unwrap_err();
        assert!(
            refusal.starts_with("no trusted aura header yet"),
            "{refusal}"
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_saved_header_below_the_checkpoint_changes_nothing() {
    let t = Test::new(chain(1..=10, &staking(DAYS_21).root), 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
    })
    .await;
    assert_eq!(t.saved(), 3);

    t.node.top.set(10);
    t.now.set(after(10, 1));
    t.node.forget();
    let (follower, mut latest) = t.follower(t.checkpoint(8));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(8)));
        reach(&mut latest, 10).await;
    })
    .await;
    assert_eq!(t.node.asked()[0], "/commit?height=8");
}

/// Zapisany stan z innym punktem na wysokości punktu z koperty z innym skrótem: łańcuch punktu
/// przeczy temu, któremu strażnik ufał (FW-302).
#[tokio::test(start_paused = true)]
async fn a_saved_header_at_the_height_of_the_checkpoint_with_another_hash_stops_the_guard() {
    let root = staking(DAYS_21).root;
    let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
    let others = validators(&["x", "y", "z"]);
    t.save(&block(3, &others, &others, &others, &root));
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(&error, TrustError::Conflict { height: 3, .. }),
        "{error}"
    );
}
#[tokio::test(start_paused = true)]
async fn a_checkpoint_that_is_not_the_header_of_its_height_stops_the_guard() {
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 5, DAYS_21);
    let wrong = Checkpoint {
        hash: t.checkpoint(4).hash,
        ..t.checkpoint(3)
    };
    let (follower, mut latest) = t.follower(wrong);
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Conflict { height: 3, .. }),
        "{error}"
    );
    assert!(until(&mut latest, |latest| latest.is_err()).await.is_err());
    assert!(!t.dir.path().join(TRUST_FILE).exists());
}

#[tokio::test(start_paused = true)]
async fn a_checkpoint_past_its_proven_trust_period_stops_the_guard() {
    // 5 dni: w oknie wejścia (14 dni), ale poza okresem z dowodu (4 dni).
    let t = Test::new(chain(1..=5, &staking(DAYS_6).root), 5, DAYS_6);
    t.now.set(after(3, 5 * DAY));
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Expired { height: 3 }),
        "{error}"
    );
    assert_eq!(t.staked.asked(), [2]);

    // 15 dni: poza oknem wejścia, bez pytania o parametry. Zapisany nagłówek wyżej, w okresie
    // zaufania, ale z innym punktem niczego nie ratuje.
    let blocks = chain((1..=5).chain([300_000]), &staking(DAYS_21).root);
    let t = Test::new(blocks, 300_000, DAYS_21);
    t.save(&t.node.blocks.borrow()[&300_000]);
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Expired { height: 3 }),
        "{error}"
    );
    assert_eq!(t.staked.asked(), Vec::<i64>::new());
}

#[tokio::test(start_paused = true)]
async fn the_trust_expires_after_the_proven_period_and_the_ledger_is_told_so() {
    let t = Test::new(chain(1..=5, &staking(DAYS_6).root), 3, DAYS_6);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    let mut run = pin!(follower.run());
    with_running(&mut run, async {
        reach(&mut latest, 3).await;
        t.now.set(after(3, 3 * DAY));
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        t.now.set(after(3, 4 * DAY + 10));
    })
    .await;
    // Wygasłe zaufanie to koniec lekkiego klienta (M5): strażnik odmawia na zawsze.
    let lapsed = tokio::time::timeout(Duration::from_secs(3600), run)
        .await
        .expect("the light client ends");
    assert!(
        matches!(lapsed, TrustError::Lapsed { height: 3 }),
        "{lapsed}"
    );
    let refusal = latest.borrow().clone().unwrap_err();
    assert!(
        refusal.contains("expired") && refusal.contains("fresh checkpoint"),
        "{refusal}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_header_without_a_proof_of_its_trust_period_does_not_reach_the_ledger() {
    let t = Test::new(chain(1..=8, &staking(DAYS_21).root), 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(6);
        t.now.set(after(6, 1));

        // Węzeł bez parametrów (np. przycięty) i dowód innego korzenia.
        t.staked.give(Err("pruned".to_owned()));
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        t.staked.give(Ok(staking(DAYS_6).proven));
        t.node.forget();
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        // Dowód, który się nie zgadza, to odmowa: odstęp rośnie (3, 6, 12 w 30 s).
        assert!(t.node.gaps().len() <= 3, "{:?}", t.node.gaps());
        assert!(
            t.staked
                .asked()
                .iter()
                .all(|height| [2, 5].contains(height))
        );

        t.staked.give(Ok(staking(DAYS_21).proven));
        assert_eq!(until(&mut latest, at(6)).await, Ok(t.header(6)));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_params_of_the_checkpoint_are_awaited_before_anything_is_trusted() {
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 3, DAYS_21);
    t.staked.give(Err("pruned".to_owned()));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.contains("pruned"))
        })
        .await
        .unwrap_err();
        assert!(refusal.contains("no trusted aura header yet"), "{refusal}");
        t.staked.give(Ok(staking(DAYS_21).proven));
        reach(&mut latest, 3).await;
    })
    .await;
}

/// Plik bez ważnego tagu strażnik pomija (FW-302): wchodzi od punktu i nadpisuje go przy pierwszym
/// zapisie; przed sprawdzeniem tagu niczego z pliku nie czyta.
#[tokio::test(start_paused = true)]
async fn a_trust_state_without_a_valid_tag_is_skipped() {
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
    })
    .await;
    let good = t.bytes();
    let state = t.file();

    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let mut retagged = good.clone();
    retagged[TRUST_LABEL.len()] ^= 1;
    let mut unknown = state.clone();
    unknown["note"] = json!("x");
    let mut v2 = sealed(&t.key, &state);
    v2[TRUST_LABEL.len() - 2] = b'2';
    let old = serde_json::to_vec(&json!({
        "installation": CHAIN,
        "height": 3,
        "hash": hex::encode(t.checkpoint(3).hash),
    }))
    .unwrap();
    let long = [
        good.clone(),
        vec![b' '; usize::try_from(MAX_TRUST_FILE_BYTES).unwrap() + 1 - good.len()],
    ]
    .concat();
    for (name, data) in [
        ("another key", sealed(&[0xa5; 32], &state)),
        ("a changed state", flipped),
        ("a changed tag", retagged),
        ("another version", v2),
        ("the format before the tag", old),
        ("a label only", TRUST_LABEL.to_vec()),
        ("a short tag", [TRUST_LABEL, &[0; 31]].concat()),
        ("garbage", b"{".to_vec()),
        ("too long", long),
        // Ważny tag, ale stan, którego strażnik nie czyta.
        ("an unknown field", sealed(&t.key, &unknown)),
        ("no JSON", [TRUST_LABEL, &tag(&t.key, b"{"), b"{"].concat()),
    ] {
        t.write_bytes(&data);
        t.node.forget();
        let (follower, mut latest) = t.follower(t.checkpoint(3));
        with(follower, async {
            reach(&mut latest, 3).await;
        })
        .await;
        assert_eq!(t.node.asked()[0], "/commit?height=3", "{name}");
        assert_eq!(t.bytes(), good, "{name}: the guard saves its state again");
    }
}

/// Podrobiony plik bez klucza stanu (FW-302): plik z blokiem obcego łańcucha na wysokości wyżej od
/// punktu, z tym samym punktem albo z innym, nie zatrzymuje strażnika ani go nie przenosi.
#[tokio::test(start_paused = true)]
async fn a_forged_trust_state_without_the_key_changes_nothing() {
    let root = staking(DAYS_21).root;
    let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
    let others = validators(&["x", "y", "z"]);
    let forged = block(5, &others, &others, &others, &root);
    for checkpoint in [t.checkpoint(3), elsewhere()] {
        t.write_bytes(&sealed(&[0xa5; 32], &t.state(&forged, &checkpoint)));
        t.node.forget();
        let (follower, mut latest) = t.follower(t.checkpoint(3));
        with(follower, async {
            assert_eq!(until(&mut latest, trusted).await, Ok(t.header(3)));
            reach(&mut latest, 5).await;
        })
        .await;
        assert_eq!(t.node.asked()[0], "/commit?height=3");
        assert_eq!(t.saved(), 3);
    }
    // Ten sam plik z kluczem strażnika: blok obcego łańcucha z tym samym punktem przechodzi
    // podpisy swojego zbioru, więc klucz jest korzeniem zaufania równym punktowi.
    t.write_file(&t.state(&forged, &t.checkpoint(3)));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        assert_eq!(
            until(&mut latest, trusted).await.unwrap().height,
            5,
            "the key holder is trusted"
        );
    })
    .await;
}
#[tokio::test(start_paused = true)]
async fn the_trust_state_of_another_installation_is_not_used() {
    let root = staking(DAYS_21).root;
    let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
    let others = validators(&["x", "y", "z"]);
    let mut state = t.state(
        &block(5, &others, &others, &others, &root),
        &t.checkpoint(4),
    );
    state["installation"] = json!("aura-other");
    t.write_file(&state);
    let (follower, mut latest) = t.follower(t.checkpoint(4));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(4)));
        reach(&mut latest, 5).await;
    })
    .await;
    assert_eq!(t.file()["installation"], CHAIN);
}
#[tokio::test(start_paused = true)]
async fn the_trust_state_of_the_guard_of_another_service_is_not_used() {
    let root = staking(DAYS_21).root;
    let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
    let others = validators(&["x", "y", "z"]);
    let mut state = t.state(
        &block(5, &others, &others, &others, &root),
        &t.checkpoint(4),
    );
    state["service_identity"] = json!("mania/other");
    t.write_file(&state);
    let (follower, mut latest) = t.follower(t.checkpoint(4));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(4)));
        reach(&mut latest, 5).await;
    })
    .await;
    assert_eq!(t.file()["service_identity"], SERVICE);
}
#[tokio::test(start_paused = true)]
async fn the_trust_state_of_the_guard_of_another_lease_is_not_used() {
    let root = staking(DAYS_21).root;
    let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
    let others = validators(&["x", "y", "z"]);
    let mut state = t.state(
        &block(5, &others, &others, &others, &root),
        &t.checkpoint(4),
    );
    state["lease"] = json!(LEASE.replace("/1/1/1/", "/2/1/1/"));
    t.write_file(&state);
    let (follower, mut latest) = t.follower(t.checkpoint(4));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(4)));
        reach(&mut latest, 5).await;
    })
    .await;
    assert_eq!(t.file()["lease"], LEASE);
}
/// Stan strażnika wspólnej usługi nie jest stanem strażnika komórki, a stan bez miejsca albo z oboma
/// nie jest niczyj.
#[tokio::test(start_paused = true)]
async fn the_trust_state_of_a_guard_in_a_place_is_not_used_on_a_lease() {
    let root = staking(DAYS_21).root;
    for (lease, place) in [("", "akash1abc/echo"), ("", ""), (LEASE, "akash1abc/echo")] {
        let t = Test::new(chain(1..=5, &root), 5, DAYS_21);
        let others = validators(&["x", "y", "z"]);
        let mut state = t.state(
            &block(5, &others, &others, &others, &root),
            &t.checkpoint(4),
        );
        state["lease"] = json!(lease);
        state["place"] = json!(place);
        t.write_file(&state);
        let (follower, mut latest) = t.follower(t.checkpoint(4));
        with(follower, async {
            assert_eq!(until(&mut latest, trusted).await, Ok(t.header(4)));
        })
        .await;
    }
}
#[tokio::test(start_paused = true)]
async fn a_new_validator_set_is_saved_at_once() {
    let root = staking(DAYS_21).root;
    let old = validators(&["a", "b", "c"]);
    let new = validators(&["a", "b", "d"]);
    let mut blocks = chain(1..=5, &root);
    blocks.insert(6, block(6, &old, &new, &old, &root));
    blocks.insert(7, block(7, &new, &new, &new, &root));
    let t = Test::new(blocks, 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(5);
        reach(&mut latest, 5).await;
        assert_eq!(t.saved(), 3);
        t.node.top.set(7);
        t.now.set(after(7, 1));
        reach(&mut latest, 7).await;
    })
    .await;
    assert_eq!(t.saved(), 7);
}

/// Odmowa bez postępu podwaja odstęp odświeżeń aż do [`MAX_BACKOFF`]; aktualizacja, która poszła
/// naprzód, i pierwsza udana wracają do odstępu odświeżeń (N3 drugiego przeglądu).
#[tokio::test(start_paused = true)]
async fn a_refused_block_backs_off_the_refresh_up_to_its_cap_and_back() {
    let root = staking(DAYS_21).root;
    let vals = validators(&["a", "b", "c"]);
    let mut blocks = chain(1..=8, &root);
    let good = blocks[&6].clone();
    // Podpisany przez jednego z trzech: za mało mocy.
    blocks.insert(6, block(6, &vals, &vals, &vals[..1], &root));
    let t = Test::new(blocks, 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(6);
        t.now.set(after(6, 1));
        t.node.forget();
        tokio::time::sleep(Duration::from_secs(400)).await;
        // Bisekcja przyjmuje 5 i 4 przed odmową 6.
        assert_eq!(*latest.borrow(), Ok(t.header(5)));
        // Pierwsza odmowa przyszła z postępem (4 i 5): bez podwojenia.
        assert_eq!(
            t.node.gaps()[..9],
            [3, 6, 12, 24, 48, 60, 60, 60, 60],
            "{:?}",
            t.node.gaps()
        );
        t.node.blocks.borrow_mut().insert(6, good);
        t.node.top.set(8);
        t.now.set(after(8, 1));
        reach(&mut latest, 8).await;
        let accepted = t.node.headers();
        tokio::time::sleep(REFRESH * 3 + Duration::from_secs(1)).await;
        let gaps = t.node.gaps();
        assert_eq!(gaps[accepted - 1..], [3, 3, 3], "{gaps:?}");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_height_the_node_tells_is_only_a_target() {
    let t = Test::new(chain(1..=8, &staking(DAYS_21).root), 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        // Wysokość, której węzeł nie ma, z czasem daleko w przyszłości: odświeżenie nic nie
        // przyjmuje, a zaufany nagłówek zostaje.
        t.node.claims.set(Some(1_000_000));
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        t.node.claims.set(None);
        t.node.top.set(8);
        t.now.set(after(8, 1));
        assert_eq!(until(&mut latest, at(8)).await, Ok(t.header(8)));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_long_way_through_new_validator_sets_is_made_over_several_refreshes() {
    let t = Test::new(rotating(20), 3, DAYS_21);
    // Jeden blok to trzy odpowiedzi po sekundzie, a termin mieści niecałe siedem bloków.
    t.node.delay.set(Duration::from_secs(1));
    let (follower, mut latest) = t.follower_within(t.checkpoint(3), Duration::from_secs(20));
    let seen = RefCell::new(Vec::new());
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(20);
        t.now.set(after(20, 1));
        until(&mut latest, |latest| {
            if let Ok(header) = latest {
                seen.borrow_mut().push(header.height);
            }
            matches!(latest, Ok(header) if header.height == 20)
        })
        .await
        .unwrap();
    })
    .await;
    let seen = seen.into_inner();
    assert!(
        seen.iter().any(|height| (4..20).contains(height)),
        "the light client kept its progress between refreshes: {seen:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_clock_behind_the_checkpoint_waits_for_the_clock() {
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 5, DAYS_21);
    // Minuta przed blokiem 5: więcej niż dryf zegara.
    t.now.set(after(5, -60));
    let (follower, mut latest) = t.follower(t.checkpoint(5));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.starts_with("no trusted aura header yet"))
        })
        .await
        .unwrap_err();
        assert!(refusal.contains("clock"), "{refusal}");
        t.now.set(after(5, 1));
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(5)));
    })
    .await;
}

/// Nagłówek z przyszłości z podpisem, który się nie zgadza, to odmowa węzła: odstęp rośnie.
#[tokio::test(start_paused = true)]
async fn a_forged_header_from_the_future_is_a_refusal() {
    let t = Test::new(chain(1..=8, &staking(DAYS_21).root), 3, DAYS_21);
    corrupt(t.node.blocks.borrow_mut().get_mut(&8).unwrap(), "a");
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(8);
        t.now.set(after(8, -15));
        t.node.forget();
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        // Odmowa bez postępu podwaja odstęp (3, 6, 12 w 30 s).
        assert!(t.node.gaps().len() <= 3, "{:?}", t.node.gaps());
    })
    .await;
}

/// Zapisany stan, który wygasł w swoim okresie zaufania (krótszym niż okres punktu: inne
/// parametry staking pod jego blokiem), nie jest pomijany: strażnik wchodzi od punktu i dochodzi
/// do wysokości zapisanego bloku, więc blok spoza łańcucha punktu zatrzymuje start tak jak
/// niewygasły.
#[tokio::test(start_paused = true)]
async fn an_expired_saved_header_must_still_be_on_the_chain_of_the_checkpoint() {
    // Zapisany stan z innym punktem i z tym samym: wygasły wskazuje wysokość w obu przypadkach.
    for same in [false, true] {
        let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 5, DAYS_21);
        // Blok 5 innego zbioru z parametrami 6 dni (okres 4 dni), pięć dni później: wygasł, a punkt
        // 3 (okres 14 dni) jeszcze nie.
        let short = staking(DAYS_6);
        let others = validators(&["x", "y", "z"]);
        let saved = block(5, &others, &others, &others, &short.root);
        let point = if same { t.checkpoint(3) } else { elsewhere() };
        let mut state = t.state(&saved, &point);
        state["params"] = json!({
            "value": hex::encode(&short.proven.value),
            "ops": short.proven.ops.iter().map(|op| json!({
                "kind": op.kind,
                "key": hex::encode(&op.key),
                "data": hex::encode(&op.data),
            })).collect::<Vec<_>>(),
        });
        t.write_file(&state);
        t.now.set(after(5, 5 * DAY));
        let (follower, _latest) = t.follower(t.checkpoint(3));
        let error = fatal(follower).await;
        assert!(
            matches!(&error, TrustError::Conflict { height: 5, reason } if reason.contains("the saved trust state")),
            "same checkpoint {same}: {error}"
        );
    }
}

thread_local! {
    /// Dziennik testu, który biegnie na tym wątku; `None`, gdy test go nie czyta.
    static LOGS: RefCell<Option<Logs>> = const { RefCell::new(None) };
}

/// Dziennik `tracing` testu w pamięci, bez kolorów.
///
/// Odbiorca jest jeden na cały program i stoi, zanim ruszy pierwszy strażnik ([`Test::new`]). `tracing`
/// pamięta dla całego procesu, czy ktoś słucha danego miejsca w kodzie, a pyta o to raz, na wątku, który
/// doszedł tam pierwszy: przy odbiorcy jednego wątku drugi test mógłby odebrać mu wiersze.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

/// Koniec zbierania dziennika testu.
struct Capture;

impl Drop for Capture {
    fn drop(&mut self) {
        LOGS.take();
    }
}

/// Pisze do dziennika testu, który biegnie na tym wątku.
struct Written;

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGS.with_borrow(|logs| {
            if let Some(logs) = logs {
                logs.0.lock().unwrap().extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    /// Stawia odbiorcę programu; następne wywołania czekają, aż stanie, i nic nie robią.
    fn install() {
        static INSTALLED: Once = Once::new();
        INSTALLED.call_once(|| {
            let collector = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(|| Written)
                .finish();
            tracing::subscriber::set_global_default(collector).unwrap();
        });
    }

    /// Zbiera dziennik wątku testu do końca [`Capture`] (test tokio biegnie na jednym wątku).
    fn capture(&self) -> Capture {
        Self::install();
        LOGS.set(Some(self.clone()));
        Capture
    }

    /// Ile razy dziennik ma `text`.
    fn count(&self, text: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .matches(text)
            .count()
    }
}

/// Wiersz dochodzi do dziennika testu także wtedy, gdy do jego miejsca w kodzie doszedł pierwszy inny
/// wątek, a dziennik ma tylko wiersze swojego wątku.
#[test]
fn a_line_that_another_thread_reached_first_still_comes() {
    let say = || tracing::warn!("a line of the test");
    let logs = Logs::default();
    let _capture = logs.capture();
    std::thread::spawn(say).join().unwrap();
    assert_eq!(logs.count("a line of the test"), 0);
    say();
    assert_eq!(logs.count("a line of the test"), 1);
}

/// Strażnik ostrzega raz, gdy zaufany nagłówek i zapisany stan są starsze niż połowa okresu
/// zaufania: restart po jego końcu potrzebuje świeżego punktu.
#[tokio::test(start_paused = true)]
async fn the_guard_warns_once_when_its_header_and_saved_state_pass_half_of_the_trust_period() {
    let logs = Logs::default();
    let _capture = logs.capture();
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 5, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    let header = "the trusted aura header is older than half of its trust period";
    let saved = "the saved trust state is older than half of its trust period";
    with(follower, async {
        reach(&mut latest, 5).await;
        // Zapis co `SAVE_STEP` wysokości: zapisany stan to punkt.
        assert_eq!(t.saved(), 3);
        tokio::time::sleep(REFRESH * 3).await;
        assert_eq!((logs.count(header), logs.count(saved)), (0, 0));
        // Węzeł stoi, a zegar idzie osiem dni dalej: ponad połowa okresu 14 dni.
        t.now.set(after(5, 8 * DAY));
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!((logs.count(header), logs.count(saved)), (1, 1));
    })
    .await;
}

/// Nowy nagłówek, który podpisali zaufani walidatorzy, a który jest dalej niż dryf przed zegarem
/// strażnika, to cofnięty zegar, a nie odmowa: odstęp zostaje odstępem odświeżeń, a nagłówek
/// przychodzi, gdy zegar go dogoni.
#[tokio::test(start_paused = true)]
async fn a_signed_header_from_the_future_waits_for_the_clock() {
    let t = Test::new(chain(1..=8, &staking(DAYS_21).root), 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        // 15 s przed blokiem 8: więcej niż dryf zegara.
        t.node.top.set(8);
        t.now.set(after(8, -15));
        t.node.forget();
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        assert!(t.node.gaps().len() >= 8, "{:?}", t.node.gaps());
        assert!(
            t.node.gaps().iter().all(|gap| *gap == 3),
            "{:?}",
            t.node.gaps()
        );
        t.now.set(after(8, 1));
        assert_eq!(until(&mut latest, at(8)).await, Ok(t.header(8)));
    })
    .await;
}

/// Bloki 1..=`top`, w których każdy ma zbiór bez wspólnych walidatorów z poprzednim: tylko kroki
/// sąsiednie, więc bisekcja schodzi do każdego bloku.
fn rotating(top: u64) -> BTreeMap<u64, LightBlock> {
    let root = staking(DAYS_21).root;
    let set = |height: u64| {
        let names: Vec<String> = ["a", "b", "c"]
            .iter()
            .map(|name| format!("{name}{height}"))
            .collect();
        validators(&names.iter().map(String::as_str).collect::<Vec<_>>())
    };
    (1..=top)
        .map(|height| {
            let vals = set(height);
            (height, block(height, &vals, &set(height + 1), &vals, &root))
        })
        .collect()
}

/// Droga od punktu do zapisanej wysokości, która nie mieści się w jednym terminie, idzie dalej od
/// postępu (przegląd H1), a nie od punktu.
#[tokio::test(start_paused = true)]
async fn the_way_to_the_saved_header_keeps_its_progress_between_updates() {
    let t = Test::new(rotating(20), 20, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(20));
    with(follower, async {
        reach(&mut latest, 20).await;
    })
    .await;
    assert_eq!(t.saved(), 20);

    t.node.delay.set(Duration::from_secs(1));
    t.node.forget();
    let (follower, mut latest) = t.follower_within(t.checkpoint(3), Duration::from_secs(20));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.contains("the saved trust state"))
        })
        .await
        .unwrap_err();
        assert!(refusal.contains("ran out of its time"), "{refusal}");
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(20)));
    })
    .await;
    let entries = t
        .node
        .asked()
        .iter()
        .filter(|path| *path == "/commit?height=3")
        .count();
    assert_eq!(
        entries, 1,
        "the light client entered at its checkpoint once"
    );
}

#[tokio::test(start_paused = true)]
async fn params_that_do_not_come_are_given_up_after_the_timeout() {
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 3, DAYS_21);
    t.staked.0.lock().unwrap().hangs = true;
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.contains("no answer in 30s"))
        })
        .await
        .unwrap_err();
        assert!(
            refusal.starts_with("no trusted aura header yet"),
            "{refusal}"
        );
        t.staked.0.lock().unwrap().hangs = false;
        reach(&mut latest, 3).await;

        // W biegu: nowy nagłówek bez odpowiedzi o parametry nie idzie dalej, a klient działa.
        t.staked.0.lock().unwrap().hangs = true;
        t.node.top.set(5);
        t.now.set(after(5, 1));
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        t.staked.0.lock().unwrap().hangs = false;
        reach(&mut latest, 5).await;
    })
    .await;
}

/// Termin, w którym bisekcja od czubka nie dochodzi do bloku, który by przyjęła: następna
/// aktualizacja celuje we front poprzedniej, więc zaufanie idzie naprzód (M3 przeglądu).
#[tokio::test(start_paused = true)]
async fn an_update_too_short_for_the_whole_bisection_goes_on_from_its_frontier() {
    let t = Test::new(rotating(20), 3, DAYS_21);
    // Jeden blok to trzy odpowiedzi po sekundzie: termin mieści dwa bloki.
    t.node.delay.set(Duration::from_secs(1));
    let (follower, mut latest) = t.follower_within(t.checkpoint(3), Duration::from_secs(7));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(20);
        t.now.set(after(20, 1));
        assert_eq!(until(&mut latest, at(20)).await, Ok(t.header(20)));
    })
    .await;
}

/// Blok dłuższy niż termin aktualizacji: pierwszy blok każdej aktualizacji idzie bez terminu,
/// więc zaufanie i tak idzie naprzód (N1 drugiego przeglądu).
#[tokio::test(start_paused = true)]
async fn a_block_longer_than_the_timeout_still_moves_the_trust() {
    let t = Test::new(chain(1..=10, &staking(DAYS_21).root), 3, DAYS_21);
    t.node.delay.set(Duration::from_secs(1));
    let (follower, mut latest) = t.follower_within(t.checkpoint(3), Duration::from_secs(2));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(10);
        t.now.set(after(10, 1));
        assert_eq!(until(&mut latest, at(10)).await, Ok(t.header(10)));
    })
    .await;
}

/// Węzeł, który przestaje podawać swoją wysokość: odświeżenie idzie dalej do frontu bisekcji
/// (N2 drugiego przeglądu).
#[tokio::test(start_paused = true)]
async fn the_frontier_is_kept_when_the_node_does_not_tell_its_height() {
    let t = Test::new(rotating(20), 3, DAYS_21);
    t.node.delay.set(Duration::from_secs(1));
    let (follower, mut latest) = t.follower_within(t.checkpoint(3), Duration::from_secs(7));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(20);
        t.now.set(after(20, 1));
        // Pierwsze odświeżenie po 3 s: `/header` (1 s), blok 20 i blok 11 (po 3 s), a termin
        // mija przy bloku 7, który zostaje frontem; potem węzeł milknie o swojej wysokości.
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert_eq!(*latest.borrow(), Ok(t.header(3)));
        t.node.header_down.set(true);
        let moved = until(
            &mut latest,
            |latest| matches!(latest, Ok(header) if header.height > 3),
        )
        .await
        .unwrap();
        assert!(moved.height < 20, "{}", moved.height);
    })
    .await;
}

/// Węzeł, który podaje wysokość poniżej zaufanej (np. po przywróceniu z kopii), nie jest odmową:
/// odświeżenie sprawdza tylko zaufany nagłówek, a odstęp się nie zmienia.
#[tokio::test(start_paused = true)]
async fn a_node_behind_the_trusted_header_is_not_a_refusal() {
    let t = Test::new(chain(1..=8, &staking(DAYS_21).root), 8, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 8).await;
        t.node.top.set(5);
        t.node.forget();
        tokio::time::sleep(REFRESH * 10).await;
        assert_eq!(*latest.borrow(), Ok(t.header(8)));
        assert!(
            t.node.gaps().iter().all(|gap| *gap == 3),
            "{:?}",
            t.node.gaps()
        );
    })
    .await;
}

/// Aktualizacja zatrzymana budżetem zostawia front bisekcji: to postęp, więc odstęp zostaje
/// odstępem odświeżeń, a następna aktualizacja idzie od frontu.
#[tokio::test(start_paused = true)]
async fn an_update_out_of_its_budget_goes_on_from_its_frontier_at_the_refresh() {
    let t = Test::new(rotating(60), 3, DAYS_21);
    // Największe odpowiedzi `/commit`: droga do bloku 60 nie mieści się w budżecie aktualizacji.
    t.node.pad.set(aura_chain_sdk::comet::COMMIT_LIMIT);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
        t.node.top.set(60);
        t.now.set(after(60, 1));
        t.node.forget();
        reach(&mut latest, 60).await;
    })
    .await;
    let tops = t
        .node
        .asked()
        .iter()
        .filter(|path| *path == "/commit?height=60")
        .count();
    assert!(tops > 1, "no update ran out of its budget");
    assert!(
        t.node.gaps().iter().all(|gap| *gap == 3),
        "{:?}",
        t.node.gaps()
    );
}

/// Droga do zapisanego nagłówka, której węzeł nie daje, czeka między próbami.
#[tokio::test(start_paused = true)]
async fn the_way_to_the_saved_header_waits_between_its_attempts() {
    let t = Test::new(rotating(20), 20, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(20));
    with(follower, async {
        reach(&mut latest, 20).await;
    })
    .await;
    assert_eq!(t.saved(), 20);

    // Węzeł przywrócony z kopii do wysokości 10: zapisanej wysokości nie ma.
    t.node.top.set(10);
    t.node.delay.set(Duration::from_secs(1));
    t.node.forget();
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let run = pin!(follower.run());
    let ended = tokio::time::timeout(Duration::from_secs(60), run).await;
    assert!(ended.is_err(), "the light client ended");
    let attempts = t
        .node
        .asked()
        .iter()
        .filter(|path| *path == "/commit?height=20")
        .count();
    assert!((5..=20).contains(&attempts), "{attempts} attempts in 60 s");
}

/// Zaufanie, które wygasa w drodze do zapisanego nagłówka, kończy start: potrzebny nowy punkt.
#[tokio::test(start_paused = true)]
async fn the_trust_that_expires_on_the_way_to_the_saved_header_stops_the_guard() {
    let t = Test::new(rotating(20), 20, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(20));
    with(follower, async {
        reach(&mut latest, 20).await;
    })
    .await;

    t.node.top.set(10);
    t.node.delay.set(Duration::from_secs(1));
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let (ended, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(3600), follower.run()),
        async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            t.now.set(after(3, 15 * 24 * 3600));
        }
    );
    let error = ended.expect("the light client ends");
    assert!(matches!(error, TrustError::Expired { .. }), "{error}");
}

/// Zapisany stan z tym samym punktem przeżywa punkt (FW-302): punkt poza okresem zaufania, a blok
/// z pliku w nim, więc strażnik wstaje z pliku; bez pliku punkt zatrzymuje start.
#[tokio::test(start_paused = true)]
async fn a_saved_state_of_its_checkpoint_outlives_the_checkpoint() {
    // Blok 200 000 jest 11,6 dnia po bloku 3: w okresie 14 dni od punktu.
    let far = 200_000;
    let t = Test::new(
        chain((1..=5).chain([far]), &staking(DAYS_21).root),
        5,
        DAYS_21,
    );
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 5).await;
        t.node.top.set(far);
        t.now.set(after(far, 1));
        reach(&mut latest, far).await;
    })
    .await;
    assert_eq!(t.saved(), far);

    t.now.set(after(far, 3 * DAY));
    t.node.forget();
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(far)));
    })
    .await;
    assert!(!t.node.asked().contains(&"/commit?height=3".to_owned()));

    std::fs::remove_file(t.dir.path().join(TRUST_FILE)).unwrap();
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Expired { height: 3 }),
        "{error}"
    );
}

/// Ziarno klucza operatora w testach.
const OPERATOR: [u8; 32] = [0x0b; 32];
/// Blok 17 dni po bloku 3: punkt 3 z okresem 14 dni już wygasł.
const LATER: u64 = 300_000;

fn operator(seed: [u8; 32]) -> Option<OperatorKey> {
    let key = ed25519_consensus::SigningKey::from(seed).verification_key();
    Some(OperatorKey::from_bytes(key.to_bytes()).unwrap())
}

/// Punkt z dostawy bez podpisu.
fn unsigned(point: &Checkpoint) -> Option<Delivered> {
    Some(Delivered {
        height: point.height,
        hash: point.hash,
        operator_signature: None,
    })
}

/// Punkt z dostawy z podpisem klucza `seed`.
fn signed(point: &Checkpoint, seed: [u8; 32]) -> Option<Delivered> {
    let key = ed25519_consensus::SigningKey::from(seed);
    Some(Delivered {
        height: point.height,
        hash: point.hash,
        operator_signature: Some(delivery::sign(
            &point.chain_id,
            point.height,
            &point.hash,
            &key,
        )),
    })
}

/// Aura z blokami 1–5 i 17 dni później; punkt 3 z koperty wygasł.
fn long_after() -> Test {
    let blocks = chain((1..=5).chain(LATER..=LATER + 3), &staking(DAYS_21).root);
    Test::new(blocks, LATER + 3, DAYS_21)
}

/// Usługa po długiej przerwie wstaje od punktu z dostawy, który podpisał operator (FW-332), a potem
/// ma już własne zaufanie: restart nie potrzebuje ani podpisu, ani nowszego punktu.
#[tokio::test(start_paused = true)]
async fn after_a_long_pause_the_guard_enters_at_the_delivered_checkpoint_the_operator_signed() {
    let mut t = long_after();
    // Własny stan strażnika sprzed przerwy, z tym samym punktem, też wygasł.
    let block = t.node.blocks.borrow()[&5].clone();
    t.write_file(&t.state(&block, &t.checkpoint(3)));
    t.operator = operator(OPERATOR);
    t.delivered = signed(&t.checkpoint(LATER), OPERATOR);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, LATER + 3).await;
    })
    .await;
    assert_eq!(t.saved(), LATER);

    (t.operator, t.delivered) = (None, unsigned(&t.checkpoint(5)));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, LATER + 3).await;
    })
    .await;
}

/// Poza localnetem punkt bez dobrego podpisu operatora nie zastępuje wygasłego zaufania, a na
/// localnecie podpis nie jest potrzebny (AF-Q326).
#[tokio::test(start_paused = true)]
async fn outside_the_localnet_only_a_signed_checkpoint_replaces_an_expired_trust() {
    let other_aura = Checkpoint {
        chain_id: "aura-other".to_owned(),
        ..long_after().checkpoint(LATER)
    };
    let point = long_after().checkpoint(LATER);
    for (operator, delivered) in [
        (operator(OPERATOR), unsigned(&point)),
        (operator(OPERATOR), signed(&point, [0x0c; 32])),
        (operator(OPERATOR), signed(&other_aura, OPERATOR)),
        (None, signed(&point, OPERATOR)),
        (None, unsigned(&point)),
    ] {
        let mut t = long_after();
        (t.operator, t.delivered) = (operator, delivered);
        let (follower, latest) = t.follower(t.checkpoint(3));
        let error = fatal(follower).await;
        assert!(
            matches!(error, TrustError::Unsigned { height: LATER }),
            "{error}"
        );
        assert!(error.to_string().starts_with("checkpoint_unsigned: "));
        assert!(latest.borrow().is_err());
        assert!(!t.dir.path().join(TRUST_FILE).exists());
    }

    let localnet = Chain::new("aura-localnet", START);
    let root = staking(DAYS_21).root;
    let blocks = localnet.blocks((1..=5).chain(LATER..=LATER + 3), |_| root.clone());
    let mut t = long_after();
    t.node = Node::new(localnet, blocks, LATER + 3);
    t.delivered = unsigned(&t.checkpoint(LATER));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async { reach(&mut latest, LATER + 3).await }).await;
}

/// Także podpisany punkt nie cofa strażnika: nie może być niższy od punktu z koperty ani od własnego
/// wygasłego stanu, ani być innym nagłówkiem ich wysokości.
#[tokio::test(start_paused = true)]
async fn a_delivered_checkpoint_does_not_take_the_guard_back() {
    let expired = long_after();
    let forged = |height: u64| Checkpoint {
        hash: [0xee; 32],
        ..expired.checkpoint(height)
    };
    for (point, saved, reason) in [
        (
            expired.checkpoint(2),
            false,
            "below the checkpoint of the guard",
        ),
        (
            forged(3),
            false,
            "another header than the checkpoint of the guard",
        ),
        (expired.checkpoint(4), true, "below the saved trust state"),
        (forged(5), true, "another header than the saved trust state"),
    ] {
        let mut t = long_after();
        if saved {
            t.save(&t.node.blocks.borrow()[&5]);
        }
        t.operator = operator(OPERATOR);
        t.delivered = signed(&point, OPERATOR);
        let (follower, _latest) = t.follower(t.checkpoint(3));
        let error = fatal(follower).await;
        assert!(
            matches!(&error, TrustError::Conflict { height, reason: said }
                if *height == point.height && said.contains(reason)),
            "{reason}: {error}"
        );
    }

    // Punkt z dostawy, który sam wygasł, niczego nie ratuje.
    let mut t = long_after();
    t.operator = operator(OPERATOR);
    t.delivered = signed(&t.checkpoint(5), OPERATOR);
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Expired { height: 5 }),
        "{error}"
    );
}

/// Strażnik, który ma własne zaufanie, sprawdza punkt z dostawy krokiem lekkiego klienta: podpisu nie
/// potrzebuje, inny nagłówek zatrzymuje start, niższy punkt nic nie zmienia, a na taki, którego węzeł
/// jeszcze nie ma, strażnik czeka.
#[tokio::test(start_paused = true)]
async fn a_guard_with_its_own_trust_checks_the_delivered_checkpoint_itself() {
    let new = || Test::new(chain(1..=9, &staking(DAYS_21).root), 7, DAYS_21);
    let forged = |height: u64| Checkpoint {
        hash: [0xee; 32],
        ..new().checkpoint(height)
    };
    for from_file in [false, true] {
        let start = |delivered: Option<Delivered>| {
            let mut t = new();
            if from_file {
                let block = t.node.blocks.borrow()[&5].clone();
                t.write_file(&t.state(&block, &t.checkpoint(3)));
            }
            t.delivered = delivered;
            t
        };
        // 2 i podrobiony 2 są niżej, niż strażnik ufa.
        for point in [new().checkpoint(6), new().checkpoint(2), forged(2)] {
            let t = start(unsigned(&point));
            let (follower, mut latest) = t.follower(t.checkpoint(3));
            with(follower, async { reach(&mut latest, 7).await }).await;
        }
        // Podpis nie ratuje nagłówka, któremu przeczy łańcuch.
        let own = if from_file { 5 } else { 3 };
        for height in [own, 6] {
            let mut t = start(signed(&forged(height), OPERATOR));
            t.operator = operator(OPERATOR);
            let (follower, latest) = t.follower(t.checkpoint(3));
            let error = fatal(follower).await;
            assert!(
                matches!(&error, TrustError::Conflict { height: at, reason }
                    if *at == height && reason.contains("the delivered checkpoint")),
                "{height}: {error}"
            );
            assert!(latest.borrow().is_err());
        }

        let t = start(unsigned(&new().checkpoint(9)));
        let (follower, mut latest) = t.follower(t.checkpoint(3));
        with(follower, async {
            let waiting = |latest: &Result<Header, String>| {
                matches!(latest, Err(why) if why.contains("the delivered checkpoint"))
            };
            until(&mut latest, waiting).await.unwrap_err();
            t.node.top.set(9);
            t.now.set(after(9, 1));
            reach(&mut latest, 9).await;
        })
        .await;
    }
}

/// Zapisany stan z tym samym punktem, który nie przechodzi sprawdzeń bloku (podpisy, które nie są
/// podpisami nagłówka, blok innego łańcucha), strażnik pomija w całości (M1 przeglądu 4b): błąd
/// w dzienniku, wejście od punktu i nowy zapis, bez porównania skrótu.
#[tokio::test(start_paused = true)]
async fn a_saved_state_that_does_not_restore_enters_at_the_checkpoint() {
    let t = Test::new(chain(1..=5, &staking(DAYS_21).root), 5, DAYS_21);
    let saved = t.state(&t.node.blocks.borrow()[&5], &t.checkpoint(3));
    // Ten sam blok 5 z podpisami, które nie są podpisami jego nagłówka.
    let mut unsigned = saved.clone();
    for signature in unsigned["block"]["signed_header"]["commit"]["signatures"]
        .as_array_mut()
        .unwrap()
    {
        // Inny pierwszy znak base64: inne pierwsze 6 bitów podpisu.
        let text = signature["signature"].as_str().unwrap();
        let first = if text.starts_with('A') { "B" } else { "A" };
        signature["signature"] = json!(format!("{first}{}", &text[1..]));
    }
    let mut other = saved;
    other["block"]["signed_header"]["header"]["chain_id"] = json!("aura-other");
    for state in [unsigned, other] {
        t.write_file(&state);
        t.node.forget();
        let (follower, mut latest) = t.follower(t.checkpoint(3));
        with(follower, async {
            // Najpierw sam punkt: pominięty plik nie prowadzi do swojej wysokości.
            assert_eq!(until(&mut latest, trusted).await, Ok(t.header(3)));
            reach(&mut latest, 5).await;
        })
        .await;
        assert_eq!(t.node.asked()[0], "/commit?height=3");
        // Nowy zapis zaraz po wejściu zastąpił pominięty plik.
        assert_eq!(t.saved(), 3);
    }
}

/// Zegar cofnięty poniżej zapisanego bloku: start z pliku czeka na zegar i nie wchodzi od punktu.
#[tokio::test(start_paused = true)]
async fn a_clock_behind_the_saved_block_waits_for_the_clock() {
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &staking(DAYS_21).root), top, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;

    t.now.set(after(3, 1));
    t.node.forget();
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.contains("behind"))
        })
        .await
        .unwrap_err();
        assert!(
            refusal.starts_with("no trusted aura header yet"),
            "{refusal}"
        );
        // Siedem odstępów: podwajany odstęp prób (2, 4, 8…) minąłby wtedy następną chwilę zegara.
        tokio::time::sleep(REFRESH * 7).await;
        t.now.set(after(top, 1));
        // Cofnięty zegar strażnika to nie odmowa aury: odstęp prób się nie podwaja, więc strażnik
        // wstaje w następnym odstępie odświeżeń.
        let woke = tokio::time::timeout(REFRESH * 2, until(&mut latest, trusted)).await;
        assert_eq!(
            woke.expect("the guard tries again at its refresh interval"),
            Ok(t.header(top))
        );
    })
    .await;
    assert!(
        t.node
            .asked()
            .iter()
            .all(|path| !path.starts_with("/commit")),
        "{:?}",
        t.node.asked()
    );
}

/// Dostawca oddaje starszy prawdziwy plik (FW-305): strażnik wstaje z wcześniejszego bloku i idzie
/// dalej; starszy plik poza okresem zaufania razem z punktem zatrzymuje start.
#[tokio::test(start_paused = true)]
async fn an_older_saved_state_given_back_restores_the_earlier_block() {
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &staking(DAYS_21).root), 3, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, 3).await;
    })
    .await;
    let older = t.bytes();
    t.node.top.set(top);
    t.now.set(after(top, 1));
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;
    assert_eq!(t.saved(), top);

    t.write_bytes(&older);
    t.node.forget();
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        assert_eq!(until(&mut latest, trusted).await, Ok(t.header(3)));
        reach(&mut latest, top).await;
    })
    .await;
    let asked = t.node.asked();
    assert!(!asked.contains(&"/commit?height=3".to_owned()), "{asked:?}");
    assert_eq!(t.saved(), top);

    t.write_bytes(&older);
    t.now.set(after(3, 15 * DAY));
    let (follower, _latest) = t.follower(t.checkpoint(3));
    let error = fatal(follower).await;
    assert!(
        matches!(error, TrustError::Expired { height: 3 }),
        "{error}"
    );
}

/// Bloki `heights` rozwidlenia po wysokości `fork` łańcucha [`chain`]: walidatorzy a, b, c
/// podpisują na `fork + 1` inny blok, ze zbiorem następnym a, b, d, i dalej idzie ten zbiór.
fn forked(fork: u64, top: u64, root: &[u8]) -> BTreeMap<u64, LightBlock> {
    let old = validators(&["a", "b", "c"]);
    let new = validators(&["a", "b", "d"]);
    let mut blocks = chain(1..=fork, root);
    blocks.insert(fork + 1, block(fork + 1, &old, &new, &old, root));
    blocks.extend((fork + 2..=top).map(|height| (height, block(height, &new, &new, &new, root))));
    blocks
}

/// H1 (przegląd zagrożeń 4b), rozwidlenie: nowy punkt poniżej rozwidlenia, a zapisany stan
/// z innego odgałęzienia wyżej. Łańcuch od punktu ma na zapisanej wysokości inny skrót: start się
/// zatrzymuje, a nie idzie po nowym odgałęzieniu.
#[tokio::test(start_paused = true)]
async fn a_new_checkpoint_below_a_fork_does_not_cross_the_saved_branch() {
    let root = staking(DAYS_21).root;
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &root), top, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;
    assert_eq!(t.saved(), top);

    *t.node.blocks.borrow_mut() = forked(4, top, &root);
    let (follower, mut latest) = t.follower(t.checkpoint(4));
    let error = fatal(follower).await;
    assert!(
        matches!(&error, TrustError::Conflict { height, .. } if *height == top),
        "{error}"
    );
    let refusal = until(&mut latest, |latest| latest.is_err())
        .await
        .unwrap_err();
    assert!(refusal.contains("conflicts"), "{refusal}");
}

/// H1, reset aury z tym samym chain-id: nowy łańcuch od początku, inni walidatorzy, nowy punkt.
/// Zapisany stan starego łańcucha wyżej: dopóki nowy łańcuch jest niżej, bez zaufania z powodem;
/// gdy dojdzie do zapisanej wysokości, inny skrót zatrzymuje start.
#[tokio::test(start_paused = true)]
async fn a_reset_aura_with_the_same_chain_id_does_not_take_the_place_of_the_saved_chain() {
    let root = staking(DAYS_21).root;
    let top = 3 + SAVE_STEP;
    let t = Test::new(chain(1..=top, &root), top, DAYS_21);
    let (follower, mut latest) = t.follower(t.checkpoint(3));
    with(follower, async {
        reach(&mut latest, top).await;
    })
    .await;

    let others = validators(&["x", "y", "z"]);
    *t.node.blocks.borrow_mut() = (1..=top)
        .map(|height| (height, block(height, &others, &others, &others, &root)))
        .collect();
    t.node.top.set(10);
    t.now.set(after(10, 1));
    let (follower, mut latest) = t.follower(t.checkpoint(2));
    with(follower, async {
        let refusal = until(&mut latest, |latest| {
            latest
                .as_ref()
                .is_err_and(|refusal| refusal.contains(&format!("/commit?height={top}")))
        })
        .await
        .unwrap_err();
        assert!(
            refusal.starts_with("no trusted aura header yet"),
            "{refusal}"
        );
        tokio::time::sleep(REFRESH * 10).await;
        assert!(latest.borrow().is_err());
    })
    .await;

    t.node.top.set(top);
    t.now.set(after(top, 1));
    let (follower, _latest) = t.follower(t.checkpoint(2));
    let error = fatal(follower).await;
    assert!(
        matches!(&error, TrustError::Conflict { height, .. } if *height == top),
        "{error}"
    );
}
