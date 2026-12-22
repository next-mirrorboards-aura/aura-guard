//! Podpisane wywołanie echo przez strażnika na localnecie z `axmx localnet up` (AF-Q185):
//! usługa strażnika `mania/echo` na łańcuchu Mirrorboards, losowa tożsamość dzwoniącego,
//! delegacja klucza urządzenia, `Say` i `Watch` przez strażnika. Wymaga działającego localnetu,
//! więc uruchamia się jawnie:
//!
//! ```text
//! axmx localnet up
//! cargo test -p aura-guard --test localnet -- --ignored
//! axmx localnet down
//! ```
//!
//! Test idzie na własnym świeżym localnecie, jak każdy test localnetu: nie zależy od kolejności
//! względem innych.
//!
//! Porty: domyślne porty `axmx localnet up`, albo `AXMX_E2E_PORTS` jak w testach e2e axmx
//! (jeden zakres `pierwszy-ostatni` szesnastu portów, pierwsze dziesięć w kolejności flag `up`:
//! mirrorboards P2P, RPC, gRPC, aura P2P, RPC, gRPC, strażnik, echo, API klastra, rejestr); test
//! bierze z niego gRPC Mirrorboards, RPC i gRPC aury i strażnika. Katalog localnetu (`akash`
//! i keyring operatora aury, który zasila konto testu) to `AXMX_E2E_HOME` albo domyślny katalog
//! `up`.
//!
//! Strażnik localnetu przyjmuje tylko cel `mania/echo` (`AURA_GUARD_SERVICE_IDENTITY` z `axmx`).
//! Test używa jej, jeśli jest na łańcuchu jako echo tej instalacji; jeśli nie, zakłada `mania`
//! i `mania/echo` stałymi kluczami testowymi. `mania` albo `mania/echo` z innym kluczem to błąd
//! testu. Strażnik bez przypiętej polityki odmawia każdego wywołania (KP3), więc test przypina
//! `mania/echo` politykę ze zgodą dla każdego tymi samymi funkcjami aura-chain-sdk co
//! `x service pin`; admin polityki i nadawca to losowe konto aury zasilone przez operatora.
//! Dzwoniący i klucze są losowe, a przypięcie bierze następny licznik, więc test można powtarzać
//! na tym samym łańcuchu.

mod common;

use std::time::Duration;

use aura_chain_sdk::catalog;
use aura_chain_sdk::chain::{Chain as AuraChain, ChainError as AuraError};
use buffa_types::google::protobuf::Timestamp;
use common::{ECHO, Signing, public};
use connectrpc::client::{ClientConfig, Http2Connection, HttpClient, SharedHttp2Connection};
use connectrpc::{ErrorCode, Protocol};
use mirrorboards_chain_sdk::call;
use mirrorboards_chain_sdk::chain::Chain;
use mirrorboards_chain_sdk::chain::ChainError;
use mirrorboards_chain_sdk::delegation;
use mirrorboards_chain_sdk::installation::GasPrice;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    DelegationContent, DelegationKind, MsgCreateIdentityRequest, MsgCreateOwnedIdentityRequest,
    MsgRevokeDelegationRequest, MsgSetServiceRequest, PublicService, Service,
};
use mirrorboards_chain_sdk::{address, gas, tx};
use xboards_echo_api::{EchoClient, SayRequest, WatchRequest};

const CHAIN_ID: &str = "mirrorboards-localnet";
const INSTALLATION: &str = "aura-localnet";
/// Przestrzeń i usługa strażnika localnetu.
const NAMESPACE: &str = "mania";
const SERVICE: &str = "mania/echo";
/// Klucz `mania`, gdy zakłada ją ten test; tylko do testów na localnecie.
const NAMESPACE_KEY: [u8; 32] = [0x6d; 32];
/// Klucz tożsamości `mania/echo`, gdy zakłada ją ten test: podpisuje przypięcie polityki; tylko
/// do testów na localnecie.
const SERVICE_KEY: [u8; 32] = [0x65; 32];
/// Najdłużej od bloku z transakcją do chwili, gdy strażnik widzi jej skutek: updater kopii co
/// 3 s, następny blok Mirrorboards i odświeżanie korzenia strażnika co 3 s, z dużym zapasem.
const COPY_PATIENCE: Duration = Duration::from_secs(30);

/// Odmowa w czasie, gdy kopia jeszcze nie ma bloku: tylko taka może zniknąć sama.
fn transient(error: &connectrpc::ConnectError) {
    let message = error.message.as_deref().unwrap_or_default();
    assert!(
        message.starts_with("identity_unknown: ") || message.starts_with("target_unknown: "),
        "{error:?}"
    );
}

/// Adresy gRPC łańcucha Mirrorboards i strażnika.
fn addresses() -> (http::Uri, http::Uri) {
    let uri = |port: u16| format!("http://127.0.0.1:{port}").parse().unwrap();
    (uri(port(2, 9090)), uri(port(6, 8090)))
}

/// Port numer `index` w kolejności flag `axmx localnet up`: z `AXMX_E2E_PORTS` albo `default`.
fn port(index: u16, default: u16) -> u16 {
    match std::env::var("AXMX_E2E_PORTS") {
        Ok(range) => {
            let (first, last) = range
                .split_once('-')
                .expect("AXMX_E2E_PORTS is a range first-last");
            let first: u16 = first.parse().expect("AXMX_E2E_PORTS starts with a port");
            let last: u16 = last.parse().expect("AXMX_E2E_PORTS ends with a port");
            assert_eq!(last - first + 1, 16, "AXMX_E2E_PORTS has exactly 16 ports");
            first + index
        }
        Err(_) => default,
    }
}

fn random_key() -> [u8; 32] {
    loop {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        if k256::ecdsa::SigningKey::from_slice(&key).is_ok() {
            return key;
        }
    }
}

/// Losowa nazwa najwyższego poziomu: `g` i 12 znaków szesnastkowych.
fn random_name() -> String {
    let mut bytes = [0u8; 6];
    getrandom::fill(&mut bytes).unwrap();
    bytes
        .iter()
        .fold("g".to_owned(), |name, byte| format!("{name}{byte:02x}"))
}

async fn chain() -> Chain<SharedHttp2Connection> {
    let (uri, _) = addresses();
    let connection = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("localnet gRPC answers")
        .shared(4);
    Chain::new(
        connection,
        ClientConfig::new(uri).with_protocol(Protocol::Grpc),
    )
}

/// Wysyła transakcję z wiadomością `message` podpisaną kluczem `private` i czeka na blok.
async fn send(
    chain: &Chain<SharedHttp2Connection>,
    private: &[u8; 32],
    message: buffa_types::google::protobuf::Any,
) {
    let key = public(private);
    let signer = address::of_key(&key).unwrap();
    // Nowy klucz nie ma jeszcze konta: podpisuje z numerem 0 i sekwencją 0.
    let (number, sequence) = chain
        .account(&signer)
        .await
        .unwrap()
        .map_or((0, 0), |account| (account.number, account.sequence));
    let signed = tx::prepare(
        CHAIN_ID,
        vec![message],
        tx::Signer {
            public_key: &key,
            account_number: number,
            sequence,
        },
        gas::IDENTITY_GAS_LIMIT,
        None,
        0,
    )
    .sign(private)
    .unwrap();
    let hash = chain.broadcast(signed).await.unwrap();
    for _ in 0..120 {
        if chain.included(&hash).await.unwrap().is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("the transaction {hash} is not in a block after 30 s");
}

/// Wersja katalogu i instancja strażnika localnetu z jego widoku; czeka, aż strażnik obsługuje.
async fn guard_view() -> (u64, [u8; call::INSTANCE_LENGTH]) {
    use aura_chain_sdk::proto::aura::guard::v1::{GuardClient, ViewRequest};

    let guard = GuardClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(addresses().1).with_protocol(Protocol::Connect),
    );
    let mut waited = Duration::ZERO;
    loop {
        match guard.view(ViewRequest::default()).await {
            Ok(view) => {
                let view = view.into_owned();
                let instance = view
                    .guard_instance
                    .as_slice()
                    .try_into()
                    .expect("the guard gives an instance of 16 bytes");
                return (view.catalog_version, instance);
            }
            // Strażnik, który jeszcze nie obsługuje, odpowiada `unavailable` ze stanem.
            Err(error) if waited < COPY_PATIENCE && error.code == ErrorCode::Unavailable => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                waited += Duration::from_secs(1);
            }
            Err(error) => panic!("the guard gives no view: {error:?}"),
        }
    }
}

fn echo(signing: Signing<HttpClient>) -> EchoClient<Signing<HttpClient>> {
    EchoClient::new(
        signing,
        ClientConfig::new(addresses().1).with_protocol(Protocol::Connect),
    )
}

fn say(text: &str) -> SayRequest {
    SayRequest {
        text: text.to_owned(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs `axmx localnet up` on this computer"]
async fn a_signed_call_reaches_echo_through_the_guard_with_its_caller() {
    let chain = chain().await;
    ensure_service(&chain).await;
    pin_allow_anyone(&chain).await;

    let identity_key = random_key();
    let device = random_key();
    let top = random_name();
    let signer = address::of_key(&public(&identity_key)).unwrap();

    send(
        &chain,
        &identity_key,
        tx::message(&MsgCreateIdentityRequest {
            signer: signer.clone(),
            name: top.clone(),
            ..Default::default()
        }),
    )
    .await;

    let identity = chain
        .identity(&top)
        .await
        .unwrap()
        .expect("the identity is on the chain");
    let now = common::now().seconds;
    let delegation = delegation::sign(
        &DelegationContent {
            chain_id: CHAIN_ID.to_owned(),
            identity: identity.number,
            kind: DelegationKind::DELEGATION_KIND_CLIENT.into(),
            key: public(&device),
            not_before: Timestamp {
                seconds: now - 300,
                ..Default::default()
            }
            .into(),
            not_after: Timestamp {
                seconds: now + 3600,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        },
        &identity_key,
    )
    .unwrap();
    // Wersję i instancję strażnika podpis bierze z jego widoku, jak `x` (FW-311, FW-321).
    let (catalog_version, instance) = guard_view().await;
    let signing = Signing {
        chain_id: CHAIN_ID.to_owned(),
        target: SERVICE.to_owned(),
        catalog_version,
        instance,
        key: device,
        ..Signing::new(HttpClient::plaintext(), delegation)
    };

    // Say przez strażnika: echo zapisuje dzwoniącego z nagłówków strażnika. Strażnik widzi
    // nową tożsamość, gdy jej blok dojdzie do kopii nagłówków w aurze.
    let mut waited = Duration::ZERO;
    let said = loop {
        match echo(signing.clone()).say(say("dzień dobry")).await {
            Ok(said) => break said.into_owned(),
            Err(error) if waited < COPY_PATIENCE => {
                transient(&error);
                tokio::time::sleep(Duration::from_secs(1)).await;
                waited += Duration::from_secs(1);
            }
            Err(error) => panic!("the guard does not let a signed call through: {error:?}"),
        }
    };
    let said = said.said.as_option().cloned().unwrap();
    assert_eq!(
        (said.text.as_str(), said.caller.as_str()),
        ("dzień dobry", top.as_str())
    );

    let mut history = echo(signing.clone())
        .watch(WatchRequest::default())
        .await
        .unwrap();
    let mut mine = 0;
    while let Some(message) = tokio::time::timeout(Duration::from_secs(10), history.message())
        .await
        .unwrap()
        .unwrap()
    {
        let message = message.to_owned_message();
        let entry = message.said.as_option().unwrap();
        if entry.number == said.number {
            assert_eq!(entry.caller, top);
            mine += 1;
        }
    }
    assert_eq!(mine, 1);

    // Bez podpisu i z celem, który nie jest usługą strażnika, strażnik odmawia.
    let unsigned = EchoClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(addresses().1).with_protocol(Protocol::Connect),
    );
    let error = unsigned.say(say("x")).await.expect_err("an unsigned call");
    assert_eq!(error.code, ErrorCode::Unauthenticated);

    let elsewhere = Signing {
        target: top.clone(),
        ..signing.clone()
    };
    let error = echo(elsewhere)
        .say(say("x"))
        .await
        .expect_err("another target");
    assert_eq!(error.code, ErrorCode::PermissionDenied, "{error:?}");
    assert!(
        error
            .message
            .as_deref()
            .unwrap_or_default()
            .starts_with("target_not_here: "),
        "{error:?}"
    );

    // Odwołany klucz urządzenia nie przechodzi już przez strażnika.
    send(
        &chain,
        &identity_key,
        tx::message(&MsgRevokeDelegationRequest {
            signer,
            name: top.clone(),
            key: public(&device),
            ..Default::default()
        }),
    )
    .await;
    // Odwołanie działa, gdy jego blok dojdzie do kopii.
    let mut waited = Duration::ZERO;
    let error = loop {
        match echo(signing.clone()).say(say("x")).await {
            Err(error) => break error,
            Ok(_) if waited < COPY_PATIENCE => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                waited += Duration::from_secs(1);
            }
            Ok(_) => panic!("a revoked key still passes after {COPY_PATIENCE:?}"),
        }
    };
    assert_eq!(error.code, ErrorCode::Unauthenticated, "{error:?}");
    assert!(
        error
            .message
            .as_deref()
            .unwrap_or_default()
            .starts_with("delegation_revoked: "),
        "{error:?}"
    );
}

/// Zapewnia `mania/echo` jako echo tej instalacji; zakłada brakujące tożsamości kluczem
/// [`NAMESPACE_KEY`].
async fn ensure_service(chain: &Chain<SharedHttp2Connection>) {
    let is_echo_here =
        |identity: &mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity| {
            matches!(
                identity.service.as_option().and_then(|service| service.entry.as_ref()),
                Some(Entry::Public(public))
                    if public.installation == INSTALLATION && public.r#type == ECHO
            )
        };
    if let Some(service) = chain.identity(SERVICE).await.unwrap() {
        assert!(
            is_echo_here(&service),
            "{SERVICE} is on the chain, but not as echo of {INSTALLATION}"
        );
        assert_eq!(
            service.key,
            public(&SERVICE_KEY),
            "{SERVICE} belongs to another key, so this test cannot pin its policy: start a fresh \
             localnet"
        );
        return;
    }

    let signer = address::of_key(&public(&NAMESPACE_KEY)).unwrap();
    match chain.identity(NAMESPACE).await.unwrap() {
        None => {
            send(
                chain,
                &NAMESPACE_KEY,
                tx::message(&MsgCreateIdentityRequest {
                    signer: signer.clone(),
                    name: NAMESPACE.to_owned(),
                    ..Default::default()
                }),
            )
            .await;
        }
        Some(namespace) => assert_eq!(
            namespace.key,
            public(&NAMESPACE_KEY),
            "{NAMESPACE} belongs to another key and has no {SERVICE}: create {SERVICE} as echo of \
             {INSTALLATION}, or start a fresh localnet"
        ),
    }
    send(
        chain,
        &NAMESPACE_KEY,
        tx::message(&MsgCreateOwnedIdentityRequest {
            signer: signer.clone(),
            owner: NAMESPACE.to_owned(),
            label: "echo".to_owned(),
            key: public(&SERVICE_KEY),
            ..Default::default()
        }),
    )
    .await;
    send(
        chain,
        &NAMESPACE_KEY,
        tx::message(&MsgSetServiceRequest {
            signer,
            name: SERVICE.to_owned(),
            service: Service {
                entry: Some(
                    PublicService {
                        installation: INSTALLATION.to_owned(),
                        r#type: ECHO.to_owned(),
                        ..Default::default()
                    }
                    .into(),
                ),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }),
    )
    .await;
    let service = chain
        .identity(SERVICE)
        .await
        .unwrap()
        .expect("the service is on the chain");
    assert!(is_echo_here(&service));
}

/// Katalog localnetu: `AXMX_E2E_HOME` albo domyślny katalog `axmx localnet up`.
fn localnet_home() -> std::path::PathBuf {
    if let Some(home) = std::env::var_os("AXMX_E2E_HOME") {
        return home.into();
    }
    std::env::var_os("XDG_STATE_HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".local/state")
        })
        .join("axmx/localnet")
}

async fn aura() -> AuraChain<SharedHttp2Connection> {
    let uri: http::Uri = format!("http://127.0.0.1:{}", port(5, 9190))
        .parse()
        .unwrap();
    let connection = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("localnet aura gRPC answers")
        .shared(4);
    AuraChain::new(
        connection,
        ClientConfig::new(uri).with_protocol(Protocol::Grpc),
    )
}

/// Czeka, aż transakcja `hash` aury wejdzie do bloku, i zwraca jego wysokość albo odmowę.
async fn aura_block(aura: &AuraChain<SharedHttp2Connection>, hash: &str) -> Result<i64, AuraError> {
    for _ in 0..120 {
        if let Some(included) = aura.included(hash).await? {
            return Ok(included.height);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("the aura transaction {hash} is not in a block after 30 s");
}

/// Reguła gazu transakcji aury: limit symulacji i limit z gazu symulacji.
struct Gas {
    simulation: u64,
    limit: fn(u64) -> Option<u64>,
}

/// Gaz przypięcia: ta sama reguła co w `x service pin`.
const PIN_GAS: Gas = Gas {
    simulation: catalog::PIN_MAX_GAS,
    limit: catalog::pin_gas_limit,
};

/// Gaz transakcji polityk testu (mała polityka): symulacja razy 1,5.
const POLICY_GAS: Gas = Gas {
    simulation: 1_000_000,
    limit: |simulated| simulated.checked_mul(3).map(|gas| gas / 2),
};

/// Cena gazu instalacji localnetu ze spisu łańcucha Mirrorboards (FW-285).
async fn gas_price(chain: &Chain<SharedHttp2Connection>) -> GasPrice {
    let installation = chain
        .installation(INSTALLATION)
        .await
        .unwrap()
        .expect("the localnet lists its aura");
    installation
        .gas_price
        .as_option()
        .and_then(mirrorboards_chain_sdk::installation::gas_price)
        .expect("the installation has a gas price")
}

/// Numer i sekwencja konta aury `address` z dowodem względem nagłówka, któremu ufa lekki klient
/// testu (FW-296): punkt to pierwszy nagłówek węzła wyższy od najnowszego w chwili pytania, więc
/// stan pod nim ma każdy blok, który już był.
async fn proven_account(
    aura: &AuraChain<SharedHttp2Connection>,
    address: &str,
) -> Option<aura_chain_sdk::account::Account> {
    use aura_chain_sdk::account;
    use aura_chain_sdk::comet::{Fetch as _, HttpFetch, Source};
    use aura_chain_sdk::light::{Checkpoint, TrustPeriod};

    let rpc = std::net::SocketAddr::from(([127, 0, 0, 1], port(4, 26757)));
    let fetch = HttpFetch::new(rpc, Duration::from_secs(5));
    let head = async || {
        let answer = fetch
            .get("/commit", 1024 * 1024)
            .await
            .expect("aura answers /commit");
        let commit: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        let signed = &commit["result"]["signed_header"];
        let mut hash = [0; 32];
        hex::decode_to_slice(
            signed["commit"]["block_id"]["hash"].as_str().unwrap(),
            &mut hash,
        )
        .unwrap();
        Checkpoint {
            chain_id: INSTALLATION.to_owned(),
            height: signed["header"]["height"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            hash,
        }
    };
    let latest = head().await.height;
    let point = loop {
        let point = head().await;
        if point.height > latest {
            break point;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = tendermint::Time::from_unix_timestamp(
        i64::try_from(since.as_secs()).unwrap(),
        since.subsec_nanos(),
    )
    .unwrap();
    let trusted = Source::new(HttpFetch::new(rpc, Duration::from_secs(5)))
        .enter(&point, TrustPeriod::of_unbonding(Duration::MAX), now)
        .await
        .expect("the light client of the test trusts the latest header");
    let below = i64::try_from(trusted.height() - 1).unwrap();
    let proven = aura
        .proven(account::STORE_KEY, &account::key(address).unwrap(), below)
        .await
        .expect("aura gives the account with its proof");
    account::proven(trusted.app_hash(), address, &proven).expect("the proof proves the account")
}

/// Wysyła na aurę transakcję z wiadomością `message` z konta klucza `private`: symulacja, gaz
/// według `gas`, opłata po cenie `price` płacona przez konto, podpis i blok; zwraca wysokość
/// bloku albo odmowę łańcucha.
async fn aura_send(
    aura: &AuraChain<SharedHttp2Connection>,
    private: &[u8; 32],
    message: buffa_types::google::protobuf::Any,
    gas: &Gas,
    price: &GasPrice,
) -> Result<i64, AuraError> {
    let key = public(private);
    let account = proven_account(aura, &aura_chain_sdk::account::of_key(&key).unwrap())
        .await
        .expect("the operator funded the aura account");
    let prepare = |gas_limit| {
        let amount = aura_chain_sdk::fee::price(price.atto, gas_limit).expect("the fee");
        tx::prepare(
            INSTALLATION,
            vec![message.clone()],
            tx::Signer {
                public_key: &key,
                account_number: account.number,
                sequence: account.sequence,
            },
            gas_limit,
            Some(&tx::Payment {
                denom: &price.denom,
                amount,
                granter: None,
            }),
            0,
        )
    };
    let simulated = aura
        .simulate(prepare(gas.simulation).with_signature(&[0; 64]))
        .await?;
    let gas_limit = (gas.limit)(simulated).expect("the gas of the transaction");
    let hash = aura
        .broadcast(prepare(gas_limit).sign(private).unwrap())
        .await?;
    aura_block(aura, &hash).await
}

/// Przypina `mania/echo` nową politykę przestrzeni `mania` ze zgodą dla każdego na każdą akcję,
/// tymi samymi funkcjami aura-chain-sdk co `x service pin` (treść, podpis kluczem tożsamości
/// usługi, dowód z najnowszego korzenia, wiadomość), i czeka, aż strażnik czyta aurę ze stanu na
/// wysokości bloku przypięcia albo wyższej. Konto aury jest losowe: zasila je operator localnetu przez `akash`.
async fn pin_allow_anyone(chain: &Chain<SharedHttp2Connection>) {
    use aura_chain_sdk::proto::aura::guard::v1::{GuardClient, ViewRequest};
    use aura_policy::proto::aura::policy::v1::__buffa::oneof::rule::Who;
    use aura_policy::proto::aura::policy::v1::__buffa::oneof::what::Call;
    use aura_policy::proto::aura::policy::v1::{ActionPolicy, All, Effect, Rule, What};
    use buffa::Message as _;

    let aura = aura().await;
    let price = gas_price(chain).await;
    let service = chain.identity(SERVICE).await.unwrap().unwrap();
    let admin_key = random_key();
    let admin = aura_chain_sdk::account::of_key(&public(&admin_key)).unwrap();

    // Operator zasila konto; wyjście `akash` nie trafia do logu testu poza odmową.
    let home = localnet_home();
    let sent = std::process::Command::new(home.join("bin/akash"))
        .args(["tx", "bank", "send", "operator", &admin, "10000000uakt"])
        .args(["--from", "operator", "--chain-id", INSTALLATION])
        .args(["--node", &format!("tcp://127.0.0.1:{}", port(4, 26757))])
        .args([
            "--gas",
            "auto",
            "--gas-adjustment",
            "1.5",
            "--gas-prices",
            "0.025uakt",
        ])
        .args([
            "--keyring-backend",
            "test",
            "--yes",
            "--output",
            "json",
            "--home",
        ])
        .arg(home.join("aura/home"))
        .stdin(std::process::Stdio::null())
        .output()
        .expect("akash runs");
    assert!(
        sent.status.success(),
        "akash tx bank send: {}",
        String::from_utf8_lossy(&sent.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&sent.stdout).unwrap();
    assert_eq!(answer["code"], 0, "akash tx bank send refused");
    aura_block(&aura, answer["txhash"].as_str().unwrap())
        .await
        .unwrap();

    aura_send(
        &aura,
        &admin_key,
        aura_chain_sdk::policy::create_message(&admin, service.owner),
        &POLICY_GAS,
        &price,
    )
    .await
    .unwrap();
    let mut id = 1;
    loop {
        let head = aura
            .policy_head(id)
            .await
            .unwrap()
            .expect("the policy of the test account");
        if head.admin == admin {
            break;
        }
        id += 1;
    }
    let policy = ActionPolicy {
        id,
        owner: service.owner,
        version: 1,
        rules: vec![Rule {
            effect: Effect::EFFECT_ALLOW.into(),
            who: Some(Who::Anyone(Box::default())),
            what: What {
                call: Some(Call::CallAll(Box::<All>::default())),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }],
        ..Default::default()
    }
    .encode_to_vec();
    aura_policy::Policy::decode(&policy).expect("the test writes a readable policy");
    aura_send(
        &aura,
        &admin_key,
        aura_chain_sdk::policy::write_message(&admin, id, 0, policy),
        &POLICY_GAS,
        &price,
    )
    .await
    .unwrap();

    let accepted = aura
        .pin(service.number)
        .await
        .unwrap()
        .map_or(0, |pin| pin.sequence);
    let content = catalog::pin_content(
        INSTALLATION,
        CHAIN_ID,
        service.number,
        id,
        accepted,
        u64::try_from(common::now().seconds).unwrap() + 600,
        &admin,
    );
    let signature = catalog::sign_pin(&content, &SERVICE_KEY).unwrap();
    // Nowy nagłówek co kilka sekund może unieważnić dowód przed blokiem: jak `x`, najwyżej trzy
    // próby z nowym dowodem.
    let mut attempt = 1;
    let block = loop {
        let mut waited = Duration::ZERO;
        let proof = loop {
            if let Some(proof) = aura
                .service_proof(chain, service.number, &service.key)
                .await
                .unwrap()
            {
                break proof;
            }
            assert!(
                waited < COPY_PATIENCE,
                "the latest root of mirrorlink does not show {SERVICE} with its key after \
                 {COPY_PATIENCE:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
            waited += Duration::from_millis(500);
        };
        let message = catalog::pin_message(&admin, service.number, &content, &signature, proof);
        match aura_send(&aura, &admin_key, message, &PIN_GAS, &price).await {
            Ok(block) => break block,
            Err(AuraError::Node(ChainError::Refused {
                codespace, code, ..
            })) if codespace == catalog::CODESPACE
                && code == catalog::STALE_IDENTITY_PROOF
                && attempt < 3 =>
            {
                attempt += 1;
            }
            Err(error) => panic!("the pin: {error}"),
        }
    };
    let block = u64::try_from(block).unwrap();

    let guard = GuardClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(addresses().1).with_protocol(Protocol::Connect),
    );
    let mut waited = Duration::ZERO;
    loop {
        if let Ok(view) = guard.view(ViewRequest::default()).await
            && view.into_owned().aura_height >= block
        {
            return;
        }
        assert!(
            waited < COPY_PATIENCE,
            "the guard does not read the aura state after the block {block} of the pin"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        waited += Duration::from_secs(1);
    }
}
