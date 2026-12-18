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
//! bierze z niego gRPC Mirrorboards i strażnika.
//!
//! Strażnik localnetu przyjmuje tylko cel `mania/echo` (`AURA_GUARD_SERVICE_IDENTITY` z `axmx`).
//! Test używa jej, jeśli jest na łańcuchu jako echo tej instalacji; jeśli nie, zakłada `mania`
//! stałym kluczem testowym i `mania/echo`. `mania` założona innym kluczem bez `mania/echo` to
//! błąd testu. Dzwoniący i klucze są losowe, więc test można powtarzać na tym samym łańcuchu.

mod common;

use std::time::Duration;

use buffa_types::google::protobuf::Timestamp;
use common::{ECHO, Signing, public};
use connectrpc::client::{ClientConfig, Http2Connection, HttpClient, SharedHttp2Connection};
use connectrpc::{ErrorCode, Protocol};
use mirrorboards_chain_sdk::chain::Chain;
use mirrorboards_chain_sdk::delegation;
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

/// Adresy gRPC łańcucha Mirrorboards i strażnika: z `AXMX_E2E_PORTS` albo domyślne.
fn addresses() -> (http::Uri, http::Uri) {
    let (chain, guard) = match std::env::var("AXMX_E2E_PORTS") {
        Ok(range) => {
            let (first, last) = range
                .split_once('-')
                .expect("AXMX_E2E_PORTS is a range first-last");
            let first: u16 = first.parse().expect("AXMX_E2E_PORTS starts with a port");
            let last: u16 = last.parse().expect("AXMX_E2E_PORTS ends with a port");
            assert_eq!(last - first + 1, 16, "AXMX_E2E_PORTS has exactly 16 ports");
            (first + 2, first + 6)
        }
        Err(_) => (9090, 8090),
    };
    let uri = |port: u16| format!("http://127.0.0.1:{port}").parse().unwrap();
    (uri(chain), uri(guard))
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
    let signing = Signing {
        chain_id: CHAIN_ID.to_owned(),
        target: SERVICE.to_owned(),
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
            key: public(&random_key()),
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
