//! Strażnik przed echo: wywołanie przechodzi tylko z dobrą delegacją i podpisem, a echo widzi
//! dzwoniącego z nagłówków strażnika (FW-181, FW-184, AF-Q185).

mod common;

use common::*;
use connectrpc::client::{ClientConfig, Http2Connection, HttpClient};
use connectrpc::{ErrorCode, Protocol};
use http::HeaderMap;
use mirrorboards_chain_sdk::call;
use xboards_echo_api::{EchoClient, SayRequest, WatchRequest};

const BODY: &[u8] = "{\"text\":\"dzień dobry\"}".as_bytes();

async fn pair() -> (std::sync::Arc<FakeChain>, Running, Running) {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(settings(), chain.clone(), echo.uri()).await;
    (chain, echo, guard)
}

fn say(text: &str) -> SayRequest {
    SayRequest {
        text: text.to_owned(),
        ..Default::default()
    }
}

/// Odmowa Connect: kod i powód na początku komunikatu.
fn refused(answer: &Answer, code: &str, reason: &str) {
    let (got_code, message) = answer.connect_error();
    assert_eq!(got_code, code, "{message}");
    assert!(
        message.starts_with(&format!("{reason}: ")),
        "want {reason}, got {message}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_call_passes_over_every_protocol_and_echo_sees_the_caller() {
    let (_chain, echo, guard) = pair().await;
    let connection = Http2Connection::connect_plaintext(guard.uri())
        .await
        .unwrap()
        .shared(8);

    let mut count = 0;
    for protocol in [Protocol::Grpc, Protocol::GrpcWeb, Protocol::Connect] {
        let config = ClientConfig::new(guard.uri()).with_protocol(protocol);
        let said = if protocol == Protocol::Grpc {
            let client = EchoClient::new(
                Signing {
                    inner: connection.clone(),
                    delegation: delegation(),
                    extra: HeaderMap::new(),
                },
                config,
            );
            client.say(say("dzień dobry")).await.unwrap().into_owned()
        } else {
            let client = EchoClient::new(
                Signing {
                    inner: HttpClient::plaintext(),
                    delegation: delegation(),
                    extra: HeaderMap::new(),
                },
                config,
            );
            client.say(say("dzień dobry")).await.unwrap().into_owned()
        };
        count += 1;
        let said = said.said.as_option().cloned().unwrap();
        assert_eq!(said.number, count, "{protocol:?}");
        assert_eq!(said.caller, "mania", "{protocol:?}");
    }

    let client = EchoClient::new(
        Signing {
            inner: connection,
            delegation: delegation(),
            extra: HeaderMap::new(),
        },
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Grpc),
    );
    let mut history = client.watch(WatchRequest::default()).await.unwrap();
    let mut seen = 0;
    while let Some(message) = tokio::time::timeout(PATIENCE, history.message())
        .await
        .unwrap()
        .unwrap()
    {
        assert_eq!(
            message.to_owned_message().said.as_option().unwrap().caller,
            "mania"
        );
        seen += 1;
    }
    assert_eq!(seen, 3);

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_follow_streams_through_the_guard() {
    let (_chain, echo, guard) = pair().await;
    let client = EchoClient::new(
        Signing {
            inner: HttpClient::plaintext(),
            delegation: delegation(),
            extra: HeaderMap::new(),
        },
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    );
    let mut follow = client
        .watch(WatchRequest {
            follow: true,
            ..Default::default()
        })
        .await
        .unwrap();
    client.say(say("na żywo")).await.unwrap();
    let message = tokio::time::timeout(PATIENCE, follow.message())
        .await
        .unwrap()
        .unwrap()
        .expect("the new said comes through the guard");
    let said = message
        .to_owned_message()
        .said
        .as_option()
        .cloned()
        .unwrap();
    assert_eq!(
        (said.text.as_str(), said.caller.as_str()),
        ("na żywo", "mania")
    );

    drop(follow);
    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn caller_headers_from_the_client_are_replaced() {
    let (_chain, echo, guard) = pair().await;
    let mut extra = HeaderMap::new();
    extra.insert("aura-caller-identity", "zosia".parse().unwrap());
    extra.insert("aura-caller-namespace", "zosia".parse().unwrap());
    extra.insert("aura-caller-delegation", "CLIENT".parse().unwrap());
    extra.insert("aura-caller-anything", "x".parse().unwrap());
    let client = EchoClient::new(
        Signing {
            inner: HttpClient::plaintext(),
            delegation: delegation(),
            extra,
        },
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    );
    let said = client.say(say("podróbka")).await.unwrap().into_owned();
    assert_eq!(said.said.as_option().unwrap().caller, "mania");

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_service_gets_the_caller_and_the_body_but_not_the_signature() {
    let chain = FakeChain::new();
    let service = headers_service().await;
    let guarding = guard(settings(), chain, service.uri()).await;

    let mut headers = signed(BODY);
    headers.push(("aura-caller-identity", "zosia".to_owned()));
    headers.push(("aura-caller-anything", "x".to_owned()));
    headers.push(("aura-anything", "x".to_owned()));
    headers.push(("x-request-id", "7".to_owned()));
    let answer = say_raw(&guarding, BODY, &headers).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    let seen = String::from_utf8(answer.body.to_vec()).unwrap();
    let lines: Vec<&str> = seen.lines().collect();

    for line in [
        "aura-caller-delegation: CLIENT",
        "aura-caller-identity: mania",
        "aura-caller-namespace: mania",
        "content-type: application/json",
        "x-request-id: 7",
    ] {
        assert!(lines.contains(&line), "{line} in {seen}");
    }
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("aura-"))
            .count(),
        3,
        "{seen}"
    );
    assert_eq!(lines.last().unwrap().as_bytes(), BODY);

    guarding.stop().await;
    service.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_does_not_use_its_nonce() {
    let (_chain, echo, guarding) = pair().await;
    let delegation = ("aura-delegation", call::encode_header(&delegation()));
    let away = Signature {
        target: "mania/away".to_owned(),
        ..Signature::new()
    };
    let here = Signature {
        target: TARGET.to_owned(),
        ..away.clone()
    };

    // Odmowa celu przychodzi tuż przed pamięcią nonce: nonce zostaje wolny.
    let refused_first = vec![
        delegation.clone(),
        ("aura-signature", away.header(SAY, BODY)),
    ];
    refused(
        &say_raw(&guarding, BODY, &refused_first).await,
        "permission_denied",
        "target_not_here",
    );

    let refused_first = vec![delegation, ("aura-signature", here.header(SAY, BODY))];
    let answer = say_raw(&guarding, BODY, &refused_first).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    guarding.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_answer_in_the_protocol_of_the_request() {
    let (_chain, echo, guard) = pair().await;

    let grpc = EchoClient::new(
        Http2Connection::connect_plaintext(guard.uri())
            .await
            .unwrap()
            .shared(4),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Grpc),
    );
    let web = EchoClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::GrpcWeb),
    );
    let connect = EchoClient::new(
        HttpClient::plaintext(),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    );
    for error in [
        grpc.say(say("x")).await.expect_err("gRPC"),
        web.say(say("x")).await.expect_err("gRPC-Web"),
        connect.say(say("x")).await.expect_err("Connect"),
    ] {
        assert_eq!(error.code, ErrorCode::Unauthenticated, "{error:?}");
        assert!(
            error
                .message
                .as_deref()
                .unwrap_or_default()
                .starts_with("header_missing: Aura-Delegation is missing"),
            "{error:?}"
        );
    }

    // Strumień Connect: odmowa przychodzi jako koniec strumienia.
    let error = match connect.watch(WatchRequest::default()).await {
        Err(error) => error,
        Ok(mut stream) => tokio::time::timeout(PATIENCE, stream.message())
            .await
            .unwrap()
            .expect_err("Connect stream"),
    };
    assert_eq!(error.code, ErrorCode::Unauthenticated, "{error:?}");

    // Kształt na drucie: gRPC i gRPC-Web bez ciała ze statusem w nagłówkach, strumień Connect
    // ze statusem 200 i ramką końca, wywołanie Connect ze statusem HTTP kodu.
    let watch = "/xboards.echo.v1.Echo/Watch";
    for content_type in [
        "application/grpc",
        "application/grpc+proto",
        "application/grpc-web+proto",
    ] {
        let answer = send_raw(&guard, watch, content_type, b"", &[]).await;
        assert_eq!(answer.status, http::StatusCode::OK, "{content_type}");
        assert_eq!(answer.headers["grpc-status"], "16", "{content_type}");
        assert_eq!(
            answer.headers["grpc-message"], "header_missing: Aura-Delegation is missing",
            "{content_type}"
        );
        assert!(answer.body.is_empty(), "{content_type}");
    }
    let answer = send_raw(&guard, watch, "application/connect+json", b"", &[]).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(answer.headers["content-type"], "application/connect+json");
    assert_eq!(answer.body[0], 0x02);
    let length = u32::from_be_bytes(answer.body[1..5].try_into().unwrap()) as usize;
    assert_eq!(answer.body.len(), 5 + length);
    let end = String::from_utf8(answer.body[5..].to_vec()).unwrap();
    assert!(
        end.starts_with(r#"{"error":{"code":"unauthenticated""#),
        "{end}"
    );
    let answer = say_raw(&guard, b"{}", &[]).await;
    assert_eq!(answer.status, http::StatusCode::UNAUTHORIZED);
    assert_eq!(answer.headers["content-type"], "application/json");

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_must_be_there_once_and_canonical() {
    let (_chain, echo, guard) = pair().await;
    let good = signed(BODY);

    refused(
        &say_raw(&guard, BODY, &good[1..]).await,
        "unauthenticated",
        "header_missing",
    );
    refused(
        &say_raw(&guard, BODY, &good[..1]).await,
        "unauthenticated",
        "header_missing",
    );

    let mut twice = good.clone();
    twice.push(good[0].clone());
    refused(
        &say_raw(&guard, BODY, &twice).await,
        "unauthenticated",
        "header_repeated",
    );

    let unpadded = vec![
        (
            "aura-delegation",
            good[0].1.trim_end_matches('=').to_owned(),
        ),
        good[1].clone(),
    ];
    let answer = say_raw(&guard, BODY, &unpadded).await;
    if good[0].1.ends_with('=') {
        refused(&answer, "unauthenticated", "header_invalid");
    }
    let spaced = vec![
        ("aura-delegation", format!("A {}", good[0].1)),
        good[1].clone(),
    ];
    let answer = say_raw(&guard, BODY, &spaced).await;
    refused(&answer, "unauthenticated", "header_invalid");
    let (_, message) = answer.connect_error();
    assert!(!message.contains(&good[0].1[..8]), "{message}");

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_delegation_must_hold_on_the_chain() {
    let (chain, echo, guard) = pair().await;
    let now = now().seconds;
    let with = |delegation: Vec<u8>| {
        vec![
            ("aura-delegation", call::encode_header(&delegation)),
            ("aura-signature", Signature::new().header(SAY, BODY)),
        ]
    };

    for (delegation, reason) in [
        // Delegacja `mania` podpisana kluczem kogoś innego.
        (
            delegation_of(1, &STRANGER, now - 60, now + 60),
            "delegation_invalid",
        ),
        // Tożsamości 9 nie ma na łańcuchu.
        (
            delegation_of(9, &MANIA, now - 60, now + 60),
            "identity_unknown",
        ),
        (
            delegation_of(1, &MANIA, now - 7200, now - 3600),
            "delegation_expired",
        ),
        (
            delegation_of(1, &MANIA, now + 3600, now + 7200),
            "delegation_not_yet_valid",
        ),
        (
            delegation_of(1, &MANIA, now - 60, now - 60 + 30 * 24 * 3600 + 1),
            "delegation_invalid",
        ),
    ] {
        refused(
            &say_raw(&guard, BODY, &with(delegation)).await,
            "unauthenticated",
            reason,
        );
    }

    chain.revoke(1, &public(&DEVICE));
    refused(
        &say_raw(&guard, BODY, &with(delegation())).await,
        "unauthenticated",
        "delegation_revoked",
    );

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_call_signature_must_cover_this_call() {
    let (_chain, echo, guard) = pair().await;
    let delegation = ("aura-delegation", call::encode_header(&delegation()));
    let cases: Vec<(Signature, &str)> = vec![
        (
            Signature {
                key: STRANGER,
                ..Signature::new()
            },
            "signature_invalid",
        ),
        (
            Signature {
                method: Some("/xboards.echo.v1.Echo/Watch".to_owned()),
                ..Signature::new()
            },
            "signature_invalid",
        ),
        (
            Signature {
                body: Some(br#"{"text":"inny"}"#.to_vec()),
                ..Signature::new()
            },
            "signature_invalid",
        ),
        (
            Signature {
                chain_id: "mirrorboards-other".to_owned(),
                ..Signature::new()
            },
            "signature_invalid",
        ),
        (
            Signature {
                time: at(now().seconds - call::WINDOW_SECONDS - 5),
                ..Signature::new()
            },
            "time_outside_window",
        ),
        (
            Signature {
                time: at(now().seconds + call::WINDOW_SECONDS + 5),
                ..Signature::new()
            },
            "time_outside_window",
        ),
    ];
    for (signature, reason) in cases {
        let headers = vec![
            delegation.clone(),
            ("aura-signature", signature.header(SAY, BODY)),
        ];
        refused(
            &say_raw(&guard, BODY, &headers).await,
            "unauthenticated",
            reason,
        );
    }

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_target_must_be_this_service_here() {
    let (_chain, echo, guard) = pair().await;
    let delegation = ("aura-delegation", call::encode_header(&delegation()));
    for (target, reason) in [
        ("mania/nobody", "target_unknown"),
        ("mania/away", "target_not_here"),
        ("mania/other", "target_not_here"),
        ("mania", "target_not_here"),
    ] {
        let signature = Signature {
            target: target.to_owned(),
            ..Signature::new()
        };
        let headers = vec![
            delegation.clone(),
            ("aura-signature", signature.header(SAY, BODY)),
        ];
        refused(
            &say_raw(&guard, BODY, &headers).await,
            "permission_denied",
            reason,
        );
    }

    // Ścieżka innej usługi nie przechodzi, zanim strażnik cokolwiek sprawdzi.
    let other = "/xboards.other.v1.Other/Say";
    let answer = send_raw(&guard, other, "application/json", BODY, &[]).await;
    refused(&answer, "unimplemented", "service_not_here");

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nonce_passes_once() {
    let (_chain, echo, guard) = pair().await;
    let headers = signed(BODY);

    let first = say_raw(&guard, BODY, &headers).await;
    assert_eq!(first.status, http::StatusCode::OK, "{:?}", first.body);
    assert!(String::from_utf8_lossy(&first.body).contains("\"caller\":\"mania\""));

    refused(
        &say_raw(&guard, BODY, &headers).await,
        "unauthenticated",
        "nonce_used",
    );

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_nonce_memory_refuses_instead_of_forgetting() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(
        aura_guard::Settings {
            nonce_capacity: 1,
            ..settings()
        },
        chain,
        echo.uri(),
    )
    .await;

    assert_eq!(
        say_raw(&guard, BODY, &signed(BODY)).await.status,
        http::StatusCode::OK
    );
    refused(
        &say_raw(&guard, BODY, &signed(BODY)).await,
        "resource_exhausted",
        "nonce_memory_full",
    );

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_above_the_limit_is_refused() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(
        aura_guard::Settings {
            max_body_bytes: 16,
            ..settings()
        },
        chain,
        echo.uri(),
    )
    .await;

    refused(
        &say_raw(&guard, BODY, &signed(BODY)).await,
        "resource_exhausted",
        "body_too_large",
    );

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chain_or_a_service_that_does_not_answer_is_unavailable() {
    let (chain, echo, guarding) = pair().await;
    chain.go_down();
    refused(
        &say_raw(&guarding, BODY, &signed(BODY)).await,
        "unavailable",
        "chain_unavailable",
    );
    guarding.stop().await;
    echo.stop().await;

    let gone = echo_address_without_server().await;
    let guarding = guard(settings(), FakeChain::new(), gone).await;
    refused(
        &say_raw(&guarding, BODY, &signed(BODY)).await,
        "unavailable",
        "service_unavailable",
    );
    guarding.stop().await;
}

/// Adres, na którym nikt nie słucha.
async fn echo_address_without_server() -> http::Uri {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}").parse().unwrap()
}
