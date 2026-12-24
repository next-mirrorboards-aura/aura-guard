//! Strażnik przed echo: wywołanie przechodzi tylko z dobrą delegacją i podpisem, a echo widzi
//! dzwoniącego z nagłówków strażnika (FW-181, FW-184, AF-Q185).

mod common;

use aura_chain_sdk::proto::aura::guard::v1::{GuardClient, ViewRequest};
use aura_chain_sdk::resource::lifecycle;
use aura_chain_sdk::serving::{Idle, Stopped};
use aura_guard::ledger::Standing;
use aura_guard::memory::Plan;
use aura_guard::{Here, Settings};
use bytes::Bytes;
use common::*;
use connectrpc::client::{ClientConfig, Http2Connection, HttpClient, full_body};
use connectrpc::{ErrorCode, Protocol};
use futures::StreamExt as _;
use http::HeaderMap;
use mirrorboards_chain_sdk::call;
use mirrorboards_chain_sdk::delegation;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
    DelegationContent, DelegationKind,
};
use std::time::Duration;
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
            let client = EchoClient::new(Signing::new(connection.clone(), delegation()), config);
            client.say(say("dzień dobry")).await.unwrap().into_owned()
        } else {
            let client = EchoClient::new(
                Signing::new(HttpClient::plaintext_http2_only(), delegation()),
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
        Signing::new(connection, delegation()),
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
        Signing::new(HttpClient::plaintext_http2_only(), delegation()),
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
    extra.insert("aura-caller-number", "9".parse().unwrap());
    extra.insert("aura-caller-namespace", "zosia".parse().unwrap());
    extra.insert("aura-caller-delegation", "CLIENT".parse().unwrap());
    extra.insert("aura-catalog-version", "9".parse().unwrap());
    extra.insert("aura-caller-anything", "x".parse().unwrap());
    let client = EchoClient::new(
        Signing {
            extra,
            ..Signing::new(HttpClient::plaintext_http2_only(), delegation())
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
    headers.push(("aura-caller-number", "9".to_owned()));
    headers.push(("aura-catalog-version", "9".to_owned()));
    headers.push(("aura-caller-anything", "x".to_owned()));
    headers.push(("aura-anything", "x".to_owned()));
    headers.push(("aura-guard-token", "0".repeat(64)));
    // Podkreślenie zamiast łącznika to ten sam nagłówek dla wielu serwerów: też nie przechodzi.
    headers.push(("aura_caller_identity", "zosia".to_owned()));
    headers.push(("x-forwarded-for", "10.0.0.1".to_owned()));
    headers.push(("x_forwarded_host", "inny".to_owned()));
    headers.push(("forwarded", "for=10.0.0.1".to_owned()));
    headers.push(("x-request-id", "7".to_owned()));
    headers.push(("accept-encoding", "gzip, br".to_owned()));
    headers.push(("connect-accept-encoding", "gzip".to_owned()));
    let answer = say_raw(&guarding, BODY, &headers).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    let seen = String::from_utf8(answer.body.to_vec()).unwrap();
    let lines: Vec<&str> = seen.lines().collect();

    let token = format!("aura-guard-token: {TOKEN}");
    for line in [
        "aura-caller-delegation: CLIENT",
        "aura-caller-identity: mania",
        "aura-caller-number: 1",
        "aura-caller-namespace: mania",
        "aura-catalog-version: 3",
        token.as_str(),
        "content-type: application/json",
        "x-request-id: 7",
        // Odpowiedź bez kompresji (FW-294): strażnik nadpisuje każde ogłoszenie kodowań.
        "accept-encoding: identity",
        "connect-accept-encoding: identity",
        "grpc-accept-encoding: identity",
    ] {
        assert!(lines.contains(&line), "{line} in {seen}");
    }
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("aura-"))
            .count(),
        6,
        "{seen}"
    );
    for prefix in ["aura_", "x-forwarded-", "x_forwarded_", "forwarded:"] {
        assert!(
            !lines.iter().any(|line| line.starts_with(prefix)),
            "{prefix} in {seen}"
        );
    }
    assert_eq!(lines.last().unwrap().as_bytes(), BODY);

    guarding.stop().await;
    service.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_does_not_use_its_nonce() {
    let (_chain, echo, guarding) = pair().await;
    let delegation = delegation();
    let header = ("aura-delegation", call::encode_header(&delegation));
    let signature = Signature::new();

    // Odmowa ciała przychodzi tuż przed pamięcią nonce: nonce zostaje wolny.
    let first = vec![
        header.clone(),
        ("aura-signature", signature.header(SAY, &delegation, BODY)),
    ];
    refused(
        &say_raw(&guarding, br#"{"text":"inny"}"#, &first).await,
        "unauthenticated",
        "signature_invalid",
    );

    let answer = say_raw(&guarding, BODY, &first).await;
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
        HttpClient::plaintext_http2_only(),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::GrpcWeb),
    );
    let connect = EchoClient::new(
        HttpClient::plaintext_http2_only(),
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
    let with = |delegation: Vec<u8>| signed_with(&delegation, BODY);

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
    let (chain, echo, guard) = pair().await;
    let delegation = delegation();
    let header = ("aura-delegation", call::encode_header(&delegation));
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
                delegation: Some(b"another delegation".to_vec()),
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
                time_ms: now_ms() - call::PAST_MS - 5_000,
                ..Signature::new()
            },
            "time_outside_window",
        ),
        (
            Signature {
                time_ms: now_ms() + call::FUTURE_MS + 5_000,
                ..Signature::new()
            },
            "time_outside_window",
        ),
    ];
    for (signature, reason) in cases {
        let headers = vec![
            header.clone(),
            ("aura-signature", signature.header(SAY, &delegation, BODY)),
        ];
        refused(
            &say_raw(&guard, BODY, &headers).await,
            "unauthenticated",
            reason,
        );
    }

    // Podpis dla delegacji `mania` z delegacją `zosia` na ten sam klucz urządzenia (FW-115):
    // strażnik odmawia, zanim zapyta łańcuch.
    let now = now().seconds;
    let zosia = delegation_of(5, &ZOSIA, now - 60, now + 60);
    let before = chain.queries();
    let swapped = vec![
        ("aura-delegation", call::encode_header(&zosia)),
        (
            "aura-signature",
            Signature::new().header(SAY, &delegation, BODY),
        ),
    ];
    refused(
        &say_raw(&guard, BODY, &swapped).await,
        "unauthenticated",
        "signature_invalid",
    );
    assert_eq!(chain.queries(), before);

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_target_must_be_this_service_here() {
    let (chain, echo, guard) = pair().await;
    let delegation = delegation();
    let header = ("aura-delegation", call::encode_header(&delegation));

    // Inna usługa, także tego typu w tej instalacji (`zosia/echo`): odmowa bez pytania łańcucha.
    for target in ["zosia/echo", "mania/away", "mania/nobody", "mania", ""] {
        let signature = Signature {
            target: target.to_owned(),
            ..Signature::new()
        };
        let headers = vec![
            header.clone(),
            ("aura-signature", signature.header(SAY, &delegation, BODY)),
        ];
        refused(
            &say_raw(&guard, BODY, &headers).await,
            "permission_denied",
            "target_not_here",
        );
    }
    assert_eq!(chain.queries(), 0);
    guard.stop().await;

    // Usługa strażnika musi być na łańcuchu usługą tego typu w tej instalacji.
    for (identity, reason) in [
        ("mania/nobody", "target_unknown"),
        ("mania/away", "target_not_here"),
        ("mania/other", "target_not_here"),
        ("mania", "target_not_here"),
    ] {
        let guarding = common::guard(
            aura_guard::Settings {
                service_identity: identity.to_owned(),
                ..settings()
            },
            FakeChain::new(),
            echo.uri(),
        )
        .await;
        let signature = Signature {
            target: identity.to_owned(),
            ..Signature::new()
        };
        let headers = vec![
            header.clone(),
            ("aura-signature", signature.header(SAY, &delegation, BODY)),
        ];
        refused(
            &say_raw(&guarding, BODY, &headers).await,
            "permission_denied",
            reason,
        );
        guarding.stop().await;
    }

    let guard = common::guard(settings(), FakeChain::new(), echo.uri()).await;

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
async fn a_full_memory_forgets_with_a_threshold_and_refuses_no_other_identity() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(
        aura_guard::Settings {
            memory: Plan {
                nonces: 1,
                ..plan()
            },
            ..settings()
        },
        chain,
        echo.uri(),
    )
    .await;

    let (delegation, at) = (delegation(), now_ms());
    let first = signed_at(&delegation, at - 100);
    for headers in [&first, &signed_at(&delegation, at - 50)] {
        let answer = say_raw(&guard, BODY, headers).await;
        assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);
    }
    // Pierwsze wywołanie strażnik zapomniał: jego powtórka i nowe wywołanie z tego samego czasu nie
    // przechodzą, a odmowa mówi, że mogły już przejść, i podaje czas strażnika.
    for headers in [&first, &signed_at(&delegation, at - 100)] {
        let answer = say_raw(&guard, BODY, headers).await;
        refused(&answer, "resource_exhausted", "call_overtaken");
        assert!(String::from_utf8_lossy(&answer.body).contains("may have passed before"));
        let guard_time: u64 = answer.headers["aura-guard-time"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(guard_time >= at);
    }

    // Inna tożsamość tego nie czuje.
    let now = now().seconds;
    let zosia = delegation_of(5, &ZOSIA, now - 60, now + 60);
    let answer = say_raw(&guard, BODY, &signed_with(&zosia, BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    guard.stop().await;
    echo.stop().await;
}

/// Ciało ponad wiadomość w kopercie odpada od razu, a wywołanie Connect bez strumienia z ciałem
/// ponad wiadomość (FW-294) po przeczytaniu ciała.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_above_the_limit_is_refused() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(settings(), chain, echo.uri()).await;

    let connection = Http2Connection::connect_plaintext(guard.uri())
        .await
        .unwrap()
        .shared(4);
    for (length, detail) in [
        (aura_guard::MAX_BODY_BYTES + 1, "the body has more than"),
        (aura_guard::MAX_MESSAGE_BYTES + 1, "a message has more than"),
    ] {
        let body = vec![b' '; length];
        let answer = send_request_with(
            &connection,
            &guard,
            http::Method::POST,
            SAY,
            "application/json",
            full_body(Bytes::from(body.clone())),
            &signed(&body),
        )
        .await;
        refused(&answer, "resource_exhausted", "body_too_large");
        assert!(
            answer.connect_error().1.contains(detail),
            "{length}: {:?}",
            answer.connect_error()
        );
    }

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

    let gone = format!("http://{}", refusing_address()).parse().unwrap();
    let guarding = guard(settings(), FakeChain::new(), gone).await;
    refused(
        &say_raw(&guarding, BODY, &signed(BODY)).await,
        "unavailable",
        "service_unavailable",
    );
    guarding.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_post_without_a_query_passes() {
    let (_chain, echo, guard) = pair().await;
    let headers = signed(BODY);

    // Connect GET niesie wiadomość w zapytaniu, poza podpisem: strażnik go nie przyjmuje.
    let get = send_request(
        &guard,
        http::Method::GET,
        &format!("{SAY}?encoding=json&message=%7B%7D"),
        "application/json",
        connectrpc::client::full_body(bytes::Bytes::new()),
        &headers,
    )
    .await;
    refused(&get, "unimplemented", "request_not_supported");

    for path in [format!("{SAY}?message=x"), format!("{SAY}?")] {
        let answer = send_request(
            &guard,
            http::Method::POST,
            &path,
            "application/json",
            connectrpc::client::full_body(bytes::Bytes::from_static(BODY)),
            &headers,
        )
        .await;
        refused(&answer, "unimplemented", "request_not_supported");
    }

    let put = send_request(
        &guard,
        http::Method::PUT,
        SAY,
        "application/json",
        connectrpc::client::full_body(bytes::Bytes::from_static(BODY)),
        &headers,
    )
    .await;
    refused(&put, "unimplemented", "request_not_supported");

    // Te same nagłówki w POST bez zapytania przechodzą: odmowy nie zużyły nonce.
    let answer = say_raw(&guard, BODY, &headers).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_guard_refuses_before_it_reads_the_body_or_asks_the_chain() {
    let (chain, echo, guard) = pair().await;

    // Bez nagłówków: odmowa, choć ciało nigdy się nie kończy.
    let answer = tokio::time::timeout(
        PATIENCE,
        send_request(
            &guard,
            http::Method::POST,
            SAY,
            "application/json",
            endless_body(b"{"),
            &[],
        ),
    )
    .await
    .expect("the refusal does not wait for the body");
    refused(&answer, "unauthenticated", "header_missing");

    // Treść podpisu sprawdzona przed łańcuchem: inny łańcuch, poza oknem, śmieć.
    let delegation = delegation();
    let header = ("aura-delegation", call::encode_header(&delegation));
    for (signature, reason) in [
        (
            Signature {
                chain_id: "mirrorboards-other".to_owned(),
                ..Signature::new()
            }
            .header(SAY, &delegation, BODY),
            "signature_invalid",
        ),
        (
            Signature {
                time_ms: now_ms() - call::PAST_MS - 5_000,
                ..Signature::new()
            }
            .header(SAY, &delegation, BODY),
            "time_outside_window",
        ),
        (call::encode_header(b"\x0a\x01"), "signature_invalid"),
    ] {
        let answer = tokio::time::timeout(
            PATIENCE,
            send_request(
                &guard,
                http::Method::POST,
                SAY,
                "application/json",
                endless_body(b"{"),
                &[header.clone(), ("aura-signature", signature)],
            ),
        )
        .await
        .expect("the refusal does not wait for the body");
        refused(&answer, "unauthenticated", reason);
    }
    assert_eq!(chain.queries(), 0);

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_chain_and_a_slow_body_time_out() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let quick = aura_guard::Settings {
        chain_timeout: std::time::Duration::from_millis(200),
        body_timeout: std::time::Duration::from_millis(200),
        ..settings()
    };
    let guarding = guard(quick, chain.clone(), echo.uri()).await;

    // Ciało, które nie dochodzi: odmowa po czasie ciała.
    let answer = send_request(
        &guarding,
        http::Method::POST,
        SAY,
        "application/json",
        endless_body(b"{"),
        &signed(BODY),
    )
    .await;
    refused(&answer, "deadline_exceeded", "body_too_slow");

    // Łańcuch, który milczy: odmowa po czasie łańcucha.
    chain.go_silent();
    refused(
        &say_raw(&guarding, BODY, &signed(BODY)).await,
        "unavailable",
        "chain_unavailable",
    );

    guarding.stop().await;
    echo.stop().await;
}

/// Obcy, na których odpowiedź łańcucha strażnik czeka, zajmują tylko swoje miejsca: następny obcy
/// dostaje odmowę od razu, a dzwoniący, którego widok zna, przechodzi przez cały zalew.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_caller_passes_while_strangers_wait_for_the_chain() {
    let (chain, echo, guard) = roomy_pair().await;
    chain.know(1);
    chain.know(2);
    chain.go_silent();
    let stranger = || signed_with(&zosia_delegation(), BODY);

    let guard = std::sync::Arc::new(guard);
    let before = chain.queries();
    let waiting: Vec<_> = (0..16)
        .map(|_| {
            let (guard, headers) = (guard.clone(), stranger());
            tokio::spawn(async move { say_raw(&guard, BODY, &headers).await })
        })
        .collect();
    asked(&chain, before + 16).await;

    for _ in 0..50 {
        let started = tokio::time::Instant::now();
        let refusal = say_raw(&guard, BODY, &stranger()).await;
        refused(&refusal, "resource_exhausted", "calls_exhausted");
        let passed = say_raw(&guard, BODY, &signed(BODY)).await;
        assert_eq!(passed.status, http::StatusCode::OK, "{:?}", passed.body);
        assert!(
            started.elapsed() < aura_guard::CHAIN_TIMEOUT,
            "nobody waits for the chain"
        );
    }
    assert_eq!(chain.queries(), before + 16);

    for one in waiting {
        one.abort();
        let _ = one.await;
    }
    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    echo.stop().await;
}

/// Jak [`pair`], z miejscem na 64 połączenia: każde wywołanie testu ma swoje.
async fn roomy_pair() -> (std::sync::Arc<FakeChain>, Running, Running) {
    let (chain, echo) = (FakeChain::new(), echo().await);
    let memory = Plan {
        connections: 64,
        ..plan()
    };
    let settings = aura_guard::Settings {
        memory,
        ..settings()
    };
    let guard = guard(settings, chain.clone(), echo.uri()).await;
    (chain, echo, guard)
}

/// Tysiąc wywołań z jednym numerem, gdy węzeł milczy: czekają tylko te, dla których jest miejsce,
/// a gdy węzeł odpowie, przechodzi jedno.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_thousand_calls_with_one_nonce_one_passes() {
    let (chain, echo, guard) = roomy_pair().await;
    chain.know(2);
    chain.go_silent();
    let guard = std::sync::Arc::new(guard);
    let headers = signed(BODY);
    let before = chain.queries();
    let waiting: Vec<_> = (0..16)
        .map(|_| {
            let (guard, headers) = (guard.clone(), headers.clone());
            tokio::spawn(async move { say_raw(&guard, BODY, &headers).await })
        })
        .collect();
    asked(&chain, before + 16).await;

    for _ in 16..1000 {
        let refusal = say_raw(&guard, BODY, &headers).await;
        refused(&refusal, "resource_exhausted", "calls_exhausted");
    }
    assert_eq!(chain.queries(), before + 16);

    chain.speak();
    let mut passed = 0;
    for one in waiting {
        let answer = one.await.unwrap();
        if answer.status == http::StatusCode::OK {
            passed += 1;
        } else {
            let (_, reason) = answer.connect_error();
            assert!(reason.starts_with("nonce_used"), "{reason}");
        }
    }
    assert_eq!(passed, 1);

    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    echo.stop().await;
}

/// Czeka, aż łańcuch dostanie `queries` pytań.
async fn asked(chain: &FakeChain, queries: usize) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while chain.queries() < queries {
        assert!(tokio::time::Instant::now() < deadline, "the calls wait");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Podpisany zalew świeżych delegacji jednej tożsamości zajmuje tylko jej miejsca: druga ma swoje,
/// a znany dzwoniący przechodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_flood_holds_only_the_places_of_its_identity() {
    /// Miejsca na czekanie jednej tożsamości (`src/waiting.rs`).
    const PLACES: usize = 16;
    let (chain, echo, guard) = roomy_pair().await;
    chain.know(1);
    chain.know(2);
    chain.know_without_keys(5);
    chain.know_without_keys(7);
    chain.go_silent();
    let guard = std::sync::Arc::new(guard);
    let started = now().seconds;
    let fresh = |identity: u64, key: &[u8; 32], index: i64| {
        signed_with(
            &delegation_of(identity, key, started - 60, started + 3600 + index),
            BODY,
        )
    };
    let mut waiting = Vec::new();
    for (identity, key) in [(5, ZOSIA), (7, TEAM)] {
        let before = chain.queries();
        for index in 0..16 {
            let (guard, headers) = (guard.clone(), fresh(identity, &key, index));
            waiting.push(tokio::spawn(async move {
                say_raw(&guard, BODY, &headers).await
            }));
        }
        asked(&chain, before + PLACES).await;
        for index in 100..150 {
            let refusal = say_raw(&guard, BODY, &fresh(identity, &key, index)).await;
            refused(&refusal, "resource_exhausted", "calls_exhausted");
            let passed = say_raw(&guard, BODY, &signed(BODY)).await;
            assert_eq!(passed.status, http::StatusCode::OK, "{:?}", passed.body);
        }
        assert_eq!(chain.queries(), before + PLACES);
    }

    for one in waiting {
        one.abort();
        let _ = one.await;
    }
    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    echo.stop().await;
}

/// Wysyła na jednym połączeniu z `guard` kolejno `parts` i czeka po każdej na odpowiedź na ping:
/// połączenie, które za bramą dzielą wszyscy, żyje dalej.
async fn the_connection_outlives(guard: &Running, parts: impl IntoIterator<Item = Vec<u8>>) {
    use tokio::io::AsyncWriteExt as _;

    let mut stream = tokio::net::TcpStream::connect(guard.address())
        .await
        .unwrap();
    stream.write_all(&frames::preface()).await.unwrap();
    for (index, part) in parts.into_iter().enumerate() {
        let ping = format!("ping {index:03}").into_bytes();
        stream.write_all(&part).await.unwrap();
        let ping_frame = frames::frame(6, 0, 0, &ping);
        stream.write_all(&ping_frame).await.unwrap();
        let pong = async {
            loop {
                let (kind, _, payload) = frames::next(&mut stream)
                    .await
                    .expect("the connection lives");
                assert_ne!(kind, 7, "part {index} ends the connection: {payload:?}");
                if kind == 6 && payload == ping {
                    return;
                }
            }
        };
        tokio::time::timeout(PATIENCE, pong)
            .await
            .expect("the connection answers");
    }
}

/// Żądanie w tysiącu ramek po bajcie zostawia połączenie innym.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_in_a_thousand_frames_leaves_the_connection_to_others() {
    let (_chain, echo, guard) = pair().await;
    let start = frames::headers(1, &frames::head(SAY, &[]));
    let request = [start, frames::frame(0, 0, 1, b"{").repeat(1_000)].concat();
    the_connection_outlives(&guard, [request]).await;
    guard.stop().await;
    echo.stop().await;
}

/// Największe nagłówki, które wolno przepuścić bramie, dostają odmowę, a połączenie i wywołania na nim
/// żyją dalej.
#[tokio::test(flavor = "multi_thread")]
async fn the_largest_headers_of_a_gateway_leave_the_connection_to_others() {
    use aura_guard::memory::{GATEWAY_FIELDS, GATEWAY_HEADERS, HEADERS};

    let (_chain, echo, guard) = pair().await;
    let long = |name: &str, length| (name.to_owned(), "a".repeat(length));
    let each = GATEWAY_HEADERS / GATEWAY_FIELDS;
    let many: Vec<_> = (0..GATEWAY_FIELDS)
        .map(|index| (format!("x-{index:03}"), "a".repeat(each - 5)))
        .collect();
    let requests = [
        frames::short_fields(SAY, HEADERS),
        vec![long("x-one", GATEWAY_HEADERS)],
        vec![
            long("x-one", GATEWAY_HEADERS / 2),
            long("x-two", GATEWAY_HEADERS / 2),
        ],
        many,
    ];
    let parts = requests
        .iter()
        .zip(0..)
        .map(|(fields, index)| frames::headers(1 + 2 * index, &frames::head(SAY, fields)));
    the_connection_outlives(&guard, parts).await;

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_window_ends_while_its_body_arrives_is_refused() {
    let (_chain, echo, guard) = pair().await;
    let delegation = delegation();

    // Podpis z chwili, w której do końca okna zostaje 300 ms; ciało dochodzi po 800 ms.
    let signature = Signature {
        time_ms: now_ms() - call::PAST_MS + 300,
        ..Signature::new()
    };
    let headers = vec![
        ("aura-delegation", call::encode_header(&delegation)),
        ("aura-signature", signature.header(SAY, &delegation, BODY)),
    ];
    let answer = send_request(
        &guard,
        http::Method::POST,
        SAY,
        "application/json",
        late_body(BODY, std::time::Duration::from_millis(800)),
        &headers,
    )
    .await;
    refused(&answer, "unauthenticated", "time_outside_window");
    // Odmowa czasu podaje czas strażnika w milisekundach: dzwoniący wie, o ile rozjechał się
    // jego zegar.
    let guard_time: u64 = answer.headers["aura-guard-time"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(guard_time >= signature.time_ms + call::PAST_MS);

    guard.stop().await;
    echo.stop().await;
}

/// Wywołanie podpisane dla innej instancji strażnika albo innej wersji katalogu odpada przed
/// łańcuchem jedną odmową `other_guard` z wersją, którą strażnik obsługuje (FW-311, FW-321);
/// podpisane dla innego typu usługi to inny cel.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_signed_for_another_run_of_the_guard_is_refused_before_the_chain() {
    let (chain, echo, guard) = pair().await;
    let delegation = delegation();
    let header = ("aura-delegation", call::encode_header(&delegation));
    for signature in [
        Signature {
            instance: [0; call::INSTANCE_LENGTH],
            ..Signature::new()
        },
        Signature {
            instance: [0xa6; call::INSTANCE_LENGTH],
            ..Signature::new()
        },
        Signature {
            catalog_version: CATALOG_VERSION + 1,
            ..Signature::new()
        },
    ] {
        let answer = say_raw(
            &guard,
            BODY,
            &[
                header.clone(),
                ("aura-signature", signature.header(SAY, &delegation, BODY)),
            ],
        )
        .await;
        refused(&answer, "failed_precondition", "other_guard");
        assert!(
            answer
                .connect_error()
                .1
                .contains("serves version 3 of xboards.echo.v1.Echo"),
            "{}",
            answer.connect_error().1
        );
        assert_eq!(answer.headers["aura-catalog-version"], "3");
        assert_eq!(answer.headers.get("aura-guard-instance"), None);
    }
    let other_type = Signature {
        service_type: "xboards.echo.v1.Other".to_owned(),
        method: Some("/xboards.echo.v1.Other/Say".to_owned()),
        ..Signature::new()
    };
    let answer = say_raw(
        &guard,
        BODY,
        &[
            header.clone(),
            ("aura-signature", other_type.header(SAY, &delegation, BODY)),
        ],
    )
    .await;
    refused(&answer, "permission_denied", "target_not_here");
    assert_eq!(chain.queries(), 0);

    // Ta sama instancja i wersja: wywołanie przechodzi.
    let answer = say_raw(
        &guard,
        BODY,
        &[
            header,
            (
                "aura-signature",
                Signature::new().header(SAY, &delegation, BODY),
            ),
        ],
    )
    .await;
    assert_eq!(
        answer.status,
        http::StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );

    guard.stop().await;
    echo.stop().await;
}

/// Strażnik otwiera połączenie z usługą z oknem strumienia `SERVICE_STREAM_WINDOW` i oknem
/// połączenia na okna wszystkich `max_calls` wywołań, więc nieczytana odpowiedź zajmuje najwyżej
/// własne okno. Atrapa usługi czyta surowe ramki HTTP/2, które strażnik wysyła zaraz po prefiksie:
/// SETTINGS (`INITIAL_WINDOW_SIZE`) i WINDOW_UPDATE strumienia 0.
#[tokio::test]
async fn the_guard_opens_the_service_connection_with_its_windows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service: http::Uri = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let max_calls = 40;
    let guarding = guard(
        aura_guard::Settings {
            max_calls,
            ..settings()
        },
        FakeChain::new(),
        service,
    )
    .await;
    let call = tokio::spawn(async move {
        say_raw(&guarding, BODY, &signed(BODY)).await;
    });

    // Próby połączenia strażnika, który sprawdza, czy program słucha (K18.7 §3), zamykają się bez
    // bajtów: połączenie HTTP/2 to pierwsze z prefacją.
    let mut preface = [0; 24];
    let mut socket = loop {
        let (mut socket, _) = tokio::time::timeout(PATIENCE, listener.accept())
            .await
            .expect("the guard connects in time")
            .unwrap();
        let read = tokio::time::timeout(PATIENCE, socket.read_exact(&mut preface))
            .await
            .expect("the preface comes in time");
        if read.is_ok() {
            break socket;
        }
    };
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // Pusta ramka SETTINGS serwera.
    socket
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();

    let (mut stream_window, mut connection_window) = (None, None);
    while stream_window.is_none() || connection_window.is_none() {
        let mut header = [0; 9];
        tokio::time::timeout(PATIENCE, socket.read_exact(&mut header))
            .await
            .expect("the frames of the guard come in time")
            .unwrap();
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let (kind, flags) = (header[3], header[4]);
        let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let mut payload = vec![0; length];
        tokio::time::timeout(PATIENCE, socket.read_exact(&mut payload))
            .await
            .expect("the frame comes whole in time")
            .unwrap();
        match kind {
            // SETTINGS bez ACK; bez INITIAL_WINDOW_SIZE okno strumienia to 65 535.
            4 if flags & 1 == 0 => {
                let initial = payload
                    .as_chunks::<6>()
                    .0
                    .iter()
                    .filter(|setting| u16::from_be_bytes([setting[0], setting[1]]) == 4)
                    .map(|setting| {
                        u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]])
                    })
                    .next_back();
                stream_window = Some(initial.unwrap_or(65_535));
            }
            // Pierwsza WINDOW_UPDATE połączenia, przed jakimikolwiek danymi.
            8 if stream == 0 && connection_window.is_none() => {
                let increment =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff;
                connection_window = Some(65_535 + increment);
            }
            _ => {}
        }
    }
    assert_eq!(stream_window, Some(aura_guard::SERVICE_STREAM_WINDOW));
    assert_eq!(
        connection_window,
        Some(40 * aura_guard::SERVICE_STREAM_WINDOW)
    );
    call.abort();
}

/// Klient Connect `zosia` przez strażnika.
fn zosia_client(guard: &Running) -> EchoClient<Signing<HttpClient>> {
    let now = now().seconds;
    EchoClient::new(
        Signing::new(
            HttpClient::plaintext_http2_only(),
            delegation_of(5, &ZOSIA, now - 60, now + 3600),
        ),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    )
}

fn mania_client(guard: &Running) -> EchoClient<Signing<HttpClient>> {
    EchoClient::new(
        Signing::new(HttpClient::plaintext_http2_only(), delegation()),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    )
}

fn follow() -> WatchRequest {
    WatchRequest {
        follow: true,
        ..Default::default()
    }
}

/// Kod i komunikat błędu wywołania przez strażnika.
fn rejected(error: &connectrpc::ConnectError, code: ErrorCode, reason: &str) {
    assert_eq!(error.code, code, "{error:?}");
    let message = error.message.as_deref().unwrap_or_default();
    assert!(
        message.starts_with(&format!("{reason}: ")),
        "want {reason}, got {message}"
    );
}

/// Pełna usługa: tyle obserwatorów `watch --follow`, ile strumieni przyjmuje echo na
/// połączeniu strażnika, a następne wywołanie każdej tożsamości dostaje szybką odmowę zamiast
/// czekać w kolejce; po zamknięciu jednego strumienia wywołanie przechodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_service_refuses_fast_instead_of_hanging() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(
        aura_guard::Settings {
            calls_per_identity: MAX_CALLS,
            ..settings()
        },
        chain,
        echo.uri(),
    )
    .await;
    // Jedno połączenie niesie mniej strumieni, niż strażnik ma miejsc: klient otwiera następne.
    let clients: Vec<_> = (0..=MAX_CALLS / STREAMS)
        .map(|_| mania_client(&guard))
        .collect();

    let mut watchers = Vec::new();
    for call in 0..MAX_CALLS {
        watchers.push(
            tokio::time::timeout(PATIENCE, clients[call / STREAMS].watch(follow()))
                .await
                .expect("a watcher opens in time")
                .expect("a watcher opens"),
        );
    }

    let mania = clients.last().unwrap();
    let error = match tokio::time::timeout(PATIENCE, mania.watch(follow()))
        .await
        .expect("the 129th watcher is answered in time")
    {
        Err(error) => error,
        Ok(mut stream) => stream.message().await.expect_err("the 129th watcher"),
    };
    rejected(&error, ErrorCode::ResourceExhausted, "calls_exhausted");

    let zosia = zosia_client(&guard);
    let error = tokio::time::timeout(PATIENCE, zosia.say(say("x")))
        .await
        .expect("another identity is answered in time")
        .expect_err("the guard is full");
    rejected(&error, ErrorCode::ResourceExhausted, "calls_exhausted");

    drop(watchers.pop());
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        match zosia.say(say("znowu")).await {
            Ok(_) => break,
            Err(error) if tokio::time::Instant::now() < deadline => {
                rejected(&error, ErrorCode::ResourceExhausted, "calls_exhausted");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(error) => panic!("a closed watcher frees its call: {error:?}"),
        }
    }

    drop(watchers);
    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_are_limited_per_identity_and_in_total() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(
        aura_guard::Settings {
            max_calls: 4,
            calls_per_identity: 3,
            ..settings()
        },
        chain,
        echo.uri(),
    )
    .await;
    let mania = mania_client(&guard);
    let zosia = zosia_client(&guard);

    let mut watchers = Vec::new();
    for _ in 0..3 {
        watchers.push(mania.watch(follow()).await.unwrap());
    }
    let error = mania.say(say("x")).await.expect_err("mania is full");
    rejected(&error, ErrorCode::ResourceExhausted, "calls_exhausted");
    assert!(
        error
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("this identity"),
        "{error:?}"
    );

    watchers.push(zosia.watch(follow()).await.unwrap());
    let error = zosia.say(say("x")).await.expect_err("the guard is full");
    rejected(&error, ErrorCode::ResourceExhausted, "calls_exhausted");
    assert!(
        error
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("this guard"),
        "{error:?}"
    );

    drop(watchers);
    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_does_not_answer_times_out() {
    let service = silent_service().await;
    let short = std::time::Duration::from_millis(200);

    // Wywołanie bez strumienia czeka na całą odpowiedź w limicie unary.
    let unary = guard(
        aura_guard::Settings {
            unary_timeout: short,
            ..settings()
        },
        FakeChain::new(),
        service.uri(),
    )
    .await;
    let answer = tokio::time::timeout(PATIENCE, say_raw(&unary, BODY, &signed(BODY)))
        .await
        .expect("the guard answers in time");
    refused(&answer, "unavailable", "service_unavailable");
    unary.stop().await;

    // Strumień Connect ma tylko limit otwarcia, choć limit unary jest długi.
    let stream = guard(
        aura_guard::Settings {
            stream_timeout: short,
            ..settings()
        },
        FakeChain::new(),
        service.uri(),
    )
    .await;
    let answer = tokio::time::timeout(
        PATIENCE,
        send_raw(
            &stream,
            SAY,
            "application/connect+json",
            &enveloped(BODY),
            &signed(&enveloped(BODY)),
        ),
    )
    .await
    .expect("the stream is refused within its opening limit");
    let text = String::from_utf8_lossy(&answer.body);
    assert!(text.contains("service_unavailable"), "{text}");
    // gRPC to strumień także do metody unarnej: strażnik nie zna rodzaju metody (przegląd
    // zagrożeń K18.6, 4), więc ma limit otwarcia, nie limit unary.
    let answer = tokio::time::timeout(
        PATIENCE,
        send_raw(
            &stream,
            SAY,
            "application/grpc",
            &enveloped(BODY),
            &signed(&enveloped(BODY)),
        ),
    )
    .await
    .expect("a gRPC call is refused within the opening limit");
    let message = answer
        .headers
        .get("grpc-message")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(message.starts_with("service_unavailable"), "{message}");
    stream.stop().await;

    drop(service);
}

/// Akcja bez strumienia trwa dłużej niż limit otwarcia strumienia i przechodzi (przegląd K8, B2),
/// a bajty jej ciała wracają, gdy usługa je weźmie, nie dopiero z odpowiedzią (B1): pierwsze
/// ciało zajmuje cały przydział, a drugie wywołanie tej samej tożsamości przechodzi w trakcie
/// pierwszego.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_unary_action_passes_and_its_body_bytes_return_once_the_service_has_them() {
    let delay = std::time::Duration::from_secs(1);
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = slow_service(Slow {
        delay,
        bodies: bodies.clone(),
    })
    .await;
    let guard = std::sync::Arc::new(
        guard(
            aura_guard::Settings {
                stream_timeout: std::time::Duration::from_millis(200),
                memory: Plan {
                    body_bytes_per_identity: aura_guard::MAX_BODY_BYTES,
                    body_bytes: aura_guard::MAX_BODY_BYTES,
                    ..plan()
                },
                ..settings()
            },
            FakeChain::new(),
            service.uri(),
        )
        .await,
    );

    let started = tokio::time::Instant::now();
    let first = {
        let guard = guard.clone();
        let body = vec![b' '; aura_guard::MAX_MESSAGE_BYTES];
        tokio::spawn(async move {
            let headers = with_length(signed(&body), body.len());
            say_raw(&guard, &body, &headers).await
        })
    };
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while bodies.load(std::sync::atomic::Ordering::SeqCst) < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the service never got the first body"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let second = say_raw(&guard, BODY, &signed(BODY)).await;
    assert_eq!(second.status, http::StatusCode::OK, "{:?}", second.body);
    let first = first.await.unwrap();
    assert_eq!(first.status, http::StatusCode::OK, "{:?}", first.body);
    assert_eq!(&first.body[..], b"{}");
    assert!(started.elapsed() >= delay);

    let guard = std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard");
    guard.stop().await;
    service.stop().await;
}

/// Usługa, która przyjmuje żądanie, daje o tym znak i nie czyta jego ciała.
#[derive(Clone)]
struct Stalled(std::sync::Arc<tokio::sync::Notify>);

impl<B: Send + 'static> tower_service::Service<http::Request<B>> for Stalled {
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

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        self.0.notify_one();
        Box::pin(async move {
            let _request = request;
            std::future::pending().await
        })
    }
}

/// Bajty ciała liczą się, póki stoją w strażniku, także w buforze połączenia z usługą, która go nie
/// czyta, choć ma na nim dużo miejsca.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_the_service_does_not_read_still_counts() {
    let server = bound().await;
    let upstream = format!("http://{}", server.local_addr()).parse().unwrap();
    let limits = korea::server::Limits {
        stream_window: 64 << 10,
        ..SERVICE_LIMITS
    };
    let taken = std::sync::Arc::new(tokio::sync::Notify::new());
    let stalled = Stalled(taken.clone());
    let service = tokio::spawn(server.serve_http(stalled, limits, std::future::pending()));
    let memory = Plan {
        body_bytes_per_identity: aura_guard::MAX_BODY_BYTES,
        body_bytes: aura_guard::MAX_BODY_BYTES,
        ..plan()
    };
    let settings = aura_guard::Settings {
        memory,
        ..settings()
    };
    let guard = std::sync::Arc::new(guard(settings, FakeChain::new(), upstream).await);
    let body = vec![b' '; aura_guard::MAX_MESSAGE_BYTES];
    let first = {
        let (guard, body) = (guard.clone(), body.clone());
        tokio::spawn(async move {
            say_raw(&guard, &body, &with_length(signed(&body), body.len())).await
        })
    };
    // Pierwsze ciało stoi u usługi; przydziału nie oddaje, choć strażnik już je wysyła.
    tokio::time::timeout(PATIENCE, taken.notified())
        .await
        .expect("the service takes the first call");
    assert!(!first.is_finished());
    for _ in 0..3 {
        let next = say_raw(&guard, &body, &with_length(signed(&body), body.len())).await;
        refused(&next, "resource_exhausted", "bodies_exhausted");
    }
    first.abort();
    let _ = first.await;
    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    service.abort();
}

/// Uprawniony, którego klucza strażnik jeszcze nie zna, zaczyna od dziesięciu wywołań naraz
/// i wszystkie przechodzą.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_caller_starts_with_many_calls_at_once() {
    let (chain, echo, guard) = pair().await;
    chain.know(2);
    chain.know_without_keys(1);
    chain.go_silent();
    let guard = std::sync::Arc::new(guard);
    let calls: Vec<_> = (0..10)
        .map(|_| {
            let guard = guard.clone();
            tokio::spawn(async move { say_raw(&guard, BODY, &signed(BODY)).await })
        })
        .collect();
    asked(&chain, 10).await;
    chain.speak();
    for call in calls {
        let answer = call.await.unwrap();
        assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);
    }
    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    echo.stop().await;
}

/// M3 przeglądu planu dodatku 2: pamięć nonce i okno wywołania liczą w tej samej jednostce
/// (ms). Powtórka w ostatniej milisekundzie okna (t + `PAST_MS`) to `nonce_used`, nie wywołanie,
/// które przechodzi; milisekundę później już `time_outside_window`.
#[tokio::test(flavor = "multi_thread")]
async fn a_replay_in_the_last_millisecond_of_the_window_is_a_used_nonce() {
    let t = now_ms() - 1_000;
    let now = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(t));
    let clock: aura_guard::clock::Clock = {
        let now = now.clone();
        std::sync::Arc::new(move || {
            std::time::UNIX_EPOCH
                + std::time::Duration::from_millis(now.load(std::sync::atomic::Ordering::SeqCst))
        })
    };
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = clocked(settings(), chain.clone(), echo.uri(), clock).await;
    let delegation = delegation();
    let headers = vec![
        ("aura-delegation", call::encode_header(&delegation)),
        (
            "aura-signature",
            Signature {
                time_ms: t,
                ..Signature::new()
            }
            .header(SAY, &delegation, BODY),
        ),
    ];
    let first = say_raw(&guard, BODY, &headers).await;
    assert_eq!(first.status, http::StatusCode::OK, "{:?}", first.body);

    now.store(t + call::PAST_MS, std::sync::atomic::Ordering::SeqCst);
    let replay = say_raw(&guard, BODY, &headers).await;
    refused(&replay, "unauthenticated", "nonce_used");

    now.store(t + call::PAST_MS + 1, std::sync::atomic::Ordering::SeqCst);
    let late = say_raw(&guard, BODY, &headers).await;
    refused(&late, "unauthenticated", "time_outside_window");

    guard.stop().await;
    echo.stop().await;
}

/// Zegar, który stoi na `now`; pierwszy odczyt po [`Stepped::hold`] daje znak i oddaje swój czas
/// dopiero po następnym znaku albo po pół sekundy.
struct Stepped {
    now: std::sync::Arc<std::sync::atomic::AtomicU64>,
    held: std::sync::Arc<std::sync::Mutex<Option<Hold>>>,
}

type Hold = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

impl Stepped {
    fn at(now: u64) -> Self {
        Self {
            now: std::sync::Arc::new(now.into()),
            held: std::sync::Arc::default(),
        }
    }

    fn set(&self, now: u64) {
        self.now.store(now, std::sync::atomic::Ordering::SeqCst);
    }

    /// Zatrzymuje następny odczyt: znak, że nadszedł, i znak, że może oddać czas.
    fn hold(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (reached, is_reached) = std::sync::mpsc::channel();
        let (go, may_go) = std::sync::mpsc::channel();
        *self.held.lock().unwrap() = Some((reached, may_go));
        (is_reached, go)
    }

    fn clock(&self) -> aura_guard::clock::Clock {
        let (now, held) = (self.now.clone(), self.held.clone());
        std::sync::Arc::new(move || {
            let read = now.load(std::sync::atomic::Ordering::SeqCst);
            let hold = held.lock().unwrap().take();
            if let Some((reached, may_go)) = hold {
                reached.send(()).unwrap();
                let _ = may_go.recv_timeout(Duration::from_millis(500));
            }
            std::time::UNIX_EPOCH + Duration::from_millis(read)
        })
    }
}

/// Nagłówki wywołania [`BODY`] delegacją `delegation`, podpisanego w chwili `time_ms`.
fn signed_at(delegation: &[u8], time_ms: u64) -> Vec<(&'static str, String)> {
    vec![
        ("aura-delegation", call::encode_header(delegation)),
        (
            "aura-signature",
            Signature {
                time_ms,
                ..Signature::new()
            }
            .header(SAY, delegation, BODY),
        ),
    ]
}

/// Wywołanie o nagłówkach `headers`, które przeszło sprawdzenia przed ciałem i czeka na znak, żeby
/// wysłać [`BODY`].
async fn before_its_body(
    guard: &std::sync::Arc<Running>,
    chain: &FakeChain,
    headers: &[(&'static str, String)],
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Answer>,
) {
    let (go, may_go) = tokio::sync::oneshot::channel();
    let before = chain.queries();
    let (guard, headers) = (guard.clone(), headers.to_vec());
    let task = tokio::spawn(async move {
        send_request(
            &guard,
            http::Method::POST,
            SAY,
            "application/json",
            gated_body(BODY, may_go),
            &headers,
        )
        .await
    });
    waits_for_its_body(chain, before).await;
    (go, task)
}

/// Dwie kopie jednego wywołania na końcu okna: druga odczytuje zegar w ostatniej milisekundzie,
/// a zanim zapisze swój nonce, inne wywołanie milisekundę później zapomina wpis pierwszej.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_at_the_end_of_the_window_does_not_pass_when_another_call_forgets_the_first() {
    let t = now_ms() - 1_000;
    let clock = Stepped::at(t);
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard =
        std::sync::Arc::new(clocked(settings(), chain.clone(), echo.uri(), clock.clock()).await);
    let headers = signed_at(&delegation(), t);
    let (go, copy) = before_its_body(&guard, &chain, &headers).await;
    let first = say_raw(&guard, BODY, &headers).await;
    assert_eq!(first.status, http::StatusCode::OK, "{:?}", first.body);

    clock.set(t + call::PAST_MS);
    let (reached, may_go) = clock.hold();
    go.send(()).unwrap();
    tokio::task::spawn_blocking(move || reached.recv_timeout(PATIENCE).unwrap())
        .await
        .unwrap();
    clock.set(t + call::PAST_MS + 1);
    let other = {
        let guard = guard.clone();
        let headers = signed_at(&zosia_delegation(), t + call::PAST_MS);
        tokio::spawn(async move { say_raw(&guard, BODY, &headers).await })
    };
    // Kto trzyma pamięć przed zegarem, tego inne wywołanie nie wyprzedzi: czeka na swoją kolej.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = may_go.send(());

    refused(&copy.await.unwrap(), "unauthenticated", "nonce_used");
    let other = other.await.unwrap();
    assert_eq!(other.status, http::StatusCode::OK, "{:?}", other.body);

    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    echo.stop().await;
}

/// Zegar, który uciekł i wrócił, nie otwiera drogi wywołaniu zapomnianemu w międzyczasie.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_does_not_pass_again_after_the_clock_jumps_ahead_and_back() {
    let t = now_ms() - 1_000;
    let clock = Stepped::at(t);
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = clocked(settings(), chain, echo.uri(), clock.clock()).await;
    let headers = signed_at(&delegation(), t);
    let first = say_raw(&guard, BODY, &headers).await;
    assert_eq!(first.status, http::StatusCode::OK, "{:?}", first.body);

    let ahead = t + 5 * call::PAST_MS;
    clock.set(ahead);
    let other = say_raw(&guard, BODY, &signed_at(&zosia_delegation(), ahead)).await;
    assert_eq!(other.status, http::StatusCode::OK, "{:?}", other.body);

    clock.set(t + 1);
    let again = say_raw(&guard, BODY, &headers).await;
    refused(&again, "resource_exhausted", "call_overtaken");
    // Próg odmawia od razu po podpisie, nie dopiero po ciele.
    let early = send_request(
        &guard,
        http::Method::POST,
        SAY,
        "application/json",
        endless_body(b"{"),
        &headers,
    );
    let early = tokio::time::timeout(PATIENCE, early)
        .await
        .expect("the refusal does not wait for the body");
    refused(&early, "resource_exhausted", "call_overtaken");
    let later = say_raw(&guard, BODY, &signed_at(&delegation(), t + 1)).await;
    assert_eq!(later.status, http::StatusCode::OK, "{:?}", later.body);

    guard.stop().await;
    echo.stop().await;
}

/// Dwie kopie jednego wywołania przeszły sprawdzenia przed ciałem, a między ich końcami strażnik
/// zapomniał pierwszą z braku miejsca: druga nie przechodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_does_not_pass_when_the_first_was_forgotten_for_room() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = std::sync::Arc::new(
        guard(
            Settings {
                memory: Plan {
                    nonces: 1,
                    ..plan()
                },
                ..settings()
            },
            chain.clone(),
            echo.uri(),
        )
        .await,
    );
    let (delegation, at) = (delegation(), now_ms());
    let headers = signed_at(&delegation, at - 100);
    let (go, copy) = before_its_body(&guard, &chain, &headers).await;
    for headers in [&headers, &signed_at(&delegation, at - 50)] {
        let answer = say_raw(&guard, BODY, headers).await;
        assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);
    }
    go.send(()).unwrap();
    refused(&copy.await.unwrap(), "resource_exhausted", "call_overtaken");

    std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard")
        .stop()
        .await;
    echo.stop().await;
}

/// Miejsce w pamięci zajmuje tylko wywołanie, które przeszło: odmowa polityki, podpisu albo ciała
/// nie zostawia wpisu ani nie wypiera cudzego.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_takes_no_place_and_forgets_nothing() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = guard(
        Settings {
            memory: Plan {
                nonces: 1,
                ..plan()
            },
            ..settings()
        },
        chain.clone(),
        echo.uri(),
    )
    .await;
    let (delegation, at) = (delegation(), now_ms());
    let first = signed_at(&delegation, at - 100);
    let answer = say_raw(&guard, BODY, &first).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    chain.gate(ready(2, ALLOW_NAMESPACE_99));
    let answer = say_raw(&guard, BODY, &signed_at(&delegation, at - 50)).await;
    refused(&answer, "permission_denied", "policy_denied");
    chain.gate(ready(2, ALLOW_ANYONE));
    let answer = say_raw(&guard, b"{}", &signed_at(&delegation, at - 50)).await;
    refused(&answer, "unauthenticated", "signature_invalid");
    let stranger = Signature {
        key: STRANGER,
        time_ms: at - 50,
        ..Signature::new()
    };
    let stranger = vec![
        ("aura-delegation", call::encode_header(&delegation)),
        ("aura-signature", stranger.header(SAY, &delegation, BODY)),
    ];
    refused(
        &say_raw(&guard, BODY, &stranger).await,
        "unauthenticated",
        "signature_invalid",
    );
    // Zły podpis nie mówi, gdzie jest próg.
    let old = Signature {
        key: STRANGER,
        time_ms: at - 200,
        ..Signature::new()
    };
    let old = vec![
        ("aura-delegation", call::encode_header(&delegation)),
        ("aura-signature", old.header(SAY, &delegation, BODY)),
    ];
    refused(
        &say_raw(&guard, BODY, &old).await,
        "unauthenticated",
        "signature_invalid",
    );

    refused(
        &say_raw(&guard, BODY, &first).await,
        "unauthenticated",
        "nonce_used",
    );
    let answer = say_raw(&guard, BODY, &signed_at(&delegation, at - 99)).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replay_is_refused_before_the_chain_and_the_body() {
    let (chain, echo, guard) = pair().await;
    let headers = signed(BODY);
    let first = say_raw(&guard, BODY, &headers).await;
    assert_eq!(first.status, http::StatusCode::OK, "{:?}", first.body);

    let before = chain.queries();
    let answer = tokio::time::timeout(
        PATIENCE,
        send_request(
            &guard,
            http::Method::POST,
            SAY,
            "application/json",
            endless_body(b"{"),
            &headers,
        ),
    )
    .await
    .expect("the replay is refused without waiting for the body");
    refused(&answer, "unauthenticated", "nonce_used");
    assert_eq!(chain.queries(), before);

    guard.stop().await;
    echo.stop().await;
}

/// Wywołanie z ciałem, które nigdy nie dochodzi, w tle; czeka, aż strażnik zarezerwuje jego
/// bajty (po trzech pytaniach łańcucha: tożsamość, odwołanie, usługa).
async fn hold_body(
    guard: &std::sync::Arc<Running>,
    chain: &FakeChain,
    headers: Vec<(&'static str, String)>,
) -> tokio::task::JoinHandle<Answer> {
    let before = chain.queries();
    let task = {
        let guard = guard.clone();
        tokio::spawn(async move {
            send_request(
                &guard,
                http::Method::POST,
                SAY,
                "application/json",
                endless_body(b"{"),
                &headers,
            )
            .await
        })
    };
    waits_for_its_body(chain, before).await;
    task
}

/// Czeka, aż wywołanie wysłane po `before` pytaniach łańcucha dojdzie do czekania na ciało.
async fn waits_for_its_body(chain: &FakeChain, before: usize) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while chain.queries() < before + 3 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the slow call never reached its body"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
}

/// `body` w kopercie strumienia bez flag.
fn enveloped(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&[0][..], &length, body].concat()
}

/// Bajty ciał w locie (przegląd K8, B1): ciało zajmuje swój `Content-Length`; każda tożsamość ma przydział mniejszy niż limit strażnika, więc jedna nie
/// zablokuje innych.
#[tokio::test(flavor = "multi_thread")]
async fn body_bytes_are_limited_per_identity_and_in_total() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let guard = std::sync::Arc::new(
        guard(
            aura_guard::Settings {
                memory: Plan {
                    body_bytes_per_identity: aura_guard::MAX_BODY_BYTES,
                    body_bytes: aura_guard::MAX_BODY_BYTES + 36,
                    ..plan()
                },
                ..settings()
            },
            chain.clone(),
            echo.uri(),
        )
        .await,
    );
    let mania_say = || with_length(signed(BODY), BODY.len());
    let zosia_say = || with_length(signed_with(&zosia_delegation(), BODY), BODY.len());

    // mania trzyma 10 bajtów zapowiedzianych w `Content-Length`, więc jej następne ciało się
    // mieści.
    let mania_slow = hold_body(&guard, &chain, with_length(signed(BODY), 10)).await;
    let answer = say_raw(&guard, BODY, &mania_say()).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    // zosia trzyma cały swój przydział: jej następne ciało odpada, a ciało mania przechodzi.
    let zosia_slow = hold_body(
        &guard,
        &chain,
        with_length(
            signed_with(&zosia_delegation(), BODY),
            aura_guard::MAX_BODY_BYTES,
        ),
    )
    .await;
    let answer = say_raw(&guard, BODY, &zosia_say()).await;
    refused(&answer, "resource_exhausted", "bodies_exhausted");
    assert!(
        answer.connect_error().1.contains("this identity"),
        "{:?}",
        answer.body
    );
    let answer = say_raw(&guard, BODY, &mania_say()).await;
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);

    // Przydział zosia i 10 bajtów mania w locie: 30 więcej mania by się zmieściło w jej
    // przydziale, ale nie w limicie.
    let answer = send_request(
        &guard,
        http::Method::POST,
        SAY,
        "application/json",
        endless_body(b"{"),
        &with_length(signed(BODY), 30),
    )
    .await;
    refused(&answer, "resource_exhausted", "bodies_exhausted");
    assert!(
        answer.connect_error().1.contains("this guard"),
        "{:?}",
        answer.body
    );

    for slow in [mania_slow, zosia_slow] {
        slow.abort();
        let _ = slow.await;
    }
    let guard = std::sync::Arc::try_unwrap(guard)
        .ok()
        .expect("only the test holds the guard");
    guard.stop().await;
    echo.stop().await;
}

/// Druga warstwa (przegląd K8): odpowiedź węzła o innej tożsamości, niż o którą pytano, to
/// łańcuch, któremu nie można wierzyć.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_about_another_identity_is_a_chain_that_cannot_be_trusted() {
    for lie in [
        FakeChain::answer_wrong_numbers,
        FakeChain::answer_wrong_names,
    ] {
        let chain = FakeChain::new();
        lie(&chain);
        let echo = echo().await;
        let guard = guard(settings(), chain, echo.uri()).await;
        refused(
            &say_raw(&guard, BODY, &signed(BODY)).await,
            "unavailable",
            "chain_unavailable",
        );
        guard.stop().await;
        echo.stop().await;
    }
}

/// Podpis wywołania strażnik sprawdza zaraz po delegacji: zły podpis nie kosztuje pytania
/// o odwołanie.
#[tokio::test(flavor = "multi_thread")]
async fn the_call_signature_is_checked_before_the_revocation() {
    let (chain, echo, guard) = pair().await;
    let delegation = delegation();
    let stranger = Signature {
        key: STRANGER,
        ..Signature::new()
    };
    let headers = vec![
        ("aura-delegation", call::encode_header(&delegation)),
        ("aura-signature", stranger.header(SAY, &delegation, BODY)),
    ];
    refused(
        &say_raw(&guard, BODY, &headers).await,
        "unauthenticated",
        "signature_invalid",
    );
    // Tylko tożsamość z delegacji.
    assert_eq!(chain.queries(), 1);

    guard.stop().await;
    echo.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delegation_that_ends_while_the_body_arrives_is_refused() {
    let (_chain, echo, guard) = pair().await;
    let now = now().seconds;
    let delegation = delegation_of(1, &MANIA, now - 60, now + 2);
    let headers = signed_with(&delegation, BODY);

    let answer = send_request(
        &guard,
        http::Method::POST,
        SAY,
        "application/json",
        late_body(BODY, std::time::Duration::from_millis(2500)),
        &headers,
    )
    .await;
    refused(&answer, "unauthenticated", "delegation_expired");

    guard.stop().await;
    echo.stop().await;
}

/// Tożsamość i brak odwołania są prawdą tylko na korzeniu, który jeszcze żyje (przegląd K12,
/// N2): korzeń, który kończy życie, zanim przyjdzie ciało, nie przepuszcza wywołania.
#[tokio::test(flavor = "multi_thread")]
async fn a_root_that_passes_its_age_while_the_body_arrives_refuses_the_call() {
    let (chain, echo, guard) = pair().await;
    chain.root_expires_in(std::time::Duration::from_millis(500));

    let answer = send_request(
        &guard,
        http::Method::POST,
        SAY,
        "application/json",
        late_body(BODY, std::time::Duration::from_millis(1500)),
        &signed(BODY),
    )
    .await;
    refused(&answer, "unavailable", "chain_unavailable");

    guard.stop().await;
    echo.stop().await;
}

/// Widok strażnika czyta każdy, bez podpisu, w każdym protokole; strażnik bez korzenia odpowiada
/// Unavailable, a o widok nie pyta węzłów.
#[tokio::test(flavor = "multi_thread")]
async fn anyone_reads_the_view_of_the_guard() {
    let (chain, _echo, guard) = pair().await;
    let client = |protocol| {
        GuardClient::new(
            HttpClient::plaintext_http2_only(),
            ClientConfig::new(guard.uri()).with_protocol(protocol),
        )
    };

    let error = client(Protocol::Connect)
        .view(ViewRequest::default())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable, "{error:?}");
    assert!(
        error
            .message
            .as_deref()
            .is_some_and(|message| message.contains("the test chain has no root")),
        "{error:?}"
    );

    chain.stand(Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: "mirrorboards-test".to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1_700_000_000_123_456_789,
        service: 6,
        pin_sequence: 4,
        policy_ready: true,
        ours: Some(1),
    });
    let connection = Http2Connection::connect_plaintext(guard.uri())
        .await
        .unwrap()
        .shared(2);
    for protocol in [Protocol::Grpc, Protocol::GrpcWeb, Protocol::Connect] {
        let view = if protocol == Protocol::Grpc {
            GuardClient::new(
                connection.clone(),
                ClientConfig::new(guard.uri()).with_protocol(protocol),
            )
            .view(ViewRequest::default())
            .await
        } else {
            client(protocol).view(ViewRequest::default()).await
        }
        .unwrap()
        .into_owned();
        assert_eq!(
            (
                view.installation.as_str(),
                view.aura_height,
                view.mirrorboards_chain_id.as_str(),
                view.mirrorboards_height,
                view.mirrorboards_time,
            ),
            (
                INSTALLATION,
                41,
                "mirrorboards-test",
                17,
                1_700_000_000_123_456_789
            ),
            "{protocol:?}"
        );
        // Wersja, którą strażnik obsługuje, i instancja jego uruchomienia (FW-311, FW-321).
        assert_eq!(
            (view.catalog_version, view.guard_instance.as_slice()),
            (CATALOG_VERSION, &INSTANCE[..]),
            "{protocol:?}"
        );
        // Usługa, najem, wiązanie obsługi i przypięcie bramki (K18.7 §3).
        assert_eq!(
            (
                view.service,
                view.service_name.as_str(),
                view.lease.as_str(),
                view.binding_sequence,
                view.pin_sequence,
                view.policy_ready,
            ),
            (6, TARGET, LEASE, 1, 4, true),
            "{protocol:?}"
        );
    }
    assert_eq!(chain.queries(), 0);
}

/// Widok podaje licznik wiązania, według którego strażnik obsługuje, i to, czy program za nim
/// przyjmuje połączenie: strażnik sprawdza to sam co sekundę, a widok czyta ostatni wynik
/// (K18.7 §3).
#[tokio::test(flavor = "multi_thread")]
async fn the_view_tells_the_binding_it_serves_by_and_whether_the_program_listens() {
    use aura_guard::ledger::Standing;

    let chain = FakeChain::new();
    chain.stand(Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: "mirrorboards-test".to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1,
        service: 2,
        pin_sequence: 0,
        policy_ready: false,
        ours: Some(7),
    });
    let echo = echo().await;
    let (_stage, stage) = tokio::sync::watch::channel(aura_guard::stage::Stage::Serving {
        instance: INSTANCE,
        token: token(),
        sequence: 7,
    });
    let guarding = staged(
        settings(),
        chain,
        echo.uri(),
        stage,
        aura_guard::clock::GuardClock::new(),
    )
    .await;
    let client = GuardClient::new(
        HttpClient::plaintext_http2_only(),
        ClientConfig::new(guarding.uri()).with_protocol(Protocol::Connect),
    );
    let until = async |listens: bool| {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let view = client
                .view(ViewRequest::default())
                .await
                .unwrap()
                .into_owned();
            if view.service_listens == listens {
                return view;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the view never says listens = {listens}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    let view = until(true).await;
    assert_eq!(
        (
            view.service,
            view.binding_sequence,
            view.guard_instance.as_slice(),
            view.pin_sequence,
            view.policy_ready
        ),
        (2, 7, &INSTANCE[..], 0, false)
    );
    echo.stop().await;
    until(false).await;

    guarding.stop().await;
}

/// Widok podaje wiązanie z tej samej migawki, która wpuszcza wywołania: gdy migawka wiąże już
/// usługę inaczej, a stan jeszcze obsługuje według starego licznika, strażnik odmawia, więc widok
/// nie podaje ani licznika, ani instancji.
#[tokio::test(flavor = "multi_thread")]
async fn the_view_tells_no_binding_the_snapshot_no_longer_holds() {
    use aura_guard::ledger::Standing;

    let chain = FakeChain::new();
    let standing = |ours: Option<u64>| Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: "mirrorboards-test".to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1,
        service: 2,
        pin_sequence: 0,
        policy_ready: true,
        ours,
    };
    let echo = echo().await;
    let (_stage, stage) = tokio::sync::watch::channel(aura_guard::stage::Stage::Serving {
        instance: INSTANCE,
        token: token(),
        sequence: 7,
    });
    let guarding = staged(
        settings(),
        chain.clone(),
        echo.uri(),
        stage,
        aura_guard::clock::GuardClock::new(),
    )
    .await;
    let client = GuardClient::new(
        HttpClient::plaintext_http2_only(),
        ClientConfig::new(guarding.uri()).with_protocol(Protocol::Connect),
    );
    for (ours, expected) in [(Some(7), 7), (Some(8), 0), (None, 0)] {
        chain.stand(standing(ours));
        let view = client
            .view(ViewRequest::default())
            .await
            .unwrap()
            .into_owned();
        let instance = if expected == 0 {
            &[][..]
        } else {
            &INSTANCE[..]
        };
        assert_eq!(
            (view.binding_sequence, view.guard_instance.as_slice()),
            (expected, instance),
            "{ours:?}"
        );
    }

    guarding.stop().await;
    echo.stop().await;
}

/// Pytanie o widok jest puste i niepodpisane: strażnik odpowiada od razu, w każdym kodowaniu, i nie
/// czeka na ciało ani go nie czyta.
#[tokio::test(flavor = "multi_thread")]
async fn the_view_answers_without_reading_a_body() {
    let (chain, echo, guard) = pair().await;
    chain.stand(Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: "mirrorboards-test".to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1,
        service: 2,
        pin_sequence: 0,
        policy_ready: true,
        ours: Some(1),
    });
    for content_type in ["application/json", "application/proto", "application/grpc"] {
        for body in [
            endless_body(b""),
            endless_body(b"{"),
            endless_body(&[7; 4096]),
        ] {
            let answer = tokio::time::timeout(
                PATIENCE,
                send_request(
                    &guard,
                    http::Method::POST,
                    "/aura.guard.v1.Guard/View",
                    content_type,
                    body,
                    &[],
                ),
            )
            .await
            .expect("the view does not wait for a body");
            assert_eq!(answer.status, http::StatusCode::OK, "{content_type}");
            let text = String::from_utf8_lossy(&answer.body);
            assert!(text.contains(INSTALLATION), "{content_type}: {text}");
        }
    }

    guard.stop().await;
    echo.stop().await;
}

/// Ciało bez `Content-Length` zajmuje przydział w miarę, jak przychodzi: dwa największe ciała jednej
/// tożsamości mieszczą się w najmniejszym strażniku naraz, a początek ciała nie blokuje przydziału.
#[tokio::test(flavor = "multi_thread")]
async fn two_largest_bodies_without_a_length_fit_in_the_smallest_guard() {
    let chain = FakeChain::new();
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = slow_service(Slow {
        delay: Duration::ZERO,
        bodies: bodies.clone(),
    })
    .await;
    let guard = guard(settings(), chain, service.uri()).await;
    let message = vec![b'a'; aura_guard::MAX_MESSAGE_BYTES];
    let body: &'static [u8] = enveloped(&message).leak();
    assert_eq!(body.len(), aura_guard::MAX_BODY_BYTES);
    // Wszystko poza ostatnim bajtem, a potem cisza: ciało zostaje w strażniku.
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let send = |start: std::sync::Arc<tokio::sync::Barrier>| {
        let guard = &guard;
        async move {
            let (first, last) = body.split_at(body.len() - 1);
            let chunks = futures::stream::iter(first.chunks(10_000))
                .map(Bytes::from_static)
                .chain(futures::stream::once(async move {
                    start.wait().await;
                    Bytes::from_static(last)
                }))
                .map(|data| Ok::<_, connectrpc::ConnectError>(http_body::Frame::data(data)));
            send_request(
                guard,
                http::Method::POST,
                SAY,
                "application/grpc",
                http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(chunks)),
                &signed(body),
            )
            .await
        }
    };
    let (one, two) = tokio::time::timeout(
        PATIENCE,
        futures::future::join(send(start.clone()), send(start)),
    )
    .await
    .expect("both bodies arrive");
    for answer in [one, two] {
        let text = String::from_utf8_lossy(&answer.body);
        assert_eq!(answer.status, http::StatusCode::OK, "{text}");
    }
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 2);

    guard.stop().await;
    service.stop().await;
}

/// Ciało w wielu małych ramkach dochodzi całe.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_in_small_frames_arrives_whole() {
    let (_chain, echo, guard) = pair().await;
    let spaces = " ".repeat(20_000);
    let body: &'static [u8] = format!("{{\"text\":{spaces}\"całe\"}}").into_bytes().leak();
    let chunks = futures::stream::iter(body.chunks(64)).map(|data| {
        Ok::<_, connectrpc::ConnectError>(http_body::Frame::data(Bytes::from_static(data)))
    });
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        send_request(
            &guard,
            http::Method::POST,
            SAY,
            "application/json",
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(chunks)),
            &signed(body),
        ),
    )
    .await
    .expect("the body arrives");
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);
    assert!(String::from_utf8_lossy(&answer.body).contains("całe"));

    guard.stop().await;
    echo.stop().await;
}

/// Inna metoda usługi strażnika zostaje u strażnika: usługa za nim jej nie dostaje.
#[tokio::test(flavor = "multi_thread")]
async fn another_method_of_the_guard_service_stays_with_the_guard() {
    let chain = FakeChain::new();
    let service = headers_service().await;
    let guarding = guard(settings(), chain, service.uri()).await;
    let answer = send_raw(
        &guarding,
        "/aura.guard.v1.Guard/Other",
        "application/json",
        b"{}",
        &signed(b"{}"),
    )
    .await;
    assert_eq!(answer.connect_error().0, "unimplemented");

    guarding.stop().await;
    service.stop().await;
}

/// Odpowiedź gRPC Trailers-Only (status w samych nagłówkach) dochodzi do klienta z tym statusem:
/// strażnik kończy ją w nagłówkach, nie dopisuje pustego ciała.
#[tokio::test(flavor = "multi_thread")]
async fn a_grpc_answer_with_its_status_in_the_headers_keeps_it() {
    let chain = FakeChain::new();
    let service = canned_service(Canned {
        headers: vec![
            ("content-type", "application/grpc"),
            ("grpc-status", "5"),
            ("grpc-message", "nothing here"),
        ],
        body: b"",
    })
    .await;
    let guarding = guard(settings(), chain, service.uri()).await;
    let connection = Http2Connection::connect_plaintext(guarding.uri())
        .await
        .unwrap()
        .shared(8);
    let client = EchoClient::new(
        Signing::new(connection, delegation()),
        ClientConfig::new(guarding.uri()).with_protocol(Protocol::Grpc),
    );
    let error = client.say(say("echo")).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");

    guarding.stop().await;
    service.stop().await;
}

/// Unarna odpowiedź usługi (FW-294) przechodzi z dokładnym `Content-Length` do limitu wiadomości
/// włącznie i bez nagłówków ani trailerów Connect `Aura-*` (FW-295); dłuższa, bez długości albo
/// skompresowana to odmowa strażnika w protokole wywołania.
#[tokio::test(flavor = "multi_thread")]
async fn a_unary_answer_passes_only_whole_uncompressed_and_within_the_limit() {
    let at_limit: &'static [u8] =
        Box::leak(vec![b'a'; aura_guard::MAX_MESSAGE_BYTES].into_boxed_slice());
    let above: &'static [u8] =
        Box::leak(vec![b'a'; aura_guard::MAX_MESSAGE_BYTES + 1].into_boxed_slice());
    let json = ("content-type", "application/json");

    let service = canned_service(Canned {
        headers: vec![
            json,
            ("aura-caller-identity", "mania/ala"),
            ("trailer-aura-refusal", "x"),
            // Usługa nie podrobi odmowy `unbound` strażnika (K18.6).
            ("aura-binding-sequence", "7"),
        ],
        body: at_limit,
    })
    .await;
    let guarding = guard(settings(), FakeChain::new(), service.uri()).await;
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(answer.body.len(), aura_guard::MAX_MESSAGE_BYTES);
    assert!(
        !answer
            .headers
            .keys()
            .any(|name| name.as_str().contains("aura")),
        "{:?}",
        answer.headers
    );
    guarding.stop().await;
    service.stop().await;

    for (headers, body, code, reason) in [
        (vec![json], above, "resource_exhausted", "answer_too_large"),
        (
            vec![json, ("content-encoding", "gzip")],
            &b"{}"[..],
            "internal",
            "answer_not_supported",
        ),
        (
            vec![json, ("connect-content-encoding", "gzip")],
            &b"{}"[..],
            "internal",
            "answer_not_supported",
        ),
    ] {
        let service = canned_service(Canned { headers, body }).await;
        let guarding = guard(settings(), FakeChain::new(), service.uri()).await;
        refused(&say_raw(&guarding, BODY, &signed(BODY)).await, code, reason);
        guarding.stop().await;
        service.stop().await;
    }

    // Pusta odpowiedź kończy się w nagłówkach: jej długość jest znana bez `Content-Length`.
    let service = bodiless_service(Bodiless {
        headers: vec![("content-type", "application/proto")],
    })
    .await;
    let guarding = guard(settings(), FakeChain::new(), service.uri()).await;
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert!(answer.body.is_empty());
    guarding.stop().await;
    service.stop().await;

    let service = unsized_service(Unsized {
        headers: vec![json],
        body: b"{}",
    })
    .await;
    let guarding = guard(settings(), FakeChain::new(), service.uri()).await;
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    refused(&answer, "internal", "answer_not_supported");
    assert!(
        answer.connect_error().1.contains("Content-Length"),
        "{:?}",
        answer.connect_error()
    );
    guarding.stop().await;
    service.stop().await;
}

/// Wywołanie przez strażnika idzie bez kompresji (FW-294): kodowanie treści, koperta
/// skompresowana i `application/grpc-web-text` to odmowa, zanim usługa coś dostanie.
#[tokio::test(flavor = "multi_thread")]
async fn a_compressed_call_is_refused() {
    let (_chain, echo, guarding) = pair().await;
    for (content_type, header, body) in [
        (
            "application/json",
            Some(("content-encoding", "gzip")),
            BODY.to_vec(),
        ),
        (
            "application/connect+json",
            Some(("connect-content-encoding", "gzip")),
            [&[0, 0, 0, 0, 2][..], b"{}"].concat(),
        ),
        (
            "application/grpc",
            Some(("grpc-encoding", "gzip")),
            vec![0, 0, 0, 0, 0],
        ),
        ("application/grpc", None, vec![1, 0, 0, 0, 0]),
        ("application/grpc-web-text", None, b"AAAAAAA=".to_vec()),
    ] {
        let mut headers = signed(&body);
        if let Some((name, value)) = header {
            headers.push((name, value.to_owned()));
        }
        let answer = send_raw(&guarding, SAY, content_type, &body, &headers).await;
        let text =
            String::from_utf8_lossy(&answer.body).into_owned() + &format!("{:?}", answer.headers);
        assert!(
            text.contains("request_not_supported"),
            "{content_type} {header:?}: {text}"
        );
    }
    guarding.stop().await;
    echo.stop().await;
}

/// Strumień, który strażnik może skończyć sam, nie niesie długości ciała od usługi: łagodny
/// koniec zmienia długość.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_the_guard_can_end_does_not_carry_the_length_of_the_service() {
    const ENDED: &[u8] = b"\x02\x00\x00\x00\x02{}";
    let chain = FakeChain::new();
    let service = canned_service(Canned {
        headers: vec![("content-type", "application/connect+json")],
        body: ENDED,
    })
    .await;
    let guarding = guard(settings(), chain, service.uri()).await;
    let answer = send_raw(
        &guarding,
        SAY,
        "application/connect+json",
        &enveloped(BODY),
        &signed(&enveloped(BODY)),
    )
    .await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(answer.headers.get(http::header::CONTENT_LENGTH), None);
    assert_eq!(answer.body.as_ref(), ENDED);

    guarding.stop().await;
    service.stop().await;
}

/// Bramka polityki (KP3, FW-249): bez ważnej przypiętej polityki odmowa `failed_precondition`,
/// polityka, która nie wpuszcza dzwoniącego, `permission_denied`, a bramka innej usługi niż ta,
/// którą widok przeczytał, to łańcuch, który odpowiada o czym innym. Odmowa nie niesie numerów
/// ani treści polityki, a echo nie dostaje wywołania.
#[tokio::test(flavor = "multi_thread")]
async fn the_pinned_policy_of_the_service_lets_the_caller_in_or_not() {
    use aura_guard::gate::GateState;
    use aura_policy::pinned::Unready;

    // Usługa, która liczy ciała, zamiast echo: odmowy nie mogą do niej dojść.
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = slow_service(Slow {
        delay: std::time::Duration::ZERO,
        bodies: bodies.clone(),
    })
    .await;
    let chain = FakeChain::new();
    let guard = guard(settings(), chain.clone(), service.uri()).await;
    let delegation = delegation();
    let guarding = &guard;
    let call = || {
        let headers = vec![
            ("aura-delegation", call::encode_header(&delegation)),
            (
                "aura-signature",
                Signature::new().header(SAY, &delegation, BODY),
            ),
        ];
        async move { say_raw(guarding, BODY, &headers).await }
    };

    chain.gate(GateState::Unready(Unready::NotPinned));
    let answer = call().await;
    refused(&answer, "failed_precondition", "policy_unavailable");
    assert_eq!(
        answer.connect_error().1,
        "policy_unavailable: the service pins no policy"
    );
    assert_eq!(answer.headers.get("aura-catalog-version"), None);

    // Brak wpisu katalogu wersji strażnika to nie odmowa polityki: osobny powód z typem i wersją
    // i z wersją w nagłówku, po którym `x` wie, że to strażnik, a nie usługa (FW-311).
    chain.gate(GateState::Unready(Unready::NoCatalogEntry));
    let answer = call().await;
    refused(&answer, "failed_precondition", "no_catalog_entry");
    assert_eq!(
        answer.connect_error().1,
        "no_catalog_entry: the catalog of aura has no entry of xboards.echo.v1.Echo in version 3"
    );
    assert_eq!(answer.headers["aura-catalog-version"], "3");

    chain.gate(ready(2, ALLOW_NAMESPACE_99));
    let answer = call().await;
    refused(&answer, "permission_denied", "policy_denied");
    assert_eq!(
        answer.connect_error().1,
        "policy_denied: the policy of the service does not let the caller call this method"
    );

    chain.gate(ready(6, ALLOW_ANYONE));
    refused(&call().await, "unavailable", "chain_unavailable");
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    chain.gate(ready(2, ALLOW_ANYONE));
    let answer = call().await;
    assert_eq!(
        answer.status,
        http::StatusCode::OK,
        "{:?}",
        answer.connect_error()
    );
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 1);

    guard.stop().await;
    service.stop().await;
}

/// Zmiana bramki w trakcie ciała: wywołanie ocenione na starej bramce nie idzie do usługi
/// (FW-262, przegląd zagrożeń KP3, H1).
#[tokio::test(flavor = "multi_thread")]
async fn a_gate_that_changes_while_the_body_comes_stops_the_call_before_the_service() {
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = slow_service(Slow {
        delay: std::time::Duration::ZERO,
        bodies: bodies.clone(),
    })
    .await;
    let chain = FakeChain::new();
    let guard = guard(settings(), chain.clone(), service.uri()).await;

    let changing = {
        let chain = chain.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            chain.gate(ready(2, ALLOW_NAMESPACE_99));
        })
    };
    let answer = send_request(
        &guard,
        http::Method::POST,
        SAY,
        "application/json",
        late_body(BODY, std::time::Duration::from_millis(800)),
        &signed(BODY),
    )
    .await;
    changing.await.unwrap();
    refused(&answer, "permission_denied", "policy_denied");
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    guard.stop().await;
    service.stop().await;
}

/// Zmiana bramki, gdy strażnik czeka na nagłówki usługi: odmowa od razu, nie po limicie.
#[tokio::test(flavor = "multi_thread")]
async fn a_gate_that_changes_while_the_service_thinks_ends_the_call_at_once() {
    use aura_guard::gate::GateState;
    use aura_policy::pinned::Unready;

    let service = silent_service().await;
    let chain = FakeChain::new();
    let guard = guard(settings(), chain.clone(), service.uri()).await;
    let changing = {
        let chain = chain.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            chain.gate(GateState::Unready(Unready::Unpinned { sequence: 2 }));
        })
    };
    let started = std::time::Instant::now();
    let answer = say_raw(&guard, BODY, &signed(BODY)).await;
    changing.await.unwrap();
    refused(&answer, "failed_precondition", "policy_unavailable");
    assert!(
        started.elapsed() < settings().unary_timeout,
        "{:?}",
        started.elapsed()
    );

    guard.stop().await;
    service.stop().await;
}

/// Otwarty `watch --follow` kończy się, gdy bramka przestaje wpuszczać dzwoniącego, bez nowej
/// wiadomości echo, w każdym protokole: własny koniec strażnika z odmową.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_stream_ends_when_the_gate_stops_letting_the_caller_in() {
    use aura_guard::gate::GateState;
    use aura_policy::pinned::Unready;

    for (protocol, gate, code, reason) in [
        (
            Protocol::Connect,
            GateState::Unready(Unready::Unpinned { sequence: 2 }),
            ErrorCode::FailedPrecondition,
            "policy_unavailable",
        ),
        (
            Protocol::Grpc,
            ready(2, ALLOW_NAMESPACE_99),
            ErrorCode::PermissionDenied,
            "policy_denied",
        ),
        (
            Protocol::GrpcWeb,
            GateState::Unready(Unready::OlderPin),
            ErrorCode::FailedPrecondition,
            "policy_unavailable",
        ),
    ] {
        let (chain, echo, guard) = pair().await;
        let config = ClientConfig::new(guard.uri()).with_protocol(protocol);
        let connection = Http2Connection::connect_plaintext(guard.uri())
            .await
            .unwrap()
            .shared(8);
        let client = EchoClient::new(Signing::new(connection, delegation()), config);
        let mut follow = client.watch(follow()).await.unwrap();
        client.say(say("przed")).await.unwrap();
        tokio::time::timeout(PATIENCE, follow.message())
            .await
            .unwrap()
            .unwrap()
            .expect("the said before the change comes");

        chain.gate(gate);
        let error = match tokio::time::timeout(PATIENCE, follow.message())
            .await
            .expect("the guard ends the stream")
        {
            Err(error) => error,
            Ok(message) => panic!("{protocol:?}: the stream goes on with {message:?}"),
        };
        rejected(&error, code, reason);

        guard.stop().await;
        echo.stop().await;
    }
}

/// Migawka bez wiązania z instancją wywołania odmawia, zanim stan strażnika za nią nadąży
/// (przegląd zagrożeń K18.6, 1): wiązanie gdzie indziej to `unbound` z licznikiem wiązania
/// w nagłówku i bez danych najmu, a nowsze wiązanie z tym strażnikiem to `other_guard` z wersją
/// katalogu. Strażnik nie pyta wtedy łańcucha.
#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_without_the_binding_of_the_call_refuses_before_the_stage_follows() {
    use aura_guard::gate::Bound;

    let (chain, echo, guarding) = pair().await;
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    let queries = chain.queries();

    chain.bind(Bound::Elsewhere {
        sequence: 2,
        what: "manifest service",
    });
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    let (_, message) = answer.connect_error();
    refused(&answer, "failed_precondition", "unbound");
    assert_eq!(
        message,
        "unbound: the binding of the service does not point to this guard"
    );
    assert_eq!(answer.headers["aura-binding-sequence"], "2");
    assert_eq!(answer.headers.get("aura-catalog-version"), None);

    chain.bind(Bound::Never);
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    refused(&answer, "failed_precondition", "unbound");
    assert_eq!(
        answer.connect_error().1,
        "unbound: no binding of the service to this guard"
    );
    assert_eq!(answer.headers["aura-binding-sequence"], "0");

    chain.bind(Bound::Ours { sequence: 3 });
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    refused(&answer, "failed_precondition", "other_guard");
    assert_eq!(answer.headers["aura-catalog-version"], "3");
    assert_eq!(answer.headers.get("aura-binding-sequence"), None);
    assert_eq!(chain.queries(), queries);

    chain.bind(Bound::Ours { sequence: 1 });
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);

    guarding.stop().await;
    echo.stop().await;
}

/// Bez wiązania strażnik odmawia wywołań `unbound` z licznikiem wiązania (K18.6), a widok
/// odpowiada, gdy strażnik ma korzeń: z najmem, usługą i przypięciem, ale bez instancji
/// i z licznikiem wiązania 0 (K18.7 §3). Bez korzenia widok jest `unavailable`.
#[tokio::test(flavor = "multi_thread")]
async fn an_unbound_guard_refuses_calls_and_answers_its_view() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let (_unbound, stage) = tokio::sync::watch::channel(aura_guard::stage::Stage::Unbound {
        sequence: 4,
        reason: "the binding 4 points to another lease".to_owned(),
    });
    let guarding = staged(
        settings(),
        chain.clone(),
        echo.uri(),
        stage,
        aura_guard::clock::GuardClock::new(),
    )
    .await;
    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    refused(&answer, "failed_precondition", "unbound");
    assert_eq!(
        answer.connect_error().1,
        "unbound: the binding of the service does not point to this guard"
    );
    assert_eq!(answer.headers["aura-binding-sequence"], "4");

    let answer = send_raw(
        &guarding,
        "/aura.guard.v1.Guard/View",
        "application/json",
        b"{}",
        &[],
    )
    .await;
    let (code, message) = answer.connect_error();
    assert_eq!(code, "unavailable", "{message}");
    assert!(message.contains("the test chain has no root"), "{message}");

    chain.stand(Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: "mirrorboards-test".to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1,
        service: 2,
        pin_sequence: 3,
        policy_ready: true,
        ours: None,
    });
    let view = GuardClient::new(
        HttpClient::plaintext_http2_only(),
        ClientConfig::new(guarding.uri()).with_protocol(Protocol::Connect),
    )
    .view(ViewRequest::default())
    .await
    .unwrap()
    .into_owned();
    assert_eq!(
        (
            view.binding_sequence,
            view.guard_instance.len(),
            view.lease.as_str(),
            view.service,
            view.service_name.as_str(),
            view.pin_sequence,
            view.policy_ready,
            view.mirrorboards_height,
        ),
        (0, 0, LEASE, 2, TARGET, 3, true, 17)
    );
    assert_eq!(chain.queries(), 0);

    guarding.stop().await;
    echo.stop().await;
}

/// Strumień w toku kończy się odmową `moved`, gdy migawka traci wiązanie z jego instancją
/// (K18.6): mógł już zrobić swoje.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_in_flight_moves_when_the_binding_is_lost() {
    use aura_guard::gate::Bound;

    let service = silent_service().await;
    let chain = FakeChain::new();
    let guard = guard(settings(), chain.clone(), service.uri()).await;
    let changing = {
        let chain = chain.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            chain.bind(Bound::Elsewhere {
                sequence: 2,
                what: "lease",
            });
        })
    };
    let started = std::time::Instant::now();
    let answer = send_raw(
        &guard,
        SAY,
        "application/connect+json",
        &enveloped(BODY),
        &signed(&enveloped(BODY)),
    )
    .await;
    changing.await.unwrap();
    let text = String::from_utf8_lossy(&answer.body);
    assert!(text.contains("moved"), "{text}");
    assert!(text.contains("aborted"), "{text}");
    assert!(
        started.elapsed() < settings().stream_timeout,
        "{:?}",
        started.elapsed()
    );

    guard.stop().await;
    service.stop().await;
}

/// Wywołanie podpisane dla innego najmu odpada przed łańcuchem odmową `other_lease`
/// (`failed_precondition`, K18.7 §5), bez najmu w szczególe; gdy różni się też instancja,
/// odmowa dalej mówi o najmie: najem strażnik sprawdza przed instancją.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_signed_for_another_lease_is_refused_before_the_chain() {
    let (chain, echo, guard) = pair().await;
    let delegation = delegation();
    let header = ("aura-delegation", call::encode_header(&delegation));
    let other = Here::Lease(LEASE.replace("/1/1/1/", "/2/1/1/"));
    for signature in [
        Signature {
            here: other.clone(),
            ..Signature::new()
        },
        Signature {
            here: other.clone(),
            instance: [0; call::INSTANCE_LENGTH],
            ..Signature::new()
        },
        Signature {
            here: other.clone(),
            catalog_version: CATALOG_VERSION + 1,
            ..Signature::new()
        },
    ] {
        let answer = say_raw(
            &guard,
            BODY,
            &[
                header.clone(),
                ("aura-signature", signature.header(SAY, &delegation, BODY)),
            ],
        )
        .await;
        refused(&answer, "failed_precondition", "other_lease");
        let message = answer.connect_error().1;
        assert_eq!(message, "other_lease: the call is signed for another lease");
        assert!(!message.contains("akash"), "{message}");
    }
    // Podpis dla wspólnej usługi nie wejdzie do komórki: miejsca poza najmem ona nie ma.
    let place = Signature {
        here: Here::Place(PLACE.to_owned()),
        ..Signature::new()
    };
    let answer = say_raw(
        &guard,
        BODY,
        &[
            header,
            ("aura-signature", place.header(SAY, &delegation, BODY)),
        ],
    )
    .await;
    refused(&answer, "failed_precondition", "other_lease");
    assert_eq!(chain.queries(), 0);
    // Ten sam najem przechodzi.
    let answer = say_raw(&guard, BODY, &signed(BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);

    guard.stop().await;
    echo.stop().await;
}

/// Pytania o widok nie otwierają połączeń z programem: widok czyta ostatni wynik prób, które
/// strażnik robi sam ([`aura_guard::listens`]), więc nikt z zewnątrz nie każe mu łączyć się
/// z programem częściej. Program tu tylko liczy połączenia, a wynik prób podaje test.
#[tokio::test(flavor = "multi_thread")]
async fn asking_for_the_view_opens_no_connection_to_the_program() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aura_guard::ledger::Standing;

    let program = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = program.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counting = {
        let accepted = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((connection, _)) = program.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                drop(connection);
            }
        })
    };
    let chain = FakeChain::new();
    chain.stand(Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: "mirrorboards-test".to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1,
        service: 2,
        pin_sequence: 0,
        policy_ready: true,
        ours: Some(7),
    });
    let (_stage, stage) = tokio::sync::watch::channel(aura_guard::stage::Stage::Serving {
        instance: INSTANCE,
        token: token(),
        sequence: 7,
    });
    let (_listens, listens) = tokio::sync::watch::channel(true);
    let guarding = with_listens(
        settings(),
        chain,
        format!("http://{address}").parse().unwrap(),
        listens,
        stage,
        aura_guard::clock::GuardClock::new().as_clock(),
    )
    .await;
    let client = GuardClient::new(
        HttpClient::plaintext_http2_only(),
        ClientConfig::new(guarding.uri()).with_protocol(Protocol::Connect),
    );
    for _ in 0..50 {
        let view = client
            .view(ViewRequest::default())
            .await
            .unwrap()
            .into_owned();
        assert!(view.service_listens);
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    guarding.stop().await;
    counting.abort();
}

/// Miejsce wspólnej usługi w testach.
const PLACE: &str = "akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f/echo";

/// Strażnik wspólnej usługi przyjmuje tylko podpis dla swojego miejsca, a inne (także każdy najem)
/// odrzuca przed łańcuchem odmową `other_place`. Widok podaje miejsce zamiast najmu.
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_guard_takes_calls_for_its_place_only() {
    let chain = FakeChain::new();
    let echo = echo().await;
    let here = Here::Place(PLACE.to_owned());
    let guard = guard(
        Settings {
            here: here.clone(),
            ..settings()
        },
        chain.clone(),
        echo.uri(),
    )
    .await;
    let delegation = delegation();
    let say = async |here: Here| {
        let signature = Signature {
            here,
            ..Signature::new()
        };
        say_raw(
            &guard,
            BODY,
            &[
                ("aura-delegation", call::encode_header(&delegation)),
                ("aura-signature", signature.header(SAY, &delegation, BODY)),
            ],
        )
        .await
    };
    for other in [
        Here::Place(PLACE.replace("/echo", "/other")),
        Here::Lease(LEASE.to_owned()),
    ] {
        let answer = say(other).await;
        refused(&answer, "failed_precondition", "other_place");
        assert_eq!(
            answer.connect_error().1,
            "other_place: the call is signed for another place"
        );
    }
    assert_eq!(chain.queries(), 0);
    assert_eq!(say(here).await.status, http::StatusCode::OK);

    chain.stand(Standing {
        installation: INSTALLATION.to_owned(),
        aura_height: 41,
        chain_id: CHAIN_ID.to_owned(),
        mirrorboards_height: 17,
        mirrorboards_time: 1,
        service: 2,
        pin_sequence: 0,
        policy_ready: true,
        ours: Some(1),
    });
    let view = GuardClient::new(
        HttpClient::plaintext_http2_only(),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    )
    .view(ViewRequest::default())
    .await
    .unwrap()
    .into_owned();
    assert_eq!((view.lease.as_str(), view.place.as_str()), ("", PLACE));

    guard.stop().await;
    echo.stop().await;
}

/// Dzwoniący z przestrzeni `mania` ma swój numer, nie numer organizacji: ona jest właścicielem jej
/// zasobów, on nie.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_in_a_namespace_comes_with_its_own_number() {
    let service = headers_service().await;
    let guarding = guard(settings(), FakeChain::new(), service.uri()).await;
    let now = now_ms() as i64 / 1000;
    let delegation = delegation_of(7, &TEAM, now - 3600, now + 3600);
    let answer = say_raw(&guarding, BODY, &signed_with(&delegation, BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    let seen = String::from_utf8(answer.body.to_vec()).unwrap();
    for line in [
        "aura-caller-identity: mania/team",
        "aura-caller-number: 7",
        "aura-caller-namespace: mania",
    ] {
        assert!(seen.lines().any(|seen| seen == line), "{line} in {seen}");
    }

    guarding.stop().await;
    service.stop().await;
}

/// Działająca usługa woła drugą i ta widzi, że dzwoni usługa; klucza nikt nie musi odnawiać.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_service_calls_another_one() {
    let chain = FakeChain::new();
    chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));
    let service = headers_service().await;
    let guarding = guard(settings(), chain, service.uri()).await;
    let answer = say_raw(&guarding, BODY, &signed_with(&calling(), BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    let seen = String::from_utf8(answer.body.to_vec()).unwrap();
    for line in [
        "aura-caller-identity: mania/other",
        "aura-caller-number: 4",
        "aura-caller-namespace: mania",
        "aura-caller-delegation: SERVICE",
    ] {
        assert!(seen.lines().any(|seen| seen == line), "{line} in {seen}");
    }
    guarding.stop().await;
    service.stop().await;
}

/// Usługa dowiaduje się rodzaju z podpisanej delegacji, a okres do niego pasuje: klucz urządzenia go ma,
/// klucz usługi nie. Delegacja z okresem drugiego rodzaju to odmowa i usługa niczego nie dostaje.
#[tokio::test(flavor = "multi_thread")]
async fn the_kind_of_a_delegation_is_the_one_it_was_signed_with() {
    use DelegationKind::{DELEGATION_KIND_CLIENT as CLIENT, DELEGATION_KIND_SERVICE as SERVICE};

    let chain = FakeChain::new();
    chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));
    let service = headers_service().await;
    let guarding = guard(settings(), chain, service.uri()).await;
    let now = now().seconds;
    let answer = async |kind: DelegationKind, period: bool| {
        let (identity, key) = if kind == CLIENT {
            (1, MANIA)
        } else {
            (4, CALLER)
        };
        let mut content = DelegationContent {
            chain_id: CHAIN_ID.to_owned(),
            identity,
            kind: kind.into(),
            key: public(&DEVICE),
            ..Default::default()
        };
        if kind == SERVICE {
            content.installation = INSTALLATION.to_owned();
            content.lease = CALLER_LEASE.to_owned();
        }
        if period {
            content.not_before = at(now - 60).into();
            content.not_after = at(now + 3600).into();
        }
        let delegation = delegation::sign(&content, &key).unwrap();
        say_raw(&guarding, BODY, &signed_with(&delegation, BODY)).await
    };
    for (kind, period, said) in [
        (CLIENT, true, "aura-caller-delegation: CLIENT"),
        (SERVICE, false, "aura-caller-delegation: SERVICE"),
    ] {
        let answer = answer(kind, period).await;
        assert_eq!(answer.status, http::StatusCode::OK);
        let seen = String::from_utf8(answer.body.to_vec()).unwrap();
        assert!(seen.lines().any(|seen| seen == said), "{said} in {seen}");
    }
    for (kind, period, why) in [
        (CLIENT, false, "the validity window is missing or empty"),
        (SERVICE, true, "the delegation has fields of another kind"),
    ] {
        let answer = answer(kind, period).await;
        refused(&answer, "unauthenticated", "delegation_invalid");
        let (_, message) = answer.connect_error();
        assert!(message.contains(why), "{message}");
    }

    guarding.stop().await;
    service.stop().await;
}

/// Reguły rodzaju: kto dzwoni nie swoim rodzajem klucza albo z miejsca, w którym usługa nie działa,
/// dostaje odmowę z nazwą. Przy innym miejscu odmowa podaje licznik wiązania, które strażnik widzi,
/// i mówi o przeprowadzce także wtedy, gdy nowy najem już nie działa.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_calls_only_as_its_kind_and_from_where_the_service_runs() {
    let (chain, echo, guard) = pair().await;
    let now = now().seconds;
    let answer =
        async |delegation: &[u8]| say_raw(&guard, BODY, &signed_with(delegation, BODY)).await;

    // Klient tożsamości, która jest usługą, w tej aurze i w innej.
    for (identity, key) in [(4, CALLER), (3, [0x56; 32])] {
        refused(
            &answer(&delegation_of(identity, &key, now - 60, now + 3600)).await,
            "permission_denied",
            "client_of_a_service",
        );
    }
    refused(
        &answer(&service_delegation(4, &CALLER, "aura-other", CALLER_LEASE)).await,
        "permission_denied",
        "caller_installation",
    );
    // Tożsamość bez wpisu usługi i z wpisem w innej aurze.
    for (identity, key) in [(7, TEAM), (3, [0x56; 32])] {
        refused(
            &answer(&service_delegation(
                identity,
                &key,
                INSTALLATION,
                CALLER_LEASE,
            ))
            .await,
            "permission_denied",
            "caller_not_a_service",
        );
    }

    let stopped = |lease: &str, why| {
        Err(Idle::Lease {
            bound: Box::new(runs_on(lease, 6)),
            why,
        })
    };
    let revoked = Err(Idle::Binding {
        sequence: 5,
        why: aura_chain_sdk::binding::NotServing::Revoked,
    });
    for (place, sequence) in [
        (Err(Idle::NeverBound), 0),
        (Ok(runs_on(LEASE, 4)), 4),
        (revoked, 5),
        (stopped(LEASE, Stopped::Ended), 6),
    ] {
        chain.place(4, place);
        let answer = answer(&calling()).await;
        refused(&answer, "failed_precondition", "caller_unbound");
        assert_eq!(
            answer.headers.get("aura-caller-binding-sequence").unwrap(),
            &sequence.to_string()
        );
    }
    for why in [Stopped::Ended, Stopped::Unfunded] {
        chain.place(4, stopped(CALLER_LEASE, why));
        refused(
            &answer(&calling()).await,
            "failed_precondition",
            "caller_lease",
        );
    }
    chain.place(4, Ok(runs_on(CALLER_LEASE, 7)));
    assert_eq!(answer(&calling()).await.status, http::StatusCode::OK);

    chain.revoke(4, &public(&DEVICE));
    refused(
        &answer(&calling()).await,
        "unauthenticated",
        "delegation_revoked",
    );
    guard.stop().await;
    echo.stop().await;
}

/// Podpis obcego klucza nie kosztuje pytania o miejsce dzwoniącej usługi.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_costs_no_question_about_the_place_of_a_service() {
    let (chain, echo, guard) = pair().await;
    chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));
    let delegation = calling();
    let signature = Signature {
        key: STRANGER,
        ..Signature::new()
    };
    let headers = [
        ("aura-delegation", call::encode_header(&delegation)),
        ("aura-signature", signature.header(SAY, &delegation, BODY)),
    ];
    let before = chain.queries();
    refused(
        &say_raw(&guard, BODY, &headers).await,
        "unauthenticated",
        "signature_invalid",
    );
    assert_eq!(chain.queries(), before + 1, "only the identity");
    guard.stop().await;
    echo.stop().await;
}

/// Zgoda dla przestrzeni wpuszcza jej ludzi, a nie jej usługi; usługę wpuszcza zgoda dla jej numeru.
#[tokio::test(flavor = "multi_thread")]
async fn an_allow_for_a_namespace_does_not_let_a_service_of_it_in() {
    const ALLOW_MANIA: &[u8] = &[
        0x08, 0x01, 0x1a, 0x03, 0x0a, 0x01, 1, 0x32, 0x02, 0x12, 0x00,
    ];
    const ALLOW_THE_SERVICE: &[u8] = &[
        0x08, 0x01, 0x12, 0x03, 0x0a, 0x01, 4, 0x32, 0x02, 0x12, 0x00,
    ];
    let (chain, echo, guard) = pair().await;
    chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));

    chain.gate(ready(2, ALLOW_MANIA));
    let person = say_raw(&guard, BODY, &signed(BODY)).await;
    assert_eq!(person.status, http::StatusCode::OK);
    refused(
        &say_raw(&guard, BODY, &signed_with(&calling(), BODY)).await,
        "permission_denied",
        "policy_denied",
    );

    chain.gate(ready(2, ALLOW_THE_SERVICE));
    let service = say_raw(&guard, BODY, &signed_with(&calling(), BODY)).await;
    assert_eq!(service.status, http::StatusCode::OK);
    guard.stop().await;
    echo.stop().await;
}

/// Otwiera strumień `watch` kluczem z `delegation`; zadanie oddaje błąd, którym strażnik go kończy.
async fn watched(
    guard: &Running,
    delegation: Vec<u8>,
) -> tokio::task::JoinHandle<connectrpc::ConnectError> {
    let client = EchoClient::new(
        Signing::new(HttpClient::plaintext_http2_only(), delegation),
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    );
    let mut stream = client.watch(follow()).await.unwrap();
    tokio::spawn(async move {
        loop {
            match stream.message().await {
                Ok(message) => assert!(message.is_some(), "the service ended the stream"),
                Err(error) => return error,
            }
        }
    })
}

/// Jedno pytanie o klucz nie łączy okresów jego delegacji: po nowym korzeniu każdy strumień kończy się
/// w terminie swojej, ani wcześniej, ani później, a pozostałe biegną dalej.
#[tokio::test(flavor = "multi_thread")]
async fn streams_of_one_key_end_each_with_its_own_delegation() {
    let (chain, echo, guard) = pair().await;
    let began = now().seconds;
    let mut streams = Vec::new();
    for lasts in [3600, 8, 7200, 6] {
        let delegation = delegation_of(1, &MANIA, began - 60, began + lasts);
        streams.push((lasts, watched(&guard, delegation).await));
    }
    let before = chain.queries();
    chain.state(10);
    let (short, long): (Vec<_>, Vec<_>) = streams.into_iter().partition(|(lasts, _)| *lasts < 60);
    for (lasts, stream) in short {
        rejected(
            &ended(stream).await,
            ErrorCode::Unauthenticated,
            "delegation_expired",
        );
        assert!(now().seconds >= began + lasts, "{lasts} s ended too early");
        assert!(long.iter().all(|(_, stream)| !stream.is_finished()));
    }
    // O tożsamość i o odwołanie jej klucza, raz dla wszystkich czterech.
    assert_eq!(chain.queries() - before, 2);
    for (_, stream) in long {
        stream.abort();
    }
    guard.stop().await;
    echo.stop().await;
}

/// Strumień kończy się z okresem delegacji swojego klucza, choć na łańcuchu nic się nie zmienia; strumień
/// klucza, którego delegacja trwa, nie.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_ends_with_its_delegation() {
    let (_chain, echo, guard) = pair().await;
    let now = now().seconds;
    let short = watched(&guard, delegation_of(1, &MANIA, now - 60, now + 3)).await;
    let long = watched(&guard, delegation_of(1, &MANIA, now - 60, now + 3600)).await;
    rejected(
        &ended(short).await,
        ErrorCode::Unauthenticated,
        "delegation_expired",
    );
    assert!(!long.is_finished());
    long.abort();
    guard.stop().await;
    echo.stop().await;
}

/// Klucz z wieloma strumieniami kosztuje na nowej migawce tyle pytań łańcucha co z jednym.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_asked_about_once_for_all_its_streams() {
    let (chain, echo, guard) = pair().await;
    let now = now().seconds;
    let mut streams = Vec::new();
    // Ten sam klucz z delegacjami, które kończą się w różnych chwilach.
    for later in 0..4 {
        let delegation = delegation_of(1, &MANIA, now - 60, now + 3600 + later);
        streams.push(watched(&guard, delegation).await);
    }
    // Ostatnia migawka sprzed strumieni jest już sprawdzona, gdy przyjdzie następna.
    tokio::time::sleep(Duration::from_millis(300)).await;
    for height in 10..13 {
        let before = chain.queries();
        chain.state(height);
        tokio::time::sleep(Duration::from_millis(300)).await;
        // O tożsamość i o odwołanie jej klucza.
        assert_eq!(chain.queries() - before, 2, "at {height}");
    }
    assert!(streams.iter().all(|stream| !stream.is_finished()));
    for stream in streams {
        stream.abort();
    }
    guard.stop().await;
    echo.stop().await;
}

/// Koniec strumienia, na który test czeka.
async fn ended(
    stream: tokio::task::JoinHandle<connectrpc::ConnectError>,
) -> connectrpc::ConnectError {
    tokio::time::timeout(PATIENCE, stream)
        .await
        .expect("the guard ends the stream")
        .unwrap()
}

/// Klucz, który stracił ważność, nie trzyma otwartego strumienia: strażnik pyta o niego na każdej
/// nowej migawce, także gdy bramka się nie zmieniła. Strumień innego dzwoniącego trwa dalej.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_stream_ends_when_its_key_is_no_longer_good() {
    type Change = fn(&FakeChain);
    let person = delegation as fn() -> Vec<u8>;
    let service = calling as fn() -> Vec<u8>;
    type Case = (fn() -> Vec<u8>, Change, ErrorCode, &'static str);
    let cases: [Case; 8] = [
        (
            person,
            |chain| chain.revoke(1, &public(&DEVICE)),
            ErrorCode::Unauthenticated,
            "delegation_revoked",
        ),
        (
            person,
            |chain| chain.change(1, |identity| identity.key = public(&STRANGER)),
            ErrorCode::Unauthenticated,
            "delegation_invalid",
        ),
        (
            person,
            |chain| {
                chain.change(1, |identity| {
                    identity.service =
                        mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Service::default()
                            .into();
                });
            },
            ErrorCode::PermissionDenied,
            "client_of_a_service",
        ),
        (
            service,
            |chain| chain.revoke(4, &public(&DEVICE)),
            ErrorCode::Unauthenticated,
            "delegation_revoked",
        ),
        (
            service,
            |chain| chain.change(4, |identity| identity.service = Default::default()),
            ErrorCode::PermissionDenied,
            "caller_not_a_service",
        ),
        (
            service,
            |chain| chain.place(4, Ok(runs_on(LEASE, 4))),
            ErrorCode::FailedPrecondition,
            "caller_unbound",
        ),
        (
            service,
            |chain| {
                chain.place(
                    4,
                    Err(Idle::Lease {
                        bound: Box::new(runs_on(CALLER_LEASE, 3)),
                        why: Stopped::Unfunded,
                    }),
                );
            },
            ErrorCode::FailedPrecondition,
            "caller_lease",
        ),
        (
            service,
            |chain| {
                chain.place(
                    4,
                    Err(Idle::Lease {
                        bound: Box::new(runs_on(CALLER_LEASE, 3)),
                        why: Stopped::Ended,
                    }),
                );
            },
            ErrorCode::FailedPrecondition,
            "caller_lease",
        ),
    ];
    for (delegation, change, code, reason) in cases {
        let (chain, echo, guard) = pair().await;
        chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));
        let now = now().seconds;
        let other = watched(&guard, delegation_of(5, &ZOSIA, now - 60, now + 3600)).await;
        let stream = watched(&guard, delegation()).await;

        // Migawka bez zmian niczego nie kończy.
        chain.state(10);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!stream.is_finished(), "{reason}");

        change(&chain);
        chain.state(11);
        rejected(&ended(stream).await, code, reason);
        chain.state(12);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!other.is_finished(), "{reason}");
        other.abort();

        guard.stop().await;
        echo.stop().await;
    }
}

/// Łańcuch, który nie odpowiada na pytanie o klucz, nie kończy strumienia od razu i nie daje mu żyć
/// dalej: strumień trwa do końca życia ostatniej migawki, na której klucz był dobry.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_nobody_can_check_keeps_its_stream_only_as_long_as_the_last_good_snapshot() {
    let life = Duration::from_millis(1500);
    for answers in [true, false] {
        let (chain, echo, guard) = pair().await;
        chain.root_expires_in(life);
        let stream = watched(&guard, delegation()).await;
        if !answers {
            chain.go_down();
        }
        chain.root_expires_in(Duration::from_secs(3600));
        tokio::time::sleep(life / 3).await;
        assert!(!stream.is_finished(), "the last good snapshot still lives");
        if answers {
            tokio::time::sleep(life + Duration::from_secs(2)).await;
            assert!(
                !stream.is_finished(),
                "the key was good on the new snapshot"
            );
            stream.abort();
        } else {
            rejected(
                &ended(stream).await,
                ErrorCode::Unavailable,
                "chain_unavailable",
            );
        }
        guard.stop().await;
        echo.stop().await;
    }
}

/// Ciało `Describe` zasobu 5: sama wiadomość protobuf, bez ramki.
const LIFECYCLE_BODY: &[u8] = &[0x08, 0x05];

/// Nagłówki wywołania `path` z ciałem `body`, podpisanego podpisem `signature`.
fn signed_as(path: &str, body: &[u8], signature: &Signature) -> Vec<(&'static str, String)> {
    let delegation = delegation();
    vec![
        ("aura-delegation", call::encode_header(&delegation)),
        ("aura-signature", signature.header(path, &delegation, body)),
    ]
}

/// Usługa, która liczy ciała, i strażnik przed nią: odmowy nie mogą do niej dojść.
async fn counted() -> (
    std::sync::Arc<FakeChain>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    Running,
    Running,
) {
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = slow_service(Slow {
        delay: Duration::ZERO,
        bodies: bodies.clone(),
    })
    .await;
    let chain = FakeChain::new();
    let guarding = guard(settings(), chain.clone(), service.uri()).await;
    (chain, bodies, service, guarding)
}

/// Wywołanie cyklu życia zasobu z ciałem [`LIFECYCLE_BODY`], podpisane dla tej usługi.
async fn lifecycle_call(guarding: &Running, path: &str) -> Answer {
    let headers = signed_as(path, LIFECYCLE_BODY, &Signature::new());
    send_raw(
        guarding,
        path,
        "application/proto",
        LIFECYCLE_BODY,
        &headers,
    )
    .await
}

/// Cztery ścieżki cyklu życia zasobu (FW-45) dochodzą do usługi każdego typu jak każda jej
/// metoda: z tą samą ścieżką i ciałem, z nagłówkami dzwoniącego, wersją katalogu i tokenem
/// strażnika, bez nagłówków `Aura-*` od dzwoniącego. Polityka `call: all` je obejmuje.
#[tokio::test(flavor = "multi_thread")]
async fn the_four_lifecycle_paths_reach_the_service_as_its_methods() {
    let service = headers_service().await;
    let guarding = guard(settings(), FakeChain::new(), service.uri()).await;
    let token = format!("aura-guard-token: {TOKEN}");
    for path in lifecycle::METHODS {
        let mut headers = signed_as(path, LIFECYCLE_BODY, &Signature::new());
        headers.push(("aura-caller-identity", "zosia".to_owned()));
        headers.push(("aura-catalog-version", "9".to_owned()));
        let answer = send_raw(
            &guarding,
            path,
            "application/proto",
            LIFECYCLE_BODY,
            &headers,
        )
        .await;
        assert_eq!(answer.status, http::StatusCode::OK, "{path}");
        let seen = String::from_utf8(answer.body.to_vec()).unwrap();
        let lines: Vec<&str> = seen.lines().collect();
        let at = format!(":path: {path}");
        for line in [
            at.as_str(),
            "aura-caller-delegation: CLIENT",
            "aura-caller-identity: mania",
            "aura-caller-number: 1",
            "aura-caller-namespace: mania",
            "aura-catalog-version: 3",
            token.as_str(),
            "content-type: application/proto",
        ] {
            assert!(lines.contains(&line), "{line} in {seen}");
        }
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("aura-"))
                .count(),
            6,
            "{seen}"
        );
        assert_eq!(lines.last().unwrap().as_bytes(), LIFECYCLE_BODY);
    }

    guarding.stop().await;
    service.stop().await;
}

/// Tylko cztery dokładne ścieżki cyklu życia: inna metoda `Lifecycle`, metoda innej usługi
/// `aura.kit.v1` i ścieżka podobna do cyklu życia to `service_not_here` przed łańcuchem
/// i ciałem, nawet z dobrym podpisem.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_four_lifecycle_paths_pass_besides_the_service() {
    let (chain, bodies, service, guarding) = counted().await;
    for path in [
        "/aura.kit.v1.Lifecycle/Other",
        "/aura.kit.v1.Other/Create",
        "/aura.kit.v1.Lifecycle/create",
        "/aura.kit.v1.lifecycle/Create",
        "/aura.kit.v1.Lifecycle/Create/",
        "/aura.kit.v1.Lifecycle/Create/Create",
        "//aura.kit.v1.Lifecycle/Create",
        "/aura.kit.v1.Lifecycle/Cr%65ate",
    ] {
        refused(
            &lifecycle_call(&guarding, path).await,
            "unimplemented",
            "service_not_here",
        );
    }
    assert_eq!(chain.queries(), 0);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    let answer = lifecycle_call(&guarding, lifecycle::CREATE).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 1);

    guarding.stop().await;
    service.stop().await;
}

/// Wywołanie cyklu życia podpisane dla usługi innego typu odpada na treści podpisu, zanim
/// strażnik zapyta łańcuch: strażnik porównuje podpisany typ ze swoim.
#[tokio::test(flavor = "multi_thread")]
async fn a_lifecycle_call_signed_for_another_type_is_refused_before_the_chain() {
    let (chain, bodies, service, guarding) = counted().await;
    let other = Signature {
        service_type: "xboards.other.v1.Other".to_owned(),
        ..Signature::new()
    };
    let headers = signed_as(lifecycle::CREATE, LIFECYCLE_BODY, &other);
    let answer = send_raw(
        &guarding,
        lifecycle::CREATE,
        "application/proto",
        LIFECYCLE_BODY,
        &headers,
    )
    .await;
    refused(&answer, "permission_denied", "target_not_here");
    assert_eq!(chain.queries(), 0);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    let answer = lifecycle_call(&guarding, lifecycle::CREATE).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 1);

    guarding.stop().await;
    service.stop().await;
}

/// Ciało wywołania cyklu życia inne niż to, którego skrót niesie podpis, odpada po ciele
/// i nie dochodzi do usługi.
#[tokio::test(flavor = "multi_thread")]
async fn a_lifecycle_body_other_than_the_signed_one_is_refused() {
    let (_chain, bodies, service, guarding) = counted().await;
    let signed_for_another = Signature {
        body: Some(vec![0x08, 0x06]),
        ..Signature::new()
    };
    let headers = signed_as(lifecycle::DESCRIBE, LIFECYCLE_BODY, &signed_for_another);
    let answer = send_raw(
        &guarding,
        lifecycle::DESCRIBE,
        "application/proto",
        LIFECYCLE_BODY,
        &headers,
    )
    .await;
    refused(&answer, "unauthenticated", "signature_invalid");
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    let answer = lifecycle_call(&guarding, lifecycle::DESCRIBE).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 1);

    guarding.stop().await;
    service.stop().await;
}

/// Polityka, która nazywa metody usługi bez ścieżek cyklu życia, nie wpuszcza do nich:
/// cykl życia podlega polityce usługi jak każda jej metoda.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_without_the_lifecycle_paths_does_not_let_them_in() {
    let (chain, bodies, service, guarding) = counted().await;
    // Zgoda dla każdego na `call: [Say]` (What.call_methods = Methods { names: [SAY] }).
    let name = SAY.as_bytes();
    let length = u8::try_from(name.len()).unwrap();
    let mut call = vec![0x1a, length + 2, 0x0a, length];
    call.extend_from_slice(name);
    let mut rule = vec![
        0x08,
        0x01,
        0x2a,
        0x00,
        0x32,
        u8::try_from(call.len()).unwrap(),
    ];
    rule.extend_from_slice(&call);
    chain.gate(ready(2, &rule));

    for path in lifecycle::METHODS {
        let answer = lifecycle_call(&guarding, path).await;
        refused(&answer, "permission_denied", "policy_denied");
        assert_eq!(
            answer.connect_error().1,
            "policy_denied: the policy of the service does not let the caller call this method"
        );
    }
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    let answer = say_raw(&guarding, BODY, &signed(BODY)).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 1);

    guarding.stop().await;
    service.stop().await;
}

/// Wywołanie cyklu życia idzie tylko jako Connect unary `application/proto` bez nagłówka
/// `Content-Encoding`: JSON, gzip, `identity`, ramka strumienia Connect i gRPC odpadają przed
/// łańcuchem i ciałem, także z podpisem nad tymi bajtami.
#[tokio::test(flavor = "multi_thread")]
async fn a_lifecycle_call_comes_only_as_uncompressed_application_proto() {
    let (chain, bodies, service, guarding) = counted().await;
    let framed = [&[0, 0, 0, 0, 2][..], LIFECYCLE_BODY].concat();
    let proto_only = "the guard takes a call of aura.kit.v1.Lifecycle only as application/proto \
                     without Content-Encoding";
    let compressed = "the guard takes calls without compression (FW-294)";
    let unimplemented = http::StatusCode::NOT_IMPLEMENTED;
    for (content_type, header, body, status, message) in [
        (
            "application/json",
            None,
            br#"{"resource":"5"}"#.to_vec(),
            unimplemented,
            proto_only,
        ),
        (
            "application/proto",
            Some(("content-encoding", "gzip")),
            LIFECYCLE_BODY.to_vec(),
            unimplemented,
            compressed,
        ),
        (
            "application/proto",
            Some(("content-encoding", "identity")),
            LIFECYCLE_BODY.to_vec(),
            unimplemented,
            proto_only,
        ),
        (
            "application/connect+proto",
            None,
            framed.clone(),
            http::StatusCode::OK,
            proto_only,
        ),
        (
            "application/grpc",
            None,
            framed.clone(),
            http::StatusCode::OK,
            proto_only,
        ),
        (
            "application/proto; charset=utf-8",
            None,
            LIFECYCLE_BODY.to_vec(),
            unimplemented,
            proto_only,
        ),
    ] {
        let mut headers = signed_as(lifecycle::CREATE, &body, &Signature::new());
        if let Some((name, value)) = header {
            headers.push((name, value.to_owned()));
        }
        let answer = send_raw(&guarding, lifecycle::CREATE, content_type, &body, &headers).await;
        let text =
            String::from_utf8_lossy(&answer.body).into_owned() + &format!("{:?}", answer.headers);
        assert_eq!(answer.status, status, "{content_type} {header:?}: {text}");
        assert!(
            text.contains(&format!("request_not_supported: {message}")),
            "{content_type} {header:?}: {text}"
        );
    }
    assert_eq!(chain.queries(), 0);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);

    let answer = lifecycle_call(&guarding, lifecycle::CREATE).await;
    assert_eq!(answer.status, http::StatusCode::OK);
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 1);

    guarding.stop().await;
    service.stop().await;
}

/// Strumień kluczem `device` z delegacji `delegation`.
async fn watched_by(
    guard: &Running,
    delegation: Vec<u8>,
    device: [u8; 32],
) -> tokio::task::JoinHandle<connectrpc::ConnectError> {
    let mut signing = Signing::new(HttpClient::plaintext_http2_only(), delegation);
    signing.key = device;
    let client = EchoClient::new(
        signing,
        ClientConfig::new(guard.uri()).with_protocol(Protocol::Connect),
    );
    let mut stream = client.watch(follow()).await.unwrap();
    tokio::spawn(async move {
        loop {
            match stream.message().await {
                Ok(message) => assert!(message.is_some(), "the service ended the stream"),
                Err(error) => return error,
            }
        }
    })
}

/// Odwołanie klucza kończy każdy jego strumień, a strumień innego klucza tej samej tożsamości trwa.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_ends_every_stream_of_the_key_and_no_other() {
    const OTHER: [u8; 32] = [0x34; 32];
    for revoked in [DEVICE, OTHER] {
        let (chain, echo, guard) = pair().await;
        let now = now().seconds;
        let of = |key: [u8; 32], ends: i64| {
            let content = DelegationContent {
                chain_id: CHAIN_ID.to_owned(),
                identity: 1,
                kind: DelegationKind::DELEGATION_KIND_CLIENT.into(),
                key: public(&key),
                not_before: at(now - 60).into(),
                not_after: at(now + ends).into(),
                ..Default::default()
            };
            delegation::sign(&content, &MANIA).unwrap()
        };
        let (mut ending, mut staying) = (Vec::new(), Vec::new());
        for ends in [3600, 7200, 7200, 9000] {
            for key in [DEVICE, OTHER] {
                let stream = watched_by(&guard, of(key, ends), key).await;
                if key == revoked {
                    &mut ending
                } else {
                    &mut staying
                }
                .push(stream);
            }
        }
        chain.state(10);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(ending.iter().chain(&staying).all(|s| !s.is_finished()));
        chain.revoke(1, &public(&revoked));
        let before = chain.queries();
        chain.state(11);
        for stream in ending {
            rejected(
                &ended(stream).await,
                ErrorCode::Unauthenticated,
                "delegation_revoked",
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(staying.iter().all(|s| !s.is_finished()));
        assert_eq!(chain.queries() - before, 4);
        staying.iter().for_each(|stream| stream.abort());
        guard.stop().await;
        echo.stop().await;
    }
}

/// Usługa, która się przeniosła: strumień ze starego miejsca się kończy, z nowego trwa.
#[tokio::test(flavor = "multi_thread")]
async fn a_place_is_asked_for_each_delegation_of_it() {
    for _ in 0..6 {
        let (chain, echo, guard) = pair().await;
        chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));
        let old = watched(&guard, calling()).await;
        chain.place(4, Ok(runs_on(LEASE, 4)));
        let new = watched(&guard, service_delegation(4, &CALLER, INSTALLATION, LEASE)).await;
        chain.state(10);
        rejected(
            &ended(old).await,
            ErrorCode::FailedPrecondition,
            "caller_unbound",
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!new.is_finished());
        new.abort();
        guard.stop().await;
        echo.stop().await;
    }
}

/// Wymieniony klucz tożsamości: strumień ze starą delegacją się kończy, z nową trwa.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegation_ends_with_the_key_that_signed_it() {
    for _ in 0..6 {
        let (chain, echo, guard) = pair().await;
        let now = now().seconds;
        let old = watched(&guard, delegation()).await;
        chain.change(1, |identity| identity.key = public(&STRANGER));
        let new = watched(&guard, delegation_of(1, &STRANGER, now - 60, now + 3600)).await;
        chain.state(10);
        rejected(
            &ended(old).await,
            ErrorCode::Unauthenticated,
            "delegation_invalid",
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!new.is_finished());
        new.abort();
        guard.stop().await;
        echo.stop().await;
    }
}
