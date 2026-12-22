//! Odmowa w protokole żądania: tabela kodów i kodowanie `grpc-message`.

use aura_chain_sdk::guard::{CATALOG_VERSION_HEADER, GUARD_TIME_HEADER, Reason};
use aura_guard::refusal::{Refusal, error_code};
use http::{HeaderMap, HeaderValue};

fn request(content_type: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_str(content_type).unwrap());
    headers
}

#[test]
fn grpc_message_is_percent_encoded() {
    let refusal = Refusal::new(Reason::TargetNotHere, "100% ł");
    let response = refusal.response(&request("application/grpc"));
    assert_eq!(response.headers()["grpc-status"], "7");
    assert_eq!(
        response.headers()["grpc-message"],
        "target_not_here: 100%25 %C5%82"
    );
}

/// Kod `connectrpc` każdego powodu z tabeli SDK to kod tej tabeli: strażnik odmawia tym kodem,
/// który zna `x` i wektor `testdata/guard/refusals.json`.
#[test]
fn every_reason_has_the_code_of_the_sdk() {
    for reason in Reason::ALL {
        assert_eq!(
            error_code(reason).as_str(),
            reason.code(),
            "{}",
            reason.as_str()
        );
    }
}

/// Komunikat odmowy zaczyna się nazwą, po której `x` rozpoznaje powód (`Reason::of_message`).
#[test]
fn a_caller_knows_a_refusal_by_its_message() {
    for reason in Reason::ALL {
        let refusal = Refusal::new(reason, "the detail");
        assert_eq!(Reason::of_message(&refusal.message()), Some(reason));
    }
}

#[test]
fn a_refusal_names_its_content_type_from_a_fixed_set() {
    for (request_type, response_type) in [
        ("application/grpc", "application/grpc"),
        ("application/grpc+proto", "application/grpc"),
        ("application/grpc+json; x=<y>", "application/grpc"),
        ("application/grpc-web", "application/grpc-web+proto"),
        (
            "application/grpc-web+proto; x=<y>",
            "application/grpc-web+proto",
        ),
        ("application/grpc-web+json", "application/grpc-web+json"),
        (
            "application/grpc-web-text+proto",
            "application/grpc-web-text",
        ),
        (
            "application/connect+proto; x=<y>",
            "application/connect+proto",
        ),
        ("application/connect+json", "application/connect+json"),
        ("application/connect+anything", "application/connect+proto"),
        ("application/json; x=<y>", "application/json"),
        ("text/html", "application/json"),
        ("", "application/json"),
    ] {
        let response = Refusal::new(Reason::HeaderMissing, "x").response(&request(request_type));
        assert_eq!(
            response.headers()["content-type"],
            response_type,
            "{request_type}"
        );
    }
}

/// Nagłówki odmowy (wersja strażnika, czas strażnika) są w każdej postaci odpowiedzi: Connect
/// unarnym, strumieniu Connect, gRPC i gRPC-Web.
#[test]
fn the_headers_of_a_refusal_come_in_every_protocol() {
    let refusal = Refusal::new(Reason::OtherGuard, "x")
        .with_header(CATALOG_VERSION_HEADER, 3)
        .with_header(GUARD_TIME_HEADER, 1_800_000_000_123);
    assert_eq!(refusal.header("aura-catalog-version"), Some(3));
    assert_eq!(refusal.header("aura-guard-instance"), None);
    for request_type in [
        "application/json",
        "application/connect+proto",
        "application/grpc",
        "application/grpc-web",
        "application/grpc-web-text",
    ] {
        let response = refusal.response(&request(request_type));
        assert_eq!(
            response.headers()["aura-catalog-version"],
            "3",
            "{request_type}"
        );
        assert_eq!(
            response.headers()["aura-guard-time"],
            "1800000000123",
            "{request_type}"
        );
    }
    let bare = Refusal::new(Reason::HeaderMissing, "x").response(&request("application/json"));
    assert_eq!(bare.headers().get("aura-catalog-version"), None);
}
