//! Odmowa w protokole żądania: tabela kodów i kodowanie `grpc-message`.

use aura_guard::refusal::{Reason, Refusal};
use connectrpc::ErrorCode;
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

#[test]
fn every_reason_has_its_code() {
    use ErrorCode::*;
    use Reason::*;
    for (reason, code) in [
        (HeaderMissing, Unauthenticated),
        (HeaderRepeated, Unauthenticated),
        (HeaderInvalid, Unauthenticated),
        (DelegationInvalid, Unauthenticated),
        (DelegationNotYetValid, Unauthenticated),
        (DelegationExpired, Unauthenticated),
        (DelegationRevoked, Unauthenticated),
        (IdentityUnknown, Unauthenticated),
        (SignatureInvalid, Unauthenticated),
        (TimeOutsideWindow, Unauthenticated),
        (NonceUsed, Unauthenticated),
        (NonceMemoryFull, ResourceExhausted),
        (CallsExhausted, ResourceExhausted),
        (BodiesExhausted, ResourceExhausted),
        (TargetUnknown, PermissionDenied),
        (TargetNotHere, PermissionDenied),
        (ServiceNotHere, Unimplemented),
        (BodyTooLarge, ResourceExhausted),
        (BodyUnreadable, InvalidArgument),
        (BodyTooSlow, DeadlineExceeded),
        (RequestNotSupported, Unimplemented),
        (PolicyUnavailable, FailedPrecondition),
        (PolicyDenied, PermissionDenied),
        (ChainUnavailable, Unavailable),
        (ServiceUnavailable, Unavailable),
        (AnswerTooLarge, ResourceExhausted),
        (AnswerNotSupported, Internal),
        (NotServing, Unavailable),
        (OtherGuard, FailedPrecondition),
        (NoCatalogEntry, FailedPrecondition),
    ] {
        assert_eq!(reason.code(), code, "{}", reason.as_str());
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
        .with_header("aura-catalog-version", 3)
        .with_header("aura-guard-time", 1_800_000_000_123);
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
