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
        (TargetUnknown, PermissionDenied),
        (TargetNotHere, PermissionDenied),
        (ServiceNotHere, Unimplemented),
        (BodyTooLarge, ResourceExhausted),
        (BodyUnreadable, InvalidArgument),
        (ChainUnavailable, Unavailable),
        (ServiceUnavailable, Unavailable),
    ] {
        assert_eq!(reason.code(), code, "{}", reason.as_str());
    }
}
