//! Sprawdzenie dzwoniącego (FW-103, FW-182, AF-Q185): delegacja z łańcucha Mirrorboards w dwóch
//! etapach, podpis wywołania kluczem z niej, cel na łańcuchu i pamięć nonce.

use std::sync::Mutex;

use buffa_types::google::protobuf::Timestamp;
use http::HeaderMap;
use korea::caller::{Caller, Delegation};
use mirrorboards_chain_sdk::call::{self, CallError, DELEGATION_HEADER, SIGNATURE_HEADER};
use mirrorboards_chain_sdk::delegation::{self, DelegationError, Issuer};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::DelegationKind;

use crate::Settings;
use crate::ledger::{Ledger, LedgerError};
use crate::nonces::{NonceError, Nonces};
use crate::refusal::{Reason, Refusal};

/// Sprawdza wywołanie `path` z ciałem `body` w chwili `now` i zwraca dzwoniącego.
pub(crate) async fn caller<L: Ledger>(
    settings: &Settings,
    ledger: &L,
    nonces: &Mutex<Nonces>,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
    now: &Timestamp,
) -> Result<Caller, Refusal> {
    let delegation = header(headers, DELEGATION_HEADER, "Aura-Delegation")?;
    let signature = header(headers, SIGNATURE_HEADER, "Aura-Signature")?;

    // Numer z delegacji jest niezaufany: mówi tylko, o którą tożsamość zapytać łańcuch.
    let number = delegation::claimed_identity(&delegation).map_err(delegation_refusal)?;
    let issuer = ledger
        .identity_by_number(number)
        .await
        .map_err(chain_refusal)?
        .ok_or_else(|| {
            Refusal::new(
                Reason::IdentityUnknown,
                "the chain has no identity of the delegation",
            )
        })?;

    let verified = delegation::verify(
        &delegation,
        &Issuer {
            chain_id: &settings.chain_id,
            identity: issuer.number,
            key: &issuer.key,
        },
        now,
    )
    .map_err(delegation_refusal)?;
    let revocation = ledger
        .revocation(issuer.number, verified.key())
        .await
        .map_err(chain_refusal)?;
    let authorized = verified
        .unrevoked(revocation, now)
        .map_err(delegation_refusal)?;

    let call = call::verify(
        &signature,
        authorized.key(),
        &call::Request {
            chain_id: &settings.chain_id,
            method: path,
            body,
        },
        now,
    )
    .map_err(call_refusal)?;

    let target = ledger
        .identity(call.target())
        .await
        .map_err(chain_refusal)?
        .ok_or_else(|| Refusal::new(Reason::TargetUnknown, "the chain has no target identity"))?;
    let here = match target
        .service
        .as_option()
        .and_then(|service| service.entry.as_ref())
    {
        Some(Entry::Public(public)) => {
            public.installation == settings.installation && public.r#type == settings.service_type
        }
        Some(Entry::Sealed(_)) | None => false,
    };
    if !here {
        return Err(Refusal::new(
            Reason::TargetNotHere,
            "the target is not a service of this type in this installation",
        ));
    }

    nonces
        .lock()
        .expect("the nonce lock is not poisoned")
        .remember(
            authorized.key(),
            call.nonce(),
            instant(&call.expires()),
            instant(now),
        )
        .map_err(|error| match error {
            NonceError::Used => Refusal::new(Reason::NonceUsed, "the nonce was used"),
            NonceError::Full => Refusal::new(Reason::NonceMemoryFull, "the nonce memory is full"),
        })?;

    let kind = match authorized.kind() {
        DelegationKind::DELEGATION_KIND_CLIENT => Delegation::Client,
        DelegationKind::DELEGATION_KIND_UNSPECIFIED => {
            return Err(Refusal::new(
                Reason::DelegationInvalid,
                "the delegation has no known kind",
            ));
        }
    };
    Caller::new(&issuer.name, kind).map_err(|_| {
        Refusal::new(
            Reason::IdentityUnknown,
            "the chain gives a name that is not an identity name",
        )
    })
}

/// Bajty nagłówka `name`: dokładnie jeden, w base64 kanonicznym.
fn header(headers: &HeaderMap, name: &str, display: &str) -> Result<Vec<u8>, Refusal> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .ok_or_else(|| Refusal::new(Reason::HeaderMissing, format!("{display} is missing")))?;
    if values.next().is_some() {
        return Err(Refusal::new(
            Reason::HeaderRepeated,
            format!("{display} is given more than once"),
        ));
    }
    value
        .to_str()
        .ok()
        .and_then(|value| call::decode_header(value).ok())
        .ok_or_else(|| {
            Refusal::new(
                Reason::HeaderInvalid,
                format!("{display} is not canonical standard base64 with padding"),
            )
        })
}

fn delegation_refusal(error: DelegationError) -> Refusal {
    let reason = match error {
        DelegationError::NotYetValid => Reason::DelegationNotYetValid,
        DelegationError::Expired => Reason::DelegationExpired,
        DelegationError::Revoked => Reason::DelegationRevoked,
        DelegationError::Signature
        | DelegationError::Decode
        | DelegationError::ChainId
        | DelegationError::Identity
        | DelegationError::Kind
        | DelegationError::Key
        | DelegationError::Window
        | DelegationError::Lifetime => Reason::DelegationInvalid,
    };
    Refusal::new(reason, error.to_string())
}

fn call_refusal(error: CallError) -> Refusal {
    let reason = match error {
        CallError::Time => Reason::TimeOutsideWindow,
        CallError::Signature
        | CallError::Decode
        | CallError::ChainId
        | CallError::Target
        | CallError::Method
        | CallError::Body
        | CallError::Nonce => Reason::SignatureInvalid,
    };
    Refusal::new(reason, error.to_string())
}

fn chain_refusal(error: LedgerError) -> Refusal {
    tracing::warn!(%error, "the Mirrorboards chain did not answer");
    Refusal::new(
        Reason::ChainUnavailable,
        "the Mirrorboards chain did not answer",
    )
}

/// Chwila w nanosekundach od epoki.
pub(crate) fn instant(time: &Timestamp) -> i128 {
    i128::from(time.seconds) * 1_000_000_000 + i128::from(time.nanos)
}
