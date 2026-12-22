//! Sprawdzenie dzwoniącego (FW-103, FW-182, AF-Q185) w dwóch fazach. [`before_body`]: treść
//! podpisu i nonce bez łańcucha, potem delegacja z łańcucha Mirrorboards, zaraz po niej podpis
//! wywołania kluczem z niej, odwołanie, usługa strażnika na łańcuchu i bramka jej polityki,
//! wszystko z jednego widoku ([`crate::ledger::View`]), czyli z jednej migawki. [`after_body`]: skrót
//! ciała, okno wywołania i okres delegacji na świeżym zegarze, pamięć nonce. Zegar to zegar
//! strażnika ([`crate::clock`]); czas wywołania, jego okno i pamięć nonce liczą się w
//! milisekundach, jak czas podpisu (FW-311).

use std::future::Future;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use buffa_types::google::protobuf::Timestamp;
use http::HeaderMap;
use korea::caller::{Caller, Delegation};
use mirrorboards_chain_sdk::call::{
    self, CallError, DELEGATION_HEADER, INSTANCE_LENGTH, SIGNATURE_HEADER, VerifiedCall,
};
use mirrorboards_chain_sdk::delegation::{self, DelegationError, Issuer};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::DelegationKind;

use crate::Settings;
use crate::clock::Clock;
use crate::gate::Unready;
use crate::gate::{self, GateState};
use crate::ledger::{Expiry, Ledger, LedgerError, View};
use crate::nonces::{NonceError, Nonces};
use crate::refusal::{CATALOG_VERSION_HEADER, GUARD_TIME_HEADER, Reason, Refusal};
use crate::registry::Judged;

/// Wywołanie sprawdzone bez ciała.
pub(crate) struct Pending {
    caller: Caller,
    identity: u64,
    call: VerifiedCall,
    delegation_ends: Timestamp,
    /// Koniec życia korzenia, na którym sprawdzono dzwoniącego (nanosekundy od epoki).
    root_expires: Expiry,
    /// Fakty oceny bramki, do ponownej oceny odpowiedzi.
    judged: Judged,
}

impl Pending {
    /// Pełna nazwa dzwoniącego.
    pub(crate) fn caller(&self) -> &str {
        self.caller.identity()
    }

    /// Numer tożsamości dzwoniącego.
    pub(crate) fn identity(&self) -> u64 {
        self.identity
    }

    /// Fakty, na których bramka przepuściła wywołanie.
    pub(crate) fn judged(&self) -> &Judged {
        &self.judged
    }
}

/// Sprawdza wywołanie `path` o nagłówkach `headers` bez ciała na zegarze `clock`, dla instancji
/// strażnika `instance`.
pub(crate) async fn before_body<L: Ledger>(
    settings: &Settings,
    clock: &Clock,
    instance: [u8; INSTANCE_LENGTH],
    ledger: &L,
    nonces: &Mutex<Nonces>,
    headers: &HeaderMap,
    path: &str,
) -> Result<Pending, Refusal> {
    let delegation = header(headers, DELEGATION_HEADER, "Aura-Delegation")?;
    let signature = header(headers, SIGNATURE_HEADER, "Aura-Signature")?;
    let request = call::Request {
        chain_id: &settings.chain_id,
        target: &settings.service_identity,
        service_type: &settings.service_type,
        guard: call::Guard {
            catalog_version: settings.catalog_version,
            instance,
        },
        method: path,
        delegation: &delegation,
    };

    // Treść podpisu bez łańcucha i bez kryptografii: zły cel, łańcuch, typ, wersja i instancja
    // strażnika, metoda, delegacja albo czas nie kosztują pytania łańcucha ani sprawdzenia
    // podpisu. Wywołanie podpisane dla innego uruchomienia strażnika odpada tu (FW-321), także
    // po restarcie z pustą pamięcią nonce.
    let screened = call::screen(&signature, &request, millis(clock()))
        .map_err(|error| call_refusal(error, settings, clock))?;

    // Numer z delegacji jest niezaufany: mówi tylko, o którą tożsamość zapytać łańcuch.
    let number = delegation::claimed_identity(&delegation).map_err(delegation_refusal)?;

    // Powtórka ważnego wywołania odpada tu, bez łańcucha i ciała. Numer i nonce nie są jeszcze
    // podpisane, więc pamięć tylko je porównuje; zapis przychodzi na końcu.
    let used = nonces.lock().expect("the nonce lock is not poisoned").used(
        number,
        screened.nonce(),
        millis(clock()),
    );
    if used {
        return Err(nonce_used());
    }
    // Jeden widok na całe wywołanie: tożsamość, odwołanie i usługa z jednej wysokości.
    let view = ask(settings, ledger.view()).await?;
    let issuer = ask(settings, view.identity_by_number(number))
        .await?
        .ok_or_else(|| {
            Refusal::new(
                Reason::IdentityUnknown,
                "the chain has no identity of the delegation",
            )
        })?;
    // Druga warstwa (przegląd K8): odpowiedź węzła dotyczy tożsamości, o którą pytał strażnik.
    if issuer.number != number {
        return Err(wrong_answer());
    }

    let verified = delegation::verify(
        &delegation,
        &Issuer {
            chain_id: &settings.chain_id,
            identity: issuer.number,
            key: &issuer.key,
        },
        &timestamp(clock()),
    )
    .map_err(delegation_refusal)?;
    // Podpis wywołania zaraz po delegacji: zły nie kosztuje pytania o odwołanie.
    let call = call::verify(&signature, verified.key(), &request, millis(clock()))
        .map_err(|error| call_refusal(error, settings, clock))?;
    let revocation = ask(settings, view.revocation(issuer.number, verified.key())).await?;

    // Zegar po pytaniu łańcucha: odpowiedź mogła przyjść pod koniec okna albo delegacji.
    let at = clock();
    let authorized = verified
        .unrevoked(revocation, &timestamp(at))
        .map_err(delegation_refusal)?;
    in_window(&call, millis(at))?;

    let service = ask(settings, view.identity(&settings.service_identity))
        .await?
        .ok_or_else(|| {
            Refusal::new(
                Reason::TargetUnknown,
                "the chain has no identity of the service behind this guard",
            )
        })?;
    if service.name != settings.service_identity {
        return Err(wrong_answer());
    }
    let here = match service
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
            "the service behind this guard is not a service of this type in this installation",
        ));
    }

    // Bramka polityki z tej samej migawki co usługa: ta sama tożsamość usługi, ta sama ścieżka,
    // którą strażnik przekaże usłudze.
    let gate = view.gate();
    let ready = match gate.state() {
        GateState::Ready(ready) => ready,
        // Brak wpisu katalogu to nie błąd polityki: właściciel szukałby go w polityce.
        GateState::Unready(Unready::NoCatalogEntry) => {
            return Err(Refusal::new(
                Reason::NoCatalogEntry,
                format!(
                    "the catalog of aura has no entry of {} in version {}",
                    settings.service_type, settings.catalog_version
                ),
            )
            .with_header(CATALOG_VERSION_HEADER, settings.catalog_version));
        }
        GateState::Unready(unready) => {
            return Err(Refusal::new(Reason::PolicyUnavailable, unready.to_string()));
        }
    };
    if ready.service != service.number {
        return Err(wrong_answer());
    }
    gate::admits(ready, issuer.number, issuer.owner, path)
        .map_err(|denied| Refusal::new(Reason::PolicyDenied, denied.to_string()))?;
    let judged = Judged {
        epoch: gate.epoch(),
        service: service.number,
        number: issuer.number,
        owner: issuer.owner,
        path: path.to_owned(),
    };

    let kind = match authorized.kind() {
        DelegationKind::DELEGATION_KIND_CLIENT => Delegation::Client,
        DelegationKind::DELEGATION_KIND_UNSPECIFIED => {
            return Err(Refusal::new(
                Reason::DelegationInvalid,
                "the delegation has no known kind",
            ));
        }
    };
    let caller = Caller::new(&issuer.name, kind).map_err(|_| {
        Refusal::new(
            Reason::IdentityUnknown,
            "the chain gives a name that is not an identity name",
        )
    })?;

    Ok(Pending {
        caller,
        identity: issuer.number,
        call,
        delegation_ends: authorized.not_after().clone(),
        root_expires: view.expires(),
        judged,
    })
}

/// Kończy sprawdzenie ciałem `body`: skrót z podpisu, okno wywołania, okres delegacji i życie
/// korzenia, na którym sprawdzono dzwoniącego, na świeżym zegarze, nonce.
pub(crate) fn after_body(
    pending: Pending,
    body: &[u8],
    settings: &Settings,
    clock: &Clock,
    nonces: &Mutex<Nonces>,
) -> Result<Caller, Refusal> {
    pending
        .call
        .check_body(body)
        .map_err(|error| call_refusal(error, settings, clock))?;

    let at = clock();
    in_window(&pending.call, millis(at))?;
    // Okres delegacji jest prawostronnie otwarty: `[not_before, not_after)`.
    let now = timestamp(at);
    if instant(&now) >= instant(&pending.delegation_ends) {
        return Err(Refusal::new(
            Reason::DelegationExpired,
            "the delegation ended while the body arrived",
        ));
    }
    // To, co strażnik przeczytał z łańcucha (tożsamość, brak odwołania), jest prawdą tylko
    // na korzeniu, który jeszcze żyje.
    if pending.root_expires.passed(instant(&now)) {
        return Err(chain_refusal(LedgerError(
            "the Mirrorboards header of the checks passed the age limit while the body arrived"
                .to_owned(),
        )));
    }

    nonces
        .lock()
        .expect("the nonce lock is not poisoned")
        .remember(
            pending.identity,
            pending.call.nonce(),
            pending.call.expires_ms(),
            millis(at),
        )
        .map_err(|error| match error {
            NonceError::Used => nonce_used(),
            NonceError::Full => Refusal::new(
                Reason::NonceMemoryFull,
                "the identity has too many calls in the window",
            ),
        })?;

    Ok(pending.caller)
}

/// Okno wywołania trwa jeszcze w chwili `now_ms` (włącznie z jego końcem).
fn in_window(call: &VerifiedCall, now_ms: u64) -> Result<(), Refusal> {
    if call.expires_ms() < now_ms {
        return Err(Refusal::new(
            Reason::TimeOutsideWindow,
            "the window of the call ended during the checks",
        )
        .with_header(GUARD_TIME_HEADER, now_ms));
    }
    Ok(())
}

fn nonce_used() -> Refusal {
    Refusal::new(Reason::NonceUsed, "the nonce was used")
}

/// Pytanie łańcucha z limitem czasu.
async fn ask<T>(
    settings: &Settings,
    query: impl Future<Output = Result<T, LedgerError>>,
) -> Result<T, Refusal> {
    match tokio::time::timeout(settings.chain_timeout, query).await {
        Ok(answer) => answer.map_err(chain_refusal),
        Err(_) => Err(chain_refusal(LedgerError(format!(
            "no answer within {:?}",
            settings.chain_timeout
        )))),
    }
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

/// Odmowa błędu podpisu wywołania. Czas poza oknem podaje czas strażnika, a wywołanie innego
/// uruchomienia strażnika wersję, którą ten obsługuje (FW-311).
fn call_refusal(error: CallError, settings: &Settings, clock: &Clock) -> Refusal {
    let reason = match error {
        CallError::Time => {
            return Refusal::new(Reason::TimeOutsideWindow, error.to_string())
                .with_header(GUARD_TIME_HEADER, millis(clock()));
        }
        CallError::Guard => {
            return Refusal::new(
                Reason::OtherGuard,
                format!(
                    "{error}; this guard serves version {} of {}",
                    settings.catalog_version, settings.service_type
                ),
            )
            .with_header(CATALOG_VERSION_HEADER, settings.catalog_version);
        }
        CallError::Target | CallError::ServiceType => Reason::TargetNotHere,
        CallError::Signature
        | CallError::Decode
        | CallError::ChainId
        | CallError::Method
        | CallError::Delegation
        | CallError::Body
        | CallError::Nonce => Reason::SignatureInvalid,
    };
    Refusal::new(reason, error.to_string())
}

/// Węzeł odpowiedział o innej tożsamości, niż o którą pytał strażnik.
fn wrong_answer() -> Refusal {
    chain_refusal(LedgerError(
        "the chain answered about another identity".to_owned(),
    ))
}

fn chain_refusal(error: LedgerError) -> Refusal {
    tracing::warn!(%error, "the Mirrorboards chain did not answer");
    Refusal::new(
        Reason::ChainUnavailable,
        "the Mirrorboards chain did not answer",
    )
}

/// Chwila `time` w milisekundach od epoki Unix, obcięta.
fn millis(time: SystemTime) -> u64 {
    let since = time
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970");
    u64::try_from(since.as_millis()).expect("the clock fits in u64 milliseconds")
}

/// Chwila `time` jako `Timestamp`.
fn timestamp(time: SystemTime) -> Timestamp {
    let since = time
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970");
    Timestamp {
        seconds: i64::try_from(since.as_secs()).expect("the clock fits in i64"),
        nanos: i32::try_from(since.subsec_nanos()).expect("nanoseconds fit in i32"),
        ..Default::default()
    }
}

/// Chwila w nanosekundach od epoki.
fn instant(time: &Timestamp) -> i128 {
    i128::from(time.seconds) * 1_000_000_000 + i128::from(time.nanos)
}
