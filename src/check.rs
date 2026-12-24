//! Sprawdzenie dzwoniącego (FW-103, FW-182, AF-Q185) w dwóch fazach. [`before_body`]: treść
//! podpisu i nonce bez łańcucha, wiązanie usługi z tym strażnikiem w migawce (FW-316, K18.6),
//! potem delegacja z łańcucha Mirrorboards, zaraz po niej podpis wywołania kluczem z niej,
//! odwołanie, usługa strażnika na łańcuchu i bramka jej polityki, wszystko z jednego widoku
//! ([`crate::ledger::View`]), czyli z jednej migawki. [`signed_body`]: skrót ciała. [`enter`]: wpis do
//! rejestru odpowiedzi, z kluczem dzwoniącego sprawdzonym jeszcze raz, gdy w trakcie ciała przyszła nowsza
//! migawka. [`after_body`]: okno wywołania i okres delegacji na świeżym zegarze, pamięć nonce. Zegar to zegar
//! strażnika ([`crate::clock`]); czas wywołania, jego okno i pamięć nonce liczą się w
//! milisekundach, jak czas podpisu (FW-311).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use buffa_types::google::protobuf::Timestamp;
use http::HeaderMap;
use korea::caller::Caller;
use mirrorboards_chain_sdk::at::At;
use mirrorboards_chain_sdk::call::{
    self, CallError, DELEGATION_HEADER, INSTANCE_LENGTH, SIGNATURE_HEADER, VerifiedCall,
};
use mirrorboards_chain_sdk::delegation::{self, DelegationError, Issuer, UnrevokedDelegation};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;

use crate::Settings;
use crate::at::Here;
use crate::caller::{self, Credential, Kind, ask, chain_refusal, wrong_answer};
use crate::clock::Clock;
use crate::gate::{Bound, GateState};
use crate::ledger::{Expiry, Ledger, LedgerError, View};
use crate::nonces::{NonceError, Nonces};
use aura_chain_sdk::guard::{CATALOG_VERSION_HEADER, GUARD_TIME_HEADER, Reason};
use aura_policy::pinned::{self, Unready};

use crate::refusal::Refusal;
use crate::registry::{Judged, Registry, Ticket};
use crate::response;
use crate::waiting::{Line, Waiting};

/// Wywołanie sprawdzone bez ciała.
pub(crate) struct Pending {
    caller: Caller,
    identity: u64,
    call: VerifiedCall,
    /// Koniec życia korzenia, na którym ostatnio sprawdzono dzwoniącego.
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

/// Instancja strażnika w obsłudze i licznik wiązania, do którego należy (FW-321, K18.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Run {
    /// Instancja strażnika.
    pub instance: [u8; INSTANCE_LENGTH],
    /// Licznik wiązania usługi z tym strażnikiem.
    pub sequence: u64,
}

/// Wiązanie `bound` z migawki pozwala obsłużyć wywołanie podpisane dla instancji wiązania
/// o liczniku `sequence` (przegląd zagrożeń K18.6, 1). Wiązanie z tym strażnikiem o innym
/// liczniku to inna instancja ([`Reason::OtherGuard`] z wersją katalogu `catalog_version`: stan
/// strażnika zaraz ją weźmie); każde inne to [`Reason::Unbound`] z licznikiem, który strażnik
/// widzi.
pub(crate) fn bound_here(bound: Bound, sequence: u64, catalog_version: u64) -> Result<(), Refusal> {
    match bound.ours() {
        Some(ours) if ours == sequence => Ok(()),
        Some(_) => Err(Refusal::new(
            Reason::OtherGuard,
            "the call was signed for an instance of an earlier binding of the service to this guard",
        )
        .with_header(CATALOG_VERSION_HEADER, catalog_version)),
        None => Err(Refusal::unbound(bound.sequence())),
    }
}

/// Co strażnik trzyma o wywołaniach, które sprawdza.
#[derive(Debug)]
pub(crate) struct Held {
    /// Miejsca na czekanie na łańcuch.
    pub waiting: Waiting,
    /// Żywe nonce.
    pub nonces: Mutex<Nonces>,
}

/// Sprawdza wywołanie `path` o nagłówkach `headers` bez ciała na zegarze `clock`, dla instancji
/// strażnika i wiązania `run`.
pub(crate) async fn before_body<L: Ledger>(
    settings: &Settings,
    clock: &Clock,
    run: Run,
    ledger: &L,
    held: &Held,
    headers: &HeaderMap,
    path: &str,
) -> Result<Pending, Refusal> {
    let delegation = header(headers, DELEGATION_HEADER, "Aura-Delegation")?;
    let signature = header(headers, SIGNATURE_HEADER, "Aura-Signature")?;
    let request = call::Request {
        chain_id: &settings.chain_id,
        target: &settings.service_identity,
        at: settings.here.at(),
        service_type: &settings.service_type,
        guard: call::Guard {
            catalog_version: settings.catalog_version,
            instance: run.instance,
        },
        method: path,
        delegation: &delegation,
    };

    // Treść podpisu bez łańcucha i bez kryptografii: zły cel, łańcuch, najem, typ, wersja
    // i instancja strażnika, metoda, delegacja albo czas nie kosztują pytania łańcucha ani
    // sprawdzenia podpisu. Wywołanie podpisane dla innego miejsca albo innego uruchomienia
    // strażnika odpada tu (FW-321, K18.7 §5), także po restarcie z pustą pamięcią nonce; najem
    // SDK sprawdza przed instancją.
    let screened = call::screen(&signature, &request, millis(clock()))
        .map_err(|error| call_refusal(error, settings, clock))?;

    // Numer z delegacji jest niezaufany: mówi tylko, o którą tożsamość zapytać łańcuch.
    let number = delegation::claimed_identity(&delegation).map_err(delegation_refusal)?;

    // Powtórka ważnego wywołania odpada tu, bez łańcucha i ciała. Numer i nonce nie są jeszcze
    // podpisane, więc pamięć tylko je porównuje; zapis przychodzi na końcu.
    let used = held
        .nonces
        .lock()
        .expect("the nonce lock is not poisoned")
        .used(
            number,
            screened.nonce(),
            screened.time_ms(),
            millis(clock()),
        );
    if used {
        return Err(nonce_used());
    }
    // Jeden widok na całe wywołanie: wiązanie, tożsamość, odwołanie i usługa z jednej wysokości.
    let stranger = Line::Stranger(&held.waiting);
    let view = ask(settings, stranger, ledger.view()).await?;
    // Wiązanie z migawki widoku, nie tylko ze stanu strażnika: migawka bez wiązania z instancją
    // wywołania odmawia, zanim stan za nią nadąży (przegląd zagrożeń K18.6, 1). Przed łańcuchem:
    // strażnik bez wiązania nie płaci za dzwoniących.
    let gate = view.gate();
    bound_here(gate.bound(), run.sequence, settings.catalog_version)?;
    let issuer = caller::issuer(settings, stranger, &view, number).await?;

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
    // Dopiero po podpisie: próg mówi, kto dużo dzwoni. Rozstrzyga zapis po ciele.
    let overtaken = held
        .nonces
        .lock()
        .expect("the nonce lock is not poisoned")
        .overtaken(issuer.number, call.time_ms());
    if overtaken {
        return Err(call_overtaken(millis(clock())));
    }
    // Od tego miejsca czeka znana tożsamość, a nie ktoś, kto tylko podał numer.
    view.signed();
    let line = Line::Caller(&held.waiting, issuer.number);
    let revocation = ask(
        settings,
        line,
        view.revocation(issuer.number, verified.key()),
    )
    .await?;

    // Zegar po pytaniu łańcucha: odpowiedź mogła przyjść pod koniec okna albo delegacji.
    let at = clock();
    let authorized = verified
        .unrevoked(revocation, &timestamp(at))
        .map_err(delegation_refusal)?;
    in_window(&call, millis(at))?;
    // Reguły rodzaju: dopiero tu usługa kosztuje pytania aury, po podpisie, który znał jej klucz.
    let credential = match authorized {
        UnrevokedDelegation::Client(client) => {
            let credential = Credential {
                identity: issuer.number,
                identity_key: issuer.key.clone(),
                key: client.key().to_vec(),
                kind: Kind::Client {
                    ends: instant(client.not_after()),
                },
            };
            caller::admits(settings, line, &view, &issuer, &credential.kind).await?;
            credential
        }
        UnrevokedDelegation::Service(unbound) => {
            let kind = Kind::Service {
                installation: unbound.installation().to_owned(),
                at: match unbound.at() {
                    At::Lease(lease) => Here::Lease(lease.to_owned()),
                    At::Place(place) => Here::Place(place.to_owned()),
                },
            };
            let place = caller::admits(settings, line, &view, &issuer, &kind).await?;
            // Klucz autoryzuje dopiero delegacja z miejscem z wiązania.
            let service = unbound
                .bound(
                    &settings.installation,
                    place.as_ref().and_then(caller::Place::at),
                )
                .map_err(delegation_refusal)?;
            Credential {
                identity: issuer.number,
                identity_key: issuer.key.clone(),
                key: service.key().to_vec(),
                kind,
            }
        }
    };

    let service = ask(settings, line, view.identity(&settings.service_identity))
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
    if ready.service() != service.number {
        return Err(wrong_answer());
    }
    pinned::admits(
        ready,
        issuer.number,
        issuer.owner,
        credential.kind.policy(),
        path,
    )
    .map_err(|denied| Refusal::new(Reason::PolicyDenied, denied.to_string()))?;
    view.admitted(issuer.number, &credential.key);
    let delegation = credential.kind.told();
    let judged = Judged {
        epoch: gate.epoch(),
        service: service.number,
        owner: issuer.owner,
        credential: Arc::new(credential),
        path: path.to_owned(),
        instance: run.instance,
        binding_sequence: run.sequence,
        streaming: response::streams(headers),
    };

    let caller = Caller::new(
        &issuer.name,
        issuer.number,
        delegation,
        settings.catalog_version,
    )
    .map_err(|_| {
        Refusal::new(
            Reason::IdentityUnknown,
            "the chain gives a name or a number that no identity has",
        )
    })?;

    Ok(Pending {
        caller,
        identity: issuer.number,
        call,
        root_expires: view.expires(),
        judged,
    })
}

/// Wpisuje wywołanie do rejestru odpowiedzi `registry` z kluczem dzwoniącego sprawdzonym na bieżącym
/// korzeniu. Gdy to nie ten, na którym strażnik sprawdził go ostatnio, sprawdza jeszcze raz
/// ([`caller::still`]): ciało trwa dłużej niż odstęp korzeni, a odwołany w tym czasie klucz nie może
/// wejść. Rejestr porównuje korzeń przy wpisie ([`Registry::enter`]), więc nowszy, który przyjdzie w
/// trakcie, też kosztuje następne sprawdzenie. Bez nowego korzenia nie ma ani jednego pytania. Całość ma
/// jeden [`Settings::chain_timeout`]; gdy łańcuch nie odpowie, wywołanie odpada, bo nie wiadomo, czy klucz
/// jest jeszcze dobry.
pub(crate) async fn enter<L: Ledger>(
    pending: &mut Pending,
    settings: &Settings,
    ledger: &L,
    held: &Held,
    registry: &Arc<Registry>,
) -> Result<Ticket, Refusal> {
    let line = Line::Caller(&held.waiting, pending.identity);
    let entering = async {
        loop {
            let view = ask(settings, line, ledger.view()).await?;
            let expires = view.expires();
            if !expires.is(&pending.root_expires) {
                // Podpis przeszedł już przed ciałem, więc odczyty tego korzenia mogą zostać w pamięci.
                view.signed();
                caller::still(settings, line, &view, &pending.judged.credential).await?;
                pending.root_expires = expires;
            }
            let proven = pending.root_expires.clone();
            if let Some(ticket) = registry.enter(pending.judged.clone(), proven)? {
                return Ok(ticket);
            }
            // Odpowiedzi z pamięci widoku nie czekają, a limit czasu działa tylko wtedy, gdy pętla czeka.
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(settings.chain_timeout, entering)
        .await
        .unwrap_or_else(|_| {
            Err(chain_refusal(LedgerError(format!(
                "the key of the caller was not checked again within {:?}",
                settings.chain_timeout
            ))))
        })
}

/// Ciało `body` ma skrót z podpisu. Przed [`enter`]: ciało niezgodne z podpisem nie kosztuje pytania
/// łańcucha.
pub(crate) fn signed_body(
    pending: &Pending,
    body: &[u8],
    settings: &Settings,
    clock: &Clock,
) -> Result<(), Refusal> {
    pending
        .call
        .check_body(body)
        .map_err(|error| call_refusal(error, settings, clock))
}

/// Kończy sprawdzenie wywołania, którego ciało już doszło: na jednym zegarze, odczytanym z pamięcią
/// nonce na wyłączność, okno wywołania, okres delegacji, życie korzenia, na którym sprawdzono
/// dzwoniącego, i zapis nonce.
pub(crate) fn after_body(pending: Pending, clock: &Clock, held: &Held) -> Result<Caller, Refusal> {
    // Najpierw blokada, potem zegar: okno i pamięć muszą patrzeć na ten sam czas.
    let mut nonces = held.nonces.lock().expect("the nonce lock is not poisoned");
    let at = clock();
    in_window(&pending.call, millis(at))?;
    let now = timestamp(at);
    pending.judged.delegated_at(instant(&now))?;
    // To, co strażnik przeczytał z łańcucha (tożsamość, brak odwołania), jest prawdą tylko
    // na korzeniu, który jeszcze żyje.
    if pending.root_expires.passed(instant(&now)) {
        return Err(chain_refusal(LedgerError(
            "the Mirrorboards header of the checks passed the age limit while the body arrived"
                .to_owned(),
        )));
    }

    nonces
        .remember(
            pending.identity,
            pending.call.nonce(),
            pending.call.time_ms(),
            millis(at),
        )
        .map_err(|error| match error {
            NonceError::Used => nonce_used(),
            NonceError::Overtaken => call_overtaken(millis(at)),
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

/// Odmowa wywołania, o którym strażnik w chwili `now_ms` już nie wie, czy przeszło.
fn call_overtaken(now_ms: u64) -> Refusal {
    Refusal::new(
        Reason::CallOvertaken,
        "the call may have passed before: it is not signed later than the calls this guard has forgotten",
    )
    .with_header(GUARD_TIME_HEADER, now_ms)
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

/// Odmowa błędu delegacji. [`DelegationError::Installation`] i [`DelegationError::Unbound`] odpadają
/// wcześniej, z powodem reguł rodzaju ([`caller::admits`]).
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
        | DelegationError::Scope
        | DelegationError::Installation
        | DelegationError::Unbound
        | DelegationError::Window
        | DelegationError::Lifetime => Reason::DelegationInvalid,
    };
    Refusal::new(reason, error.to_string())
}

/// Odmowa błędu podpisu wywołania. Czas poza oknem podaje czas strażnika, a wywołanie innego
/// uruchomienia strażnika wersję, którą ten obsługuje (FW-311). Wywołanie dla innego miejsca to osobna
/// odmowa [`Reason::OtherLease`] albo [`Reason::OtherPlace`], bez miejsca w szczególe (K18.7 §5).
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
        CallError::Lease => Reason::OtherLease,
        CallError::Place => Reason::OtherPlace,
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
