//! Kto dzwoni i czy dalej może: klucz, którym podpisano wywołanie, z tym, od czego zależy jego
//! ważność na łańcuchach (FW-329, FW-330). Te same reguły obowiązują przy wejściu wywołania
//! ([`crate::check`]) i przy każdej nowej migawce dla odpowiedzi w toku ([`crate::registry`]), więc
//! odwołany klucz i usługa, która przestała działać, nie trzymają strumienia.
//!
//! - `CLIENT`: tożsamość bez wpisu usługi. Tożsamości działającej usługi używa tylko ona sama.
//! - `SERVICE`: tożsamość z wpisem usługi w tej instalacji, której wiązanie wskazuje najem albo
//!   miejsce z delegacji; najem trwa i ma środki. Samo wiązanie nie wystarcza: zostaje na łańcuchu
//!   także po końcu najmu, a łańcuch nie zauważa sam, że środki się skończyły.

use std::future::Future;

use aura_chain_sdk::guard::Reason;
use aura_chain_sdk::serving::Idle;
use futures::FutureExt as _;
use korea::caller::Delegation;
use mirrorboards_chain_sdk::at::At;
use mirrorboards_chain_sdk::delegation::{DelegationError, Revocation};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::__buffa::oneof::service::Entry;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity;

use crate::Settings;
use crate::at::Here;
use crate::ledger::{LedgerError, View};
use crate::refusal::Refusal;
use crate::waiting::Line;

/// Klucz dzwoniącego z faktami, które go wpuściły.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    /// Numer tożsamości dzwoniącego.
    pub identity: u64,
    /// Klucz tożsamości, którym sprawdzono delegację: po jego wymianie delegacja nie obowiązuje.
    pub identity_key: Vec<u8>,
    /// Klucz, który dostał delegację.
    pub key: Vec<u8>,
    /// Rodzaj delegacji.
    pub kind: Kind,
}

/// To, o co [`still`] pyta łańcuchy: jedno pytanie dla wszystkich delegacji tego samego klucza. Końca
/// okresu tu nie ma, bo pilnuje go zegar, a nie łańcuch.
#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) struct Asked {
    identity: u64,
    identity_key: Vec<u8>,
    key: Vec<u8>,
    /// Aura i miejsce z delegacji usługi.
    service: Option<(String, Here)>,
}

impl Credential {
    /// O co strażnik pyta w sprawie tego klucza.
    pub(crate) fn asked(&self) -> Asked {
        Asked {
            identity: self.identity,
            identity_key: self.identity_key.clone(),
            key: self.key.clone(),
            service: match &self.kind {
                Kind::Client { .. } => None,
                Kind::Service { installation, at } => Some((installation.clone(), at.clone())),
            },
        }
    }
}

/// Rodzaj delegacji z tym, co do niego należy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Klucz urządzenia.
    Client {
        /// Koniec okresu delegacji w nanosekundach od epoki.
        ends: i128,
    },
    /// Klucz działającej usługi.
    Service {
        /// Aura z delegacji.
        installation: String,
        /// Najem albo miejsce z delegacji.
        at: Here,
    },
}

impl Kind {
    /// Rodzaj dzwoniącego dla polityki.
    pub(crate) fn policy(&self) -> aura_policy::Kind {
        match self {
            Self::Client { .. } => aura_policy::Kind::Client,
            Self::Service { .. } => aura_policy::Kind::Service,
        }
    }

    /// Rodzaj delegacji, który widzi usługa: ten z podpisanej delegacji.
    pub(crate) fn told(&self) -> Delegation {
        match self {
            Self::Client { .. } => Delegation::Client,
            Self::Service { .. } => Delegation::Service,
        }
    }

    /// Czy w chwili `now` (nanosekundy od epoki) delegacja jest po końcu swojego okresu. Delegacja usługi
    /// okresu nie ma (AF-Q320).
    pub(crate) fn ended(&self, now: i128) -> bool {
        match self {
            Self::Client { ends } => now >= *ends,
            Self::Service { .. } => false,
        }
    }
}

/// Miejsce, w którym działa dzwoniąca usługa, według jej wiązania z migawki.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    at: Option<Here>,
    sequence: u64,
    /// Dlaczego najem z wiązania nie działa.
    stopped: Option<aura_chain_sdk::serving::Stopped>,
}

impl Place {
    /// Miejsce z odpowiedzi SDK.
    fn of(answer: Result<aura_chain_sdk::binding::Serving, Idle>) -> Self {
        match answer {
            Ok(serving) => Self {
                at: Some(Here::of(&serving.target().at)),
                sequence: serving.sequence(),
                stopped: None,
            },
            Err(Idle::Lease { bound, why }) => Self {
                at: Some(Here::of(&bound.target().at)),
                sequence: bound.sequence(),
                stopped: Some(why),
            },
            Err(idle) => Self {
                at: None,
                sequence: idle.sequence(),
                stopped: None,
            },
        }
    }

    /// Miejsce z wiązania; `None`, gdy usługa nie jest z niczym związana.
    pub(crate) fn at(&self) -> Option<At<'_>> {
        self.at.as_ref().map(Here::at)
    }

    /// Czy usługa może dzwonić z `from`: wskazuje je jej wiązanie, a najem działa. Inne miejsce
    /// odpada pierwsze: mówi, że usługa się przeniosła, także gdy nowy najem już nie działa.
    fn lets(&self, from: At<'_>) -> Result<(), Refusal> {
        if self.at() != Some(from) {
            return Err(Refusal::caller_unbound(self.sequence));
        }
        match self.stopped {
            None => Ok(()),
            Some(why) => Err(Refusal::new(
                Reason::CallerLease,
                format!("the service calls from a lease that does not run: {why}"),
            )),
        }
    }
}

/// Reguły rodzaju `kind` dla tożsamości `identity` z widoku `view`. Dla usługi oddaje jej miejsce.
/// Wołający sprawdził już podpis i odwołanie, więc obcy nie kosztuje pytań aury.
pub(crate) async fn admits<V: View>(
    settings: &Settings,
    line: Line<'_>,
    view: &V,
    identity: &Identity,
    kind: &Kind,
) -> Result<Option<Place>, Refusal> {
    let (installation, at) = match kind {
        Kind::Client { .. } if identity.service.is_set() => {
            return Err(Refusal::new(
                Reason::ClientOfAService,
                "the identity of a service calls only with the key of the running service",
            ));
        }
        Kind::Client { .. } => return Ok(None),
        Kind::Service { installation, at } => (installation, at),
    };
    if *installation != settings.installation {
        return Err(Refusal::new(
            Reason::CallerInstallation,
            "the service that calls runs in another aura",
        ));
    }
    let entry = identity
        .service
        .as_option()
        .and_then(|service| service.entry.as_ref());
    match entry {
        Some(Entry::Public(public)) if public.installation == settings.installation => {}
        Some(Entry::Public(_) | Entry::Sealed(_)) | None => {
            return Err(Refusal::new(
                Reason::CallerNotAService,
                "the identity that calls has no entry of a service in this aura",
            ));
        }
    }
    let place = ask(settings, line, view.serving(identity.number, &identity.key)).await?;
    let place = Place::of(place);
    place.lets(at.at())?;
    Ok(Some(place))
}

/// Czy klucz `credential` dalej może dzwonić na stanie widoku `view`: wszystko, co przy wejściu
/// wywołania zależało od łańcuchów. Pytania idą kolejką `line`. Odmowa [`Reason::ChainUnavailable`]
/// znaczy, że nie wiadomo.
pub(crate) async fn still<V: View>(
    settings: &Settings,
    line: Line<'_>,
    view: &V,
    credential: &Credential,
) -> Result<(), Refusal> {
    let identity = issuer(settings, line, view, credential.identity).await?;
    if identity.key != credential.identity_key {
        return Err(Refusal::new(
            Reason::DelegationInvalid,
            "the identity has another key than the one that signed the delegation",
        ));
    }
    match ask(
        settings,
        line,
        view.revocation(identity.number, &credential.key),
    )
    .await?
    {
        Revocation::NotRevoked => {}
        Revocation::Revoked => {
            return Err(Refusal::new(
                Reason::DelegationRevoked,
                DelegationError::Revoked.to_string(),
            ));
        }
    }
    admits(settings, line, view, &identity, &credential.kind).await?;
    Ok(())
}

/// Tożsamość dzwoniącego o numerze `number`.
pub(crate) async fn issuer<V: View>(
    settings: &Settings,
    line: Line<'_>,
    view: &V,
    number: u64,
) -> Result<Identity, Refusal> {
    let identity = ask(settings, line, view.identity_by_number(number))
        .await?
        .ok_or_else(|| {
            Refusal::new(
                Reason::IdentityUnknown,
                "the chain has no identity of the delegation",
            )
        })?;
    // Druga warstwa (przegląd K8): odpowiedź węzła dotyczy tożsamości, o którą pytał strażnik.
    if identity.number != number {
        return Err(wrong_answer());
    }
    Ok(identity)
}

/// Pytanie łańcucha z limitem czasu, w kolejce `line`. Odpowiedź, którą strażnik już ma, przychodzi
/// przy pierwszym odpytaniu i miejsca nie bierze; bez miejsca pytania nie ma (kontrakt [`View`]).
pub(crate) async fn ask<T>(
    settings: &Settings,
    line: Line<'_>,
    query: impl Future<Output = Result<T, LedgerError>>,
) -> Result<T, Refusal> {
    let mut query = std::pin::pin!(query);
    if let Some(answer) = query.as_mut().now_or_never() {
        return answer.map_err(chain_refusal);
    }
    let _place = line.place()?;
    match tokio::time::timeout(settings.chain_timeout, query).await {
        Ok(answer) => answer.map_err(chain_refusal),
        Err(_) => Err(chain_refusal(LedgerError(format!(
            "no answer within {:?}",
            settings.chain_timeout
        )))),
    }
}

/// Węzeł odpowiedział o innej tożsamości, niż o którą pytał strażnik.
pub(crate) fn wrong_answer() -> Refusal {
    chain_refusal(LedgerError(
        "the chain answered about another identity".to_owned(),
    ))
}

pub(crate) fn chain_refusal(error: LedgerError) -> Refusal {
    tracing::warn!(%error, "the Mirrorboards chain did not answer");
    Refusal::new(
        Reason::ChainUnavailable,
        "the Mirrorboards chain did not answer",
    )
}
