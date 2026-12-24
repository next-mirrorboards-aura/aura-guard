//! Odczyt aury dla tego, kto stoi obok strażnika (`aura.guard.v1.Ledger`): serwera wspólnej usługi
//! i łącznika komórki. Pytają strażnika, więc nie mają własnego lekkiego klienta. Strażnik wspólnej
//! usługi daje na swoim gnieździe także odczyty z dowodem do sprawdzenia przez wołającego
//! ([`relay::serve`]); [`serve`] ich nie ma.
//!
//! Usługa jest tylko na gnieździe uniksowym, nigdy na porcie: do portu na `127.0.0.1` wejdzie każdy
//! proces tej samej maszyny albo poda, a dostęp do gniazda daje jego katalog. Odpowiedź jest zawsze
//! z żywej migawki ([`crate::ledger`]); bez niej jest `unavailable`, nigdy stary stan.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aura_chain_sdk::proto::aura::guard::v1 as proto;
use aura_chain_sdk::resource::Life;
use connectrpc::{
    ConnectError, ConnectRpcService, ConnectionConfig, ConnectionInfo, Limits, RequestContext,
    Router, ServiceRequest, ServiceResult,
};
use proto::__buffa::oneof::locate_request::Service as Asked;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

use crate::ledger::{
    Aura, Found, LedgerError, Located, Mirrorboards, NotLocated, ProvenLedger,
    RESOURCES_PER_QUESTION, Seen, Sought,
};
use crate::state::own_dir;

pub mod relay;

/// Najwięcej pytań `Ledger` naraz, po połowie na `Resources` i na `Locate`; następne czekają w swoim
/// terminie. `Locate` zaczyna od węzła Mirrorboards, a `Resources` pyta tylko aurę, więc milczący
/// węzeł Mirrorboards nie zabiera miejsc pytaniom o zasoby. Odczyty mają i tak mniej miejsc
/// ([`crate::reads::PROGRAM_READS_OF_EACH`]), więc połowa ich nie spowalnia.
pub const QUESTIONS: usize = 64;

/// Najwięcej połączeń naraz, wspólnie dla `Ledger` i `Relay`. Program ma jedno, a po restarcie przez
/// chwilę dwa; reszta to zapas. Program, który zajmie wszystkie, np. długimi odczytami `Relay`,
/// dostaje dalej odpowiedzi `Ledger` na swoich połączeniach (pytania mają osobne miejsca), a nowe
/// połączenie czeka, aż któreś się zwolni. Do gniazda wchodzi tylko użytkownik strażnika, więc to
/// ten sam program: szkodzi sobie. Wywołania z sieci mają port strażnika i własne połączenia,
/// a z miejsc odczytów łańcuchów pytania `Ledger` biorą najwyżej [`crate::reads::PROGRAM_READS`].
pub const CONNECTIONS: usize = 4;

/// Najwięcej pytań naraz na jednym połączeniu; następne czekają u klienta. Pytanie liczy się, aż
/// klient odbierze całą odpowiedź, więc odpowiedzi, które strażnik trzyma dla programu, jest najwyżej
/// [`CONNECTIONS`] razy tyle. Klient HTTP/2 wysyła do stu pytań, zanim pozna tę liczbę, a nadmiar
/// dostaje odmowę, więc mniejsza szkodziłaby zwykłemu programowi.
pub const STREAMS: u32 = 100;

/// Najwięcej bajtów pytania: sto numerów albo jedna nazwa, z zapasem.
const QUESTION_BYTES: usize = 4096;

/// Odstęp po nieudanym przyjęciu połączenia, np. bez wolnych deskryptorów.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Gniazdo pod ścieżką `path` w katalogu strażnika, do którego nie wejdzie nikt inny, tylko dla
/// użytkownika strażnika (`0600`). Gniazdo poprzedniego procesu usuwa; niczego innego pod tą
/// ścieżką nie rusza.
pub fn listen(path: &Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    let named = |why: String| format!("the ledger socket {}: {why}", path.display());
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| named("it has no directory".to_owned()))?;
    own_dir(dir, "the ledger socket", 0o077)?;
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(named(error.to_string())),
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|error| named(error.to_string()))?;
        }
        Ok(_) => return Err(named("something other than a socket is there".to_owned())),
    }
    let listener = UnixListener::bind(path).map_err(|error| named(error.to_string()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| named(error.to_string()))?;
    Ok(listener)
}

/// Odpowiada na `listener` z `ledger` usługą `Ledger`, każde pytanie najwyżej `timeout`; kończy się
/// dopiero, gdy ktoś ją porzuci.
pub async fn serve<A: Aura, M: Mirrorboards>(
    listener: UnixListener,
    ledger: Arc<ProvenLedger<A, M>>,
    timeout: Duration,
) -> std::convert::Infallible {
    accept(listener, ledger_router(ledger, timeout)).await
}

/// Trasy usługi `Ledger` z `ledger`, każde pytanie najwyżej `timeout`.
fn ledger_router<A: Aura, M: Mirrorboards>(
    ledger: Arc<ProvenLedger<A, M>>,
    timeout: Duration,
) -> Router {
    Router::new().add_service(Arc::new(Answers {
        ledger,
        timeout,
        resources: Semaphore::new(QUESTIONS / 2),
        services: Semaphore::new(QUESTIONS / 2),
    }))
}

/// Przyjmuje połączenia z `listener` do usług `router`; kończy się dopiero, gdy ktoś ją porzuci.
async fn accept(listener: UnixListener, router: Router) -> std::convert::Infallible {
    let service = ConnectRpcService::new(router)
        .with_compression(connectrpc::CompressionRegistry::new())
        .with_limits(
            Limits::default()
                .with_max_request_body_size(QUESTION_BYTES)
                .with_max_message_size(QUESTION_BYTES),
        );
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    // Koniec tej obsługi kończy jej połączenia.
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let place = Arc::clone(&places)
            .acquire_owned()
            .await
            .expect("the semaphore is never closed");
        while connections.try_join_next().is_some() {}
        match listener.accept().await {
            Ok((stream, _)) => {
                let connection = connectrpc::server::serve_connection(
                    stream,
                    ConnectionInfo::new(),
                    service.clone(),
                    ConnectionConfig::new().with_max_concurrent_streams(STREAMS),
                    std::future::pending(),
                );
                connections.spawn(async move {
                    connection.await;
                    drop(place);
                });
            }
            Err(error) => {
                tracing::warn!(%error, "the ledger socket took no connection");
                tokio::time::sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

struct Answers<A, M> {
    ledger: Arc<ProvenLedger<A, M>>,
    timeout: Duration,
    /// Pytania o zasoby w toku.
    resources: Semaphore,
    /// Pytania o miejsce usługi w toku.
    services: Semaphore,
}

impl<A: Aura, M: Mirrorboards> Answers<A, M> {
    /// Wynik `reading` w terminie, razem z czekaniem na miejsce z `places`; po terminie `unavailable`.
    async fn within<T, E: From<LedgerError>>(
        &self,
        places: &Semaphore,
        reading: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        tokio::time::timeout(self.timeout, async {
            let _place = places
                .acquire()
                .await
                .expect("the semaphore is never closed");
            reading.await
        })
        .await
        .unwrap_or_else(|_| Err(LedgerError(format!("no answer within {:?}", self.timeout)).into()))
    }
}

impl<A: Aura, M: Mirrorboards> proto::Ledger for Answers<A, M> {
    #[allow(refining_impl_trait)]
    async fn resources(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, proto::ResourcesRequest>,
    ) -> ServiceResult<proto::ResourcesResponse> {
        let ids = request.to_owned_message().ids;
        let distinct: std::collections::HashSet<u64> = ids.iter().copied().collect();
        if ids.is_empty()
            || ids.len() > RESOURCES_PER_QUESTION
            || distinct.len() != ids.len()
            || distinct.contains(&0)
        {
            return Err(ConnectError::invalid_argument(format!(
                "a question has from 1 to {RESOURCES_PER_QUESTION} different resource numbers, from 1"
            )));
        }
        let (seen, found) = self
            .within(&self.resources, Arc::clone(&self.ledger).resources(&ids))
            .await
            .map_err(unavailable)?;
        Ok(proto::ResourcesResponse {
            at: at(seen).into(),
            found: found.into_iter().map(entry).collect(),
            ..Default::default()
        }
        .into())
    }

    #[allow(refining_impl_trait)]
    async fn locate(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, proto::LocateRequest>,
    ) -> ServiceResult<proto::LocateResponse> {
        let sought = match request.to_owned_message().service {
            Some(Asked::Number(number)) if number != 0 => Sought::Number(number),
            Some(Asked::Name(name)) if !name.is_empty() => Sought::Name(name),
            _ => {
                return Err(ConnectError::invalid_argument(
                    "a question names one service, by its number or its name",
                ));
            }
        };
        let located = self
            .within(&self.services, self.ledger.locate(&sought))
            .await
            .map_err(|why| match why {
                NotLocated::Ledger(error) => unavailable(error),
                NotLocated::Unknown => ConnectError::not_found(why.to_string()),
                NotLocated::Sealed | NotLocated::NotServing(_) | NotLocated::Unbound => {
                    ConnectError::failed_precondition(why.to_string())
                }
            })?;
        let Located {
            seen,
            number,
            name,
            r#type,
            place,
            address,
            sequence,
            bound_since,
        } = located;
        Ok(proto::LocateResponse {
            at: at(seen).into(),
            number,
            name,
            r#type,
            place,
            address: address.to_string(),
            binding_sequence: sequence,
            bound_since,
            ..Default::default()
        }
        .into())
    }
}

fn unavailable(error: LedgerError) -> ConnectError {
    ConnectError::unavailable(error.to_string())
}

fn at(seen: Seen) -> proto::At {
    proto::At {
        aura_chain_id: seen.aura_chain_id,
        height: seen.height,
        time: seen.time,
        ..Default::default()
    }
}

/// Zasób w odpowiedzi. Tylko [`Life::Deleted`] daje `LIFE_DELETED`, jedyną zgodę na kasowanie.
fn entry(found: Found) -> proto::Found {
    let life = match (&found.resource, found.life) {
        (None, _) => proto::Life::LIFE_ABSENT,
        (Some(_), Some(Life::Open)) => proto::Life::LIFE_OPEN,
        (Some(_), None) => proto::Life::LIFE_NOT_CURRENT,
        (Some(_), Some(Life::Closed { .. })) => proto::Life::LIFE_CLOSED,
        (Some(_), Some(Life::Deleted)) => proto::Life::LIFE_DELETED,
    };
    proto::Found {
        id: found.id,
        life: life.into(),
        here: found.here,
        resource: found.resource.map(|resource| resource.stored()).into(),
        ..Default::default()
    }
}
