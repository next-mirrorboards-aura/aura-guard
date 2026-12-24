//! Odczyt łańcuchów dla programu wspólnej usługi, który sam sprawdza dowody
//! (`aura.guard.v1.Relay`), na tym samym gnieździe co `Ledger`, tylko u strażnika wspólnej usługi:
//! gniazdo z `Relay` daje tylko [`serve`], a jego instalację tylko koperta strażnika wspólnej usługi
//! ([`Installation::of`]).
//!
//! Strażnik nie przyjmuje surowego magazynu ani klucza: każde pytanie to wariant z zamkniętej
//! listy, a klucz buduje funkcja SDK. Wpisy i strony idą od węzłów bez sprawdzenia; zaufane jest
//! tylko to, co mówi odpowiedź `Header`. Odczyty z sieci mają osobne miejsca ([`RELAY_READS`],
//! [`CATALOG_READS`]), więc nie zabierają ich wywołaniom, które strażnik sprawdza.

use std::num::{NonZeroI64, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::proto::aura::catalog::v1::ProofOp;
use aura_chain_sdk::proto::aura::guard::v1 as proto;
use aura_chain_sdk::{binding, catalog, market, mirrorlink, resource};
use connectrpc::Router;
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};
use mirrorboards_chain_sdk::identity::{identity_key, revocation_key};
use mirrorboards_chain_sdk::proof::Proven;
use proto::__buffa::oneof::mirrorboards_proven_request::Entry as Identity;
use proto::__buffa::oneof::proven_request::Entry;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

use crate::config::Common;
use crate::ledger::{Aura, AuraEntry, LedgerError, Mirrorboards, ProvenLedger};

/// Najwięcej odczytów z sieci naraz, poza odczytami katalogu.
pub const RELAY_READS: usize = 8;

/// Najwięcej odczytów katalogu ([`AuraEntry::Catalog`]) naraz: ich odpowiedzi są tak duże, że mają
/// własne miejsce, a pozostałych nie wstrzymują.
pub const CATALOG_READS: usize = 1;

/// Najdłuższy klucz strony wiązań w pytaniu i w odpowiedzi.
const MOST_PAGE_KEY_BYTES: usize = aura_chain_sdk::chain::MOST_BINDINGS_KEY_BYTES;

/// Najdłuższy klucz w odwołaniu delegacji.
const MOST_REVOKED_KEY_BYTES: usize = 64;

/// Instalacja, której służy strażnik, z koperty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    /// Chain-id łańcucha Mirrorboards.
    pub mirrorboards_chain_id: String,
    /// Punkt kontrolny instalacji: chain-id aury, wysokość i skrót nagłówka.
    pub checkpoint: Checkpoint,
}

impl Installation {
    /// Instalacja z koperty strażnika: chain-id Mirrorboards (`AURA_GUARD_CHAIN_ID`) i punkt
    /// kontrolny, którego chain-id to chain-id aury (`AURA_GUARD_INSTALLATION`).
    pub fn of(common: &Common) -> Self {
        Self {
            mirrorboards_chain_id: common.guard.chain_id.clone(),
            checkpoint: common.checkpoint.clone(),
        }
    }
}

/// Odpowiada na `listener` z `ledger` usługami `Ledger` i `Relay` instalacji `installation`, każde
/// pytanie najwyżej `timeout`; kończy się dopiero, gdy ktoś ją porzuci.
pub async fn serve<A: Aura, M: Mirrorboards>(
    listener: UnixListener,
    ledger: Arc<ProvenLedger<A, M>>,
    installation: Installation,
    timeout: Duration,
) -> std::convert::Infallible {
    let relay = Relay::new(Arc::clone(&ledger), installation, timeout);
    let router: Router = super::ledger_router(ledger, timeout).add_service(Arc::new(relay));
    super::accept(listener, router).await
}

/// Usługa `Relay` z `ledger`, każde pytanie najwyżej `timeout`.
struct Relay<A, M> {
    ledger: Arc<ProvenLedger<A, M>>,
    installation: Installation,
    timeout: Duration,
    reads: Semaphore,
    catalog: Semaphore,
}

impl<A: Aura, M: Mirrorboards> Relay<A, M> {
    fn new(ledger: Arc<ProvenLedger<A, M>>, installation: Installation, timeout: Duration) -> Self {
        Self {
            ledger,
            installation,
            timeout,
            reads: Semaphore::new(RELAY_READS),
            catalog: Semaphore::new(CATALOG_READS),
        }
    }

    /// Wynik `reading` w terminie, razem z czekaniem na miejsce z `places`; po terminie i przy każdym
    /// błędzie `unavailable`.
    async fn within<T>(
        &self,
        places: &Semaphore,
        reading: impl Future<Output = Result<T, LedgerError>>,
    ) -> Result<T, ConnectError> {
        tokio::time::timeout(self.timeout, async {
            let _place = places
                .acquire()
                .await
                .expect("the semaphore is never closed");
            reading.await
        })
        .await
        .unwrap_or_else(|_| Err(LedgerError(format!("no answer within {:?}", self.timeout))))
        .map_err(|error| ConnectError::unavailable(error.to_string()))
    }
}

impl<A: Aura, M: Mirrorboards> proto::Relay for Relay<A, M> {
    #[allow(refining_impl_trait)]
    async fn header(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, proto::HeaderRequest>,
    ) -> ServiceResult<proto::HeaderResponse> {
        let header = self
            .ledger
            .relay_header()
            .map_err(|error| ConnectError::unavailable(error.to_string()))?;
        let checkpoint = &self.installation.checkpoint;
        Ok(proto::HeaderResponse {
            aura_chain_id: header.chain_id,
            mirrorboards_chain_id: self.installation.mirrorboards_chain_id.clone(),
            height: header.height,
            // W dół, jak `At.time` odpowiedzi `Ledger`.
            time: u64::try_from(header.time.div_euclid(1_000_000_000))
                .map_err(|_| ConnectError::unavailable("an aura header from before 1970"))?,
            hash: header.hash.to_vec(),
            app_hash: header.app_hash,
            installation_checkpoint: proto::InstallationCheckpoint {
                height: checkpoint.height,
                hash: checkpoint.hash.to_vec(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into())
    }

    #[allow(refining_impl_trait)]
    async fn proven(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, proto::ProvenRequest>,
    ) -> ServiceResult<proto::ProvenResponse> {
        let request = request.to_owned_message();
        let height = NonZeroU64::new(request.height)
            .ok_or_else(|| ConnectError::invalid_argument("aura state 0 has no entries"))?;
        let entry = aura_entry(request.entry).map_err(ConnectError::invalid_argument)?;
        let places = match entry {
            AuraEntry::Catalog(_) => &self.catalog,
            AuraEntry::Stored(..) => &self.reads,
        };
        let proven = self
            .within(places, self.ledger.relay_aura(&entry, height))
            .await?;
        Ok(proto::ProvenResponse {
            entry: unchecked(proven).into(),
            ..Default::default()
        }
        .into())
    }

    #[allow(refining_impl_trait)]
    async fn mirrorboards_proven(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, proto::MirrorboardsProvenRequest>,
    ) -> ServiceResult<proto::MirrorboardsProvenResponse> {
        let request = request.to_owned_message();
        let height = i64::try_from(request.height)
            .ok()
            .and_then(NonZeroI64::new)
            .ok_or_else(|| {
                ConnectError::invalid_argument("a Mirrorboards state is from 1 to the largest i64")
            })?;
        let key = identity_entry(request.entry).map_err(ConnectError::invalid_argument)?;
        let proven = self
            .within(&self.reads, self.ledger.relay_mirrorboards(&key, height))
            .await?;
        Ok(proto::MirrorboardsProvenResponse {
            entry: unchecked(proven).into(),
            ..Default::default()
        }
        .into())
    }

    #[allow(refining_impl_trait)]
    async fn bindings(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, proto::BindingsRequest>,
    ) -> ServiceResult<proto::BindingsResponse> {
        let after = request.to_owned_message().after;
        if after.len() > MOST_PAGE_KEY_BYTES {
            return Err(ConnectError::invalid_argument(format!(
                "a page key has at most {MOST_PAGE_KEY_BYTES} bytes"
            )));
        }
        let page = self
            .within(&self.reads, self.ledger.relay_bindings(&after))
            .await?;
        Ok(proto::BindingsResponse {
            services: page.services,
            next: page.next,
            ..Default::default()
        }
        .into())
    }
}

/// Wpis aury wariantu `entry`; spoza listy albo spoza kształtu to powód odmowy.
fn aura_entry(entry: Option<Entry>) -> Result<AuraEntry, &'static str> {
    let wrong = |_| "an entry out of its shape";
    let from_one = |number: u64| (number != 0).then_some(number).ok_or("a number is from 1");
    let (store, key) = match entry.ok_or("an entry of the closed list")? {
        Entry::CatalogLatest(r#type) => {
            return Ok(AuraEntry::Catalog(catalog::latest_key(service_type(
                &r#type,
            )?)));
        }
        Entry::CatalogEntry(of) => {
            let (r#type, version) = (service_type(&of.r#type)?, from_one(of.version)?);
            return Ok(AuraEntry::Catalog(catalog::entry_key(r#type, version)));
        }
        Entry::Binding(service) => (
            catalog::STORE_KEY,
            binding::key(from_one(service)?).to_vec(),
        ),
        Entry::Lease(lease) => (
            market::MARKET_STORE,
            market::lease_key(&Lease::parse(&lease).map_err(|_| "not a lease")?),
        ),
        Entry::Escrow(of) => (
            market::ESCROW_STORE,
            market::escrow_key(&of.owner, from_one(of.dseq)?).map_err(wrong)?,
        ),
        Entry::Resource(id) => (resource::STORE_KEY, resource::key(from_one(id)?).to_vec()),
        Entry::Provider(provider) => (
            market::PROVIDER_STORE,
            market::provider_key(&provider).map_err(wrong)?,
        ),
        Entry::Attributes(of) => (
            market::AUDIT_STORE,
            market::attributes_key(&of.provider, &of.auditor).map_err(wrong)?,
        ),
        Entry::Certificate(of) => (
            market::CERTIFICATE_STORE,
            market::certificate_key(&of.owner, &of.serial).map_err(wrong)?,
        ),
        Entry::Deployment(of) => (
            market::DEPLOYMENT_STORE,
            market::deployment_key(&of.owner, from_one(of.dseq)?).map_err(wrong)?,
        ),
        Entry::MirrorlinkRoot(_) => (
            mirrorlink::STORE_KEY,
            mirrorlink::current_root_key().to_vec(),
        ),
        Entry::Group(of) if of.gseq != 0 => (
            market::DEPLOYMENT_STORE,
            market::group_key(&of.owner, from_one(of.dseq)?, of.gseq).map_err(wrong)?,
        ),
        Entry::Group(_) => return Err("a number is from 1"),
    };
    Ok(AuraEntry::Stored(store, key))
}

/// Pełna nazwa typu usługi w katalogu.
fn service_type(name: &str) -> Result<&str, &'static str> {
    if catalog::is_type(name) {
        Ok(name)
    } else {
        Err("not a type of the catalog")
    }
}

/// Klucz magazynu tożsamości wariantu `entry`; spoza listy albo spoza kształtu to powód odmowy.
fn identity_entry(entry: Option<Identity>) -> Result<Vec<u8>, &'static str> {
    match entry.ok_or("an entry of the closed list")? {
        Identity::Identity(number) if number != 0 => Ok(identity_key(number)),
        Identity::Revocation(of)
            if of.identity != 0 && (1..=MOST_REVOKED_KEY_BYTES).contains(&of.key.len()) =>
        {
            Ok(revocation_key(of.identity, &of.key))
        }
        _ => Err("an identity from 1, or a key of 1 to 64 bytes"),
    }
}

/// Wpis z dowodem w odpowiedzi, tak jak przyszedł.
fn unchecked(proven: Proven) -> proto::UncheckedEntry {
    proto::UncheckedEntry {
        value: proven.value,
        proof: proven
            .ops
            .into_iter()
            .map(|op| ProofOp {
                r#type: op.kind,
                key: op.key,
                data: op.data,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}
