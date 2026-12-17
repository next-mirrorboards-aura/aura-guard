//! Łańcuch Mirrorboards, o który pyta strażnik: tożsamość po numerze i po nazwie i odwołanie
//! delegacji. W przekroju 1 strażnik pyta łańcuch wprost, bez kopii tożsamości w aurze.

use std::future::Future;

use connectrpc::Protocol;
use connectrpc::client::{ClientConfig, Http2Connection, SharedHttp2Connection};
use mirrorboards_chain_sdk::chain::Chain;
use mirrorboards_chain_sdk::delegation::Revocation;
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity;

/// Łańcuch nie odpowiedział.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the Mirrorboards chain did not answer: {0}")]
pub struct LedgerError(pub String);

/// Odczyty łańcucha Mirrorboards, których potrzebuje strażnik.
pub trait Ledger: Send + Sync + 'static {
    /// Tożsamość o numerze `number`.
    fn identity_by_number(
        &self,
        number: u64,
    ) -> impl Future<Output = Result<Option<Identity>, LedgerError>> + Send;

    /// Tożsamość o pełnej nazwie `name`.
    fn identity(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<Identity>, LedgerError>> + Send;

    /// Stan delegacji klucza `key` tożsamości o numerze `identity`.
    fn revocation(
        &self,
        identity: u64,
        key: &[u8],
    ) -> impl Future<Output = Result<Revocation, LedgerError>> + Send;
}

/// Węzeł łańcucha Mirrorboards przez gRPC.
#[derive(Debug)]
pub struct Node {
    chain: Chain<SharedHttp2Connection>,
}

impl Node {
    /// Klient węzła pod adresem gRPC `uri`; łączy się przy pierwszym pytaniu i po zerwaniu.
    pub fn new(uri: http::Uri) -> Self {
        let connection = Http2Connection::lazy_plaintext(uri.clone()).shared(16);
        Self {
            chain: Chain::new(
                connection,
                ClientConfig::new(uri).with_protocol(Protocol::Grpc),
            ),
        }
    }
}

impl Ledger for Node {
    async fn identity_by_number(&self, number: u64) -> Result<Option<Identity>, LedgerError> {
        self.chain
            .identity_by_number(number)
            .await
            .map_err(|error| LedgerError(error.to_string()))
    }

    async fn identity(&self, name: &str) -> Result<Option<Identity>, LedgerError> {
        self.chain
            .identity(name)
            .await
            .map_err(|error| LedgerError(error.to_string()))
    }

    async fn revocation(&self, identity: u64, key: &[u8]) -> Result<Revocation, LedgerError> {
        self.chain
            .revocation(identity, key)
            .await
            .map_err(|error| LedgerError(error.to_string()))
    }
}
