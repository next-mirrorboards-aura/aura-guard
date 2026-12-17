//! Proces strażnika. Konfiguracja: koperta `korea_server` (adres, dziennik, zamykanie) i koperta
//! `aura_guard` (łańcuch Mirrorboards, instalacja, usługa za strażnikiem).

use std::net::SocketAddr;
use std::process::ExitCode;

use aura_guard::ledger::Node;
use aura_guard::{Guard, MAX_BODY_BYTES, Settings, nonces};
use korea::envelope::Envelope;

/// Koperta strażnika.
#[derive(Debug, Clone, PartialEq, Eq, korea::Envelope)]
#[envelope(kind = "aura_guard")]
struct GuardEnvelope {
    /// Adres gRPC węzła łańcucha Mirrorboards.
    chain: SocketAddr,
    /// Chain-id łańcucha Mirrorboards.
    chain_id: String,
    /// Instalacja Aury: chain-id jej aura chaina.
    installation: String,
    /// Adres usługi za strażnikiem (h2c).
    service: SocketAddr,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo`.
    service_type: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let envelope = match GuardEnvelope::from_env() {
        Ok(envelope) => envelope,
        Err(error) => {
            eprintln!("aura-guard: {error}");
            return ExitCode::FAILURE;
        }
    };
    let uri = |address: SocketAddr| -> http::Uri {
        format!("http://{address}")
            .parse()
            .expect("a socket address makes a URI")
    };
    let settings = Settings {
        chain_id: envelope.chain_id,
        installation: envelope.installation,
        service_type: envelope.service_type,
        nonce_capacity: nonces::CAPACITY,
        max_body_bytes: MAX_BODY_BYTES,
    };
    let guard = Guard::new(
        settings,
        Node::new(uri(envelope.chain)),
        uri(envelope.service),
    );

    match korea::server::run_http(|_| guard, &[]).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aura-guard: {error}");
            ExitCode::FAILURE
        }
    }
}
