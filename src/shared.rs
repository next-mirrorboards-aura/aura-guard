//! Strażnik wspólnej usługi u providera poza najmem (FW-316, AF-Q313): ten sam strażnik co w komórce,
//! bez komórki. Miejsce i adres porównuje z wiązaniem usługi, klucz stanu bierze z pliku providera,
//! a serwerowi obok daje odczyt aury na gnieździe ([`crate::local`]) i odczyty z dowodem do
//! sprawdzenia przez niego samego ([`crate::local::relay`]).

use korea::envelope::Variables;

use crate::config::SharedConfig;
use crate::life::{self, StartedShared};
use crate::local;
use crate::local::relay::Installation;

/// Proces strażnika wspólnej usługi z konfiguracją ze zmiennych `variables`, do sygnału zamknięcia.
///
/// # Errors
///
/// Opis tego, czego strażnik nie przyjął przy starcie, albo awarii, po której kończy.
pub async fn run(variables: &Variables) -> Result<(), String> {
    let config = SharedConfig::read(variables)?;
    let socket = config.ledger_socket.clone();
    let timeout = config.common.guard.chain_timeout.get();
    let installation = Installation {
        mirrorboards_chain_id: config.common.guard.chain_id.clone(),
        checkpoint: config.common.checkpoint.clone(),
    };
    let StartedShared {
        guard,
        ledger,
        life,
    } = life::start_shared(config)?;
    let listener = local::listen(&socket)?;
    let limits = guard.limits();
    let served = korea::server::run_http(move |_| guard, limits);
    tokio::select! {
        served = served => served.map_err(|error| error.to_string()),
        ended = life => Err(format!("the guard ended: {ended}")),
        never = local::serve(listener, ledger, installation, timeout) => match never {},
    }
}
