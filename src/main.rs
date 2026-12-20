//! Proces strażnika. Konfiguracja: koperta `korea_server` (adres, dziennik, zamykanie), koperta
//! `aura_guard` (węzeł aury z kopią nagłówków Mirrorboards, węzeł Mirrorboards z dowodami,
//! instalacja, usługa za strażnikiem, katalog stanu, czasy) i koperta
//! `korea_caller` (token strażnika, który zna usługa za nim).

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aura_chain_sdk::proto::aura::guard::v1::GUARD_SERVICE_NAME;
use aura_guard::ledger::{AuraNode, MirrorboardsNode, ProvenLedger, Serving};
use aura_guard::ratchet::Ratchet;
use aura_guard::{
    BODY_BYTES_IN_FLIGHT, BODY_BYTES_PER_IDENTITY, Guard, Settings, nonces,
    service_connection_window,
};
use korea::caller::CallerEnvelope;
use korea::envelope::{Envelope, NonZeroDuration};

/// Koperta strażnika.
#[derive(Debug, Clone, PartialEq, Eq, korea::Envelope)]
#[envelope(kind = "aura_guard")]
struct GuardEnvelope {
    /// Adres gRPC węzła aury instalacji: bieżący korzeń Mirrorboards z dowodem.
    aura: SocketAddr,
    /// Adres CometBFT RPC tego samego węzła aury: nagłówek, któremu strażnik ufa i względem
    /// którego dowodzi stanu aury. Podany wprost, bez wyprowadzania z adresu gRPC.
    aura_rpc: SocketAddr,
    /// Adres gRPC węzła łańcucha Mirrorboards: wpisy z dowodem. Strażnik mu nie ufa.
    chain: SocketAddr,
    /// Chain-id łańcucha Mirrorboards.
    chain_id: String,
    /// Instalacja Aury: chain-id jej aura chaina.
    installation: String,
    /// Adres usługi za strażnikiem (h2c).
    service: SocketAddr,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo`.
    service_type: String,
    /// Pełna nazwa tożsamości usługi za strażnikiem, np. `mania/echo`.
    service_identity: String,
    /// Katalog stanu strażnika, który musi istnieć: zapadka (`ratchet.json`), czyli to, czego
    /// stan aury nie może cofnąć także po restarcie. Bez niego strażnik nie wstaje.
    state: PathBuf,
    /// Najdłuższy czas na jedno pytanie łańcucha.
    #[field(default = "5s")]
    chain_timeout: NonZeroDuration,
    /// Odstęp pobrań korzenia z aury w tle; odczyty sprawdzone na korzeniu żyją razem z nim.
    #[field(default = "3s")]
    root_refresh: NonZeroDuration,
    /// Najdłuższy czas na całe ciało żądania.
    #[field(default = "10s")]
    body_timeout: NonZeroDuration,
    /// Najdłuższy czas na otwarcie strumienia Connect (nagłówki odpowiedzi usługi).
    #[field(default = "10s")]
    stream_timeout: NonZeroDuration,
    /// Najdłuższy czas na odpowiedź usługi na każde inne wywołanie: cała akcja bez strumienia.
    #[field(default = "5m")]
    unary_timeout: NonZeroDuration,
    /// Limit wywołań w locie całego strażnika; nie większy niż limit strumieni usługi.
    #[field(default = "128")]
    max_calls: NonZeroU32,
    /// Przydział wywołań w locie jednej tożsamości.
    #[field(default = "32")]
    calls_per_identity: NonZeroU32,
}

#[tokio::main]
async fn main() -> ExitCode {
    let envelopes = GuardEnvelope::from_env()
        .and_then(|guard| CallerEnvelope::from_env().map(|caller| (guard, caller.guard_token)));
    let (envelope, guard_token) = match envelopes {
        Ok(envelopes) => envelopes,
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
    if let Err(error) = limits(&envelope) {
        eprintln!("aura-guard: {error}");
        return ExitCode::FAILURE;
    }
    let settings = Settings {
        chain_id: envelope.chain_id,
        installation: envelope.installation,
        service_type: envelope.service_type,
        service_identity: envelope.service_identity,
        guard_token,
        nonces_per_identity: nonces::PER_IDENTITY,
        chain_timeout: envelope.chain_timeout.get(),
        body_timeout: envelope.body_timeout.get(),
        stream_timeout: envelope.stream_timeout.get(),
        unary_timeout: envelope.unary_timeout.get(),
        max_calls: usize::try_from(envelope.max_calls.get()).expect("u32 fits in usize"),
        calls_per_identity: usize::try_from(envelope.calls_per_identity.get())
            .expect("u32 fits in usize"),
        body_bytes_in_flight: BODY_BYTES_IN_FLIGHT,
        body_bytes_per_identity: BODY_BYTES_PER_IDENTITY,
    };
    let ratchet = match Ratchet::open(&envelope.state) {
        Ok(ratchet) => Arc::new(ratchet),
        Err(error) => {
            eprintln!("aura-guard: {error}");
            return ExitCode::FAILURE;
        }
    };
    let ledger = Arc::new(ProvenLedger::new(
        AuraNode::new(uri(envelope.aura), envelope.aura_rpc),
        MirrorboardsNode::new(uri(envelope.chain)),
        Serving {
            chain_id: settings.chain_id.clone(),
            installation: settings.installation.clone(),
            service_identity: settings.service_identity.clone(),
        },
        ratchet,
        envelope.root_refresh.get(),
    ));
    let mut refreshing = tokio::spawn(Arc::clone(&ledger).keep_fresh(settings.chain_timeout));
    let guard = Guard::new(settings, ledger, uri(envelope.service));

    // Odświeżanie korzenia nie kończy się samo: jego koniec (panika) to koniec strażnika, który
    // inaczej odmawiałby bez słowa po limicie wieku.
    tokio::select! {
        served = korea::server::run_http(|_| guard, &[]) => match served {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("aura-guard: {error}");
                ExitCode::FAILURE
            }
        },
        ended = &mut refreshing => {
            eprintln!("aura-guard: the refresh of the root from aura ended: {ended:?}");
            ExitCode::FAILURE
        }
    }
}

/// Limity koperty, których nie sprawdza sam typ pola: przydział tożsamości mieści się w limicie
/// strażnika (przegląd K8), inaczej strażnik nie wstaje z jasnym błędem zamiast paniki. Usługa za
/// strażnikiem nie jest usługą samego strażnika, której metody strażnik obsługuje sam.
fn limits(envelope: &GuardEnvelope) -> Result<(), String> {
    if envelope.service_type == GUARD_SERVICE_NAME {
        return Err(format!(
            "AURA_GUARD_SERVICE_TYPE is {GUARD_SERVICE_NAME}, the service of the guard itself"
        ));
    }
    if envelope.calls_per_identity > envelope.max_calls {
        return Err(format!(
            "AURA_GUARD_CALLS_PER_IDENTITY ({}) is greater than AURA_GUARD_MAX_CALLS ({})",
            envelope.calls_per_identity, envelope.max_calls
        ));
    }
    let max_calls = usize::try_from(envelope.max_calls.get()).expect("u32 fits in usize");
    if service_connection_window(max_calls).is_none() {
        return Err(format!(
            "AURA_GUARD_MAX_CALLS ({}) is above the calls whose HTTP/2 windows fit in one connection to the service",
            envelope.max_calls
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use korea::envelope::{Envelope as _, Variables};

    use super::{GuardEnvelope, limits};

    fn envelope(max_calls: &str, calls_per_identity: &str) -> GuardEnvelope {
        envelope_of("xboards.echo.v1.Echo", max_calls, calls_per_identity)
    }

    fn envelope_of(service_type: &str, max_calls: &str, calls_per_identity: &str) -> GuardEnvelope {
        GuardEnvelope::read(&Variables::from_pairs([
            ("AURA_GUARD_AURA", "127.0.0.1:9190"),
            ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
            ("AURA_GUARD_INSTALLATION", "aura-test"),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", service_type),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
            ("AURA_GUARD_MAX_CALLS", max_calls),
            ("AURA_GUARD_CALLS_PER_IDENTITY", calls_per_identity),
        ]))
        .unwrap()
    }

    /// Adres RPC aury jest wymagany i nie wynika z adresu gRPC (KP3).
    #[test]
    fn the_aura_rpc_is_given_explicitly() {
        let error = GuardEnvelope::read(&Variables::from_pairs([
            ("AURA_GUARD_AURA", "127.0.0.1:9190"),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
            ("AURA_GUARD_INSTALLATION", "aura-test"),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
        ]))
        .unwrap_err();
        assert!(error.to_string().contains("AURA_GUARD_AURA_RPC"), "{error}");
        assert_eq!(
            envelope("32", "32").aura_rpc,
            "127.0.0.1:26757".parse().unwrap()
        );
    }

    /// Katalog stanu z zapadką jest wymagany (KP3): bez niego strażnik nie wstaje.
    #[test]
    fn the_state_of_the_guard_is_given_explicitly() {
        let error = GuardEnvelope::read(&Variables::from_pairs([
            ("AURA_GUARD_AURA", "127.0.0.1:9190"),
            ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
            ("AURA_GUARD_INSTALLATION", "aura-test"),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
        ]))
        .unwrap_err();
        assert!(error.to_string().contains("AURA_GUARD_STATE"), "{error}");
        assert_eq!(
            envelope("32", "32").state,
            std::path::PathBuf::from("/var/lib/aura-guard")
        );
    }

    #[test]
    fn the_share_of_an_identity_fits_in_the_limit_of_the_guard() {
        assert_eq!(limits(&envelope("32", "32")), Ok(()));
        assert_eq!(limits(&envelope("8191", "32")), Ok(()));
        assert!(
            limits(&envelope("8192", "32"))
                .unwrap_err()
                .contains("AURA_GUARD_MAX_CALLS (8192)")
        );
        assert_eq!(limits(&envelope("128", "32")), Ok(()));
        assert_eq!(
            limits(&envelope("32", "33")),
            Err(
                "AURA_GUARD_CALLS_PER_IDENTITY (33) is greater than AURA_GUARD_MAX_CALLS (32)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_service_behind_the_guard_is_not_the_guard_itself() {
        assert_eq!(
            limits(&envelope_of("aura.guard.v1.Guard", "32", "32")),
            Err(
                "AURA_GUARD_SERVICE_TYPE is aura.guard.v1.Guard, the service of the guard itself"
                    .to_owned()
            )
        );
        assert_eq!(
            limits(&envelope_of("aura.guard.v1.Other", "32", "32")),
            Ok(())
        );
    }
}
