//! Proces strażnika. Konfiguracja: koperta `korea_server` (adres, dziennik, zamykanie), koperta
//! `aura_guard` (węzeł aury z kopią nagłówków Mirrorboards, punkt kontrolny instalacji, węzeł
//! Mirrorboards z dowodami, instalacja, usługa za strażnikiem, katalog stanu, czasy) i koperta
//! `korea_caller` (token strażnika, który zna usługa za nim). Lekki klient aury ([`aura_guard::trust`]) biegnie
//! na własnym wątku; jego koniec to koniec strażnika.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aura_chain_sdk::comet::HttpFetch;
use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::proto::aura::guard::v1::GUARD_SERVICE_NAME;
use aura_guard::ledger::{AuraNode, MirrorboardsNode, ProvenLedger, Serving};
use aura_guard::ratchet::Ratchet;
use aura_guard::state::{StateDir, StateKey};
use aura_guard::trust::{Follower, Following, ParamsNode};
use aura_guard::{
    BODY_BYTES_IN_FLIGHT, BODY_BYTES_PER_IDENTITY, Guard, Settings, nonces,
    service_connection_window,
};
use korea::caller::CallerEnvelope;
use korea::envelope::{Envelope, NonZeroDuration};

/// Koperta strażnika.
#[derive(Debug, korea::Envelope)]
#[envelope(kind = "aura_guard")]
struct GuardEnvelope {
    /// Adres gRPC węzła aury instalacji: bieżący korzeń Mirrorboards z dowodem.
    aura: SocketAddr,
    /// Adres CometBFT RPC tego samego węzła aury: nagłówki i zbiory walidatorów dla lekkiego
    /// klienta strażnika. Podany wprost, bez wyprowadzania z adresu gRPC.
    aura_rpc: SocketAddr,
    /// Wysokość punktu kontrolnego instalacji (FW-296): nagłówka aury, od którego lekki klient
    /// strażnika ufa łańcuchowi. Kopertę w produkcji składa `x deploy` z konfiguracji instalacji
    /// sprawdzonej podpisem operatora (FW-298), na localnecie axmx; strażnik nie pobiera punktu
    /// sam. Co najmniej 2: okres zaufania wynika z dowodu stanu na wysokości o jeden niższej.
    checkpoint_height: u64,
    /// Skrót nagłówka punktu kontrolnego: 64 znaki szesnastkowe.
    checkpoint_hash: String,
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
    /// Klucz stanu (FW-302): 64 małe litery szesnastkowe (32 losowe bajty), tag HMAC-SHA256 pliku
    /// stanu zaufania. Jeden na strażnika, stały między restartami, nowy razem z nowym punktem;
    /// w produkcji tylko drogą sekretów (FW-205, FW-206), na localnecie od axmx w środowisku.
    /// Nowy klucz unieważnia stary plik: strażnik wraca do punktu z koperty.
    state_key: StateKey,
    /// Najdłuższy czas na jedno pytanie łańcucha.
    #[field(default = "5s")]
    chain_timeout: NonZeroDuration,
    /// Odstęp pobrań korzenia z aury w tle; odczyty sprawdzone na korzeniu żyją razem z nim.
    /// Ten sam odstęp ma lekki klient strażnika.
    #[field(default = "3s")]
    root_refresh: NonZeroDuration,
    /// Termin jednej aktualizacji lekkiego klienta z bisekcją; postęp zostaje po każdym
    /// przyjętym bloku.
    #[field(default = "30s")]
    light_timeout: NonZeroDuration,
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
    let checkpoint = match checkpoint(&envelope) {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            eprintln!("aura-guard: {error}");
            return ExitCode::FAILURE;
        }
    };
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
    let opened = StateDir::open(&envelope.state)
        .map_err(|error| error.to_string())
        .and_then(|state| {
            Ratchet::open(Arc::clone(&state))
                .map(|ratchet| (state, Arc::new(ratchet)))
                .map_err(|error| error.to_string())
        });
    let (state, ratchet) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            eprintln!("aura-guard: {error}");
            return ExitCode::FAILURE;
        }
    };

    // Lekki klient na własnym wątku z własnym runtime'em: pobieranie i podpisy nie zabierają
    // wątków toru wywołań.
    let (latest_sender, latest) =
        tokio::sync::watch::channel(Err("no trusted aura header yet".to_owned()));
    let (light_end, mut light) = tokio::sync::oneshot::channel::<String>();
    let follower = (
        envelope.aura_rpc,
        uri(envelope.aura),
        settings.installation.clone(),
        settings.service_identity.clone(),
        Following {
            checkpoint,
            refresh: envelope.root_refresh.get(),
            timeout: envelope.light_timeout.get(),
        },
        settings.chain_timeout,
        envelope.state_key,
    );
    let spawned = std::thread::Builder::new()
        .name("aura-light".to_owned())
        .spawn(move || {
            let (rpc, aura, installation, service_identity, following, timeout, key) = follower;
            let ended = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Err(error) => format!("the runtime of the light client: {error}"),
                Ok(runtime) => runtime
                    .block_on(
                        Follower::new(
                            HttpFetch::new(rpc, timeout),
                            ParamsNode::new(aura),
                            installation,
                            service_identity,
                            following,
                            state,
                            key,
                            Arc::new(std::time::SystemTime::now),
                            latest_sender,
                        )
                        .run(),
                    )
                    .to_string(),
            };
            let _sent = light_end.send(ended);
        });
    if let Err(error) = spawned {
        eprintln!("aura-guard: the thread of the light client: {error}");
        return ExitCode::FAILURE;
    }

    let ledger = Arc::new(ProvenLedger::new(
        AuraNode::new(uri(envelope.aura), latest),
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
        ended = &mut light => {
            match ended {
                Ok(reason) => eprintln!("aura-guard: the light client of aura ended: {reason}"),
                Err(_) => eprintln!("aura-guard: the light client of aura ended without a reason"),
            }
            ExitCode::FAILURE
        }
    }
}

/// Punkt kontrolny z koperty: chain-id instalacji, wysokość od 3 do `i64::MAX` i skrót 32 bajty.
fn checkpoint(envelope: &GuardEnvelope) -> Result<Checkpoint, String> {
    if envelope.checkpoint_height < 3 {
        return Err(format!(
            "AURA_GUARD_CHECKPOINT_HEIGHT ({}) is below 3: the trust period is proven by the state below the checkpoint, and aura proves no state of height 1",
            envelope.checkpoint_height
        ));
    }
    if i64::try_from(envelope.checkpoint_height).is_err() {
        return Err(format!(
            "AURA_GUARD_CHECKPOINT_HEIGHT ({}) is above the heights of a CometBFT chain",
            envelope.checkpoint_height
        ));
    }
    let mut hash = [0; 32];
    hex::decode_to_slice(&envelope.checkpoint_hash, &mut hash)
        .map_err(|_| "AURA_GUARD_CHECKPOINT_HASH is not 64 hexadecimal characters".to_owned())?;
    Ok(Checkpoint {
        chain_id: envelope.installation.clone(),
        height: envelope.checkpoint_height,
        hash,
    })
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

    use super::{GuardEnvelope, checkpoint, limits};

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF";
    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn envelope(max_calls: &str, calls_per_identity: &str) -> GuardEnvelope {
        envelope_of("xboards.echo.v1.Echo", max_calls, calls_per_identity)
    }

    fn envelope_of(service_type: &str, max_calls: &str, calls_per_identity: &str) -> GuardEnvelope {
        GuardEnvelope::read(&Variables::from_pairs([
            ("AURA_GUARD_AURA", "127.0.0.1:9190"),
            ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
            ("AURA_GUARD_CHECKPOINT_HEIGHT", "3"),
            ("AURA_GUARD_CHECKPOINT_HASH", HASH),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
            ("AURA_GUARD_INSTALLATION", "aura-test"),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", service_type),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
            ("AURA_GUARD_STATE_KEY", KEY),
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
            ("AURA_GUARD_CHECKPOINT_HEIGHT", "3"),
            ("AURA_GUARD_CHECKPOINT_HASH", HASH),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
            ("AURA_GUARD_INSTALLATION", "aura-test"),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
            ("AURA_GUARD_STATE_KEY", KEY),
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
            ("AURA_GUARD_CHECKPOINT_HEIGHT", "3"),
            ("AURA_GUARD_CHECKPOINT_HASH", HASH),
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

    #[test]
    fn the_checkpoint_is_of_the_installation_above_height_1_with_a_hash_of_32_bytes() {
        let read = |height: &str, hash: &str| {
            GuardEnvelope::read(&Variables::from_pairs([
                ("AURA_GUARD_AURA", "127.0.0.1:9190"),
                ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
                ("AURA_GUARD_CHECKPOINT_HEIGHT", height),
                ("AURA_GUARD_CHECKPOINT_HASH", hash),
                ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
                ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
                ("AURA_GUARD_INSTALLATION", "aura-test"),
                ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
                ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
                ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
                ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
                ("AURA_GUARD_STATE_KEY", KEY),
            ]))
        };
        let point = checkpoint(&read("7", HASH).unwrap()).unwrap();
        assert_eq!(
            (
                point.chain_id.as_str(),
                point.height,
                hex::encode(point.hash)
            ),
            ("aura-test", 7, HASH.to_lowercase())
        );
        for low in ["1", "2"] {
            assert!(
                checkpoint(&read(low, HASH).unwrap())
                    .unwrap_err()
                    .contains("below 3")
            );
        }
        assert_eq!(checkpoint(&read("3", HASH).unwrap()).unwrap().height, 3);
        assert!(
            checkpoint(&read(&(i64::MAX as u64 + 1).to_string(), HASH).unwrap())
                .unwrap_err()
                .contains("above the heights")
        );
        assert!(checkpoint(&read(&i64::MAX.to_string(), HASH).unwrap()).is_ok());
        for hash in ["0123", &format!("{HASH}00"), &HASH.replace('0', "g")] {
            assert!(
                checkpoint(&read("7", hash).unwrap())
                    .unwrap_err()
                    .contains("AURA_GUARD_CHECKPOINT_HASH"),
                "{hash}"
            );
        }
        let missing = GuardEnvelope::read(&Variables::from_pairs([
            ("AURA_GUARD_AURA", "127.0.0.1:9190"),
            ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
            ("AURA_GUARD_INSTALLATION", "aura-test"),
            ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
            ("AURA_GUARD_STATE_KEY", KEY),
        ]))
        .unwrap_err();
        assert!(
            missing.to_string().contains("AURA_GUARD_CHECKPOINT"),
            "{missing}"
        );
    }

    /// Klucz stanu jest wymagany, ma 64 małe litery szesnastkowe, a ani błąd, ani `Debug` koperty
    /// nie pokazują jego znaków (L1, L2 przeglądu 4b).
    #[test]
    fn the_state_key_is_required_and_never_shown() {
        let read = |key: Option<&str>| {
            let mut pairs = vec![
                ("AURA_GUARD_AURA", "127.0.0.1:9190"),
                ("AURA_GUARD_AURA_RPC", "127.0.0.1:26757"),
                ("AURA_GUARD_CHECKPOINT_HEIGHT", "3"),
                ("AURA_GUARD_CHECKPOINT_HASH", HASH),
                ("AURA_GUARD_CHAIN", "127.0.0.1:9090"),
                ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
                ("AURA_GUARD_INSTALLATION", "aura-test"),
                ("AURA_GUARD_SERVICE", "127.0.0.1:8091"),
                ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
                ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
                ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
            ];
            pairs.extend(key.map(|key| ("AURA_GUARD_STATE_KEY", key)));
            GuardEnvelope::read(&Variables::from_pairs(pairs))
        };
        let missing = read(None).unwrap_err().to_string();
        assert!(missing.contains("AURA_GUARD_STATE_KEY"), "{missing}");
        // 64 znaki, ale z literami spoza szesnastkowych na końcu.
        let secret = "5ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ezz";
        assert_eq!(secret.len(), 64);
        for bad in [
            &secret[..62],
            secret,
            &format!("{}ab", &secret[..62]).to_uppercase(),
            &format!("{}a", &secret[..62]),
        ] {
            let error = read(Some(bad)).unwrap_err().to_string();
            assert!(error.contains("AURA_GUARD_STATE_KEY"), "{error}");
            let lower = error.to_lowercase();
            assert!(
                !lower.contains("5ec2e7"),
                "the error shows the key: {error}"
            );
            assert!(!lower.contains("zz"), "the error shows the key: {error}");
        }
        let envelope = read(Some(KEY)).unwrap();
        let shown = format!("{envelope:?}");
        assert!(shown.contains("StateKey(..)"), "{shown}");
        assert!(!shown.contains("00112233"), "Debug shows the key: {shown}");
    }
}
