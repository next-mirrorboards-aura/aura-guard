//! Konfiguracja strażnika: koperty `aura_guard` i `korea_caller` (ścieżka tokenu strażnika)
//! obok koperty `korea_server`, którą czyta serwer. Kopert nie wolno uzupełniać zmiennymi, których
//! strażnik nie zna: skrót podanych zmiennych wiąże pakiet sekretów
//! (`aura_chain_sdk::cell::guard_config`), więc nieznana zmienna z przedrostkiem strażnika to
//! odmowa startu (M3 przeglądu planu K17 S3).

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::proto::aura::guard::v1::GUARD_SERVICE_NAME;
use korea::caller::CallerEnvelope;
use korea::envelope::{Envelope, NonZeroDuration, Variables};
use korea::server::ServerEnvelope;

use crate::service_connection_window;

/// Konfiguracja strażnika, sprawdzona w całości.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Koperta strażnika.
    pub guard: GuardEnvelope,
    /// Punkt kontrolny instalacji z koperty.
    pub checkpoint: Checkpoint,
    /// Plik tokenu strażnika, który czyta usługa za nim.
    pub token_file: PathBuf,
}

impl Config {
    /// Konfiguracja ze zmiennych `variables`: koperty `aura_guard` i `korea_caller`, limity
    /// i punkt kontrolny. Odmawia, gdy którakolwiek z kopert strażnika (z `korea_server`) ma
    /// zmienną, której nie zna.
    pub fn read(variables: &Variables) -> Result<Self, String> {
        let unknown: Vec<String> = [
            GuardEnvelope::unknown(variables),
            CallerEnvelope::unknown(variables),
            ServerEnvelope::unknown(variables),
        ]
        .concat();
        if !unknown.is_empty() {
            return Err(format!(
                "the guard does not know {}: an unknown variable would change the hash of its configuration",
                unknown.join(", ")
            ));
        }
        let guard = GuardEnvelope::read(variables).map_err(|error| error.to_string())?;
        let caller = CallerEnvelope::read(variables).map_err(|error| error.to_string())?;
        limits(&guard)?;
        let checkpoint = checkpoint(&guard)?;
        Ok(Self {
            guard,
            checkpoint,
            token_file: caller.guard_token_file,
        })
    }
}

/// Koperta strażnika (bez sekretów: klucz stanu przychodzi pakietem, [`crate::life`]).
#[derive(Debug, Clone, PartialEq, Eq, korea::Envelope)]
#[envelope(kind = "aura_guard")]
pub struct GuardEnvelope {
    /// Adres gRPC węzła aury instalacji: bieżący korzeń Mirrorboards z dowodem.
    pub aura: SocketAddr,
    /// Adres CometBFT RPC tego samego węzła aury: nagłówki i zbiory walidatorów dla lekkiego
    /// klienta strażnika. Podany wprost, bez wyprowadzania z adresu gRPC.
    pub aura_rpc: SocketAddr,
    /// Wysokość punktu kontrolnego instalacji (FW-296): nagłówka aury, od którego lekki klient
    /// strażnika ufa łańcuchowi. Kopertę w produkcji składa `x deploy` z konfiguracji instalacji
    /// sprawdzonej podpisem operatora (FW-298), na localnecie axmx; strażnik nie pobiera punktu
    /// sam. Co najmniej 2: okres zaufania wynika z dowodu stanu na wysokości o jeden niższej.
    pub checkpoint_height: u64,
    /// Skrót nagłówka punktu kontrolnego: 64 znaki szesnastkowe.
    pub checkpoint_hash: String,
    /// Adres gRPC węzła łańcucha Mirrorboards: wpisy z dowodem. Strażnik mu nie ufa.
    pub chain: SocketAddr,
    /// Chain-id łańcucha Mirrorboards.
    pub chain_id: String,
    /// Instalacja Aury: chain-id jej aura chaina.
    pub installation: String,
    /// Adres usługi za strażnikiem (h2c).
    pub service: SocketAddr,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo`.
    pub service_type: String,
    /// Pełna nazwa tożsamości usługi za strażnikiem, np. `mania/echo`.
    pub service_identity: String,
    /// Katalog stanu strażnika, który musi istnieć: zapadka (`ratchet.json`), czyli to, czego
    /// stan aury nie może cofnąć także po restarcie. Bez niego strażnik nie wstaje.
    pub state: PathBuf,
    /// Najdłuższy czas na jedno pytanie łańcucha.
    #[field(default = "5s")]
    pub chain_timeout: NonZeroDuration,
    /// Odstęp pobrań korzenia z aury w tle; odczyty sprawdzone na korzeniu żyją razem z nim.
    /// Ten sam odstęp ma lekki klient strażnika.
    #[field(default = "3s")]
    pub root_refresh: NonZeroDuration,
    /// Termin jednej aktualizacji lekkiego klienta z bisekcją; postęp zostaje po każdym
    /// przyjętym bloku.
    #[field(default = "30s")]
    pub light_timeout: NonZeroDuration,
    /// Najdłuższy czas na całe ciało żądania.
    #[field(default = "10s")]
    pub body_timeout: NonZeroDuration,
    /// Najdłuższy czas na otwarcie strumienia Connect (nagłówki odpowiedzi usługi).
    #[field(default = "10s")]
    pub stream_timeout: NonZeroDuration,
    /// Najdłuższy czas na odpowiedź usługi na każde inne wywołanie: cała akcja bez strumienia.
    #[field(default = "5m")]
    pub unary_timeout: NonZeroDuration,
    /// Limit wywołań w locie całego strażnika; nie większy niż limit strumieni usługi.
    #[field(default = "128")]
    pub max_calls: NonZeroU32,
    /// Przydział wywołań w locie jednej tożsamości.
    #[field(default = "32")]
    pub calls_per_identity: NonZeroU32,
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

    use super::{Config, GuardEnvelope, checkpoint, limits};

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF";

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
        ]))
        .unwrap_err();
        assert!(
            missing.to_string().contains("AURA_GUARD_CHECKPOINT"),
            "{missing}"
        );
    }

    fn variables(extra: &[(&'static str, &'static str)]) -> Variables {
        let mut pairs = pairs();
        pairs.extend_from_slice(extra);
        Variables::from_pairs(pairs)
    }

    fn pairs() -> Vec<(&'static str, &'static str)> {
        vec![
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
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/aura-guard/token"),
            ("KOREA_SERVER_LISTEN", "127.0.0.1:8791"),
            ("PATH", "/bin"),
        ]
    }

    /// Konfiguracja ze wszystkich kopert strażnika: punkt i plik tokenu; zmienne spoza
    /// przedrostków strażnika jej nie dotyczą.
    #[test]
    fn the_config_reads_the_envelopes_of_the_guard() {
        let config = Config::read(&variables(&[])).unwrap();
        assert_eq!(config.checkpoint.height, 3);
        assert_eq!(
            config.token_file,
            std::path::PathBuf::from("/run/aura-guard/token")
        );
        assert_eq!(config.guard.service_identity, "mania/echo");
    }

    /// Nieznana zmienna którejkolwiek koperty strażnika (także klucz stanu w środowisku, który
    /// przychodzi już tylko pakietem) to odmowa startu z nazwą zmiennej, bez wartości.
    #[test]
    fn an_unknown_variable_of_the_guard_stops_it() {
        for name in [
            "AURA_GUARD_STATE_KEY",
            "AURA_GUARD_SERVICE_TYP",
            "KOREA_CALLER_GUARD_TOKEN",
            "KOREA_SERVER_LISTN",
        ] {
            let error = Config::read(&variables(&[(name, "5ec2e7")])).unwrap_err();
            assert!(error.contains(name), "{error}");
            assert!(!error.contains("5ec2e7"), "{error}");
        }
    }

    /// Plik tokenu jest wymagany: usługa nie ma innej drogi do tokenu.
    #[test]
    fn the_token_file_is_required() {
        let without = Variables::from_pairs(
            pairs()
                .into_iter()
                .filter(|(name, _)| *name != "KOREA_CALLER_GUARD_TOKEN_FILE"),
        );
        let error = Config::read(&without).unwrap_err();
        assert!(error.contains("KOREA_CALLER_GUARD_TOKEN_FILE"), "{error}");
    }
}
