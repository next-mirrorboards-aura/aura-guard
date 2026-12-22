//! Konfiguracja strażnika: koperty `aura_guard` i `korea_caller` (ścieżka tokenu strażnika)
//! obok koperty `korea_server`, którą czyta serwer. Kopert nie wolno uzupełniać zmiennymi, których
//! strażnik nie zna: skrót podanych zmiennych wiąże pakiet sekretów
//! (`aura_chain_sdk::cell::guard_config`), więc nieznana zmienna z przedrostkiem strażnika to
//! odmowa startu (M3 przeglądu planu K17 S3). Najem komórki i usługę jej manifestu strażnik czyta
//! z tych samych zmiennych co komórka (`AURA_CELL_LEASE` i `AURA_CELL_MANIFEST_SERVICE`, koperta
//! [`CellEnvelope`]), których nie obejmuje skrót: najem wiąże raport komórki i pakiet, a oba
//! porównuje strażnik z wiązaniem usługi na łańcuchu (FW-316, K18.6). Usługę manifestu wystawia
//! operator z etykiety poda; strażnik ufa jej tak samo jak najmowi.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use aura_chain_sdk::binding::ManifestService;
use aura_chain_sdk::cell::guard_config::{GUARD_CONFIG_PREFIXES, GuardConfig};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::proto::aura::guard::v1::GUARD_SERVICE_NAME;
use aura_chain_sdk::secrets::SenderKey;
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
    /// Najem komórki strażnika.
    pub lease: Lease,
    /// Usługa manifestu najmu, w której żyje komórka strażnika.
    pub manifest_service: ManifestService,
    /// Jedyny nadawca sekretów, którego pakiet komórka przyjmuje.
    pub sender: SenderKey,
    /// Skrót programu i jego ustawień z koperty (K18.7 §2).
    pub workload_digest: [u8; 32],
    /// Skrót jawnej konfiguracji strażnika (FW-306): podane zmienne kopert strażnika.
    pub config_hash: [u8; 32],
}

impl Config {
    /// Konfiguracja ze zmiennych `variables`: koperty `aura_guard` i `korea_caller`, limity
    /// i punkt kontrolny. Odmawia, gdy którakolwiek z kopert strażnika ma zmienną, której nie
    /// zna; z koperty `korea_server` strażnik przyjmuje tylko adres nasłuchu (od aura-cell),
    /// a reszta jego ustawień serwera to wartości domyślne korea w mierzonym obrazie: najemca
    /// nie steruje serwerem strażnika, a jego własne `KOREA_SERVER_*` nie są dwuznaczne
    /// (K17 S6, Q-S6-1).
    pub fn read(variables: &Variables) -> Result<Self, String> {
        let unknown: Vec<String> = [
            GuardEnvelope::unknown(variables),
            CallerEnvelope::unknown(variables),
            server_unknown(variables),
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
        let cell = CellEnvelope::read(variables).map_err(|error| error.to_string())?;
        limits(&guard)?;
        let checkpoint = checkpoint(&guard)?;
        let lease =
            Lease::parse(&cell.lease).map_err(|error| format!("AURA_CELL_LEASE: {error}"))?;
        let manifest_service = ManifestService::parse(&cell.manifest_service)
            .map_err(|error| format!("AURA_CELL_MANIFEST_SERVICE: {error}"))?;
        let sender = sender(&guard)?;
        let workload_digest = workload_digest(&guard)?;
        let config_hash = config_hash(variables)?;
        Ok(Self {
            guard,
            checkpoint,
            token_file: caller.guard_token_file,
            lease,
            manifest_service,
            sender,
            workload_digest,
            config_hash,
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
    /// Adres programu za strażnikiem (h2c). Nazwa nie myli się z tożsamością usługi
    /// (`AURA_GUARD_SERVICE_IDENTITY`, FW-101).
    pub upstream: SocketAddr,
    /// Skrót programu i jego ustawień z manifestu
    /// (`aura_chain_sdk::manifest::Service::workload_digest`): 64 małe cyfry szesnastkowe.
    /// Strażnik go nie liczy ani nie porównuje; trzyma go w konfiguracji, więc leży w skrócie
    /// konfiguracji, a każda zmiana programu w manifeście niesie nowe wiązanie (K18.7 §2).
    pub workload_digest: String,
    /// Typ usługi za strażnikiem, np. `xboards.echo.v1.Echo`.
    pub service_type: String,
    /// Wersja wpisu katalogu typu usługi, którą strażnik obsługuje (FW-311): podaje ją w widoku,
    /// przyjmuje tylko wywołania podpisane dla niej i bez jej wpisu w katalogu aury odmawia.
    /// Większa od zera.
    pub catalog_version: u64,
    /// Pełna nazwa tożsamości usługi za strażnikiem, np. `mania/echo`.
    pub service_identity: String,
    /// Klucz podpisu jedynego nadawcy sekretów, którego pakiet komórka przyjmuje (Ed25519,
    /// 64 znaki szesnastkowe). Komórka dev i none bierze go stąd; leży w skrócie konfiguracji, więc
    /// provider, który go podmieni, zmienia skrót, a pakiet uczciwego nadawcy się nie otworzy.
    /// Komórka z TEE weźmie go z initdata.
    pub sender: String,
    /// Epoka klucza pakietów sekretów (FW-208), którą komórka przyjmuje.
    pub epoch: u64,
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
    /// Najdłuższy czas na otwarcie strumienia: Connect, gRPC i gRPC-Web (nagłówki odpowiedzi
    /// usługi).
    #[field(default = "10s")]
    pub stream_timeout: NonZeroDuration,
    /// Najdłuższy czas na odpowiedź usługi na wywołanie Connect bez strumienia: cała akcja.
    #[field(default = "5m")]
    pub unary_timeout: NonZeroDuration,
    /// Limit wywołań w locie całego strażnika; nie większy niż limit strumieni usługi.
    #[field(default = "128")]
    pub max_calls: NonZeroU32,
    /// Przydział wywołań w locie jednej tożsamości.
    #[field(default = "32")]
    pub calls_per_identity: NonZeroU32,
}

/// Koperta komórki, z której strażnik bierze tylko najem i usługę manifestu.
#[derive(Debug, Clone, PartialEq, Eq, korea::Envelope)]
#[envelope(kind = "aura_cell")]
pub struct CellEnvelope {
    /// Najem komórki w formie `owner/dseq/gseq/oseq/provider`.
    pub lease: String,
    /// Usługa manifestu najmu, w której żyje komórka (etykieta poda
    /// `akash.network/manifest-service`); bez wartości domyślnej.
    pub manifest_service: String,
}

/// Klucz nadawcy z koperty: 32 bajty szesnastkowo, punkt spoza małego podgrupowania.
fn sender(envelope: &GuardEnvelope) -> Result<SenderKey, String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(&envelope.sender, &mut bytes)
        .map_err(|_| "AURA_GUARD_SENDER is not 64 hexadecimal characters".to_owned())?;
    SenderKey::from_bytes(bytes).map_err(|error| format!("AURA_GUARD_SENDER: {error}"))
}

/// Skrót programu z koperty: dokładnie 64 małe cyfry szesnastkowe, tak jak pisze go `x`
/// (`aura_chain_sdk::cell::guard_envelope::WORKLOAD_DIGEST`); inny zapis zmieniłby skrót
/// konfiguracji bez zmiany programu.
fn workload_digest(envelope: &GuardEnvelope) -> Result<[u8; 32], String> {
    let text = &envelope.workload_digest;
    let mut bytes = [0; 32];
    let lower = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !lower || hex::decode_to_slice(text, &mut bytes).is_err() {
        return Err(
            "AURA_GUARD_WORKLOAD_DIGEST is not 64 lowercase hexadecimal characters".to_owned(),
        );
    }
    Ok(bytes)
}

/// Skrót jawnej konfiguracji z podanych zmiennych kopert strażnika, z wartościami bez przycinania,
/// tak jak liczy go nadawca z koperty w SDL. Zmiennych spoza przedrostków strażnika nie czyta:
/// ich wartość spoza UTF-8 nie zatrzymuje strażnika (L1 przeglądu kodu S4).
fn config_hash(variables: &Variables) -> Result<[u8; 32], String> {
    let mut pairs = Vec::new();
    for (name, value) in variables.pairs() {
        if !GUARD_CONFIG_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            continue;
        }
        let value = value
            .to_str()
            .ok_or_else(|| format!("{name} is not UTF-8"))?;
        pairs.push((name, value));
    }
    Ok(GuardConfig::from_pairs(pairs).hash())
}

/// Zmienna serwera strażnika, którą przyjmuje: adres nasłuchu.
const SERVER_LISTEN: &str = "KOREA_SERVER_LISTEN";

/// Zmienne `korea_server` inne niż adres nasłuchu, rosnąco: każda to odmowa startu.
fn server_unknown(variables: &Variables) -> Vec<String> {
    let prefix = format!("{}_", ServerEnvelope::KIND.to_uppercase());
    variables
        .names()
        .filter(|name| name.starts_with(&prefix) && *name != SERVER_LISTEN)
        .map(str::to_owned)
        .collect()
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
    if envelope.catalog_version == 0 {
        return Err("AURA_GUARD_CATALOG_VERSION is 0: catalog versions start from 1".to_owned());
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

    use aura_chain_sdk::cell::guard_config::GuardConfig;

    use super::{Config, GuardEnvelope, checkpoint, config_hash, limits, workload_digest};
    use korea::caller::CallerEnvelope;

    /// Skrót programu z wektora koperty w SDK (`guard-envelope.json`).
    const DIGEST: &str = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF";
    /// Klucz Ed25519 z ziarna `[9; 32]` (złoty wektor pakietu w SDK).
    const SENDER: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";
    const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
    const OTHER_LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/2/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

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
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
            ("AURA_GUARD_SERVICE_TYPE", service_type),
            ("AURA_GUARD_CATALOG_VERSION", "3"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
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
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_CATALOG_VERSION", "3"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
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
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_CATALOG_VERSION", "3"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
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

    /// Wersje katalogu zaczynają się od 1 (FW-311): wersja 0 to brak wersji.
    #[test]
    fn the_catalog_version_is_above_zero() {
        assert_eq!(envelope("32", "32").catalog_version, 3);
        let zero = GuardEnvelope {
            catalog_version: 0,
            ..envelope("32", "32")
        };
        assert_eq!(
            limits(&zero),
            Err("AURA_GUARD_CATALOG_VERSION is 0: catalog versions start from 1".to_owned())
        );
        assert_eq!(
            limits(&GuardEnvelope {
                catalog_version: 1,
                ..zero
            }),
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
                ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
                ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
                ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
                ("AURA_GUARD_CATALOG_VERSION", "3"),
                ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
                ("AURA_GUARD_SENDER", SENDER),
                ("AURA_GUARD_EPOCH", "1"),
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
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_CATALOG_VERSION", "3"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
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
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_CATALOG_VERSION", "3"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/aura-guard/token"),
            ("KOREA_SERVER_LISTEN", "127.0.0.1:8791"),
            ("AURA_CELL_LEASE", LEASE),
            ("AURA_CELL_MANIFEST_SERVICE", "echo"),
            ("PATH", "/bin"),
        ]
    }

    fn with(name: &str, value: &'static str) -> Variables {
        Variables::from_pairs(pairs().into_iter().map(|(other, old)| {
            if other == name {
                (other, value)
            } else {
                (other, old)
            }
        }))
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
        assert_eq!(config.guard.epoch, 1);
        assert_eq!(config.lease.to_string(), LEASE);
        assert_eq!(config.manifest_service.as_str(), "echo");
        assert_eq!(hex::encode(config.sender.to_bytes()), SENDER);
        assert_eq!(config.guard.upstream, "127.0.0.1:8091".parse().unwrap());
        assert_eq!(hex::encode(config.workload_digest), DIGEST);
    }

    /// Skrót programu jest wymagany, bez wartości domyślnej, i ma jedyny zapis: 64 małe cyfry
    /// szesnastkowe; leży w skrócie konfiguracji (K18.7 §2).
    #[test]
    fn the_workload_digest_is_required_in_one_writing() {
        let without = Variables::from_pairs(
            pairs()
                .into_iter()
                .filter(|(name, _)| *name != "AURA_GUARD_WORKLOAD_DIGEST"),
        );
        let error = Config::read(&without).unwrap_err();
        assert!(error.contains("AURA_GUARD_WORKLOAD_DIGEST"), "{error}");
        let upper: &'static str = DIGEST.replace('e', "E").leak();
        let long: &'static str = format!("{DIGEST}5e").leak();
        for bad in [
            "",
            "5e",
            &DIGEST[..63],
            long,
            upper,
            &DIGEST.replace('5', "g"),
        ] {
            let bad: &'static str = bad.to_owned().leak();
            let error = Config::read(&with("AURA_GUARD_WORKLOAD_DIGEST", bad)).unwrap_err();
            assert!(
                error.contains("AURA_GUARD_WORKLOAD_DIGEST"),
                "{bad:?}: {error}"
            );
        }
        let other: &'static str = "0123456789abcdef".repeat(4).leak();
        let config = Config::read(&with("AURA_GUARD_WORKLOAD_DIGEST", other)).unwrap();
        assert_eq!(hex::encode(config.workload_digest), other);
        assert_ne!(
            config.config_hash,
            Config::read(&variables(&[])).unwrap().config_hash
        );
    }

    /// Koperta z wektorów SDK (`guard-envelope.json`), którą `x` pisze w manifeście, to koperta,
    /// którą strażnik czyta (adres programu i skrót programu), a razem z punktami łańcuchów
    /// providera i stałymi operatora i komórki daje ten sam skrót konfiguracji, który liczy SDK
    /// (`Endpoints::config_hash`). Klucze nadawcy w wektorach nie są punktami krzywej, więc
    /// całej konfiguracji test nie czyta.
    #[test]
    fn the_envelope_x_writes_is_the_one_the_guard_reads() {
        use aura_chain_sdk::cell::guard_envelope::{
            AURA_ATTRIBUTE, AURA_RPC_ATTRIBUTE, CHAIN_ATTRIBUTE, Endpoints,
        };

        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            guard: serde_json::Value,
            envelope: Vec<(String, String)>,
        }
        #[derive(serde::Deserialize)]
        struct File {
            cases: Vec<Case>,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aura-chain-sdk/testdata/cell/guard-envelope.json"
        );
        let file: File =
            serde_json::from_slice(&std::fs::read(path).expect("plik SDK")).expect("plik SDK");
        let endpoints = Endpoints::of(
            &[
                (AURA_ATTRIBUTE, "198.51.100.7:9090"),
                (AURA_RPC_ATTRIBUTE, "198.51.100.7:26657"),
                (CHAIN_ATTRIBUTE, "198.51.100.8:9190"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .into(),
        )
        .unwrap();
        for case in &file.cases {
            let digest = case.guard["workload_digest"].as_str().unwrap();
            let given = |name: &str| {
                case.envelope
                    .iter()
                    .find(|(other, _)| other == name)
                    .map(|(_, value)| value.as_str())
            };
            assert_eq!(
                given("AURA_GUARD_WORKLOAD_DIGEST"),
                Some(digest),
                "{}",
                case.name
            );
            let envelope = GuardEnvelope::read(&Variables::from_pairs(
                case.envelope
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .chain([
                        ("AURA_GUARD_AURA", "198.51.100.7:9090"),
                        ("AURA_GUARD_AURA_RPC", "198.51.100.7:26657"),
                        ("AURA_GUARD_CHAIN", "198.51.100.8:9190"),
                        ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
                    ]),
            ))
            .unwrap();
            assert_eq!(envelope.workload_digest, digest, "{}", case.name);
            assert_eq!(
                Some(envelope.upstream.to_string().as_str()),
                given("AURA_GUARD_UPSTREAM")
            );
            assert_eq!(hex::encode(workload_digest(&envelope).unwrap()), digest);
            let variables = Variables::from_pairs(
                case.envelope
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .chain([
                        ("AURA_GUARD_AURA", "198.51.100.7:9090"),
                        ("AURA_GUARD_AURA_RPC", "198.51.100.7:26657"),
                        ("AURA_GUARD_CHAIN", "198.51.100.8:9190"),
                        ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
                        (
                            "KOREA_CALLER_GUARD_TOKEN_FILE",
                            "/run/aura-guard/guard/token",
                        ),
                        ("KOREA_SERVER_LISTEN", "[::]:791"),
                        ("AURA_CELL_LEASE", LEASE),
                        ("AURA_CELL_MANIFEST_SERVICE", "echo"),
                    ]),
            );
            assert_eq!(
                config_hash(&variables).unwrap(),
                endpoints.config_hash(&case.envelope),
                "{}",
                case.name
            );
        }
        assert!(!file.cases.is_empty());
    }

    /// Skrót konfiguracji to skrót SDK z podanych zmiennych kopert strażnika, wartości bez
    /// przycinania, tak jak liczy go nadawca z SDL; najem i zmienne spoza przedrostków go nie
    /// zmieniają, każda zmienna koperty strażnika tak.
    #[test]
    fn the_config_hash_is_of_the_given_variables_of_the_guard() {
        let hash = Config::read(&variables(&[])).unwrap().config_hash;
        assert_eq!(hash, GuardConfig::from_pairs(pairs()).hash());
        assert_eq!(
            Config::read(&with("AURA_CELL_LEASE", OTHER_LEASE))
                .unwrap()
                .config_hash,
            hash
        );
        assert_eq!(
            Config::read(&with("AURA_CELL_MANIFEST_SERVICE", "other"))
                .unwrap()
                .config_hash,
            hash
        );
        assert_eq!(
            Config::read(&with("PATH", "/usr/bin")).unwrap().config_hash,
            hash
        );
        for (name, value) in [
            ("KOREA_SERVER_LISTEN", "127.0.0.1:8792"),
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/aura-guard/other"),
            ("AURA_GUARD_EPOCH", "2"),
            ("AURA_GUARD_SERVICE_IDENTITY", " mania/echo"),
        ] {
            let config = Config::read(&with(name, value)).unwrap();
            assert_ne!(config.config_hash, hash, "{name}");
        }
    }

    /// Zmienna spoza przedrostków strażnika z wartością spoza UTF-8 nie zatrzymuje strażnika,
    /// a zmienna strażnika spoza UTF-8 tak, z samą nazwą (L1 przeglądu kodu S4).
    #[test]
    fn only_the_variables_of_the_guard_must_be_utf8() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let with_raw = |name: &str| {
            Variables::from_os_pairs(
                pairs()
                    .into_iter()
                    .map(|(name, value)| (OsString::from(name), OsString::from(value)))
                    .chain([(OsString::from(name), OsString::from_vec(vec![0xff, 0xfe]))]),
            )
        };
        let hash = Config::read(&variables(&[])).unwrap().config_hash;
        assert_eq!(Config::read(&with_raw("FOO")).unwrap().config_hash, hash);
        let error = Config::read(&with_raw("AURA_GUARD_CHAIN_TIMEOUT")).unwrap_err();
        assert!(error.contains("AURA_GUARD_CHAIN_TIMEOUT"), "{error}");
    }

    /// Usługa manifestu jest wymagana, bez wartości domyślnej, i ma kształt nazwy usługi manifestu
    /// (`ManifestService::parse`); błąd nazywa zmienną.
    #[test]
    fn the_manifest_service_is_required_and_checked() {
        let without = Variables::from_pairs(
            pairs()
                .into_iter()
                .filter(|(name, _)| *name != "AURA_CELL_MANIFEST_SERVICE"),
        );
        let error = Config::read(&without).unwrap_err();
        assert!(error.contains("AURA_CELL_MANIFEST_SERVICE"), "{error}");
        for bad in ["", "Echo", "echo-", "1echo", "echo_service"] {
            let error = Config::read(&with("AURA_CELL_MANIFEST_SERVICE", bad)).unwrap_err();
            assert!(
                error.contains("AURA_CELL_MANIFEST_SERVICE"),
                "{bad:?}: {error}"
            );
        }
        let long: &'static str = "e".repeat(64).leak();
        assert!(Config::read(&with("AURA_CELL_MANIFEST_SERVICE", long)).is_err());
        let longest: &'static str = "e".repeat(63).leak();
        assert!(Config::read(&with("AURA_CELL_MANIFEST_SERVICE", longest)).is_ok());
    }

    /// Najem jest wymagany i ma kształt najmu; klucz nadawcy to 32 bajty szesnastkowo spoza
    /// małego podgrupowania (punkt neutralny otworzyłby komórkę dla każdego podpisu).
    #[test]
    fn the_lease_and_the_sender_are_checked() {
        let without = Variables::from_pairs(
            pairs()
                .into_iter()
                .filter(|(name, _)| *name != "AURA_CELL_LEASE"),
        );
        let error = Config::read(&without).unwrap_err();
        assert!(error.contains("AURA_CELL_LEASE"), "{error}");
        let error = Config::read(&with("AURA_CELL_LEASE", "akash1/1/1/1")).unwrap_err();
        assert!(error.contains("AURA_CELL_LEASE"), "{error}");
        for sender in [
            "fd17",
            "zz1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618",
            "0100000000000000000000000000000000000000000000000000000000000000",
        ] {
            let error = Config::read(&with("AURA_GUARD_SENDER", sender)).unwrap_err();
            assert!(error.contains("AURA_GUARD_SENDER"), "{sender}: {error}");
        }
    }

    /// Nieznana zmienna którejkolwiek koperty strażnika (także klucz stanu w środowisku, który
    /// przychodzi już tylko pakietem) to odmowa startu z nazwą zmiennej, bez wartości.
    #[test]
    fn an_unknown_variable_of_the_guard_stops_it() {
        for name in [
            "AURA_GUARD_STATE_KEY",
            // Dawna nazwa adresu programu (K18.7 §2): bez aliasu.
            "AURA_GUARD_SERVICE",
            "AURA_GUARD_SERVICE_TYP",
            "KOREA_CALLER_GUARD_TOKEN",
            "KOREA_SERVER_LISTN",
            // Ustawienia serwera strażnika są stałe w obrazie (K17 S6).
            "KOREA_SERVER_LOG",
            "KOREA_SERVER_MAX_STREAMS",
            "KOREA_SERVER_SHUTDOWN_GRACE",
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

    /// Każda zmienna kopert strażnika ma w pliku SDK jedno miejsce: koperta z SDL
    /// (`Cell.spec.guard`), stała operatora albo adres, który ustawia aura-cell; operator i nadawca
    /// biorą je z tego pliku przez SDK Go, więc zmienna strażnika spoza pliku nie trafi do komórki
    /// ani do skrótu konfiguracji (L4 przeglądu planu K17 S5).
    #[test]
    fn every_variable_of_the_guard_is_in_the_file_of_the_sdk() {
        use korea::envelope::FieldKind;

        #[derive(serde::Deserialize)]
        struct Endpoint {
            name: String,
        }
        #[derive(serde::Deserialize)]
        struct Vectors {
            accept: Vec<String>,
            refuse: Vec<String>,
        }
        #[derive(serde::Deserialize)]
        struct File {
            envelope: Vec<String>,
            required: Vec<String>,
            workload: String,
            addresses: Vec<String>,
            endpoints: Vec<Endpoint>,
            operator: std::collections::BTreeMap<String, String>,
            cell: std::collections::BTreeMap<String, String>,
            address_vectors: Vectors,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aura-chain-sdk/testdata/cell/guard-environment.json"
        );
        let file: File =
            serde_json::from_slice(&std::fs::read(path).expect("plik SDK")).expect("plik SDK");

        // Każda zmienna, którą strażnik czyta: koperty `aura_guard` i `korea_caller` i adres
        // nasłuchu serwera.
        let guard = |field: &korea::envelope::Field| field.variable(GuardEnvelope::KIND);
        let mut known: Vec<String> = GuardEnvelope::FIELDS
            .iter()
            .map(guard)
            .chain(
                CallerEnvelope::FIELDS
                    .iter()
                    .map(|field| field.variable(CallerEnvelope::KIND)),
            )
            .chain([super::SERVER_LISTEN.to_owned()])
            .collect();
        known.sort();
        let mut listed: Vec<String> = file
            .envelope
            .iter()
            .chain(file.operator.keys())
            .chain(file.cell.keys())
            .cloned()
            .collect();
        listed.sort();
        assert_eq!(listed, known);

        // Wymagane to pola koperty strażnika bez wartości domyślnej, poza stałymi operatora;
        // adresy to jej pola z adresem gniazda.
        let required: Vec<String> = GuardEnvelope::FIELDS
            .iter()
            .filter(|field| field.default.is_none() && !field.optional)
            .map(guard)
            .filter(|name| !file.operator.contains_key(name))
            .collect();
        assert_eq!(sorted(required), file.required);
        let addresses: Vec<String> = GuardEnvelope::FIELDS
            .iter()
            .filter(|field| field.kind == FieldKind::SocketAddress)
            .map(guard)
            .collect();
        assert_eq!(sorted(addresses), file.addresses);
        // Nazwy z SDK, które pisze `x`: adres programu i skrót programu, ten drugi wymagany.
        use aura_chain_sdk::cell::guard_envelope::{UPSTREAM, WORKLOAD_DIGEST};
        assert!(file.addresses.contains(&UPSTREAM.to_owned()));
        assert_eq!(file.workload, WORKLOAD_DIGEST);
        assert!(file.required.contains(&file.workload));
        for endpoint in &file.endpoints {
            assert!(file.addresses.contains(&endpoint.name), "{}", endpoint.name);
        }

        // Adres, który Go przyjmuje, strażnik czyta i pisze tak samo: ten sam skrót.
        for value in &file.address_vectors.accept {
            let address: std::net::SocketAddr = value.parse().expect(value);
            assert_eq!(&address.to_string(), value);
        }
        // Adresy, których Go nie przyjmuje (port 0, IPv4 w IPv6, strefa, inna postać), odrzuca
        // już provider i przyjęcie operatora; strażnik ich nie dostaje.
        assert!(!file.address_vectors.refuse.is_empty());

        assert_eq!(file.operator["AURA_GUARD_STATE"], "/var/lib/aura-guard");
        assert_eq!(
            file.operator["KOREA_CALLER_GUARD_TOKEN_FILE"],
            "/run/aura-guard/guard/token"
        );
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }
}
