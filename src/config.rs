//! Konfiguracja strażnika: koperty `aura_guard` i `korea_caller` (ścieżka tokenu strażnika)
//! obok koperty `korea_server`, którą czyta serwer. Kopert nie wolno uzupełniać zmiennymi, których
//! strażnik nie zna: skrót podanych zmiennych wiąże pakiet sekretów
//! (`aura_chain_sdk::cell::guard_config`), więc nieznana zmienna z przedrostkiem strażnika to
//! odmowa startu, tak samo jak każda inna `AURA_*` i `KOREA_*`, której
//! nie ma ani w skrócie, ani na liście SDK z powodem. Najem komórki i usługę jej manifestu strażnik czyta
//! z tych samych zmiennych co komórka (`AURA_CELL_LEASE` i `AURA_CELL_MANIFEST_SERVICE`, koperta
//! [`CellEnvelope`]), których nie obejmuje skrót: najem wiąże raport komórki i pakiet, a oba
//! porównuje strażnik z wiązaniem usługi na łańcuchu (FW-316, K18.6). Usługę manifestu wystawia
//! operator z etykiety poda; strażnik ufa jej tak samo jak najmowi.

use std::net::SocketAddr;
use std::path::PathBuf;

use aura_chain_sdk::address::{Endpoint, LOCALNET, Reach};
use aura_chain_sdk::binding::{ManifestService, Place, Placed, SealingKey};
use aura_chain_sdk::cell::connections::CONNECTOR_LIST;
use aura_chain_sdk::cell::guard_config::{GUARD_CONFIG_PREFIXES, GuardConfig, GuardOf};
use aura_chain_sdk::cell::guard_envelope::{self, DEFAULT_CALLS_PER_IDENTITY, DEFAULT_MAX_CALLS};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::checkpoint::OperatorKey;
use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::secrets::SenderKey;
use korea::caller::CallerEnvelope;
use korea::envelope::{Envelope, NonZeroDuration, Variables};
use korea::server::ServerEnvelope;

use crate::memory::Plan;

/// Konfiguracja, którą ma każdy strażnik, sprawdzona w całości.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Common {
    /// Koperta strażnika.
    pub guard: GuardEnvelope,
    /// Punkt kontrolny instalacji z koperty.
    pub checkpoint: Checkpoint,
    /// Klucz operatora instalacji, którego podpis musi mieć punkt z dostawy (FW-332).
    pub operator: Option<OperatorKey>,
    /// Plik tokenu strażnika, który czyta usługa za nim.
    pub token_file: PathBuf,
    /// Skrót programu i jego ustawień z koperty (K18.7 §2).
    pub workload_digest: [u8; 32],
    /// Skrót jawnej konfiguracji strażnika (FW-306): podane zmienne kopert strażnika.
    pub config_hash: [u8; 32],
    /// Ile strażnik trzyma naraz, z limitu pamięci jego kontenera.
    pub memory: Plan,
}

/// Konfiguracja strażnika komórki, sprawdzona w całości.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// To, co ma każdy strażnik.
    pub common: Common,
    /// Najem komórki strażnika.
    pub lease: Lease,
    /// Usługa manifestu najmu, w której żyje komórka strażnika.
    pub manifest_service: ManifestService,
    /// Jedyny nadawca sekretów, którego pakiet komórka przyjmuje.
    pub sender: SenderKey,
    /// Epoka klucza pakietów sekretów, którą komórka przyjmuje.
    pub epoch: u64,
}

impl Common {
    /// Koperty `aura_guard` i `korea_caller` ze zmiennych `variables` i punkt kontrolny. Odmawia, gdy
    /// koperta ma zmienną, której strażnik nie zna (`unknown` niesie też te spoza tych dwóch), i gdy
    /// wartość koperty `aura_guard` nie ma swojego jedynego zapisu ([`read_guard`]). `memory` to limit
    /// pamięci kontenera ze zmiennej o podanej nazwie, a `of` mówi, czyj to strażnik.
    fn read(
        of: GuardOf,
        variables: &Variables,
        unknown: Vec<String>,
        (name, memory): (&str, u64),
    ) -> Result<Self, String> {
        let unknown: Vec<String> = [
            GuardEnvelope::unknown(variables),
            CallerEnvelope::unknown(variables),
            connector_unknown(variables),
            unknown,
        ]
        .concat();
        if !unknown.is_empty() {
            return Err(format!(
                "the guard does not know {}: an unknown variable would change the hash of its configuration",
                unknown.join(", ")
            ));
        }
        let guard = read_guard(variables)?;
        let caller = CallerEnvelope::read(variables).map_err(|error| error.to_string())?;
        let checkpoint = checkpoint(&guard)?;
        let operator = guard.operator.as_deref().map(operator_key).transpose()?;
        let workload_digest = workload_digest(&guard)?;
        let config_hash = config_hash(of, variables)?;
        let memory = usize::try_from(memory)
            .map_err(|error| error.to_string())
            .and_then(|memory| {
                let plan = match of {
                    GuardOf::Cell => Plan::of,
                    GuardOf::Shared => Plan::shared,
                };
                plan(memory, guard.max_calls()).map_err(|error| error.to_string())
            })
            .map_err(|error| format!("{name}: {error}"))?;
        Ok(Self {
            guard,
            checkpoint,
            operator,
            token_file: caller.guard_token_file,
            workload_digest,
            config_hash,
            memory,
        })
    }
}

impl Config {
    /// Konfiguracja ze zmiennych `variables`: koperty `aura_guard` i `korea_caller` i punkt
    /// kontrolny. Odmawia, gdy którakolwiek z kopert strażnika ma zmienną, której nie zna, i gdy
    /// wartość koperty `aura_guard` nie ma swojego jedynego zapisu ([`read_guard`]); z koperty `korea_server` strażnik przyjmuje tylko adres nasłuchu (od aura-cell),
    /// a reszta jego ustawień serwera to wartości domyślne korea w mierzonym obrazie: najemca
    /// nie steruje serwerem strażnika, a jego własne `KOREA_SERVER_*` nie są dwuznaczne
    /// (K17 S6, Q-S6-1).
    pub fn read(variables: &Variables) -> Result<Self, String> {
        let cell = CellEnvelope::read(variables).map_err(|error| error.to_string())?;
        let common = Common::read(
            GuardOf::Cell,
            variables,
            server_unknown(variables),
            ("AURA_CELL_GUARD_MEMORY", cell.guard_memory),
        )?;
        let lease =
            Lease::parse(&cell.lease).map_err(|error| format!("AURA_CELL_LEASE: {error}"))?;
        let manifest_service = ManifestService::parse(&cell.manifest_service)
            .map_err(|error| format!("AURA_CELL_MANIFEST_SERVICE: {error}"))?;
        let missing =
            |name: &str| format!("{name} is missing: a cell takes its secrets from a sender");
        let sender = common.guard.sender.as_deref();
        let sender = sender_key(sender.ok_or_else(|| missing("AURA_GUARD_SENDER"))?)?;
        let epoch = common
            .guard
            .epoch
            .ok_or_else(|| missing("AURA_GUARD_EPOCH"))?;
        Ok(Self {
            common,
            lease,
            manifest_service,
            sender,
            epoch,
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
    /// sam. Od 3 do `i64::MAX` (sprawdza SDK): okres zaufania wynika z dowodu stanu na wysokości
    /// o jeden niższej.
    pub checkpoint_height: u64,
    /// Skrót nagłówka punktu kontrolnego: 64 małe cyfry szesnastkowe.
    pub checkpoint_hash: String,
    /// Klucz Ed25519 operatora instalacji: 64 małe cyfry szesnastkowe (zapis sprawdza SDK). Poza
    /// localnetem strażnik zaczyna od punktu z dostawy tylko z podpisem tego klucza (FW-332); bez klucza
    /// w ogóle od niego nie zaczyna.
    pub operator: Option<String>,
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
    /// Komórka z TEE weźmie go z initdata. Komórka go wymaga, a strażnik wspólnej usługi, który nie
    /// bierze pakietów, odmawia.
    pub sender: Option<String>,
    /// Epoka klucza pakietów sekretów (FW-208), którą komórka przyjmuje; jak przy nadawcy tylko
    /// w komórce.
    pub epoch: Option<u64>,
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
    /// Najdłuższy czas na największe ciało żądania; cisza od początku trwa najwyżej trzecią część
    /// ([`Settings::body_timeout`](crate::Settings::body_timeout)).
    #[field(default = "30s")]
    pub body_timeout: NonZeroDuration,
    /// Najdłuższy czas na otwarcie strumienia: Connect, gRPC i gRPC-Web (nagłówki odpowiedzi
    /// usługi).
    #[field(default = "10s")]
    pub stream_timeout: NonZeroDuration,
    /// Najdłuższy czas na odpowiedź usługi na wywołanie Connect bez strumienia: cała akcja.
    #[field(default = "5m")]
    pub unary_timeout: NonZeroDuration,
    /// Limit wywołań w locie całego strażnika, od 1 do `MOST_CALLS` z SDK; bez zmiennej
    /// `DEFAULT_MAX_CALLS` z SDK ([`GuardEnvelope::max_calls`]).
    pub max_calls: Option<u64>,
    /// Przydział wywołań w locie jednej tożsamości, nie większy niż limit strażnika; bez zmiennej
    /// `DEFAULT_CALLS_PER_IDENTITY` z SDK ([`GuardEnvelope::calls_per_identity`]).
    pub calls_per_identity: Option<u64>,
}

impl GuardEnvelope {
    /// Limit wywołań w locie całego strażnika: z koperty albo domyślny z SDK.
    pub fn max_calls(&self) -> usize {
        calls(self.max_calls.unwrap_or(DEFAULT_MAX_CALLS))
    }

    /// Przydział wywołań w locie jednej tożsamości: z koperty albo domyślny z SDK.
    pub fn calls_per_identity(&self) -> usize {
        calls(
            self.calls_per_identity
                .unwrap_or(DEFAULT_CALLS_PER_IDENTITY),
        )
    }
}

/// Liczba wywołań z koperty, najwyżej `MOST_CALLS` z SDK ([`read_guard`]).
fn calls(calls: u64) -> usize {
    usize::try_from(calls).expect("the calls of the envelope fit in usize")
}

/// Koperta strażnika z `variables`, gdy każda jej wartość ma swój jedyny zapis
/// (`guard_envelope::check_values` z SDK, te same reguły i wektory co u providera, operatora
/// i w `x`). Sprawdza wartości surowe, zanim odczyt koperty je przytnie: jedna wartość ma jeden
/// zapis, więc jeden skrót konfiguracji, a wartość w innym zapisie to odmowa, nigdy cicha
/// poprawka. Wartość spoza UTF-8 to odmowa z nazwą zmiennej. Reguł z SDK strażnik nie powtarza.
fn read_guard(variables: &Variables) -> Result<GuardEnvelope, String> {
    let mut pairs = Vec::new();
    for (name, value) in variables.pairs() {
        if !guard_envelope::is_envelope_name(name) {
            continue;
        }
        let value = value
            .to_str()
            .ok_or_else(|| format!("{name} is not UTF-8"))?;
        pairs.push((name, value));
    }
    guard_envelope::check_values(pairs).map_err(|refusal| refusal.to_string())?;
    GuardEnvelope::read(variables).map_err(|error| error.to_string())
}

/// Konfiguracja strażnika wspólnej usługi, sprawdzona w całości. Ten strażnik nie ma komórki ani pakietu
/// sekretów: klucz stanu daje mu provider w pliku, więc działa tylko na `aura-localnet`, a poza nim
/// nie wstaje.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedConfig {
    /// To, co ma każdy strażnik.
    pub common: Common,
    /// Miejsce usługi z adresem, który musi stać w jej wiązaniu.
    pub placed: Placed,
    /// Plik klucza stanu.
    pub state_key_file: PathBuf,
    /// Gniazdo odczytu aury dla serwera usługi ([`crate::local`]).
    pub ledger_socket: PathBuf,
}

impl SharedConfig {
    /// Konfiguracja ze zmiennych `variables`: koperty `aura_guard`, `korea_caller` i `aura_shared`.
    /// Ustawienia serwera bierze w całości, bo środowisko daje tu provider, nie najemca.
    pub fn read(variables: &Variables) -> Result<Self, String> {
        let shared = SharedEnvelope::read(variables).map_err(|error| error.to_string())?;
        let common = Common::read(
            GuardOf::Shared,
            variables,
            SharedEnvelope::unknown(variables),
            ("AURA_SHARED_MEMORY", shared.memory),
        )?;
        let guard = &common.guard;
        if Reach::of(&guard.installation) != Reach::Localnet {
            return Err(format!(
                "a shared guard runs only on {LOCALNET}, not on {:?}: elsewhere its state key comes from the key service",
                guard.installation
            ));
        }
        if guard.sender.is_some() || guard.epoch.is_some() {
            return Err(
                "a shared guard takes no secrets from a sender: leave out AURA_GUARD_SENDER and AURA_GUARD_EPOCH"
                    .to_owned(),
            );
        }
        if guard.operator.is_some() {
            return Err(
                "a shared guard gets no delivered checkpoint: leave out AURA_GUARD_OPERATOR"
                    .to_owned(),
            );
        }
        let place =
            Place::parse(&shared.place).map_err(|error| format!("AURA_SHARED_PLACE: {error}"))?;
        let address = Endpoint::parse(&shared.address)
            .map_err(|error| format!("AURA_SHARED_ADDRESS: {error}"))?;
        let sealing_key = shared
            .sealing_key
            .as_deref()
            .map(|key| {
                if key.bytes().any(|byte| byte.is_ascii_uppercase()) {
                    return Err("AURA_SHARED_SEALING_KEY is not in lower case".to_owned());
                }
                SealingKey::from_bytes(&bytes_32("AURA_SHARED_SEALING_KEY", key)?)
                    .map_err(|error| format!("AURA_SHARED_SEALING_KEY: {error}"))
            })
            .transpose()?;
        Ok(Self {
            common,
            placed: Placed {
                place,
                address,
                sealing_key,
            },
            state_key_file: shared.state_key_file,
            ledger_socket: shared.ledger_socket,
        })
    }
}

/// Koperta strażnika wspólnej usługi obok koperty strażnika. Skrót konfiguracji jej nie obejmuje:
/// miejsce i adres strażnik porównuje z wiązaniem wprost, a dwie ścieżki nic nie znaczą dla dzwoniącego.
#[derive(Debug, Clone, PartialEq, Eq, korea::Envelope)]
#[envelope(kind = "aura_shared")]
pub struct SharedEnvelope {
    /// Miejsce usługi w jedynej formie `provider/nazwa`.
    pub place: String,
    /// Adres `host:port`, pod którym łączą się dzwoniący i który stoi w wiązaniu usługi.
    pub address: String,
    /// Klucz pieczętowania z wiązania usługi kluczy (64 małe cyfry szesnastkowe); inna usługa go nie
    /// ma.
    pub sealing_key: Option<String>,
    /// Plik klucza stanu: dokładnie 32 bajty, prawa 0600, właściciel to użytkownik strażnika.
    pub state_key_file: PathBuf,
    /// Ścieżka gniazda odczytu aury, w katalogu, do którego nie wejdzie nikt inny.
    pub ledger_socket: PathBuf,
    /// Limit pamięci kontenera strażnika w bajtach ([`crate::memory`]).
    pub memory: u64,
}

/// Koperta komórki, z której strażnik bierze najem, usługę manifestu i limit swojej pamięci.
#[derive(Debug, Clone, PartialEq, Eq, korea::Envelope)]
#[envelope(kind = "aura_cell")]
pub struct CellEnvelope {
    /// Najem komórki w formie `owner/dseq/gseq/oseq/provider`.
    pub lease: String,
    /// Usługa manifestu najmu, w której żyje komórka (etykieta poda
    /// `akash.network/manifest-service`); bez wartości domyślnej.
    pub manifest_service: String,
    /// Limit pamięci kontenera strażnika w bajtach; operator bierze go z limitu samego kontenera
    /// ([`crate::memory`]).
    pub guard_memory: u64,
}

/// Klucz nadawcy z koperty: punkt spoza małego podgrupowania (zapis sprawdza SDK).
fn sender_key(text: &str) -> Result<SenderKey, String> {
    SenderKey::from_bytes(bytes_32("AURA_GUARD_SENDER", text)?)
        .map_err(|error| format!("AURA_GUARD_SENDER: {error}"))
}

/// Skrót programu z koperty (`aura_chain_sdk::cell::guard_envelope::WORKLOAD_DIGEST`).
fn workload_digest(envelope: &GuardEnvelope) -> Result<[u8; 32], String> {
    bytes_32("AURA_GUARD_WORKLOAD_DIGEST", &envelope.workload_digest)
}

/// 32 bajty z 64 cyfr szesnastkowych zmiennej `name`, których zapis sprawdził już SDK
/// ([`read_guard`]).
fn bytes_32(name: &str, text: &str) -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(text, &mut bytes)
        .map_err(|_| format!("{name} is not 64 hexadecimal digits"))?;
    Ok(bytes)
}

/// Skrót jawnej konfiguracji strażnika `of` z podanych zmiennych jego kopert, z wartościami bez
/// przycinania, tak jak liczy go nadawca z koperty w SDL. Zmienną z rodziny `AURA_*` albo `KOREA_*`,
/// której SDK nie zna, odrzuca z nazwą. Wartości zmiennych poza skrótem nie czyta: zapis spoza UTF-8
/// nie zatrzymuje strażnika.
fn config_hash(of: GuardOf, variables: &Variables) -> Result<[u8; 32], String> {
    let mut pairs = Vec::new();
    for (name, value) in variables.pairs() {
        let covered = GUARD_CONFIG_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix));
        let value = if covered {
            value
                .to_str()
                .ok_or_else(|| format!("{name} is not UTF-8"))?
        } else {
            ""
        };
        pairs.push((name, value));
    }
    GuardConfig::from_pairs(of, pairs)
        .map(|config| config.hash())
        .map_err(|error| error.to_string())
}

/// Zmienne łącznika inne niż lista połączeń, rosnąco: każda to odmowa startu. Listę strażnik ma tylko
/// w skrócie konfiguracji i sprawdza jej zapis ([`read_guard`]); używa jej łącznik.
fn connector_unknown(variables: &Variables) -> Vec<String> {
    variables
        .names()
        .filter(|name| {
            name.starts_with(guard_envelope::CONNECTOR_PREFIX) && *name != CONNECTOR_LIST
        })
        .map(str::to_owned)
        .collect()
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

/// Klucz operatora instalacji z koperty.
fn operator_key(text: &str) -> Result<OperatorKey, String> {
    OperatorKey::from_bytes(bytes_32("AURA_GUARD_OPERATOR", text)?)
        .map_err(|error| format!("AURA_GUARD_OPERATOR: {error}"))
}

/// Punkt kontrolny z koperty: chain-id instalacji, wysokość i skrót nagłówka. Wysokość od 3 do
/// `i64::MAX` (okres zaufania wynika z dowodu stanu pod punktem, a aura nie dowodzi stanu
/// wysokości 1) i zapis skrótu sprawdza SDK ([`read_guard`]).
fn checkpoint(envelope: &GuardEnvelope) -> Result<Checkpoint, String> {
    Ok(Checkpoint {
        chain_id: envelope.installation.clone(),
        height: envelope.checkpoint_height,
        hash: bytes_32("AURA_GUARD_CHECKPOINT_HASH", &envelope.checkpoint_hash)?,
    })
}

#[cfg(test)]
mod tests {
    use korea::envelope::{Envelope as _, Variables};

    use aura_chain_sdk::cell::connections::CONNECTOR_LIST;
    use aura_chain_sdk::cell::guard_config::{GuardConfig, GuardOf};

    use super::{Config, GuardEnvelope, SharedConfig, checkpoint, read_guard, workload_digest};
    use korea::caller::CallerEnvelope;

    /// Skrót programu z wektora koperty w SDK (`guard-envelope.json`).
    const DIGEST: &str = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    /// Klucz Ed25519 z ziarna `[9; 32]` (złoty wektor pakietu w SDK).
    const SENDER: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";
    const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
    const OTHER_LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/2/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

    fn envelope() -> GuardEnvelope {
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
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
            ("AURA_GUARD_CATALOG_VERSION", "3"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
            ("AURA_GUARD_SENDER", SENDER),
            ("AURA_GUARD_EPOCH", "1"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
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
        assert_eq!(envelope().aura_rpc, "127.0.0.1:26757".parse().unwrap());
    }

    /// Czas bez zmiennej w kopercie jest ten sam, co domyślny czas strażnika.
    #[test]
    fn the_times_without_a_variable_are_the_defaults_of_the_guard() {
        let envelope = envelope();
        assert_eq!(envelope.chain_timeout.get(), crate::CHAIN_TIMEOUT);
        assert_eq!(envelope.body_timeout.get(), crate::BODY_TIMEOUT);
        assert_eq!(envelope.stream_timeout.get(), crate::STREAM_TIMEOUT);
        assert_eq!(envelope.unary_timeout.get(), crate::UNARY_TIMEOUT);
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
            envelope().state,
            std::path::PathBuf::from("/var/lib/aura-guard")
        );
    }

    /// Bez zmiennych limitów strażnik bierze wartości domyślne z SDK, te same, które zna
    /// provider i operator; podane bierze takie, jakie są.
    #[test]
    fn the_calls_without_a_variable_are_the_defaults_of_the_sdk() {
        use aura_chain_sdk::cell::guard_envelope::{DEFAULT_CALLS_PER_IDENTITY, DEFAULT_MAX_CALLS};

        let calls = |calls: u64| usize::try_from(calls).unwrap();
        let given = envelope();
        assert_eq!(
            (given.max_calls(), given.calls_per_identity()),
            (calls(DEFAULT_MAX_CALLS), calls(DEFAULT_CALLS_PER_IDENTITY))
        );
        let config = Config::read(&variables(&[
            ("AURA_GUARD_MAX_CALLS", "8191"),
            ("AURA_GUARD_CALLS_PER_IDENTITY", "7"),
            ("AURA_CELL_GUARD_MEMORY", "536870912"),
        ]))
        .unwrap();
        assert_eq!(
            (
                config.common.guard.max_calls(),
                config.common.guard.calls_per_identity()
            ),
            (8191, 7)
        );
    }

    /// Klucz operatora można pominąć, a podany leży w skrócie konfiguracji: komórka z innym kluczem to
    /// inne wiązanie (FW-332). Klucz w innym zapisie nie jest kluczem.
    #[test]
    fn the_key_of_the_operator_is_a_part_of_the_configuration() {
        let without = Config::read(&variables(&[])).unwrap();
        assert!(without.common.operator.is_none());
        let with = Config::read(&variables(&[("AURA_GUARD_OPERATOR", SENDER)])).unwrap();
        assert!(with.common.operator.is_some());
        assert_ne!(with.common.config_hash, without.common.config_hash);
        for bad in ["", "09", ZERO, UPPER] {
            let error = Config::read(&variables(&[("AURA_GUARD_OPERATOR", bad)])).unwrap_err();
            assert!(error.contains("AURA_GUARD_OPERATOR"), "{bad:?}: {error}");
        }
    }

    /// Usługa, której typu koperta nie przyjmuje (SDK), to ta, której metody strażnik obsługuje
    /// sam.
    #[test]
    fn the_service_the_envelope_refuses_is_the_one_the_guard_serves_itself() {
        use aura_chain_sdk::cell::guard_envelope::GUARD_SERVICE;
        use aura_chain_sdk::proto::aura::guard::v1::GUARD_SERVICE_NAME;

        assert_eq!(GUARD_SERVICE, GUARD_SERVICE_NAME);
        let error = Config::read(&with("AURA_GUARD_SERVICE_TYPE", GUARD_SERVICE)).unwrap_err();
        assert!(error.starts_with("AURA_GUARD_SERVICE_TYPE "), "{error}");
    }

    /// Strażnik przyjmuje dokładnie te koperty, które przyjmuje wspólny wektor SDK
    /// (`guard-values.json`, ten sam dla Go u providera i operatora i dla `x`), a odmowa nazywa
    /// tę samą zmienną: wartości są surowe, więc przycięta, ze znakiem, z zerem wiodącym albo
    /// wielkimi literami to odmowa, nie cicha poprawka.
    #[test]
    fn the_guard_takes_exactly_the_values_of_the_shared_vector() {
        use aura_chain_sdk::cell::guard_envelope::{
            DEFAULT_CALLS_PER_IDENTITY, DEFAULT_MAX_CALLS, MOST_CALLS,
        };

        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            set: std::collections::BTreeMap<String, Option<String>>,
            refused: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct File {
            most_calls: u64,
            default_max_calls: u64,
            default_calls_per_identity: u64,
            envelope: Vec<(String, String)>,
            cases: Vec<Case>,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aura-chain-sdk/testdata/cell/guard-values.json"
        );
        let file: File =
            serde_json::from_slice(&std::fs::read(path).expect("plik SDK")).expect("plik SDK");
        assert_eq!(
            (
                file.most_calls,
                file.default_max_calls,
                file.default_calls_per_identity
            ),
            (MOST_CALLS, DEFAULT_MAX_CALLS, DEFAULT_CALLS_PER_IDENTITY)
        );
        for case in &file.cases {
            let mut values: std::collections::BTreeMap<&str, &str> = file
                .envelope
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            for (name, value) in &case.set {
                match value {
                    Some(value) => values.insert(name, value),
                    None => values.remove(name.as_str()),
                };
            }
            values.insert("AURA_GUARD_STATE", "/var/lib/aura-guard");
            let read = read_guard(&Variables::from_pairs(values));
            match (&case.refused, read) {
                (None, Ok(_)) => {}
                (Some(name), Err(error)) => {
                    assert!(
                        error.starts_with(&format!("{name} ")),
                        "{}: {error}",
                        case.name
                    );
                }
                (refused, read) => panic!("{}: {refused:?} but {read:?}", case.name),
            }
        }
        assert!(file.cases.iter().any(|case| case.refused.is_some()));
        assert!(file.cases.iter().any(|case| case.refused.is_none()));
    }

    /// Wartość w innym zapisie nie przechodzi przez przycięcie koperty: odmowa nazywa zmienną
    /// i zapis, którego zmienna wymaga.
    #[test]
    fn a_value_out_of_its_form_is_refused_not_set_right() {
        let error = Config::read(&with("AURA_GUARD_EPOCH", " 1")).unwrap_err();
        assert!(
            error.starts_with("AURA_GUARD_EPOCH is \" 1\", not a decimal number"),
            "{error}"
        );
        let error = Config::read(&with("AURA_GUARD_CHECKPOINT_HEIGHT", "07")).unwrap_err();
        assert!(
            error.starts_with("AURA_GUARD_CHECKPOINT_HEIGHT "),
            "{error}"
        );
    }

    #[test]
    fn the_checkpoint_is_of_the_installation_with_its_height_and_hash() {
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
            ("aura-test", 7, HASH.to_owned())
        );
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
            ("AURA_CELL_GUARD_MEMORY", "67108864"),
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

    /// Zmienne strażnika i obok nich `name`, której wśród nich nie ma.
    fn beside(name: &'static str, value: &'static str) -> Variables {
        Variables::from_pairs(pairs().into_iter().chain([(name, value)]))
    }

    /// Konfiguracja ze wszystkich kopert strażnika: punkt i plik tokenu; zmienne spoza
    /// przedrostków strażnika jej nie dotyczą.
    #[test]
    fn the_config_reads_the_envelopes_of_the_guard() {
        let config = Config::read(&variables(&[])).unwrap();
        assert_eq!(config.common.checkpoint.height, 3);
        assert_eq!(
            config.common.token_file,
            std::path::PathBuf::from("/run/aura-guard/token")
        );
        assert_eq!(config.common.guard.service_identity, "mania/echo");
        assert_eq!(config.epoch, 1);
        assert_eq!(config.lease.to_string(), LEASE);
        assert_eq!(config.manifest_service.as_str(), "echo");
        assert_eq!(hex::encode(config.sender.to_bytes()), SENDER);
        assert_eq!(
            config.common.guard.upstream,
            "127.0.0.1:8091".parse().unwrap()
        );
        assert_eq!(hex::encode(config.common.workload_digest), DIGEST);
    }

    /// Komórka bez nadawcy albo epoki nie wstaje, choć w kopercie są opcjonalne dla strażnika wspólnej
    /// usługi.
    #[test]
    fn a_cell_requires_its_sender_and_epoch() {
        for name in ["AURA_GUARD_SENDER", "AURA_GUARD_EPOCH"] {
            let without =
                Variables::from_pairs(pairs().into_iter().filter(|(other, _)| *other != name));
            let error = Config::read(&without).unwrap_err();
            assert!(error.contains(&format!("{name} is missing")), "{error}");
        }
    }

    const PLACE: &str = "akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f/echo";

    /// Klucz pieczętowania w jedynym zapisie, zero i ten sam klucz wielkimi literami.
    const SEALING: &str = "abcdef0000000000000000000000000000000000000000000000000000000001";
    const UPPER: &str = "ABCDEF0000000000000000000000000000000000000000000000000000000001";
    const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    /// Zmienne strażnika wspólnej usługi na localnecie, ze zmianami `changes` (`None` usuwa).
    fn shared(changes: &[(&'static str, Option<&'static str>)]) -> Variables {
        let mut all: std::collections::BTreeMap<_, _> = pairs()
            .into_iter()
            .filter(|(name, _)| {
                !name.starts_with("AURA_CELL_")
                    && !["AURA_GUARD_SENDER", "AURA_GUARD_EPOCH"].contains(name)
            })
            .chain([
                ("AURA_GUARD_INSTALLATION", "aura-localnet"),
                ("AURA_SHARED_PLACE", PLACE),
                ("AURA_SHARED_ADDRESS", "localhost:8443"),
                ("AURA_SHARED_STATE_KEY_FILE", "/run/echo/key"),
                ("AURA_SHARED_LEDGER_SOCKET", "/run/echo/guard/guard.sock"),
                ("AURA_SHARED_MEMORY", "75497472"),
            ])
            .collect();
        for (name, value) in changes {
            match value {
                Some(value) => all.insert(name, value),
                None => all.remove(name),
            };
        }
        Variables::from_pairs(all)
    }

    /// Strażnik wspólnej usługi liczy pamięć z odczytami dla programu obok
    /// ([`crate::memory::RELAY`]), więc 64 MiB, które starczają strażnikowi komórki, jemu nie
    /// starczają.
    #[test]
    fn a_shared_guard_plans_its_memory_with_its_relay_reads() {
        let error =
            SharedConfig::read(&shared(&[("AURA_SHARED_MEMORY", Some("67108864"))])).unwrap_err();
        assert!(error.starts_with("AURA_SHARED_MEMORY: "), "{error}");
        let config = SharedConfig::read(&shared(&[])).unwrap();
        let calls = config.common.guard.max_calls();
        assert_eq!(
            config.common.memory,
            crate::memory::Plan::shared(72 << 20, calls).unwrap()
        );
    }

    #[test]
    fn a_shared_guard_reads_its_place_and_its_files() {
        let config = SharedConfig::read(&shared(&[])).unwrap();
        assert_eq!(config.placed.place.to_string(), PLACE);
        assert_eq!(config.placed.address.to_string(), "localhost:8443");
        assert_eq!(config.placed.sealing_key, None);
        assert_eq!(config.state_key_file, std::path::Path::new("/run/echo/key"));
        assert_eq!(
            config.ledger_socket,
            std::path::Path::new("/run/echo/guard/guard.sock")
        );
        let keys =
            SharedConfig::read(&shared(&[("AURA_SHARED_SEALING_KEY", Some(SEALING))])).unwrap();
        assert_eq!(
            keys.placed
                .sealing_key
                .map(|key| hex::encode(key.to_bytes())),
            Some(SEALING.to_owned())
        );
        // Miejsce i ścieżki nie wchodzą do skrótu konfiguracji: miejsce i adres są w wiązaniu.
        let moved = SharedConfig::read(&shared(&[("AURA_SHARED_ADDRESS", Some("localhost:9443"))]))
            .unwrap();
        assert_eq!(moved.common.config_hash, config.common.config_hash);
    }

    /// Poza localnetem klucz stanu z pliku providera nie wystarcza: strażnik nie wstaje. Nie wstaje
    /// też z nadawcą, z niepełną kopertą ani z wartością w innym zapisie.
    #[test]
    fn a_shared_guard_refuses_what_it_cannot_keep() {
        for (name, value, part) in [
            (
                "AURA_GUARD_INSTALLATION",
                Some("aura-mainnet"),
                "runs only on aura-localnet",
            ),
            (
                "AURA_GUARD_INSTALLATION",
                Some("aura-localnet-2"),
                "runs only on aura-localnet",
            ),
            (
                "AURA_GUARD_SENDER",
                Some(SENDER),
                "takes no secrets from a sender",
            ),
            (
                "AURA_GUARD_EPOCH",
                Some("1"),
                "takes no secrets from a sender",
            ),
            (
                "AURA_GUARD_OPERATOR",
                Some(SENDER),
                "gets no delivered checkpoint",
            ),
            ("AURA_SHARED_PLACE", None, "AURA_SHARED_PLACE"),
            ("AURA_SHARED_PLACE", Some("echo"), "AURA_SHARED_PLACE"),
            (
                "AURA_SHARED_SEALING_KEY",
                Some("09"),
                "AURA_SHARED_SEALING_KEY",
            ),
            // Punkt małego rzędu: wspólny sekret byłby zerem.
            (
                "AURA_SHARED_SEALING_KEY",
                Some(ZERO),
                "AURA_SHARED_SEALING_KEY",
            ),
            (
                "AURA_SHARED_SEALING_KEY",
                Some(UPPER),
                "AURA_SHARED_SEALING_KEY",
            ),
            ("AURA_SHARED_ADDRESS", None, "AURA_SHARED_ADDRESS"),
            (
                "AURA_SHARED_ADDRESS",
                Some("localhost"),
                "AURA_SHARED_ADDRESS",
            ),
            (
                "AURA_SHARED_STATE_KEY_FILE",
                None,
                "AURA_SHARED_STATE_KEY_FILE",
            ),
            (
                "AURA_SHARED_LEDGER_SOCKET",
                None,
                "AURA_SHARED_LEDGER_SOCKET",
            ),
            (
                "AURA_SHARED_OTHER",
                Some("x"),
                "does not know AURA_SHARED_OTHER",
            ),
            (
                "AURA_GUARD_OTHER",
                Some("x"),
                "does not know AURA_GUARD_OTHER",
            ),
        ] {
            let error = SharedConfig::read(&shared(&[(name, value)])).unwrap_err();
            assert!(error.contains(part), "{name}={value:?}: {error}");
        }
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
        assert_eq!(hex::encode(config.common.workload_digest), other);
        assert_ne!(
            config.common.config_hash,
            Config::read(&variables(&[])).unwrap().common.config_hash
        );
    }

    /// Koperta z wektorów SDK (`guard-envelope.json`), którą `x` pisze w manifeście, to koperta,
    /// którą strażnik czyta (adres programu i skrót programu), a razem z punktami łańcuchów
    /// providera i stałymi operatora i komórki daje ten sam skrót konfiguracji, który liczy SDK
    /// (`Endpoints::config_hash`). Klucze nadawcy w wektorach są punktami w jedynym zapisie, więc
    /// test czyta całą konfigurację.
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
            let envelope = read_guard(&Variables::from_pairs(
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
            // Liczby koperty to te, które strażnik przyjmuje: w największym przypadku wysokość
            // punktu to `i64::MAX`.
            assert_eq!(
                Some(envelope.checkpoint_height),
                case.guard["checkpoint_height"].as_u64(),
                "{}",
                case.name
            );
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
                        ("AURA_CELL_GUARD_MEMORY", "67108864"),
                    ]),
            );
            assert_eq!(
                Config::read(&variables).unwrap().common.config_hash,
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
        let hash = Config::read(&variables(&[])).unwrap().common.config_hash;
        assert_eq!(
            hash,
            GuardConfig::from_pairs(GuardOf::Cell, pairs())
                .unwrap()
                .hash()
        );
        assert_eq!(
            Config::read(&with("AURA_CELL_LEASE", OTHER_LEASE))
                .unwrap()
                .common
                .config_hash,
            hash
        );
        assert_eq!(
            Config::read(&with("AURA_CELL_MANIFEST_SERVICE", "other"))
                .unwrap()
                .common
                .config_hash,
            hash
        );
        assert_eq!(
            Config::read(&with("PATH", "/usr/bin"))
                .unwrap()
                .common
                .config_hash,
            hash
        );
        for (name, value) in [
            ("KOREA_SERVER_LISTEN", "127.0.0.1:8792"),
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/aura-guard/other"),
            ("AURA_GUARD_EPOCH", "2"),
            ("AURA_GUARD_SERVICE_IDENTITY", "mania/other"),
        ] {
            let config = Config::read(&with(name, value)).unwrap();
            assert_ne!(config.common.config_hash, hash, "{name}");
        }
        let list = r#"[{"methods":["/a.v1.A/B"],"name":"files","resource":9,"service":7,"target":"mania/xs3"}]"#;
        let config = Config::read(&beside(CONNECTOR_LIST, list)).unwrap();
        assert_ne!(config.common.config_hash, hash);
    }

    /// Zmienna `AURA_*` albo `KOREA_*`, której skrót nie obejmuje i której nie ma na liście SDK, to
    /// odmowa z jej nazwą: zmieniłaby komórkę, a wiązanie nie. Zmienne wspólnej usługi są w komórce
    /// takie same.
    #[test]
    fn a_variable_neither_in_the_hash_nor_on_the_list_is_refused() {
        for name in [
            "AURA_CONNECTOR_OTHER",
            "AURA_NEW_SETTING",
            "AURA_SHARED_PLACE",
            "KOREA_NEW_SETTING",
        ] {
            let error = Config::read(&beside(name, "1")).unwrap_err();
            assert!(error.contains(name), "{name}: {error}");
        }
        for name in ["AURA_CELL_PORT", "HOME", "AURAMA"] {
            Config::read(&beside(name, "1")).unwrap();
        }
        let error = SharedConfig::read(&shared(&[("AURA_NEW_SETTING", Some("1"))])).unwrap_err();
        assert!(error.contains("AURA_NEW_SETTING"), "{error}");
    }

    /// Zmienna spoza przedrostków strażnika z wartością spoza UTF-8 nie zatrzymuje strażnika,
    /// a zmienna strażnika spoza UTF-8 tak, z samą nazwą.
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
        let hash = Config::read(&variables(&[])).unwrap().common.config_hash;
        assert_eq!(
            Config::read(&with_raw("FOO")).unwrap().common.config_hash,
            hash
        );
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
    /// ani do skrótu konfiguracji.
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

        // Każda zmienna, którą strażnik przyjmuje: koperty `aura_guard` i `korea_caller`, adres
        // nasłuchu serwera i lista połączeń łącznika.
        let guard = |field: &korea::envelope::Field| field.variable(GuardEnvelope::KIND);
        let mut known: Vec<String> = GuardEnvelope::FIELDS
            .iter()
            .map(guard)
            .chain(
                CallerEnvelope::FIELDS
                    .iter()
                    .map(|field| field.variable(CallerEnvelope::KIND)),
            )
            .chain([super::SERVER_LISTEN.to_owned(), CONNECTOR_LIST.to_owned()])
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

        // Wymagane to pola koperty strażnika bez wartości domyślnej, poza stałymi operatora, oraz
        // nadawca i epoka, których strażnik wspólnej usługi nie ma, a komórka wymaga; adresy to
        // jej pola z adresem gniazda.
        let required: Vec<String> = GuardEnvelope::FIELDS
            .iter()
            .filter(|field| field.default.is_none() && !field.optional)
            .map(guard)
            .filter(|name| !file.operator.contains_key(name))
            .chain([
                "AURA_GUARD_SENDER".to_owned(),
                "AURA_GUARD_EPOCH".to_owned(),
            ])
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
