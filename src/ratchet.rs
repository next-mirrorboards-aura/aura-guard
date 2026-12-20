//! Zapadka trwała strażnika (KP3): to, czego stan aury już nie może cofnąć, także po restarcie.
//!
//! Jeden plik [`RATCHET_FILE`] w katalogu stanu strażnika trzyma dla każdej instalacji (chain-id
//! aury):
//! - najwyższą przyjętą wysokość nagłówka aury: niższej strażnik nie przyjmuje;
//! - najwyższe przypięcie każdej usługi (licznik z polityką, kluczem i klientem): starsze daje
//!   [`Unready::OlderPin`], inne o tym samym liczniku [`Unready::ConflictingPin`];
//! - najwyższą wersję każdej polityki usługi ze skrótem treści: starsza daje
//!   [`Unready::OlderVersion`], inna treść tej samej wersji [`Unready::ConflictingVersion`].
//!
//! Zapis jest atomowy (plik obok, fsync, zmiana nazwy, fsync katalogu) i idzie przed publikacją
//! migawki, której dotyczy. Wysokość nagłówka sama idzie na dysk co [`HEIGHT_STEP`] bloków:
//! niższa zapisana wysokość to dalej poprawna dolna granica. Strażnik nie zapisuje pliku, którego
//! nie otworzyłby po restarcie, a katalog stanu trzyma jeden strażnik naraz (blokada
//! [`RATCHET_LOCK`]). Uszkodzony plik zatrzymuje start strażnika. Zapadka to obrona w głąb:
//! główną ochroną przed starym stanem jest limit wieku nagłówka. Węzeł, który kłamie, nie wbije
//! jej wyżej bez dowodu względem nagłówka aury, któremu strażnik ufa; do lekkiego klienta aury
//! (Z1) taki węzeł może jednak zablokować usługę na tym strażniku do ręcznego usunięcia pliku.

use std::collections::BTreeMap;
use std::fs::TryLockError;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::gate::Unready;

/// Nazwa pliku zapadki w katalogu stanu strażnika.
pub const RATCHET_FILE: &str = "ratchet.json";

/// Nazwa pliku blokady katalogu stanu: trzyma ją strażnik, który ma ten katalog.
pub const RATCHET_LOCK: &str = "ratchet.lock";

/// Co ile bloków sama wysokość nagłówka aury idzie na dysk.
const HEIGHT_STEP: u64 = 64;

/// Najwięcej bajtów pliku zapadki; dłuższy to plik uszkodzony.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// Najwięcej instalacji w pliku; strażnik służy jednej, więcej zostaje po zmianie konfiguracji.
/// Pełna zapadka (wszystkie limity, najdłuższe wartości) mieści się w [`MAX_FILE_BYTES`].
const MAX_INSTALLATIONS: usize = 4;

/// Najwięcej usług jednej instalacji.
const MAX_PINS: usize = 64;

/// Najwięcej wersji polityk jednej instalacji; najdawniej zmieniona wypada pierwsza.
const MAX_VERSIONS: usize = 1024;

/// Zapadki nie da się przeczytać albo zapisać.
#[derive(Debug, thiserror::Error)]
pub enum RatchetError {
    /// Błąd wejścia i wyjścia.
    #[error("the ratchet {path}: {error}")]
    Io {
        /// Plik albo katalog.
        path: PathBuf,
        /// Błąd systemu.
        error: std::io::Error,
    },
    /// Katalog stanu ma inny strażnik.
    #[error("the state of the guard {path} is held by another guard")]
    Busy {
        /// Plik blokady.
        path: PathBuf,
    },
    /// Zapadka po zapisie byłaby dłuższa, niż strażnik otworzy.
    #[error("the ratchet {path} would be longer than {MAX_FILE_BYTES} bytes")]
    TooLong {
        /// Plik.
        path: PathBuf,
    },
    /// Plik jest, ale nie jest zapadką strażnika.
    #[error("the ratchet {path} is damaged ({reason}); the guard does not start on it")]
    Damaged {
        /// Plik.
        path: PathBuf,
        /// Co jest nie tak.
        reason: String,
    },
}

/// Przypięcie usługi, które strażnik widział.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PinMark {
    /// Licznik przypięć.
    pub sequence: u64,
    /// Numer polityki; 0 po odpięciu.
    pub policy: u64,
    /// Klucz, który podpisał przypięcie.
    #[serde(with = "hex::serde")]
    pub key: Vec<u8>,
    /// Klient mirrorlink przypięcia.
    pub client_id: String,
}

/// Wersja polityki usługi, którą strażnik widział.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VersionMark {
    /// Numer tożsamości usługi.
    pub service: u64,
    /// Numer polityki.
    pub policy: u64,
    /// Wersja.
    pub version: u64,
    /// SHA-256 treści.
    #[serde(with = "hex::serde")]
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marks {
    installations: BTreeMap<String, Installation>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    aura_height: u64,
    pins: BTreeMap<u64, PinMark>,
    /// Od najdawniej do najświeżej zmienionej.
    versions: Vec<VersionMark>,
}

/// Zapadka w katalogu stanu strażnika.
#[derive(Debug)]
pub struct Ratchet {
    dir: PathBuf,
    state: Mutex<State>,
    /// Jeden zapis naraz, poza blokadą `state`: sprawdzenia nie czekają na fsync.
    writing: Mutex<()>,
    /// Blokada katalogu stanu na całe życie strażnika.
    _lock: std::fs::File,
}

#[derive(Debug)]
struct State {
    /// Co strażnik przyjął.
    marks: Marks,
    /// Co jest w pliku.
    written: Marks,
}

impl Ratchet {
    /// Zapadka z katalogu `dir`, który musi istnieć; bez pliku zapadka jest pusta.
    pub fn open(dir: &Path) -> Result<Self, RatchetError> {
        let io = |error| RatchetError::Io {
            path: dir.to_owned(),
            error,
        };
        if !std::fs::metadata(dir).map_err(io)?.is_dir() {
            return Err(RatchetError::Damaged {
                path: dir.to_owned(),
                reason: "the state of the guard is not a directory".to_owned(),
            });
        }

        let lock_path = dir.join(RATCHET_LOCK);
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|error| RatchetError::Io {
                path: lock_path.clone(),
                error,
            })?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(RatchetError::Busy { path: lock_path }),
            Err(TryLockError::Error(error)) => {
                return Err(RatchetError::Io {
                    path: lock_path,
                    error,
                });
            }
        }

        let path = dir.join(RATCHET_FILE);
        let marks = match std::fs::File::open(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Marks::default(),
            Err(error) => return Err(RatchetError::Io { path, error }),
            Ok(file) => read(&path, file)?,
        };

        Ok(Self {
            dir: dir.to_owned(),
            state: Mutex::new(State {
                written: marks.clone(),
                marks,
            }),
            writing: Mutex::new(()),
            _lock: lock,
        })
    }

    /// Najwyższa przyjęta wysokość nagłówka aury instalacji `installation`; 0, gdy żadnej.
    pub(crate) fn aura_height(&self, installation: &str) -> u64 {
        self.lock()
            .marks
            .installations
            .get(installation)
            .map_or(0, |marks| marks.aura_height)
    }

    /// Czy przypięcie `mark` usługi `service` nie cofa tego, które strażnik widział.
    pub(crate) fn check_pin(
        &self,
        installation: &str,
        service: u64,
        mark: &PinMark,
    ) -> Result<(), Unready> {
        let state = self.lock();
        let Some(seen) = state
            .marks
            .installations
            .get(installation)
            .and_then(|marks| marks.pins.get(&service))
        else {
            return Ok(());
        };
        pin_after(seen, mark)
    }

    /// Czy wersja `mark` nie cofa tej, którą strażnik widział.
    pub(crate) fn check_version(
        &self,
        installation: &str,
        mark: &VersionMark,
    ) -> Result<(), Unready> {
        let state = self.lock();
        let Some(seen) = state
            .marks
            .installations
            .get(installation)
            .and_then(|marks| version_of(&marks.versions, mark.service, mark.policy))
        else {
            return Ok(());
        };
        version_after(seen, mark)
    }

    /// Przyjmuje wysokość nagłówka aury `aura_height`, przypięcie `pin` usługi i wersję
    /// `version`, sprawdzone wcześniej [`Self::check_pin`] i [`Self::check_version`]: na dysku
    /// przed zmianą w pamięci, a samą wysokość co [`HEIGHT_STEP`] bloków. Nic nie cofa: niższe
    /// wartości zostają przy wyższych już przyjętych.
    pub(crate) fn save(
        &self,
        installation: &str,
        aura_height: u64,
        pin: Option<(u64, PinMark)>,
        version: Option<VersionMark>,
    ) -> Result<(), RatchetError> {
        let _writing = self
            .writing
            .lock()
            .expect("the ratchet write lock is not poisoned");
        let next = {
            let mut state = self.lock();
            let next = raised(&state.marks, installation, aura_height, pin, version);
            // Porównanie z zapisanym, nie z pamięcią: znak po nieudanym zapisie jest już
            // w pamięci, a na dysk ma trafić przy następnej próbie.
            if !needs_write(&state.written, &next) {
                state.marks = next;
                return Ok(());
            }
            next
        };
        let written = self.write(&next);
        let mut state = self.lock();
        if written.is_ok() {
            state.written = next.clone();
        }
        // Także po nieudanym zapisie: strażnik działał już na tych znakach, więc w tym procesie
        // nie przyjmie niczego starszego.
        state.marks = next;
        written
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("the ratchet lock is not poisoned")
    }

    /// Zapis atomowy: plik obok, fsync, zmiana nazwy, fsync katalogu.
    fn write(&self, marks: &Marks) -> Result<(), RatchetError> {
        let path = self.dir.join(RATCHET_FILE);
        let temporary = self.dir.join(format!("{RATCHET_FILE}.next"));
        let io = |path: &Path| {
            let path = path.to_owned();
            move |error| RatchetError::Io { path, error }
        };
        let mut data = serde_json::to_vec(marks).expect("the marks serialize");
        data.push(b'\n');
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
            return Err(RatchetError::TooLong { path });
        }

        let mut file = std::fs::File::create(&temporary).map_err(io(&temporary))?;
        file.write_all(&data).map_err(io(&temporary))?;
        file.sync_all().map_err(io(&temporary))?;
        drop(file);
        std::fs::rename(&temporary, &path).map_err(io(&path))?;
        std::fs::File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(io(&self.dir))?;
        Ok(())
    }
}

/// `marks` z podniesioną wysokością nagłówka aury, przypięciem `pin` usługi i wersją `version`
/// instalacji `installation`; nic nie opada.
fn raised(
    marks: &Marks,
    installation: &str,
    aura_height: u64,
    pin: Option<(u64, PinMark)>,
    version: Option<VersionMark>,
) -> Marks {
    let mut next = marks.clone();
    if !next.installations.contains_key(installation) {
        evict(&mut next.installations, MAX_INSTALLATIONS);
    }
    let entry = next
        .installations
        .entry(installation.to_owned())
        .or_default();
    entry.aura_height = entry.aura_height.max(aura_height);
    if let Some((service, mark)) = pin
        && entry
            .pins
            .get(&service)
            .is_none_or(|seen| mark.sequence > seen.sequence)
    {
        if !entry.pins.contains_key(&service) {
            evict(&mut entry.pins, MAX_PINS);
        }
        entry.pins.insert(service, mark);
    }
    if let Some(mark) = version {
        let seen = version_of(&entry.versions, mark.service, mark.policy);
        if seen.is_none_or(|seen| mark.version > seen.version) {
            entry
                .versions
                .retain(|seen| (seen.service, seen.policy) != (mark.service, mark.policy));
            entry.versions.push(mark);
            let over = entry.versions.len().saturating_sub(MAX_VERSIONS);
            entry.versions.drain(..over);
        }
    }

    next
}

/// Czy `next` musi iść na dysk, gdy w pliku jest `written`: zmiana przypięć, wersji albo
/// instalacji, albo wysokość wyższa o co najmniej [`HEIGHT_STEP`].
fn needs_write(written: &Marks, next: &Marks) -> bool {
    next.installations.len() != written.installations.len()
        || next.installations.iter().any(|(installation, entry)| {
            written.installations.get(installation).is_none_or(|seen| {
                seen.pins != entry.pins
                    || seen.versions != entry.versions
                    || entry.aura_height >= seen.aura_height.saturating_add(HEIGHT_STEP)
            })
        })
}

/// Zapadka z otwartego pliku `file`, w granicach.
fn read(path: &Path, file: std::fs::File) -> Result<Marks, RatchetError> {
    let damaged = |reason: String| RatchetError::Damaged {
        path: path.to_owned(),
        reason,
    };
    let mut data = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_FILE_BYTES + 1),
        &mut data,
    )
    .map_err(|error| RatchetError::Io {
        path: path.to_owned(),
        error,
    })?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(damaged(format!("longer than {MAX_FILE_BYTES} bytes")));
    }

    let marks: Marks = serde_json::from_slice(&data).map_err(|error| damaged(error.to_string()))?;
    if marks.installations.len() > MAX_INSTALLATIONS {
        return Err(damaged("too many installations".to_owned()));
    }
    for (installation, entry) in &marks.installations {
        if installation.is_empty() {
            return Err(damaged("an installation without a chain-id".to_owned()));
        }
        if entry.pins.len() > MAX_PINS || entry.versions.len() > MAX_VERSIONS {
            return Err(damaged("too many entries of an installation".to_owned()));
        }
        if entry.pins.values().any(|pin| pin.sequence == 0) {
            return Err(damaged("a pin without a sequence".to_owned()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for version in &entry.versions {
            if version.version == 0 || !seen.insert((version.service, version.policy)) {
                return Err(damaged("a version that is zero or repeated".to_owned()));
            }
        }
    }
    Ok(marks)
}

fn version_of(versions: &[VersionMark], service: u64, policy: u64) -> Option<&VersionMark> {
    versions
        .iter()
        .find(|seen| seen.service == service && seen.policy == policy)
}

fn pin_after(seen: &PinMark, mark: &PinMark) -> Result<(), Unready> {
    if mark.sequence < seen.sequence {
        return Err(Unready::OlderPin);
    }
    if mark.sequence == seen.sequence && mark != seen {
        return Err(Unready::ConflictingPin);
    }
    Ok(())
}

fn version_after(seen: &VersionMark, mark: &VersionMark) -> Result<(), Unready> {
    if mark.version < seen.version {
        return Err(Unready::OlderVersion);
    }
    if mark.version == seen.version && mark.hash != seen.hash {
        return Err(Unready::ConflictingVersion);
    }
    Ok(())
}

/// Robi miejsce na nowy klucz mapy z limitem `limit`: wypada najmniejszy klucz.
fn evict<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, limit: usize) {
    while map.len() >= limit {
        let first = map.keys().next().cloned().expect("a full map has a key");
        map.remove(&first);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AURA: &str = "aura-test";

    fn pin(sequence: u64, policy: u64) -> PinMark {
        PinMark {
            sequence,
            policy,
            key: vec![2; 33],
            client_id: "07-tendermint-0".to_owned(),
        }
    }

    fn version(policy: u64, version: u64, hash: u8) -> VersionMark {
        VersionMark {
            service: 7,
            policy,
            version,
            hash: [hash; 32],
        }
    }

    /// Nieudany zapis nie cofa znaków w pamięci (proces działał już na nowym przypięciu),
    /// a następny zapis tych samych znaków idzie na dysk, choć w pamięci nic się nie zmienia.
    #[test]
    fn a_failed_write_still_raises_the_marks_and_is_tried_again() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let ratchet = Ratchet::open(dir.path()).unwrap();
        ratchet.save(AURA, 40, Some((7, pin(3, 1))), None).unwrap();

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(matches!(
            ratchet.save(AURA, 41, Some((7, pin(4, 1))), None),
            Err(RatchetError::Io { .. })
        ));
        assert_eq!(
            ratchet.check_pin(AURA, 7, &pin(3, 1)),
            Err(Unready::OlderPin)
        );
        assert!(ratchet.save(AURA, 41, Some((7, pin(4, 1))), None).is_err());

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        ratchet.save(AURA, 41, Some((7, pin(4, 1))), None).unwrap();
        drop(ratchet);
        let reopened = Ratchet::open(dir.path()).unwrap();
        assert_eq!(
            reopened.check_pin(AURA, 7, &pin(3, 1)),
            Err(Unready::OlderPin)
        );
    }

    #[test]
    fn the_marks_survive_a_restart_and_never_fall() {
        let dir = tempfile::tempdir().unwrap();
        let ratchet = Ratchet::open(dir.path()).unwrap();
        assert_eq!(ratchet.aura_height(AURA), 0);
        ratchet
            .save(AURA, 40, Some((7, pin(3, 1))), Some(version(1, 2, 9)))
            .unwrap();
        // Niższe wartości nie cofają zapisanych.
        ratchet
            .save(AURA, 30, Some((7, pin(2, 1))), Some(version(1, 1, 8)))
            .unwrap();
        // Katalog stanu ma jeden strażnik naraz.
        assert!(matches!(
            Ratchet::open(dir.path()),
            Err(RatchetError::Busy { .. })
        ));
        // Sama wysokość idzie na dysk dopiero o HEIGHT_STEP wyżej niż zapisana.
        ratchet
            .save(AURA, 40 + HEIGHT_STEP - 1, None, None)
            .unwrap();
        assert_eq!(ratchet.aura_height(AURA), 40 + HEIGHT_STEP - 1);
        drop(ratchet);

        let reopened = Ratchet::open(dir.path()).unwrap();
        assert_eq!(reopened.aura_height(AURA), 40);
        assert_eq!(reopened.aura_height("aura-other"), 0);
        assert_eq!(reopened.check_pin(AURA, 7, &pin(3, 1)), Ok(()));
        assert_eq!(reopened.check_pin(AURA, 7, &pin(4, 2)), Ok(()));
        assert_eq!(
            reopened.check_pin(AURA, 7, &pin(2, 1)),
            Err(Unready::OlderPin)
        );
        assert_eq!(
            reopened.check_pin(AURA, 7, &pin(3, 2)),
            Err(Unready::ConflictingPin)
        );
        let mut other_key = pin(3, 1);
        other_key.key[0] = 3;
        assert_eq!(
            reopened.check_pin(AURA, 7, &other_key),
            Err(Unready::ConflictingPin)
        );
        let mut other_client = pin(3, 1);
        other_client.client_id = "07-tendermint-1".to_owned();
        assert_eq!(
            reopened.check_pin(AURA, 7, &other_client),
            Err(Unready::ConflictingPin)
        );
        assert_eq!(reopened.check_pin(AURA, 8, &pin(1, 1)), Ok(()));
        assert_eq!(reopened.check_pin("aura-other", 7, &pin(1, 1)), Ok(()));

        assert_eq!(reopened.check_version(AURA, &version(1, 2, 9)), Ok(()));
        assert_eq!(reopened.check_version(AURA, &version(1, 3, 1)), Ok(()));
        assert_eq!(
            reopened.check_version(AURA, &version(1, 1, 9)),
            Err(Unready::OlderVersion)
        );
        assert_eq!(
            reopened.check_version(AURA, &version(1, 2, 1)),
            Err(Unready::ConflictingVersion)
        );
        assert_eq!(reopened.check_version(AURA, &version(2, 1, 1)), Ok(()));
        assert!(!dir.path().join(format!("{RATCHET_FILE}.next")).exists());

        reopened.save(AURA, 40 + HEIGHT_STEP, None, None).unwrap();
        drop(reopened);
        let reopened = Ratchet::open(dir.path()).unwrap();
        assert_eq!(reopened.aura_height(AURA), 40 + HEIGHT_STEP);

        // Nowe przypięcie albo wersja idą na dysk od razu, bez kroku wysokości.
        reopened
            .save(AURA, 40 + HEIGHT_STEP, Some((7, pin(4, 2))), None)
            .unwrap();
        drop(reopened);
        let reopened = Ratchet::open(dir.path()).unwrap();
        assert_eq!(
            reopened.check_pin(AURA, 7, &pin(3, 1)),
            Err(Unready::OlderPin)
        );
        reopened
            .save(AURA, 40 + HEIGHT_STEP, None, Some(version(1, 3, 1)))
            .unwrap();
        drop(reopened);
        assert_eq!(
            Ratchet::open(dir.path())
                .unwrap()
                .check_version(AURA, &version(1, 2, 9)),
            Err(Unready::OlderVersion)
        );
    }

    /// Pełna zapadka z najdłuższymi wartościami mieści się w pliku, który strażnik otworzy,
    /// a dłuższej strażnik nie zapisuje.
    #[test]
    fn a_full_ratchet_opens_again() {
        let dir = tempfile::tempdir().unwrap();
        let ratchet = Ratchet::open(dir.path()).unwrap();
        let pin = PinMark {
            sequence: u64::MAX,
            policy: u64::MAX,
            key: vec![0xff; 33],
            client_id: "c".repeat(64),
        };
        let entry = Installation {
            aura_height: u64::MAX,
            pins: (0..u64::try_from(MAX_PINS).unwrap())
                .map(|service| (u64::MAX - service, pin.clone()))
                .collect(),
            versions: (0..u64::try_from(MAX_VERSIONS).unwrap())
                .map(|policy| VersionMark {
                    service: u64::MAX,
                    policy: u64::MAX - policy,
                    version: u64::MAX,
                    hash: [0xff; 32],
                })
                .collect(),
        };
        let full = Marks {
            installations: (0..MAX_INSTALLATIONS)
                .map(|index| (format!("{}{index}", "a".repeat(49)), entry.clone()))
                .collect(),
        };
        ratchet.write(&full).unwrap();
        drop(ratchet);
        let reopened = Ratchet::open(dir.path()).unwrap();
        assert_eq!(reopened.lock().marks, full);
        let size = std::fs::metadata(dir.path().join(RATCHET_FILE))
            .unwrap()
            .len();
        assert!(size <= MAX_FILE_BYTES, "{size}");

        let mut longer = full;
        longer.installations.values_mut().for_each(|entry| {
            entry
                .pins
                .values_mut()
                .for_each(|pin| pin.client_id = "c".repeat(4096))
        });
        assert!(matches!(
            reopened.write(&longer),
            Err(RatchetError::TooLong { .. })
        ));
    }

    #[test]
    fn a_damaged_ratchet_stops_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RATCHET_FILE);
        let installation = |pins: String, versions: String| {
            format!(
                "{{\"installations\":{{\"a\":{{\"aura_height\":1,\"pins\":{{{pins}}},\"versions\":[{versions}]}}}}}}"
            )
        };
        let pin_json = |service: u64, sequence: u64| {
            format!(
                "\"{service}\":{}",
                serde_json::to_string(&pin(sequence, 1)).unwrap()
            )
        };
        let version_json = |policy: u64, version_number: u64| {
            serde_json::to_string(&version(policy, version_number, 1)).unwrap()
        };
        // Każdy przypadek bez swojego sprawdzenia przeszedłby jako zapadka: poza nim jest poprawny.
        let mut long = "{\"installations\":{}}".to_owned();
        long.push_str(&" ".repeat(usize::try_from(MAX_FILE_BYTES).unwrap() + 1 - long.len()));
        for (damaged, reason) in [
            (String::new(), "EOF"),
            ("{".to_owned(), "EOF"),
            (
                "{\"installations\":{},\"more\":1}".to_owned(),
                "unknown field",
            ),
            (
                "{\"installations\":{\"\":{\"aura_height\":1,\"pins\":{},\"versions\":[]}}}"
                    .to_owned(),
                "without a chain-id",
            ),
            (
                installation(pin_json(7, 0), String::new()),
                "without a sequence",
            ),
            (
                installation(String::new(), version_json(1, 0)),
                "zero or repeated",
            ),
            (
                installation(
                    String::new(),
                    format!("{},{}", version_json(1, 1), version_json(1, 2)),
                ),
                "zero or repeated",
            ),
            (
                installation(
                    (1..=u64::try_from(MAX_PINS).unwrap() + 1)
                        .map(|service| pin_json(service, 1))
                        .collect::<Vec<_>>()
                        .join(","),
                    String::new(),
                ),
                "too many entries",
            ),
            (
                installation(
                    String::new(),
                    (1..=u64::try_from(MAX_VERSIONS).unwrap() + 1)
                        .map(|policy| version_json(policy, 1))
                        .collect::<Vec<_>>()
                        .join(","),
                ),
                "too many entries",
            ),
            (long, "longer than"),
        ] {
            std::fs::write(&path, &damaged).unwrap();
            let opened = Ratchet::open(dir.path());
            assert!(
                matches!(&opened, Err(RatchetError::Damaged { reason: found, .. }) if found.contains(reason)),
                "{}: {opened:?}",
                &damaged[..damaged.len().min(80)]
            );
        }
        std::fs::remove_file(&path).unwrap();
        assert!(Ratchet::open(&path).is_err(), "a missing directory");
        std::fs::write(&path, "{}").unwrap();
        assert!(matches!(
            Ratchet::open(&path),
            Err(RatchetError::Damaged { .. })
        ));
    }

    #[test]
    fn the_ratchet_holds_a_bounded_number_of_marks() {
        let dir = tempfile::tempdir().unwrap();
        let ratchet = Ratchet::open(dir.path()).unwrap();
        for policy in 1..=u64::try_from(MAX_VERSIONS).unwrap() + 2 {
            ratchet
                .save(AURA, 1, None, Some(version(policy, 1, 1)))
                .unwrap();
        }
        for service in 1..=u64::try_from(MAX_PINS).unwrap() + 2 {
            ratchet
                .save(AURA, 1, Some((service, pin(1, 1))), None)
                .unwrap();
        }
        for index in 0..MAX_INSTALLATIONS + 2 {
            ratchet
                .save(&format!("aura-{index:02}"), 1, None, None)
                .unwrap();
        }
        drop(ratchet);
        let reopened = Ratchet::open(dir.path()).unwrap();
        let marks = &reopened.lock().marks;
        assert_eq!(marks.installations.len(), MAX_INSTALLATIONS);
        // Wypada najmniejszy klucz: instalacja testu jest po `aura-NN` i została.
        let entry = &marks.installations[AURA];
        assert_eq!(entry.pins.len(), MAX_PINS);
        assert!(!entry.pins.contains_key(&1) && entry.pins.contains_key(&66));
        assert_eq!(entry.versions.len(), MAX_VERSIONS);
        assert_eq!(entry.versions[0].policy, 3);
    }
}
