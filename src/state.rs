//! Katalog stanu strażnika: zapadka ([`crate::ratchet`]) i stan zaufania lekkiego klienta
//! ([`crate::trust`]), każde w swoim pliku, pod jedną blokadą katalogu na całe życie strażnika
//! (jeden strażnik na katalog).
//!
//! Zapis pliku jest atomowy: plik obok, fsync, zmiana nazwy, fsync katalogu. Odczyt ma górny limit
//! bajtów; dłuższy plik to plik uszkodzony.

use std::fs::TryLockError;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aura_chain_sdk::cell::report_data::HPKE_KEY_BYTES;
use aura_chain_sdk::secrets::held_proof;
use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Nazwa pliku blokady katalogu stanu: trzyma ją strażnik, który ma ten katalog.
pub const STATE_LOCK: &str = "state.lock";

/// Katalogu stanu nie da się otworzyć.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Błąd wejścia i wyjścia.
    #[error("the state of the guard {path}: {error}")]
    Io {
        /// Plik albo katalog.
        path: PathBuf,
        /// Błąd systemu.
        error: std::io::Error,
    },
    /// Ścieżka nie jest katalogiem.
    #[error("the state of the guard {path} is not a directory")]
    NotDirectory {
        /// Ścieżka.
        path: PathBuf,
    },
    /// Katalog stanu ma inny strażnik.
    #[error("the state of the guard {path} is held by another guard")]
    Busy {
        /// Plik blokady.
        path: PathBuf,
    },
}

/// Katalog stanu z blokadą, którą trzyma, póki żyje.
#[derive(Debug)]
pub struct StateDir {
    dir: PathBuf,
    _lock: std::fs::File,
}

impl StateDir {
    /// Katalog `dir`, który musi istnieć, z jego blokadą.
    pub fn open(dir: &Path) -> Result<Arc<Self>, StateError> {
        let io = |path: &Path| {
            let path = path.to_owned();
            move |error| StateError::Io { path, error }
        };
        if !std::fs::metadata(dir).map_err(io(dir))?.is_dir() {
            return Err(StateError::NotDirectory {
                path: dir.to_owned(),
            });
        }
        let path = dir.join(STATE_LOCK);
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(io(&path))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StateError::Busy { path }),
            Err(TryLockError::Error(error)) => return Err(StateError::Io { path, error }),
        }
        Ok(Arc::new(Self {
            dir: dir.to_owned(),
            _lock: lock,
        }))
    }

    /// Ścieżka pliku `name` w katalogu.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Bajty pliku `name`, najwyżej `limit`; `None`, gdy pliku nie ma. Dłuższy plik to błąd
    /// `InvalidData`.
    pub(crate) fn read(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, StateError> {
        let path = self.path(name);
        let io = |error| StateError::Io {
            path: path.clone(),
            error,
        };
        let file = match std::fs::File::open(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io(error)),
            Ok(file) => file,
        };
        let mut data = Vec::new();
        file.take(limit + 1).read_to_end(&mut data).map_err(io)?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
            return Err(io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("longer than {limit} bytes"),
            )));
        }
        Ok(Some(data))
    }

    /// Zapis atomowy pliku `name`: plik obok, fsync, zmiana nazwy, fsync katalogu.
    pub(crate) fn write(&self, name: &str, data: &[u8]) -> Result<(), StateError> {
        let path = self.path(name);
        let temporary = self.path(&format!("{name}.next"));
        let io = |path: &Path| {
            let path = path.to_owned();
            move |error| StateError::Io { path, error }
        };
        let mut file = std::fs::File::create(&temporary).map_err(io(&temporary))?;
        file.write_all(data).map_err(io(&temporary))?;
        file.sync_all().map_err(io(&temporary))?;
        drop(file);
        std::fs::rename(&temporary, &path).map_err(io(&path))?;
        std::fs::File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(io(&self.dir))?;
        Ok(())
    }
}

pub use aura_chain_sdk::secrets::STATE_KEY_BYTES;

/// Sprawdza, że katalog `dir` (w komunikacie `what`) należy do strażnika, a inni nie mają w nim żadnego
/// z praw `denied`.
pub(crate) fn own_dir(dir: &Path, what: &str, denied: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::metadata(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!(
            "the directory {} of {what} belongs to another user than the guard",
            dir.display()
        ));
    }
    if metadata.mode() & denied != 0 {
        return Err(format!(
            "others than the guard may {} the directory {} of {what} (mode {:o})",
            if denied & 0o055 == 0 {
                "write in"
            } else {
                "enter"
            },
            dir.display(),
            metadata.mode() & 0o777
        ));
    }
    Ok(())
}

/// Bajty tagu HMAC-SHA256.
pub const TAG_BYTES: usize = 32;

/// Klucz stanu strażnika (FW-302): HMAC-SHA256 pliku stanu zaufania. Należy do jednego
/// strażnika, jest stały między restartami, zmienia się razem z punktem kontrolnym i przychodzi
/// tylko pakietem sekretów (FW-205, FW-206, FW-208; [`crate::life`]). Sam
/// klucz jest pełnym korzeniem zaufania: kto go ma, napisze plik, z którego strażnik wstanie.
/// `Debug` go nie pokazuje. Klucz leży na stercie: przeniesienie klucza nie zostawia jego kopii na stosie.
pub struct StateKey(Box<Zeroizing<[u8; 32]>>);

impl std::fmt::Debug for StateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StateKey(..)")
    }
}

impl StateKey {
    /// Klucz z 32 bajtów.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Box::new(Zeroizing::new(bytes)))
    }

    /// Kopia klucza `key` na stercie, bez kopii na stosie.
    pub fn from_array(key: &[u8; STATE_KEY_BYTES]) -> Self {
        let mut copy = Box::new(Zeroizing::new([0; STATE_KEY_BYTES]));
        copy.copy_from_slice(key);
        Self(copy)
    }

    /// Klucz strażnika wspólnej usługi z pliku `path`: dokładnie [`STATE_KEY_BYTES`] bajtów, zwykły plik
    /// tego użytkownika, którego nikt inny nie przeczyta. Dowiązania nie bierze.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        let named = |why: String| format!("the state key file {}: {why}", path.display());
        let file = std::fs::OpenOptions::new()
            .read(true)
            // Bez blokady: potok pod tą ścieżką odpada niżej, zamiast zatrzymać start.
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                    .bits()
                    .cast_signed(),
            )
            .open(path)
            .map_err(|error| named(error.to_string()))?;
        let metadata = file.metadata().map_err(|error| named(error.to_string()))?;
        if !metadata.is_file() {
            return Err(named("not a regular file".to_owned()));
        }
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(named(
                "it belongs to another user than the guard".to_owned(),
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(named(format!(
                "others than the guard may use it (mode {:o})",
                metadata.mode() & 0o777
            )));
        }
        // O bajt więcej niż klucz: dłuższy plik to nie klucz, a nie klucz z resztą.
        let mut bytes = Zeroizing::new([0; STATE_KEY_BYTES + 1]);
        let mut read = 0;
        loop {
            match (&file).read(&mut bytes[read..]) {
                Ok(0) => break,
                Ok(more) => read += more,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(named(error.to_string())),
            }
        }
        match bytes.first_chunk() {
            Some(key) if read == STATE_KEY_BYTES => Ok(Self::from_array(key)),
            _ => Err(named(format!("not exactly {STATE_KEY_BYTES} bytes"))),
        }
    }

    /// Dowód trzymania tego klucza dla klucza HPKE `hpke` dostawy
    /// (`aura_chain_sdk::secrets::held_proof`).
    pub fn held(&self, hpke: &[u8; HPKE_KEY_BYTES]) -> [u8; 32] {
        held_proof(&self.0, hpke)
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(self.0.as_slice()).expect("HMAC takes a key of any length")
    }

    /// Tag HMAC-SHA256 części `parts` wziętych po kolei.
    pub(crate) fn tag(&self, parts: &[&[u8]]) -> [u8; TAG_BYTES] {
        let mut mac = self.mac();
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// Czy `tag` to tag części `parts`; porównanie w stałym czasie.
    pub(crate) fn verifies(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        let mut mac = self.mac();
        for part in parts {
            mac.update(part);
        }
        mac.verify_slice(tag).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_guard_holds_a_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::open(dir.path()).unwrap();
        assert!(matches!(
            StateDir::open(dir.path()),
            Err(StateError::Busy { .. })
        ));
        drop(state);
        StateDir::open(dir.path()).unwrap();

        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(matches!(
            StateDir::open(&file),
            Err(StateError::NotDirectory { .. })
        ));
        assert!(matches!(
            StateDir::open(&dir.path().join("missing")),
            Err(StateError::Io { .. })
        ));
    }

    /// Klucz stanu z pliku: tylko 32 bajty ze zwykłego pliku, którego nikt inny nie przeczyta.
    #[test]
    fn a_state_key_file_is_private_and_exact() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let write = |bytes: &[u8], mode: u32| {
            // Pliku bez prawa zapisu nie da się nadpisać, więc każdy powstaje od nowa.
            drop(std::fs::remove_file(&path));
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let refused = |path: &Path, part: &str| {
            let error = StateKey::from_file(path).unwrap_err();
            assert!(error.contains(part), "{error}");
        };
        write(&[7; 32], 0o600);
        let key = StateKey::from_file(&path).unwrap();
        assert_eq!(key.tag(&[b"part"]), StateKey::new([7; 32]).tag(&[b"part"]));
        write(&[7; 32], 0o400);
        StateKey::from_file(&path).unwrap();

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(StateKey::from_file(&link).is_err());
        write(&[7; 32], 0o600);
        for mode in [0o640, 0o604, 0o610, 0o601] {
            write(&[7; 32], mode);
            refused(&path, "others than the guard may use it");
        }
        for length in [0, 31, 33, 64] {
            write(&vec![7; length], 0o600);
            refused(&path, "not exactly 32 bytes");
        }
        refused(dir.path(), "not a regular file");
        assert!(StateKey::from_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_file_is_written_whole_and_read_within_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::open(dir.path()).unwrap();
        assert_eq!(state.read("a.json", 4).unwrap(), None);
        state.write("a.json", b"1234").unwrap();
        assert_eq!(state.read("a.json", 4).unwrap(), Some(b"1234".to_vec()));
        assert!(!state.path("a.json.next").exists());
        state.write("a.json", b"12345").unwrap();
        assert!(matches!(
            state.read("a.json", 4),
            Err(StateError::Io { error, .. }) if error.kind() == std::io::ErrorKind::InvalidData
        ));
    }
}
