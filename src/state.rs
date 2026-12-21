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

use hmac::{Hmac, Mac as _};
use korea::envelope::{FieldKind, Value};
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

/// Długość klucza stanu w znakach: 32 bajty jako małe litery szesnastkowe.
pub const STATE_KEY_LENGTH: usize = 64;

/// Bajty tagu HMAC-SHA256.
pub const TAG_BYTES: usize = 32;

/// Klucz stanu strażnika (FW-302): HMAC-SHA256 pliku stanu zaufania. Należy do jednego
/// strażnika, jest stały między restartami, zmienia się razem z punktem kontrolnym i przychodzi
/// tylko drogą sekretów (FW-205, FW-206; na localnecie w środowisku, jak token strażnika). Sam
/// klucz jest pełnym korzeniem zaufania: kto go ma, napisze plik, z którego strażnik wstanie.
/// `Debug` go nie pokazuje, a błąd odczytu nie powtarza ani jednego znaku.
/// Klucz leży na stercie: przeniesienie klucza nie zostawia jego kopii na stosie.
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

impl Value for StateKey {
    const KIND: FieldKind = FieldKind::String;

    fn parse(text: &str) -> Result<Self, String> {
        let refused = || format!("expected {STATE_KEY_LENGTH} lowercase hexadecimal characters");
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refused());
        }
        // Długość sprawdza dekodowanie: 32 bajty to dokładnie 64 znaki.
        let mut key = Box::new(Zeroizing::new([0; 32]));
        hex::decode_to_slice(text, key.as_mut_slice()).map_err(|_| refused())?;
        Ok(Self(key))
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
