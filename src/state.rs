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
