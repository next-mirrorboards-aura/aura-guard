//! Odczyty łańcuchów, za które płaci pamięć strażnika: ile ich trwa naraz, co z nich zostaje
//! i kogo strażnik odświeża sam.
//!
//! Każdy może podać w delegacji dowolny numer, więc odczyt przed podpisem nie zostawia śladu: do
//! pamięci trafia dopiero, gdy podpis przeszedł. Ten sam klucz na tym samym korzeniu to jeden odczyt
//! dla wszystkich, którzy na niego czekają; kończy się, gdy nikt już nie czeka, a błąd nie zostaje.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::FutureExt as _;
use futures::future::{BoxFuture, Shared, WeakShared};

use crate::ledger::LedgerError;
use crate::memory::{CATALOG_READ, READ};

/// Najwięcej odczytów obu łańcuchów naraz, od pytania do końca sprawdzenia dowodu; następne czekają.
pub const READS_AT_ONCE: usize = 32;

/// Najwięcej odczytów naraz dla programu obok strażnika ([`crate::local`]): po połowie na zasoby,
/// które daje sama aura, i na miejsca usług, które zaczynają się od węzła Mirrorboards. Milczący
/// węzeł jednego łańcucha nie wstrzymuje więc pytań o drugi. To część [`READS_AT_ONCE`]: miejsce
/// programu pytanie bierze, zanim stanie w kolejce do wspólnych, więc przed dzwoniącymi z sieci stoi
/// w niej najwyżej tyle jego odczytów, a reszta miejsc zostaje dla nich.
pub const PROGRAM_READS: usize = 2 * PROGRAM_READS_OF_EACH;

/// Najwięcej odczytów naraz dla jednego z dwóch pytań programu.
pub const PROGRAM_READS_OF_EACH: usize = 4;

/// Miejsca z [`READS_AT_ONCE`], które odczyt wpisu katalogu dla bramki bierze naraz: jego odpowiedź
/// jest większa od zwykłej, a rachunek pamięci zostaje ten sam. Wpis czyta tylko bramka, która go
/// jeszcze nie dowiodła, więc strażnik i tak wtedy odmawia.
pub const CATALOG_PLACES: usize = CATALOG_READ.div_ceil(READ);

// Większej liczby semafor nie da nigdy: bramka czekałaby bez końca.
const _: () = assert!(CATALOG_PLACES <= READS_AT_ONCE);

/// Najwięcej bajtów odczytów w pamięci jednego korzenia ([`ENTRY_BYTES`] na wpis ponad klucz
/// i wartość); kolejne idą do węzła bez zapisu.
pub const READS_BYTES_PER_ROOT: usize = 1 << 20;

/// Bajty wpisu w pamięci odczytów poza kluczem i wartością.
const ENTRY_BYTES: usize = 128;

/// Najwięcej dzwoniących, których tożsamość i odwołanie strażnik czyta na nowym korzeniu sam.
pub const RECENT_CALLERS: usize = 256;

/// Najwięcej kluczy jednej tożsamości wśród [`RECENT_CALLERS`], żeby jedna nie wyparła reszty.
const RECENT_KEYS_PER_IDENTITY: usize = 4;

/// Tak długo po ostatnim wywołaniu strażnik jeszcze czyta dzwoniącego na nowym korzeniu.
const RECENT_FOR: Duration = Duration::from_secs(60);

/// Wartość klucza z dowodem; `None`, gdy dowód dowodzi, że klucza nie ma.
pub(crate) type Value = Option<Bytes>;

/// Wynik jednego odczytu dla wszystkich, którzy na niego czekają.
type Read = Result<Value, LedgerError>;

/// Odczyty magazynu tożsamości sprawdzone na jednym korzeniu i te, które właśnie trwają.
#[derive(Default)]
pub(crate) struct Reads {
    known: Mutex<Known>,
    running: Mutex<HashMap<Vec<u8>, WeakShared<BoxFuture<'static, Read>>>>,
}

#[derive(Default)]
struct Known {
    values: HashMap<Vec<u8>, Value>,
    bytes: usize,
}

impl Reads {
    /// Zapamiętana wartość klucza `key`.
    pub(crate) fn known(&self, key: &[u8]) -> Option<Value> {
        self.known
            .lock()
            .expect("the reads lock is not poisoned")
            .values
            .get(key)
            .cloned()
    }

    /// Zapamiętuje `value` pod kluczem `key`, gdy się mieści.
    pub(crate) fn keep(&self, key: &[u8], value: &Value) {
        let bytes = ENTRY_BYTES + key.len() + value.as_ref().map_or(0, Bytes::len);
        let mut known = self.known.lock().expect("the reads lock is not poisoned");
        if known.bytes + bytes <= READS_BYTES_PER_ROOT && !known.values.contains_key(key) {
            known.bytes += bytes;
            known.values.insert(key.to_vec(), value.clone());
        }
    }

    /// Wynik trwającego odczytu klucza `key`, a gdy żaden nie trwa, odczytu `start`. Odczyt posuwa
    /// każdy, kto czeka; porzucony przez wszystkich znika.
    pub(crate) async fn join(
        &self,
        key: &[u8],
        start: impl FnOnce() -> BoxFuture<'static, Read>,
    ) -> Read {
        let read: Shared<_> = {
            let mut running = self
                .running
                .lock()
                .expect("the running reads lock is not poisoned");
            match running.get(key).and_then(WeakShared::upgrade) {
                Some(read) => read,
                None => {
                    running.retain(|_, read| read.upgrade().is_some());
                    let read = start().shared();
                    if let Some(weak) = read.downgrade() {
                        running.insert(key.to_vec(), weak);
                    }
                    read
                }
            }
        };
        read.await
    }
}

/// Ostatni dzwoniący, których podpis przeszedł, od najnowszego.
#[derive(Default)]
pub(crate) struct Recent(Mutex<Vec<Seen>>);

struct Seen {
    identity: u64,
    key: Vec<u8>,
    at: Instant,
}

impl Recent {
    /// Zapisuje, że podpis klucza `key` tożsamości `identity` przeszedł teraz.
    pub(crate) fn note(&self, identity: u64, key: &[u8]) {
        let mut seen = self.lock();
        seen.retain(|seen| {
            seen.at.elapsed() < RECENT_FOR && !(seen.identity == identity && seen.key == key)
        });
        let of_identity: Vec<usize> = (0..seen.len())
            .filter(|&index| seen[index].identity == identity)
            .collect();
        if of_identity.len() >= RECENT_KEYS_PER_IDENTITY {
            seen.remove(of_identity[of_identity.len() - 1]);
        }
        seen.truncate(RECENT_CALLERS - 1);
        seen.insert(
            0,
            Seen {
                identity,
                key: key.to_vec(),
                at: Instant::now(),
            },
        );
    }

    /// Tożsamości z kluczami, od ostatnio widzianej.
    pub(crate) fn list(&self) -> Vec<(u64, Vec<u8>)> {
        self.lock()
            .iter()
            .filter(|seen| seen.at.elapsed() < RECENT_FOR)
            .map(|seen| (seen.identity, seen.key.clone()))
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Seen>> {
        self.0
            .lock()
            .expect("the recent callers lock is not poisoned")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::FutureExt as _;

    use super::{Bytes, LedgerError, READS_BYTES_PER_ROOT, RECENT_CALLERS, Reads, Recent};

    /// Ten, kto zaczął odczyt, może odejść: drugi dostaje wynik tego samego odczytu.
    #[tokio::test]
    async fn a_read_outlives_the_one_who_started_it() {
        let reads = Arc::new(Reads::default());
        let started = Arc::new(AtomicUsize::new(0));
        let (answer, answered) = tokio::sync::oneshot::channel::<()>();
        let answered = answered.shared();
        let join = || {
            let (reads, started) = (Arc::clone(&reads), Arc::clone(&started));
            let answered = answered.clone();
            tokio::spawn(async move {
                reads
                    .join(b"key", || {
                        started.fetch_add(1, Ordering::SeqCst);
                        async move {
                            answered.await.unwrap();
                            Ok(Some(Bytes::from_static(b"value")))
                        }
                        .boxed()
                    })
                    .await
            })
        };
        let first = join();
        tokio::task::yield_now().await;
        let second = join();
        tokio::task::yield_now().await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        answer.send(()).unwrap();
        assert_eq!(
            second.await.unwrap(),
            Ok(Some(Bytes::from_static(b"value")))
        );
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    /// Odczyt, na który nikt nie czeka, znika, a błąd nie zostaje dla następnego.
    #[tokio::test]
    async fn an_abandoned_read_ends_and_an_error_does_not_stay() {
        let reads = Reads::default();
        let alive = Arc::new(());
        let held = Arc::clone(&alive);
        let pending = async move {
            let _held = held;
            std::future::pending().await
        };
        assert!(
            reads
                .join(b"key", || pending.boxed())
                .now_or_never()
                .is_none()
        );
        assert_eq!(Arc::strong_count(&alive), 1);

        let failed = Err(LedgerError("no answer".to_owned()));
        let answer = failed.clone();
        assert_eq!(
            reads.join(b"key", || async { answer }.boxed()).await,
            failed
        );
        assert_eq!(
            reads.join(b"key", || async { Ok(None) }.boxed()).await,
            Ok(None)
        );
        assert_eq!(reads.known(b"key"), None);
    }

    #[test]
    fn the_memory_of_a_root_is_bounded_in_bytes() {
        let reads = Reads::default();
        let value = Some(Bytes::from(vec![0; READS_BYTES_PER_ROOT / 4]));
        for key in 0..8_u8 {
            reads.keep(&[key], &value);
        }
        let kept = (0..8_u8).filter(|key| reads.known(&[*key]).is_some());
        assert_eq!(kept.count(), 3);
    }

    #[test]
    fn the_recent_callers_are_bounded_and_one_identity_has_a_few_keys() {
        let recent = Recent::default();
        recent.note(1, b"a");
        for key in 0..200_u8 {
            recent.note(2, &[key]);
        }
        let list = recent.list();
        assert_eq!(list.len(), 5);
        assert_eq!(list[0], (2, vec![199]));
        assert_eq!(list[4], (1, b"a".to_vec()));
        // Ponowny podpis przenosi dzwoniącego na początek, bez drugiego wpisu.
        recent.note(1, b"a");
        assert_eq!(recent.list()[0], (1, b"a".to_vec()));
        assert_eq!(recent.list().len(), 5);

        for identity in 0..1000 {
            recent.note(identity, b"key");
        }
        let list = recent.list();
        assert_eq!(list.len(), RECENT_CALLERS);
        assert_eq!(list[0].0, 999);
    }
}
