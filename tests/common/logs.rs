//! Dziennik strażnika w teście.

use std::cell::RefCell;
use std::sync::{Arc, Mutex, Once};

thread_local! {
    /// Dziennik testu, który biegnie na tym wątku; `None`, gdy test go nie czyta.
    static LOGS: RefCell<Option<Logs>> = const { RefCell::new(None) };
}

/// Dziennik `tracing` testu w pamięci, bez kolorów.
///
/// Odbiorca jest jeden na cały program i stoi, zanim ruszy pierwszy strażnik ([`Logs::install`]). `tracing`
/// pamięta dla całego procesu, czy ktoś słucha danego miejsca w kodzie, a pyta o to raz, na wątku, który
/// doszedł tam pierwszy: przy odbiorcy jednego wątku drugi test mógłby odebrać mu wiersze.
#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<u8>>>);

/// Koniec zbierania dziennika testu.
pub struct Capture;

impl Drop for Capture {
    fn drop(&mut self) {
        LOGS.take();
    }
}

/// Pisze do dziennika testu, który biegnie na tym wątku.
struct Written;

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGS.with_borrow(|logs| {
            if let Some(logs) = logs {
                logs.0.lock().unwrap().extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    /// Stawia odbiorcę programu; następne wywołania czekają, aż stanie, i nic nie robią.
    pub fn install() {
        static INSTALLED: Once = Once::new();
        INSTALLED.call_once(|| {
            let collector = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(|| Written)
                .finish();
            tracing::subscriber::set_global_default(collector).unwrap();
        });
    }

    /// Zbiera dziennik wątku testu do końca [`Capture`] (test tokio biegnie na jednym wątku).
    pub fn capture(&self) -> Capture {
        Self::install();
        LOGS.set(Some(self.clone()));
        Capture
    }

    /// Ile razy dziennik ma `text`.
    pub fn count(&self, text: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .matches(text)
            .count()
    }
}
