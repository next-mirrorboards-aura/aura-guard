//! Czy usługa za strażnikiem przyjmuje połączenie (K18.7 §3, pole `service_listens` widoku).
//!
//! Strażnik sprawdza to sam, co [`PERIOD`], próbą połączenia TCP z adresem usługi w czasie
//! [`CONNECT_TIMEOUT`], i nigdy na żądanie: pytanie o widok czyta ostatni wynik, więc nikt z
//! zewnątrz nie każe strażnikowi otwierać połączeń z usługą częściej. Wynik zmienia się tylko po
//! próbie, a przed pierwszą próbą usługa nie słucha.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

/// Odstęp między próbami połączenia z usługą.
pub const PERIOD: Duration = Duration::from_secs(1);

/// Najdłuższa jedna próba połączenia: usługa, która nie przyjmuje połączenia w tym czasie, nie
/// słucha.
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

/// Zaczyna sprawdzać usługę pod `address` co [`PERIOD`] i podaje wynik ostatniej próby. Sprawdzanie
/// kończy się, gdy ostatni odbiorca zniknie.
///
/// # Panics
///
/// Poza środowiskiem tokio.
pub fn follow(address: SocketAddr) -> watch::Receiver<bool> {
    follow_with(move || listens(address))
}

/// [`follow`] z próbą `attempt` zamiast połączenia TCP.
fn follow_with<A, F>(attempt: A) -> watch::Receiver<bool>
where
    A: FnMut() -> F + Send + 'static,
    F: Future<Output = bool> + Send + 'static,
{
    let (sender, receiver) = watch::channel(false);
    tokio::spawn(keep_checking(attempt, sender));
    receiver
}

async fn keep_checking<A, F>(mut attempt: A, sender: watch::Sender<bool>)
where
    A: FnMut() -> F,
    F: Future<Output = bool>,
{
    let mut ticks = tokio::time::interval(PERIOD);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = sender.closed() => return,
            _ = ticks.tick() => {}
        }
        let listens = attempt().await;
        sender.send_if_modified(|seen| {
            let changed = *seen != listens;
            *seen = listens;
            changed
        });
    }
}

/// Jedna próba: czy usługa pod `address` przyjmuje połączenie TCP w [`CONNECT_TIMEOUT`].
async fn listens(address: SocketAddr) -> bool {
    matches!(
        tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    /// Usługa, która zaczyna słuchać, a potem przestaje: wynik idzie za nią w obie strony.
    #[tokio::test]
    async fn the_view_follows_the_service_as_it_starts_and_stops_listening() {
        let address = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let listening = follow(address);
        assert!(!*listening.borrow(), "before any attempt");

        // Limit tylko kończy zawieszony test: wynik zmienia się po najbliższej próbie.
        let within = |listens: bool| {
            let mut listening = listening.clone();
            async move {
                tokio::time::timeout(PERIOD * 10, listening.wait_for(|now| *now == listens))
                    .await
                    .unwrap_or_else(|_| panic!("the guard sees listens = {listens}"))
                    .unwrap();
            }
        };
        let listener = TcpListener::bind(address).await.unwrap();
        within(true).await;

        drop(listener);
        within(false).await;
    }

    /// Próba, która liczy się w `attempts` i daje `answer`.
    fn counted(
        attempts: &Arc<AtomicUsize>,
        answer: bool,
    ) -> impl FnMut() -> std::future::Ready<bool> + Send + 'static {
        let attempts = Arc::clone(attempts);
        move || {
            attempts.fetch_add(1, Ordering::SeqCst);
            std::future::ready(answer)
        }
    }

    /// Nikt nie pyta o widok, a strażnik i tak sprawdza usługę raz na [`PERIOD`]; czytanie wyniku
    /// niczego nie sprawdza.
    #[tokio::test(start_paused = true)]
    async fn the_guard_checks_on_its_own_once_a_period_and_never_when_asked() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut listening = follow_with(counted(&attempts, true));
        listening.wait_for(|listens| *listens).await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        for _ in 0..100 {
            assert!(*listening.borrow_and_update());
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "reading checks nothing");

        // Trzy okresy i chwila: próba na końcu trzeciego okresu już się odbyła.
        tokio::time::sleep(PERIOD * 3 + PERIOD / 2).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }

    /// Bez odbiorców sprawdzanie się kończy.
    #[tokio::test(start_paused = true)]
    async fn checking_ends_with_its_last_receiver() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut listening = follow_with(counted(&attempts, true));
        listening.wait_for(|listens| *listens).await.unwrap();
        drop(listening);

        tokio::time::sleep(PERIOD * 3).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    /// Usługa, która nie przyjmuje połączenia w [`CONNECT_TIMEOUT`], nie słucha: próba nie czeka
    /// dłużej.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_waits_at_most_its_timeout() {
        let address: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let started = tokio::time::Instant::now();
        assert!(!listens(address).await);
        assert!(started.elapsed() <= CONNECT_TIMEOUT);
    }
}
