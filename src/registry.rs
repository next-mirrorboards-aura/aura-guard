//! Rejestr odpowiedzi w locie i ich ponowna ocena (FW-262). Każda odpowiedź, którą strażnik
//! przekazuje, ma wpis z faktami oceny: usługa, dzwoniący i ścieżka. Gdy migawka zmienia bramkę
//! albo kończy życie, rejestr ocenia wpisy jeszcze raz. Odpowiedź, która już nie przechodzi,
//! dostaje werdykt, a jej ciało ([`crate::response`]) budzi się i ją kończy.
//!
//! Odpowiedzi żyją tylko w obsłudze ([`Stage::Serving`]): gdy strażnik przechodzi w odmowę,
//! rejestr zamyka każdą z odmową [`Reason::NotServing`] od razu, nie przy następnej migawce
//! (N1 przeglądu kodu K17 S3), a poza obsługą nie wpisuje nowych.
//!
//! Wpis powstaje przed przekazaniem, pod tą samą blokadą co ponowna ocena. Wywołanie ocenione na
//! bramce innej epoki niż bieżąca rejestr ocenia od razu przy wpisie, a zmiana bramki po wpisie
//! obejmuje i jego. Wpisów jest najwyżej tyle, ile miejsc wywołań w locie: wpis powstaje po
//! zajęciu miejsca i znika przed jego zwolnieniem.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::watch;

use crate::gate::{self, GateState};
use crate::ledger::Published;
use crate::refusal::{Reason, Refusal};
use crate::stage::Stage;

/// Najdłuższa przerwa między ocenami bez zmiany migawki: koniec życia mija też na zegarze
/// strażnika, a skoku zegara nie zapowiada żadne zdarzenie.
pub(crate) const REVIEW_TICK: Duration = Duration::from_secs(1);

/// Fakty, na których strażnik ocenił wywołanie, i epoka bramki tej oceny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Judged {
    /// Epoka bramki, na której wywołanie przeszło.
    pub epoch: u64,
    /// Numer tożsamości usługi z widoku wywołania.
    pub service: u64,
    /// Numer tożsamości dzwoniącego.
    pub number: u64,
    /// Numer właściciela dzwoniącego; 0 dla tożsamości najwyższego poziomu.
    pub owner: u64,
    /// Ścieżka żądania, ta sama, którą strażnik przekazuje usłudze.
    pub path: String,
}

/// Odpowiedź w locie: fakty, werdykt i budzik tego, kto na nią czeka.
#[derive(Debug)]
pub(crate) struct Open {
    judged: Judged,
    state: Mutex<OpenState>,
}

#[derive(Debug, Default)]
struct OpenState {
    verdict: Option<Refusal>,
    waker: Option<Waker>,
    reaper: Option<Reaper>,
}

/// Co zwolnić po werdykcie, także gdy nikt nie czyta odpowiedzi, i po jakim czasie.
struct Reaper {
    after: Duration,
    reap: Box<dyn FnOnce() + Send>,
}

impl std::fmt::Debug for Reaper {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Reaper")
            .field("after", &self.after)
            .finish_non_exhaustive()
    }
}

impl Reaper {
    /// Zwalnia po `after` w osobnym zadaniu: werdykt nie czeka na dzwoniącego.
    fn start(self) {
        tokio::spawn(async move {
            tokio::time::sleep(self.after).await;
            (self.reap)();
        });
    }
}

impl Open {
    /// Werdykt, gdy odpowiedź już nie przechodzi. Bez werdyktu zapamiętuje budzik `waker`,
    /// który werdykt obudzi; oba są pod jedną blokadą, więc werdykt po tym pytaniu nie przepada.
    pub(crate) fn verdict(&self, waker: &Waker) -> Option<Refusal> {
        let mut state = self.state.lock().expect("the open lock is not poisoned");
        if state.verdict.is_none()
            && !state
                .waker
                .as_ref()
                .is_some_and(|known| known.will_wake(waker))
        {
            state.waker = Some(waker.clone());
        }
        state.verdict.clone()
    }

    /// Czeka na werdykt.
    pub(crate) fn closed(&self) -> Closed<'_> {
        Closed(self)
    }

    /// Po werdykcie i czasie `after` woła `reap`, nawet gdy odpowiedzi nikt nie odbiera (np.
    /// dzwoniący nie otwiera okna HTTP/2): strażnik nie trzyma wtedy miejsca ani strumienia
    /// usługi dłużej niż łagodny koniec. Werdykt już jest: odlicza od razu.
    pub(crate) fn reap_after_verdict(&self, after: Duration, reap: Box<dyn FnOnce() + Send>) {
        let reaper = Reaper { after, reap };
        let mut state = self.state.lock().expect("the open lock is not poisoned");
        if state.verdict.is_some() {
            drop(state);
            reaper.start();
        } else {
            state.reaper = Some(reaper);
        }
    }

    fn close(&self, refusal: Refusal) {
        let mut state = self.state.lock().expect("the open lock is not poisoned");
        if state.verdict.is_some() {
            return;
        }
        state.verdict = Some(refusal);
        let waker = state.waker.take();
        let reaper = state.reaper.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        if let Some(reaper) = reaper {
            reaper.start();
        }
    }

    fn has_verdict(&self) -> bool {
        self.state
            .lock()
            .expect("the open lock is not poisoned")
            .verdict
            .is_some()
    }
}

/// Werdykt odpowiedzi, na który strażnik czeka razem z nagłówkami usługi.
pub(crate) struct Closed<'a>(&'a Open);

impl Future for Closed<'_> {
    type Output = Refusal;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Refusal> {
        match self.0.verdict(context.waker()) {
            Some(refusal) => Poll::Ready(refusal),
            None => Poll::Pending,
        }
    }
}

/// Rejestr odpowiedzi w locie strażnika.
#[derive(Debug)]
pub(crate) struct Registry {
    published: watch::Receiver<Option<Published>>,
    stage: watch::Receiver<Stage>,
    entries: Mutex<Entries>,
}

#[derive(Debug, Default)]
struct Entries {
    next: u64,
    open: HashMap<u64, Arc<Open>>,
    /// Epoka bramki ostatniej pełnej oceny; `None` przed pierwszą.
    reviewed: Option<Option<u64>>,
}

/// Wpis odpowiedzi w rejestrze; znika razem z nim.
#[derive(Debug)]
pub(crate) struct Ticket {
    registry: Arc<Registry>,
    id: u64,
    open: Arc<Open>,
}

impl Ticket {
    /// Odpowiedź tego wpisu.
    pub(crate) fn open(&self) -> &Open {
        &self.open
    }

    /// Odpowiedź tego wpisu, także po jego zwolnieniu.
    pub(crate) fn shared(&self) -> Arc<Open> {
        Arc::clone(&self.open)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.registry
            .entries
            .lock()
            .expect("the registry lock is not poisoned")
            .open
            .remove(&self.id);
    }
}

impl Registry {
    /// Rejestr ocen na migawkach z `published`, odpowiedzi tylko w obsłudze ze `stage`.
    pub(crate) fn new(
        published: watch::Receiver<Option<Published>>,
        stage: watch::Receiver<Stage>,
    ) -> Arc<Self> {
        Arc::new(Self {
            published,
            stage,
            entries: Mutex::new(Entries::default()),
        })
    }

    /// Wpis odpowiedzi wywołania ocenionego jako `judged`. Odmowa poza obsługą, gdy nie ma
    /// żywej migawki albo gdy bieżąca migawka ma inną epokę bramki i wywołanie na niej nie
    /// przechodzi.
    pub(crate) fn enter(self: &Arc<Self>, judged: Judged) -> Result<Ticket, Refusal> {
        let mut entries = self
            .entries
            .lock()
            .expect("the registry lock is not poisoned");
        // Pod blokadą wpisów: przejście w odmowę po tym sprawdzeniu zamknie i ten wpis.
        if let Some(refusal) = not_serving(&self.stage.borrow()) {
            return Err(refusal);
        }
        let published = self.published.borrow().clone();
        let current = published.as_ref().map(|published| published.gate.epoch());
        if current == Some(judged.epoch) {
            alive(published.as_ref())?;
        } else {
            judge(published.as_ref(), &judged)?;
        }
        let id = entries.next;
        entries.next += 1;
        let open = Arc::new(Open {
            judged,
            state: Mutex::new(OpenState::default()),
        });
        entries.open.insert(id, Arc::clone(&open));
        Ok(Ticket {
            registry: Arc::clone(self),
            id,
            open,
        })
    }

    /// Ocenia jeszcze raz każdą odpowiedź bez werdyktu, gdy bieżąca migawka ma inną epokę bramki
    /// niż przy ostatniej ocenie albo nie żyje.
    #[cfg(test)]
    pub(crate) fn review(&self) {
        let published = self.published.borrow().clone();
        self.review_on(published);
    }

    /// Ocena na migawce `published`; poza obsługą zamyka wszystko.
    fn review_on(&self, published: Option<Published>) {
        let mut entries = self
            .entries
            .lock()
            .expect("the registry lock is not poisoned");
        if let Some(refusal) = not_serving(&self.stage.borrow()) {
            for open in entries.open.values() {
                if !open.has_verdict() {
                    open.close(refusal.clone());
                }
            }
            return;
        }
        let current = published.as_ref().map(|published| published.gate.epoch());
        if entries.reviewed == Some(current) && alive(published.as_ref()).is_ok() {
            return;
        }
        entries.reviewed = Some(current);
        for open in entries.open.values() {
            if open.has_verdict() {
                continue;
            }
            if let Err(refusal) = judge(published.as_ref(), &open.judged) {
                open.close(refusal);
            }
        }
    }

    /// Ocenia jeszcze raz przy każdej nowej migawce i każdej zmianie stanu strażnika, w chwili
    /// końca życia migawki na zegarze monotonicznym i co [`REVIEW_TICK`]; kończy się, gdy ledger
    /// przestaje publikować.
    pub(crate) async fn keep_reviewing(self: Arc<Self>) {
        let mut published = self.published.clone();
        let mut stage = self.stage.clone();
        loop {
            // Ocena dokładnie tej migawki, którą odbiornik oznaczył jako widzianą: następna
            // obudzi `changed`, więc żadna nie przepada do najbliższego taktu.
            let current = published.borrow_and_update().clone();
            let tick = tokio::time::Instant::now() + REVIEW_TICK;
            // Po końcu życia migawki tylko co [`REVIEW_TICK`]: chwila końca już minęła.
            let wake = current
                .as_ref()
                .filter(|published| !published.passed())
                .map_or(tick, |published| {
                    tick.min(tokio::time::Instant::from_std(published.expires.deadline()))
                });
            stage.mark_unchanged();
            self.review_on(current);
            tokio::select! {
                changed = published.changed() => if changed.is_err() {
                    return;
                },
                // Bez nadawcy stanu (koniec życia strażnika) zostaje ostatni stan i takt.
                Ok(()) = stage.changed() => {}
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }
}

/// Odmowa odpowiedzi poza obsługą: [`Reason::NotServing`] ze szczegółem stanu bez powodu (N2).
fn not_serving(stage: &Stage) -> Option<Refusal> {
    stage
        .refusal()
        .map(|detail| Refusal::new(Reason::NotServing, detail))
}

/// Jedyne miejsce decyzji o odpowiedzi w locie: przechodzi na migawce `published` albo odmowa,
/// którą strażnik ją kończy. Te same kroki co bramka w [`crate::check::before_body`].
fn judge(published: Option<&Published>, judged: &Judged) -> Result<(), Refusal> {
    let published = alive(published)?;
    let ready = match published.gate.state() {
        GateState::Ready(ready) => ready,
        GateState::Unready(unready) => {
            return Err(Refusal::new(Reason::PolicyUnavailable, unready.to_string()));
        }
    };
    if ready.service != judged.service {
        return Err(on_stale());
    }
    gate::admits(ready, judged.number, judged.owner, &judged.path)
        .map_err(|denied| Refusal::new(Reason::PolicyDenied, denied.to_string()))
}

/// Żywa migawka albo [`on_stale`].
fn alive(published: Option<&Published>) -> Result<&Published, Refusal> {
    published
        .filter(|published| !published.passed())
        .ok_or_else(on_stale)
}

/// Odmowa odpowiedzi, której strażnik nie umie już ocenić: nie ma żywej migawki (aura stoi
/// dłużej niż limit wieku albo udowodniła stan bez korzenia) albo bramka mówi o innej usłudze.
/// Polityka za stara to odmowa (FW-256), z tym samym powodem co nowe wywołanie w tym stanie
/// (stan przejściowy, ponowienie ma sens); stan aury za stary zamyka strumienie (FW-283).
fn on_stale() -> Refusal {
    Refusal::new(
        Reason::ChainUnavailable,
        "the Mirrorboards chain did not answer",
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::SystemTime;

    use aura_policy::Policies;

    use super::*;
    use crate::gate::{Bound, Gate, Ready, Unready};
    use crate::ledger::Expiry;

    /// Kanoniczna polityka 1 przestrzeni 1 w wersji 1 z jedną regułą `rule`.
    fn policies(rule: &[u8]) -> Arc<Policies> {
        let mut content = vec![
            0x08,
            0x01,
            0x10,
            0x01,
            0x18,
            0x01,
            0x22,
            u8::try_from(rule.len()).unwrap(),
        ];
        content.extend_from_slice(rule);
        Arc::new(Policies::decode(&[&content]).unwrap())
    }

    /// Zgoda na wywołanie każdej metody dla każdego.
    pub(crate) const ALLOW_ANYONE: &[u8] = &[0x08, 0x01, 0x2a, 0x00, 0x32, 0x02, 0x12, 0x00];

    /// Zgoda na wywołanie każdej metody dla przestrzeni 99.
    pub(crate) const ALLOW_NAMESPACE_99: &[u8] = &[
        0x08, 0x01, 0x1a, 0x03, 0x0a, 0x01, 99, 0x32, 0x02, 0x12, 0x00,
    ];

    /// Gotowa bramka usługi 2 z polityką o regule `rule`.
    pub(crate) fn ready(rule: &[u8]) -> GateState {
        GateState::Ready(Ready {
            service: 2,
            pin_sequence: 1,
            policy: 1,
            version: 1,
            hash: [0; 32],
            policies: policies(rule),
        })
    }

    /// Migawka w epoce `epoch` w stanie `state`, która żyje jeszcze `life`.
    pub(crate) fn published(epoch: u64, state: GateState, life: Duration) -> Option<Published> {
        let now = i128::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap();
        let life = i128::try_from(life.as_nanos()).unwrap();
        Some(Published {
            gate: Arc::new(Gate::new(epoch, state, Bound::Ours { sequence: 1 })),
            expires: Expiry::new(now + life, now),
            clock: Arc::new(SystemTime::now),
        })
    }

    /// Wywołanie `say` dzwoniącego `number` z przestrzeni `owner`, ocenione w epoce `epoch`.
    pub(crate) fn judged(epoch: u64, number: u64, owner: u64) -> Judged {
        Judged {
            epoch,
            service: 2,
            number,
            owner,
            path: "/xboards.echo.v1.Echo/Say".to_owned(),
        }
    }

    const LONG: Duration = Duration::from_secs(3600);

    /// Stan obsługi strażnika, bez nadawcy.
    pub(crate) fn serving() -> watch::Receiver<Stage> {
        watch::channel(Stage::Serving {
            instance: [0; 16],
            token: korea::caller::GuardToken::from_bytes(&[7; 32]),
        })
        .1
    }

    fn verdict(ticket: &Ticket) -> Option<Reason> {
        ticket
            .open()
            .verdict(std::task::Waker::noop())
            .map(|refusal| refusal.reason())
    }

    pub(crate) fn len(registry: &Registry) -> usize {
        registry.entries.lock().unwrap().open.len()
    }

    /// Wywołanie ocenione na bieżącej epoce wchodzi bez drugiej oceny; ocenione na innej
    /// albo bez żywej migawki rejestr ocenia od razu.
    #[test]
    fn an_entry_of_another_epoch_is_judged_at_once() {
        let (sender, receiver) = watch::channel(published(3, ready(ALLOW_NAMESPACE_99), LONG));
        let registry = Registry::new(receiver, serving());

        // Ta sama epoka: ocena z `before_body` stoi (tu polityka nie wpuściłaby dzwoniącego).
        let ticket = registry.enter(judged(3, 7, 5)).unwrap();
        assert_eq!(len(&registry), 1);
        drop(ticket);
        assert_eq!(len(&registry), 0);

        let refused = |judged: Judged| registry.enter(judged).unwrap_err().reason();
        assert_eq!(refused(judged(2, 7, 5)), Reason::PolicyDenied);
        registry.enter(judged(2, 100, 99)).unwrap();
        let mut other = judged(2, 100, 99);
        other.service = 6;
        assert_eq!(refused(other), Reason::ChainUnavailable);

        sender.send_replace(published(4, GateState::Unready(Unready::Unpinned), LONG));
        assert_eq!(refused(judged(3, 100, 99)), Reason::PolicyUnavailable);
        sender.send_replace(published(4, ready(ALLOW_ANYONE), Duration::ZERO));
        assert_eq!(refused(judged(4, 7, 5)), Reason::ChainUnavailable);
        sender.send_replace(None);
        assert_eq!(refused(judged(4, 7, 5)), Reason::ChainUnavailable);
        assert_eq!(len(&registry), 0);
    }

    /// Ponowna ocena zamyka tylko odpowiedzi, których nowa bramka nie wpuszcza, i tylko przy
    /// nowej epoce albo bez żywej migawki.
    #[test]
    fn a_review_closes_what_the_new_gate_does_not_let_in() {
        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, serving());
        let member = registry.enter(judged(1, 100, 99)).unwrap();
        let other = registry.enter(judged(1, 7, 5)).unwrap();

        registry.review();
        assert_eq!((verdict(&member), verdict(&other)), (None, None));

        sender.send_replace(published(2, ready(ALLOW_NAMESPACE_99), LONG));
        registry.review();
        assert_eq!(
            (verdict(&member), verdict(&other)),
            (None, Some(Reason::PolicyDenied))
        );

        // Wywołanie wpisane w bieżącej epoce bez drugiej oceny: ta sama epoka go nie ocenia...
        let late = registry.enter(judged(2, 8, 5)).unwrap();
        registry.review();
        assert_eq!(verdict(&late), None);
        // ...a nowa już tak; werdykt raz dany się nie zmienia.
        sender.send_replace(published(3, GateState::Unready(Unready::Unpinned), LONG));
        registry.review();
        assert_eq!(
            (verdict(&member), verdict(&other), verdict(&late)),
            (
                Some(Reason::PolicyUnavailable),
                Some(Reason::PolicyDenied),
                Some(Reason::PolicyUnavailable)
            )
        );
    }

    /// Ponowna ocena idzie sama: przy nowej migawce, przy stanie bez korzenia i w chwili końca
    /// życia migawki, i budzi tego, kto czeka na werdykt.
    /// Zwolnienie po werdykcie: odliczanie od werdyktu, także gdy werdykt był już przed
    /// zgłoszeniem, a bez werdyktu nic się nie zwalnia.
    #[tokio::test(start_paused = true)]
    async fn what_an_answer_holds_is_released_after_its_verdict() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, serving());
        let reaped = Arc::new(AtomicUsize::new(0));
        let reap = || {
            let reaped = Arc::clone(&reaped);
            Box::new(move || {
                reaped.fetch_add(1, Ordering::SeqCst);
            })
        };
        let after = Duration::from_secs(1);

        let open = registry.enter(judged(1, 7, 5)).unwrap();
        open.open().reap_after_verdict(after, reap());
        tokio::time::sleep(after * 3).await;
        assert_eq!(
            reaped.load(Ordering::SeqCst),
            0,
            "no verdict, nothing released"
        );

        sender.send_replace(published(2, GateState::Unready(Unready::Unpinned), LONG));
        registry.review();
        tokio::time::sleep(after / 2).await;
        assert_eq!(reaped.load(Ordering::SeqCst), 0, "not before its time");
        tokio::time::sleep(after).await;
        assert_eq!(reaped.load(Ordering::SeqCst), 1);

        // Werdykt już jest: odliczanie zaczyna się przy zgłoszeniu.
        open.open().reap_after_verdict(after, reap());
        tokio::time::sleep(after / 2).await;
        assert_eq!(reaped.load(Ordering::SeqCst), 1);
        tokio::time::sleep(after).await;
        assert_eq!(reaped.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_registry_reviews_on_its_own_and_wakes_who_waits() {
        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, serving());
        let reviewing = tokio::spawn(Arc::clone(&registry).keep_reviewing());
        let patience = Duration::from_secs(5);

        let ticket = registry.enter(judged(1, 7, 5)).unwrap();
        sender.send_replace(published(2, ready(ALLOW_NAMESPACE_99), LONG));
        let refusal = tokio::time::timeout(patience, ticket.open().closed())
            .await
            .expect("a new gate closes the answer");
        assert_eq!(refusal.reason(), Reason::PolicyDenied);

        let ticket = registry.enter(judged(2, 100, 99)).unwrap();
        sender.send_replace(None);
        let refusal = tokio::time::timeout(patience, ticket.open().closed())
            .await
            .expect("a proven state without a root closes the answer");
        assert_eq!(refusal.reason(), Reason::ChainUnavailable);

        // Koniec życia na zegarze monotonicznym: wyraźnie przed [`REVIEW_TICK`], który sam by tu
        // zdążył tuż przed sekundą.
        sender.send_replace(published(
            3,
            ready(ALLOW_ANYONE),
            Duration::from_millis(100),
        ));
        let ticket = registry.enter(judged(3, 7, 5)).unwrap();
        let started = std::time::Instant::now();
        let refusal = tokio::time::timeout(patience, ticket.open().closed())
            .await
            .expect("the end of the snapshot closes the answer");
        assert_eq!(refusal.reason(), Reason::ChainUnavailable);
        assert!(
            started.elapsed() < REVIEW_TICK / 2,
            "{:?}",
            started.elapsed()
        );

        drop(sender);
        tokio::time::timeout(patience, reviewing)
            .await
            .expect("the review ends with the ledger")
            .unwrap();
    }

    /// Przejście w odmowę zamyka od razu każdą odpowiedź w locie z [`Reason::NotServing`]
    /// i szczegółem bez powodu, a poza obsługą rejestr nie wpisuje nowych (N1 przeglądu S3).
    /// Czas stoi: werdykt przed [`REVIEW_TICK`] mogło dać tylko przebudzenie zmianą stanu, gdy
    /// ocena czekała już w `select!` (M2 przeglądu kodu S4).
    #[tokio::test(start_paused = true)]
    async fn refusing_closes_every_answer_at_once() {
        let (_sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let (stage, stage_seen) = watch::channel(Stage::AwaitingSecrets);
        let registry = Registry::new(receiver, stage_seen);
        let refused = registry.enter(judged(1, 7, 5)).unwrap_err();
        assert_eq!(refused.reason(), Reason::NotServing);

        stage.send_replace(Stage::Serving {
            instance: [0; 16],
            token: korea::caller::GuardToken::from_bytes(&[7; 32]),
        });
        let reviewing = tokio::spawn(Arc::clone(&registry).keep_reviewing());
        let first = registry.enter(judged(1, 7, 5)).unwrap();
        let second = registry.enter(judged(1, 100, 99)).unwrap();
        // Jeden wątek: ocena biegnie do pierwszego `select!`, zanim test pójdzie dalej.
        tokio::task::yield_now().await;
        assert_eq!((verdict(&first), verdict(&second)), (None, None));
        let started = tokio::time::Instant::now();
        stage.send_replace(Stage::Refusing {
            reason: "the secret path /var/lib/x".to_owned(),
        });
        for ticket in [&first, &second] {
            // Bez czekania na takt: przejście samo budzi ocenę.
            let refusal = tokio::time::timeout(REVIEW_TICK / 2, ticket.open().closed())
                .await
                .expect("refusing closes the answer at once");
            assert_eq!(refusal.reason(), Reason::NotServing);
            assert!(!format!("{refusal:?}").contains("/var/lib"), "{refusal:?}");
        }
        assert!(started.elapsed() < REVIEW_TICK / 2);
        let refused = registry.enter(judged(1, 7, 5)).unwrap_err();
        assert_eq!(refused.reason(), Reason::NotServing);
        reviewing.abort();
    }
}
