//! Rejestr odpowiedzi w locie i ich ponowna ocena (FW-262). Każda odpowiedź, którą strażnik
//! przekazuje, ma wpis z faktami oceny: usługa, dzwoniący i ścieżka. Gdy migawka zmienia bramkę
//! albo kończy życie, rejestr ocenia wpisy jeszcze raz. Odpowiedź, która już nie przechodzi,
//! dostaje werdykt, a jej ciało ([`crate::response`]) budzi się i ją kończy.
//!
//! Odpowiedzi żyją tylko w obsłudze ([`Stage::Serving`]): gdy strażnik przechodzi w odmowę,
//! rejestr zamyka każdą z odmową [`Reason::NotServing`] od razu, nie przy następnej migawce
//! (N1 przeglądu kodu K17 S3), a poza obsługą nie wpisuje nowych.
//!
//! Utrata wiązania usługi z tym strażnikiem (FW-316, K18.6) zamyka inaczej: przy przejściu
//! w [`Stage::Unbound`], przy zmianie instancji strażnika albo przy migawce, której wiązanie nie
//! wskazuje instancji wywołania (zanim stan za nią nadąży), strumienie w toku kończą się
//! odmową [`Reason::Moved`] (mogły już zrobić swoje), a wywołania Connect bez strumienia kończą
//! się normalnie: usługa już je wykonuje, a ucięcie dałoby „wynik nieznany” bez powodu.
//! Rozpoznanie strumienia to [`crate::response::streams`]. Nowe wywołanie wchodzi tylko z instancją
//! i wiązaniem bieżącej obsługi i bieżącej migawki.
//!
//! Klucz dzwoniącego może stracić ważność bez zmiany bramki: właściciel go odwołał, wymienił klucz
//! tożsamości albo dzwoniąca usługa się przeniosła. Rejestr sprawdza więc klucze odpowiedzi w toku na
//! każdej nowej migawce ([`Registry::keep_rechecking`]), raz na klucz.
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

use futures::StreamExt;
use tokio::sync::watch;

use mirrorboards_chain_sdk::call::INSTANCE_LENGTH;

use crate::Settings;
use crate::caller::{self, Asked, Credential};
use crate::check::bound_here;
use crate::gate::GateState;
use crate::ledger::{Expiry, Ledger, Published, View};
use aura_chain_sdk::guard::{CATALOG_VERSION_HEADER, Reason};

use crate::refusal::Refusal;
use crate::stage::Stage;
use crate::waiting::Line;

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
    /// Numer właściciela dzwoniącego; 0 dla tożsamości najwyższego poziomu.
    pub owner: u64,
    /// Klucz dzwoniącego z tym, od czego zależy jego ważność.
    pub credential: Arc<Credential>,
    /// Ścieżka żądania, ta sama, którą strażnik przekazuje usłudze.
    pub path: String,
    /// Instancja strażnika, dla której sprawdzono podpis wywołania (FW-321).
    pub instance: [u8; INSTANCE_LENGTH],
    /// Licznik wiązania, do którego należy ta instancja (K18.6).
    pub binding_sequence: u64,
    /// Czy wywołanie to strumień ([`crate::response::streams`]): strumień kończy się przy utracie
    /// wiązania odmową [`Reason::Moved`], a wywołanie Connect bez strumienia biegnie dalej.
    pub streaming: bool,
}

impl Judged {
    /// Czy w chwili `now` (nanosekundy od epoki) trwa okres delegacji, prawostronnie otwarty:
    /// `[not_before, not_after)`. Na łańcuchu nic się wtedy nie zmienia, więc pilnuje tego zegar.
    pub(crate) fn delegated_at(&self, now: i128) -> Result<(), Refusal> {
        if self.credential.kind.ended(now) {
            return Err(Refusal::new(
                Reason::DelegationExpired,
                "the delegation has ended since the call began",
            ));
        }
        Ok(())
    }
}

/// Najwięcej kluczy dzwoniących, o które rejestr pyta łańcuchy naraz.
const CREDENTIALS_AT_ONCE: usize = 16;

/// Odpowiedź w locie: fakty, werdykt i budzik tego, kto na nią czeka.
#[derive(Debug)]
pub(crate) struct Open {
    judged: Judged,
    state: Mutex<OpenState>,
}

#[derive(Debug)]
struct OpenState {
    /// Koniec życia ostatniej migawki, na której klucz dzwoniącego był dobry.
    proven: Expiry,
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

    /// Klucz dzwoniącego jest dobry na migawce, która żyje do `proven`.
    fn prove(&self, proven: Expiry) {
        self.state
            .lock()
            .expect("the open lock is not poisoned")
            .proven = proven;
    }

    fn proven(&self) -> Expiry {
        self.state
            .lock()
            .expect("the open lock is not poisoned")
            .proven
            .clone()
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
    /// Wersja katalogu, którą strażnik obsługuje: nagłówek odmowy [`Reason::OtherGuard`].
    catalog_version: u64,
    entries: Mutex<Entries>,
}

/// Na czym rejestr ocenił ostatnio wszystkie odpowiedzi: epoka bramki migawki i instancja
/// bieżącej obsługi.
type Reviewed = (Option<u64>, Option<[u8; INSTANCE_LENGTH]>);

#[derive(Debug, Default)]
struct Entries {
    next: u64,
    open: HashMap<u64, Arc<Open>>,
    /// Ostatnia pełna ocena; `None` przed pierwszą.
    reviewed: Option<Reviewed>,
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
    /// Rejestr ocen na migawkach z `published`, odpowiedzi tylko w obsłudze ze `stage`
    /// strażnika, który obsługuje wersję katalogu `catalog_version`.
    pub(crate) fn new(
        published: watch::Receiver<Option<Published>>,
        stage: watch::Receiver<Stage>,
        catalog_version: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            published,
            stage,
            catalog_version,
            entries: Mutex::new(Entries::default()),
        })
    }

    /// Wpis odpowiedzi wywołania ocenionego jako `judged`, z kluczem sprawdzonym na migawce, która
    /// żyje do `proven`; `None`, gdy bieżąca migawka jest inna: klucz trzeba na niej sprawdzić, zanim
    /// wywołanie wejdzie. Odmowa poza obsługą, dla innej
    /// instancji niż bieżąca ([`Reason::OtherGuard`], przegląd zagrożeń K18.6, 1), gdy nie ma
    /// żywej migawki albo gdy bieżąca migawka ma inną epokę bramki, a wywołanie na niej nie
    /// przechodzi albo jej wiązanie nie wskazuje instancji wywołania.
    pub(crate) fn enter(
        self: &Arc<Self>,
        judged: Judged,
        proven: Expiry,
    ) -> Result<Option<Ticket>, Refusal> {
        let mut entries = self
            .entries
            .lock()
            .expect("the registry lock is not poisoned");
        // Pod blokadą wpisów: przejście w odmowę, utrata wiązania albo nowa instancja po tym
        // sprawdzeniu zamknie i ten wpis.
        match &*self.stage.borrow() {
            Stage::Serving {
                instance, sequence, ..
            } => {
                if *instance != judged.instance || *sequence != judged.binding_sequence {
                    return Err(Refusal::new(
                        Reason::OtherGuard,
                        "the call was signed for another instance of this guard",
                    )
                    .with_header(CATALOG_VERSION_HEADER, self.catalog_version));
                }
            }
            stage => return Err(stage.refused().expect("only serving has no refusal")),
        }
        let published = self.published.borrow().clone();
        // Też pod blokadą wpisów: na migawce, która przyjdzie po tym porównaniu, klucz tego wpisu sprawdzi
        // już rejestr ([`Self::recheck`]).
        if let Some(published) = &published
            && !published.expires.is(&proven)
        {
            return Ok(None);
        }
        let current = published.as_ref().map(|published| published.gate.epoch());
        if current == Some(judged.epoch) {
            alive(published.as_ref())?;
        } else {
            judge(published.as_ref(), &judged)?;
            let published = alive(published.as_ref())?;
            bound_here(
                published.gate.bound(),
                judged.binding_sequence,
                self.catalog_version,
            )?;
        }
        let id = entries.next;
        entries.next += 1;
        let open = Arc::new(Open {
            judged,
            state: Mutex::new(OpenState {
                proven,
                verdict: None,
                waker: None,
                reaper: None,
            }),
        });
        entries.open.insert(id, Arc::clone(&open));
        Ok(Some(Ticket {
            registry: Arc::clone(self),
            id,
            open,
        }))
    }

    /// Ocenia jeszcze raz każdą odpowiedź bez werdyktu, gdy bieżąca migawka ma inną epokę bramki
    /// niż przy ostatniej ocenie albo nie żyje.
    #[cfg(test)]
    pub(crate) fn review(&self) {
        let published = self.published.borrow().clone();
        self.review_on(published);
    }

    /// Ocena na migawce `published`. Poza obsługą i poza [`Stage::Unbound`] zamyka wszystko;
    /// przy utracie wiązania albo nowej instancji zamyka strumienie odmową [`Reason::Moved`],
    /// a wywołania bez strumienia ocenia dalej tylko bramką.
    fn review_on(&self, published: Option<Published>) {
        let mut entries = self
            .entries
            .lock()
            .expect("the registry lock is not poisoned");
        let serving = match &*self.stage.borrow() {
            Stage::Serving { instance, .. } => Some(*instance),
            Stage::Unbound { .. } => None,
            stage => {
                let refusal = stage.refused().expect("only serving has no refusal");
                for open in entries.open.values() {
                    if !open.has_verdict() {
                        open.close(refusal.clone());
                    }
                }
                return;
            }
        };
        // Bez względu na to, czy bramka się zmieniła: klucza po końcu okresu delegacji i klucza, którego od
        // końca życia ostatniej dobrej migawki nie udało się sprawdzić, strażnik nie uznaje dalej.
        if let Some(published) = &published {
            let now = published.now();
            for open in entries.open.values().filter(|open| !open.has_verdict()) {
                if let Err(refusal) = open.judged.delegated_at(now) {
                    open.close(refusal);
                } else if open.proven().passed(now) {
                    open.close(on_stale());
                }
            }
        }
        let current = published.as_ref().map(|published| published.gate.epoch());
        let reviewed = (current, serving);
        if entries.reviewed == Some(reviewed) && alive(published.as_ref()).is_ok() {
            return;
        }
        entries.reviewed = Some(reviewed);
        let live = alive(published.as_ref()).ok();
        for open in entries.open.values() {
            if open.has_verdict() {
                continue;
            }
            if open.judged.streaming && moved(serving, live, &open.judged) {
                open.close(Refusal::moved());
                continue;
            }
            if let Err(refusal) = judge(published.as_ref(), &open.judged) {
                open.close(refusal);
            }
        }
    }

    /// Przy każdej nowej migawce sprawdza na niej klucze dzwoniących odpowiedzi w toku, dopóki ledger
    /// publikuje ([`Self::recheck`]). Osobno od [`Self::keep_reviewing`]: łańcuch, który nie odpowiada, nie
    /// wstrzymuje ocen bramki.
    pub(crate) async fn keep_rechecking<L: Ledger>(
        self: Arc<Self>,
        settings: Settings,
        ledger: Arc<L>,
    ) {
        let mut published = self.published.clone();
        loop {
            published.mark_unchanged();
            self.recheck(&settings, &*ledger).await;
            if published.changed().await.is_err() {
                return;
            }
        }
    }

    /// Sprawdza na bieżącej migawce każdy klucz, który ma odpowiedź w toku, raz na klucz
    /// ([`caller::still`]): zły kończy swoje odpowiedzi odmową, dobry przedłuża je do końca życia tej
    /// migawki. Gdy łańcuch nie odpowie, odpowiedzi żyją do końca życia migawki, na której klucz był
    /// dobry ostatnio.
    async fn recheck<L: Ledger>(&self, settings: &Settings, ledger: &L) {
        // Odpowiedzi przed widokiem: każda weszła na migawce nie nowszej niż ta, na której strażnik ją
        // teraz sprawdza.
        let mut open: HashMap<Asked, Vec<Arc<Open>>> = HashMap::new();
        for entry in self
            .entries
            .lock()
            .expect("the registry lock is not poisoned")
            .open
            .values()
            .filter(|entry| !entry.has_verdict())
        {
            open.entry(entry.judged.credential.asked())
                .or_default()
                .push(Arc::clone(entry));
        }
        if open.is_empty() {
            return;
        }
        let Ok(view) = ledger.view().await else {
            return;
        };
        let expires = view.expires();
        open.retain(|_, answers| {
            answers.retain(|answer| !answer.proven().is(&expires));
            !answers.is_empty()
        });
        futures::stream::iter(open)
            .for_each_concurrent(CREDENTIALS_AT_ONCE, async |(_, answers)| {
                let credential = &answers[0].judged.credential;
                match caller::still(settings, Line::Guard, &view, credential).await {
                    Ok(()) => {
                        for answer in answers {
                            answer.prove(expires.clone());
                        }
                    }
                    Err(refusal) if refusal.reason() == Reason::ChainUnavailable => {}
                    Err(refusal) => {
                        for answer in answers {
                            answer.close(refusal.clone());
                        }
                    }
                }
            })
            .await;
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

/// Czy wywołanie `judged` straciło swoje wiązanie: strażnik nie obsługuje (`serving` to
/// instancja bieżącej obsługi) albo obsługuje inną instancją, albo żywa migawka `live` ma
/// wiązanie, które nie wskazuje instancji wywołania (migawka przed stanem, przegląd zagrożeń
/// K18.6, 1).
fn moved(
    serving: Option<[u8; INSTANCE_LENGTH]>,
    live: Option<&Published>,
    judged: &Judged,
) -> bool {
    serving != Some(judged.instance)
        || live
            .is_some_and(|published| published.gate.bound().ours() != Some(judged.binding_sequence))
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
    if ready.service() != judged.service {
        return Err(on_stale());
    }
    aura_policy::pinned::admits(
        ready,
        judged.credential.identity,
        judged.owner,
        judged.credential.kind.policy(),
        &judged.path,
    )
    .map_err(|denied| Refusal::new(Reason::PolicyDenied, denied.to_string()))
}

/// Żywa migawka albo [`on_stale`]. Próg stanu aury (FW-309, [`Published::live`]) odpowiedzi
/// w locie nie zamyka: wywołanie przeszło na migawce na progu, a próg rośnie tylko przy dostawie
/// sekretów (nowe wywołania odmawia wtedy ledger).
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

    use super::*;
    use crate::gate::{Bound, Gate};
    use crate::ledger::Expiry;
    use aura_policy::pinned::Unready;

    /// Źródło drogi do bramki z jedną polityką: wpis katalogu, przypięcie polityki 1 (licznik 1),
    /// jej głowa w wersji 1 i treść `content` przestrzeni 1.
    struct Fixed {
        content: Vec<u8>,
    }

    impl aura_policy::pinned::Source for Fixed {
        type Error = std::convert::Infallible;

        fn known(&self, _type: &str, _version: u64) -> Option<&aura_policy::pinned::Cataloged> {
            None
        }

        async fn entry(
            &mut self,
            r#type: &str,
            version: u64,
        ) -> Result<Option<Vec<u8>>, Self::Error> {
            use buffa::Message;

            let entry = aura_chain_sdk::proto::aura::catalog::v1::Entry {
                r#type: r#type.to_owned(),
                version,
                publisher: "akash1publisher".to_owned(),
                ..Default::default()
            };
            Ok(Some(entry.encode_to_vec()))
        }

        fn cataloged(&mut self, _cataloged: aura_policy::pinned::Cataloged) {}

        async fn pin(&mut self, _service: u64) -> Result<Option<Vec<u8>>, Self::Error> {
            use buffa::Message;

            let pin = aura_chain_sdk::proto::aura::catalog::v1::Pin {
                policy: 1,
                sequence: 1,
                mirrorboards_chain_id: FIXED_CHAIN.to_owned(),
                client_id: FIXED_CLIENT.to_owned(),
                key: FIXED_KEY.to_vec(),
                ..Default::default()
            };
            Ok(Some(pin.encode_to_vec()))
        }

        fn pin_seen(
            &mut self,
            _service: u64,
            _pin: &aura_chain_sdk::proto::aura::catalog::v1::Pin,
        ) -> Result<(), aura_policy::pinned::Unready> {
            Ok(())
        }

        async fn head(&mut self, _policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
            use buffa::Message;
            use sha2::Digest;

            let head = aura_chain_sdk::proto::aura::policy::v1::PolicyHead {
                admin: "akash1admin".to_owned(),
                owner: 1,
                version: 1,
                hash: sha2::Sha256::digest(&self.content).to_vec(),
                ..Default::default()
            };
            Ok(Some(head.encode_to_vec()))
        }

        fn head_seen(
            &mut self,
            _service: u64,
            _policy: u64,
            _head: &aura_policy::pinned::Head,
        ) -> Result<(), aura_policy::pinned::Unready> {
            Ok(())
        }

        fn remembered(
            &mut self,
            _at: &aura_policy::pinned::At,
        ) -> Option<aura_policy::pinned::Read> {
            None
        }

        async fn content(&mut self, _policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
            Ok(Some(self.content.clone()))
        }

        fn remember(&mut self, _at: aura_policy::pinned::At, _read: &aura_policy::pinned::Read) {}
    }

    const FIXED_TYPE: &str = "xboards.fixed.v1.Fixed";
    const FIXED_CHAIN: &str = "mirrorboards-fixed";
    const FIXED_CLIENT: &str = "07-tendermint-0";
    const FIXED_KEY: [u8; 33] = [2; 33];

    /// Gotowa polityka usługi o numerze `service` w przestrzeni 1: polityka 1 przestrzeni 1
    /// w wersji 1 z jedną regułą `rule`, złożona drogą strażnika i `x` (`pinned::ready`).
    fn ready_of(service: u64, rule: &[u8]) -> aura_policy::pinned::Ready {
        use futures::FutureExt as _;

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
        let asked = aura_policy::pinned::Asked {
            r#type: FIXED_TYPE,
            version: 1,
            chain_id: FIXED_CHAIN,
            client_id: FIXED_CLIENT,
        };
        let identity = aura_policy::pinned::Service {
            number: service,
            owner: 1,
            key: &FIXED_KEY,
        };
        let mut source = Fixed { content };
        match aura_policy::pinned::ready(&asked, Some(identity), &mut source)
            .now_or_never()
            .expect("a source in memory does not wait")
        {
            Ok(read) => read.expect("the fixed policy is ready"),
            Err(never) => match never {},
        }
    }

    /// Zgoda na wywołanie każdej metody dla każdego.
    pub(crate) const ALLOW_ANYONE: &[u8] = &[0x08, 0x01, 0x2a, 0x00, 0x32, 0x02, 0x12, 0x00];

    /// Zgoda na wywołanie każdej metody dla przestrzeni 99.
    pub(crate) const ALLOW_NAMESPACE_99: &[u8] = &[
        0x08, 0x01, 0x1a, 0x03, 0x0a, 0x01, 99, 0x32, 0x02, 0x12, 0x00,
    ];

    /// Gotowa bramka usługi 2 z polityką o regule `rule`.
    pub(crate) fn ready(rule: &[u8]) -> GateState {
        GateState::Ready(ready_of(2, rule))
    }

    /// Migawka w epoce `epoch` w stanie `state` z wiązaniem [`Bound::Ours`] o liczniku 1, która
    /// żyje jeszcze `life`.
    pub(crate) fn published(epoch: u64, state: GateState, life: Duration) -> Option<Published> {
        published_bound(epoch, state, Bound::Ours { sequence: 1 }, life)
    }

    /// Migawka w epoce `epoch` w stanie `state` z wiązaniem `bound`, która żyje jeszcze `life`.
    fn published_bound(
        epoch: u64,
        state: GateState,
        bound: Bound,
        life: Duration,
    ) -> Option<Published> {
        let now = i128::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap();
        let life = i128::try_from(life.as_nanos()).unwrap();
        Some(Published {
            gate: Arc::new(Gate::new(epoch, state, bound)),
            expires: Expiry::new(now + life, now),
            clock: Arc::new(SystemTime::now),
            state_height: 1,
        })
    }

    /// Wywołanie `say` dzwoniącego `number` z przestrzeni `owner`, ocenione w epoce `epoch`.
    pub(crate) fn judged(epoch: u64, number: u64, owner: u64) -> Judged {
        Judged {
            epoch,
            service: 2,
            owner,
            credential: Arc::new(Credential {
                identity: number,
                identity_key: vec![2; 33],
                key: vec![3; 33],
                kind: crate::caller::Kind::Client { ends: i128::MAX },
            }),
            path: "/xboards.echo.v1.Echo/Say".to_owned(),
            instance: [0; 16],
            binding_sequence: 1,
            streaming: false,
        }
    }

    const LONG: Duration = Duration::from_secs(3600);

    /// Koniec życia migawki, na której sprawdzono klucz: za godzinę.
    fn live() -> Expiry {
        ends_in(LONG)
    }

    fn ends_in(life: Duration) -> Expiry {
        published(1, ready(ALLOW_ANYONE), life).unwrap().expires
    }

    /// Stan obsługi strażnika, bez nadawcy.
    pub(crate) fn serving() -> watch::Receiver<Stage> {
        watch::channel(serving_as([0; 16], 1)).1
    }

    /// Obsługa instancją `instance` wiązania o liczniku `sequence`.
    fn serving_as(instance: [u8; 16], sequence: u64) -> Stage {
        Stage::Serving {
            instance,
            token: korea::caller::GuardToken::from_bytes(&[7; 32]),
            sequence,
        }
    }

    fn verdict(ticket: &Ticket) -> Option<Reason> {
        ticket
            .open()
            .verdict(std::task::Waker::noop())
            .map(|refusal| refusal.reason())
    }

    /// Wpis wywołania `judged` z kluczem sprawdzonym na bieżącej migawce.
    pub(crate) fn enter(registry: &Arc<Registry>, judged: Judged) -> Result<Ticket, Refusal> {
        let published = registry.published.borrow().clone();
        let proven = published.map_or_else(live, |published| published.expires);
        let ticket = registry.enter(judged, proven)?;
        Ok(ticket.expect("the key was checked on the current snapshot"))
    }

    pub(crate) fn len(registry: &Registry) -> usize {
        registry.entries.lock().unwrap().open.len()
    }

    /// Wywołanie ocenione na bieżącej epoce wchodzi bez drugiej oceny; ocenione na innej
    /// albo bez żywej migawki rejestr ocenia od razu.
    #[test]
    fn an_entry_of_another_epoch_is_judged_at_once() {
        let (sender, receiver) = watch::channel(published(3, ready(ALLOW_NAMESPACE_99), LONG));
        let registry = Registry::new(receiver, serving(), 1);

        // Ta sama epoka: ocena z `before_body` stoi (tu polityka nie wpuściłaby dzwoniącego).
        let ticket = enter(&registry, judged(3, 7, 5)).unwrap();
        assert_eq!(len(&registry), 1);
        drop(ticket);
        assert_eq!(len(&registry), 0);

        let refused = |judged: Judged| enter(&registry, judged).unwrap_err().reason();
        assert_eq!(refused(judged(2, 7, 5)), Reason::PolicyDenied);
        enter(&registry, judged(2, 100, 99)).unwrap();
        let mut other = judged(2, 100, 99);
        other.service = 6;
        assert_eq!(refused(other), Reason::ChainUnavailable);

        sender.send_replace(published(
            4,
            GateState::Unready(Unready::Unpinned { sequence: 2 }),
            LONG,
        ));
        assert_eq!(refused(judged(3, 100, 99)), Reason::PolicyUnavailable);
        sender.send_replace(published(4, ready(ALLOW_ANYONE), Duration::ZERO));
        assert_eq!(refused(judged(4, 7, 5)), Reason::ChainUnavailable);
        sender.send_replace(None);
        assert_eq!(refused(judged(4, 7, 5)), Reason::ChainUnavailable);
        assert_eq!(len(&registry), 0);
    }

    /// Klucz sprawdzony na innej migawce niż bieżąca nie wchodzi, także gdy bramka się nie zmieniła;
    /// sprawdzony na bieżącej już tak.
    #[test]
    fn an_entry_needs_a_key_checked_on_the_current_snapshot() {
        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, serving(), 1);
        let proven = || {
            registry
                .published
                .borrow()
                .as_ref()
                .unwrap()
                .expires
                .clone()
        };

        let first = proven();
        sender.send_replace(published(1, ready(ALLOW_ANYONE), LONG));
        assert!(registry.enter(judged(1, 7, 5), first).unwrap().is_none());
        assert_eq!(len(&registry), 0);
        let ticket = registry.enter(judged(1, 7, 5), proven()).unwrap();
        assert!(ticket.is_some());
        assert_eq!(len(&registry), 1);
    }

    /// Ponowna ocena zamyka tylko odpowiedzi, których nowa bramka nie wpuszcza, i tylko przy
    /// nowej epoce albo bez żywej migawki.
    #[test]
    fn a_review_closes_what_the_new_gate_does_not_let_in() {
        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, serving(), 1);
        let member = enter(&registry, judged(1, 100, 99)).unwrap();
        let other = enter(&registry, judged(1, 7, 5)).unwrap();

        registry.review();
        assert_eq!((verdict(&member), verdict(&other)), (None, None));

        sender.send_replace(published(2, ready(ALLOW_NAMESPACE_99), LONG));
        registry.review();
        assert_eq!(
            (verdict(&member), verdict(&other)),
            (None, Some(Reason::PolicyDenied))
        );

        // Wywołanie wpisane w bieżącej epoce bez drugiej oceny: ta sama epoka go nie ocenia...
        let late = enter(&registry, judged(2, 8, 5)).unwrap();
        registry.review();
        assert_eq!(verdict(&late), None);
        // ...a nowa już tak; werdykt raz dany się nie zmienia.
        sender.send_replace(published(
            3,
            GateState::Unready(Unready::Unpinned { sequence: 2 }),
            LONG,
        ));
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
        let registry = Registry::new(receiver, serving(), 1);
        let reaped = Arc::new(AtomicUsize::new(0));
        let reap = || {
            let reaped = Arc::clone(&reaped);
            Box::new(move || {
                reaped.fetch_add(1, Ordering::SeqCst);
            })
        };
        let after = Duration::from_secs(1);

        let open = enter(&registry, judged(1, 7, 5)).unwrap();
        open.open().reap_after_verdict(after, reap());
        tokio::time::sleep(after * 3).await;
        assert_eq!(
            reaped.load(Ordering::SeqCst),
            0,
            "no verdict, nothing released"
        );

        sender.send_replace(published(
            2,
            GateState::Unready(Unready::Unpinned { sequence: 2 }),
            LONG,
        ));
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
        let registry = Registry::new(receiver, serving(), 1);
        let reviewing = tokio::spawn(Arc::clone(&registry).keep_reviewing());
        let patience = Duration::from_secs(5);

        let ticket = enter(&registry, judged(1, 7, 5)).unwrap();
        sender.send_replace(published(2, ready(ALLOW_NAMESPACE_99), LONG));
        let refusal = tokio::time::timeout(patience, ticket.open().closed())
            .await
            .expect("a new gate closes the answer");
        assert_eq!(refusal.reason(), Reason::PolicyDenied);

        let ticket = enter(&registry, judged(2, 100, 99)).unwrap();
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
        let ticket = enter(&registry, judged(3, 7, 5)).unwrap();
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
        let registry = Registry::new(receiver, stage_seen, 1);
        let refused = enter(&registry, judged(1, 7, 5)).unwrap_err();
        assert_eq!(refused.reason(), Reason::NotServing);

        stage.send_replace(serving_as([0; 16], 1));
        let reviewing = tokio::spawn(Arc::clone(&registry).keep_reviewing());
        let first = enter(&registry, judged(1, 7, 5)).unwrap();
        let second = enter(&registry, judged(1, 100, 99)).unwrap();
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
        let refused = enter(&registry, judged(1, 7, 5)).unwrap_err();
        assert_eq!(refused.reason(), Reason::NotServing);
        reviewing.abort();
    }

    fn streaming(epoch: u64, number: u64, owner: u64) -> Judged {
        Judged {
            streaming: true,
            ..judged(epoch, number, owner)
        }
    }

    /// Nowe wywołanie wchodzi tylko z instancją i licznikiem wiązania bieżącej obsługi
    /// ([`Reason::OtherGuard`] z wersją katalogu), a ocenione na innej epoce tylko, gdy wiązanie
    /// bieżącej migawki wskazuje jego instancję (przegląd zagrożeń K18.6, 1); poza obsługą bez
    /// wiązania [`Reason::Unbound`] z licznikiem wiązania.
    #[test]
    fn an_entry_needs_the_instance_and_the_binding_of_the_current_run() {
        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let (stage, stage_seen) = watch::channel(serving_as([1; 16], 5));
        let registry = Registry::new(receiver, stage_seen, 3);
        let of = |instance: [u8; 16], sequence: u64, epoch: u64| Judged {
            instance,
            binding_sequence: sequence,
            ..judged(epoch, 7, 5)
        };
        sender.send_replace(published_bound(
            1,
            ready(ALLOW_ANYONE),
            Bound::Ours { sequence: 5 },
            LONG,
        ));
        enter(&registry, of([1; 16], 5, 1)).unwrap();
        for other in [of([2; 16], 5, 1), of([1; 16], 4, 1)] {
            let refused = enter(&registry, other).unwrap_err();
            assert_eq!(refused.reason(), Reason::OtherGuard);
            assert_eq!(refused.header(CATALOG_VERSION_HEADER), Some(3));
        }

        // Migawka przed stanem: wiązanie gdzie indziej albo nowsze z tym strażnikiem.
        sender.send_replace(published_bound(
            2,
            ready(ALLOW_ANYONE),
            Bound::Elsewhere {
                sequence: 6,
                what: "lease",
            },
            LONG,
        ));
        let refused = enter(&registry, of([1; 16], 5, 1)).unwrap_err();
        assert_eq!(
            (
                refused.reason(),
                refused.header(aura_chain_sdk::guard::BINDING_SEQUENCE_HEADER)
            ),
            (Reason::Unbound, Some(6))
        );
        sender.send_replace(published_bound(
            3,
            ready(ALLOW_ANYONE),
            Bound::Ours { sequence: 7 },
            LONG,
        ));
        assert_eq!(
            enter(&registry, of([1; 16], 5, 1)).unwrap_err().reason(),
            Reason::OtherGuard
        );

        stage.send_replace(Stage::Unbound {
            sequence: 0,
            reason: "never".to_owned(),
        });
        let refused = enter(&registry, of([1; 16], 5, 3)).unwrap_err();
        assert_eq!(
            (
                refused.reason(),
                refused.header(aura_chain_sdk::guard::BINDING_SEQUENCE_HEADER)
            ),
            (Reason::Unbound, Some(0))
        );
    }

    /// Utrata wiązania (stan bez wiązania, nowa instancja albo migawka, której wiązanie nie
    /// wskazuje instancji wywołania) kończy strumienie w toku odmową [`Reason::Moved`],
    /// a wywołania bez strumienia biegną dalej (K18.6, plan 6).
    #[test]
    fn a_lost_binding_moves_the_streams_and_lets_the_unary_calls_end() {
        let (sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let (stage, stage_seen) = watch::channel(serving_as([0; 16], 1));
        let registry = Registry::new(receiver, stage_seen, 1);
        let stream = enter(&registry, streaming(1, 7, 5)).unwrap();
        let unary = enter(&registry, judged(1, 7, 5)).unwrap();

        // Migawka przed stanem: wiązanie wskazuje inny najem, a stan jeszcze obsługuje.
        sender.send_replace(published_bound(
            2,
            ready(ALLOW_ANYONE),
            Bound::Elsewhere {
                sequence: 2,
                what: "lease",
            },
            LONG,
        ));
        registry.review();
        assert_eq!(
            (verdict(&stream), verdict(&unary)),
            (Some(Reason::Moved), None)
        );

        // Stan bez wiązania: strumień wpisany przed nim też, wywołanie bez strumienia nie.
        sender.send_replace(published(3, ready(ALLOW_ANYONE), LONG));
        let late = enter(&registry, streaming(3, 7, 5)).unwrap();
        stage.send_replace(Stage::Unbound {
            sequence: 2,
            reason: "elsewhere".to_owned(),
        });
        registry.review();
        assert_eq!(
            (verdict(&late), verdict(&unary)),
            (Some(Reason::Moved), None)
        );

        // Nowa instancja nowego wiązania przy tym samym najmie (Ours(1) → Ours(3)).
        stage.send_replace(serving_as([0; 16], 1));
        let kept = enter(&registry, streaming(3, 7, 5)).unwrap();
        sender.send_replace(published_bound(
            4,
            ready(ALLOW_ANYONE),
            Bound::Ours { sequence: 3 },
            LONG,
        ));
        stage.send_replace(serving_as([9; 16], 3));
        registry.review();
        assert_eq!(
            (verdict(&kept), verdict(&unary)),
            (Some(Reason::Moved), None)
        );
        // Wywołanie bez strumienia ocenia dalej tylko bramka.
        sender.send_replace(published_bound(
            5,
            ready(ALLOW_NAMESPACE_99),
            Bound::Ours { sequence: 3 },
            LONG,
        ));
        registry.review();
        assert_eq!(verdict(&unary), Some(Reason::PolicyDenied));
    }

    /// Przejście w odmowę zamyka strumień i wywołanie bez strumienia jednakowo, z
    /// [`Reason::NotServing`].
    #[test]
    fn refusing_closes_the_streams_with_not_serving() {
        let (_sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let (stage, stage_seen) = watch::channel(serving_as([0; 16], 1));
        let registry = Registry::new(receiver, stage_seen, 1);
        let stream = enter(&registry, streaming(1, 7, 5)).unwrap();
        let unary = enter(&registry, judged(1, 7, 5)).unwrap();
        stage.send_replace(Stage::Refusing {
            reason: "lapsed".to_owned(),
        });
        registry.review();
        assert_eq!(
            (verdict(&stream), verdict(&unary)),
            (Some(Reason::NotServing), Some(Reason::NotServing))
        );
    }
}
