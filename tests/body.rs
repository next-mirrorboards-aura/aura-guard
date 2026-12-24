//! Ciało żądania w strażniku: ile może dochodzić, co w tym czasie zajmuje i co strażnik sprawdza jeszcze
//! raz, gdy świat zmienił się, zanim doszło.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use aura_chain_sdk::serving::{Idle, Stopped};
use aura_guard::clock::{Clock, GuardClock};
use aura_guard::memory::Plan;
use aura_guard::{MAX_BODY_BYTES, MAX_MESSAGE_BYTES, Settings};
use common::*;
use connectrpc::client::{ClientBody, full_body};
use korea::server::HANDOVER;
use mirrorboards_chain_sdk::call;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const BODY: &[u8] = b"{}";

/// Pytania łańcucha o osobę przed ciałem: tożsamość, odwołanie i usługa strażnika; o dzwoniącą
/// usługę jeszcze jej miejsce.
const PERSON: usize = 3;
const SERVICE: usize = 4;

/// Strażnik przed usługą, która liczy ciała, z atrapą łańcucha, na którym usługa 4 działa.
struct World {
    chain: Arc<FakeChain>,
    bodies: Arc<AtomicUsize>,
    service: Running,
    guard: Arc<Running>,
}

impl World {
    async fn new(settings: Settings) -> Self {
        Self::on_clock(settings, GuardClock::new().as_clock()).await
    }

    /// To samo ze strażnikiem na zegarze `clock`.
    async fn on_clock(settings: Settings, clock: Clock) -> Self {
        let bodies = Arc::new(AtomicUsize::new(0));
        let service = slow_service(Slow {
            delay: Duration::ZERO,
            bodies: bodies.clone(),
        })
        .await;
        let chain = FakeChain::new();
        chain.place(4, Ok(runs_on(CALLER_LEASE, 3)));
        let guard = Arc::new(clocked(settings, chain.clone(), service.uri(), clock).await);
        Self {
            chain,
            bodies,
            service,
            guard,
        }
    }

    /// Wywołanie z ciałem `body` w tle.
    fn call(&self, headers: Vec<(&'static str, String)>, body: ClientBody) -> JoinHandle<Answer> {
        let guard = self.guard.clone();
        tokio::spawn(async move {
            let (method, json) = (http::Method::POST, "application/json");
            send_request(&guard, method, SAY, json, body, &headers).await
        })
    }

    /// Wywołanie kluczem z `delegation`, które przeszło sprawdzenia przed ciałem, czyli `questions`
    /// pytań łańcucha, i wyśle ciało na znak.
    async fn begun(&self, delegation: &[u8], questions: usize) -> Begun {
        let (go, may_go) = oneshot::channel();
        let before = self.chain.queries();
        let answer = self.call(signed_with(delegation, BODY), gated_body(BODY, may_go));
        self.asked(before + questions).await;
        Begun { go, answer }
    }

    /// Czeka, aż łańcuch dostanie `questions` pytań od początku testu.
    async fn asked(&self, questions: usize) {
        until("the guard asks the chain", || {
            self.chain.queries() >= questions
        })
        .await;
    }

    /// Ile ciał dostała usługa.
    fn bodies(&self) -> usize {
        self.bodies.load(Ordering::SeqCst)
    }

    async fn end(self) {
        Arc::try_unwrap(self.guard)
            .ok()
            .expect("only the test holds the guard")
            .stop()
            .await;
        self.service.stop().await;
    }
}

/// Wywołanie, którego ciało czeka na znak.
struct Begun {
    go: oneshot::Sender<()>,
    answer: JoinHandle<Answer>,
}

impl Begun {
    /// Wysyła ciało i czeka na odpowiedź.
    async fn finish(self) -> Answer {
        self.go.send(()).unwrap();
        self.answer.await.unwrap()
    }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn passed(answer: &Answer) {
    assert_eq!(answer.status, http::StatusCode::OK, "{:?}", answer.body);
}

/// Ustawienia, w których na ciała naraz jest `body_bytes`, i tyle samo dla jednej tożsamości.
fn room_for(body_bytes: usize) -> Settings {
    Settings {
        memory: Plan {
            body_bytes_per_identity: body_bytes,
            body_bytes,
            ..plan()
        },
        ..settings()
    }
}

/// Największa wiadomość, która płynie równo przez 15 sekund, przechodzi, a usługa widzi ją raz.
async fn a_steady_largest_message_passes(with_its_length: bool) {
    let world = World::new(settings()).await;
    let body: &'static [u8] = vec![b' '; MAX_MESSAGE_BYTES].leak();
    let headers = if with_its_length {
        with_length(signed(body), body.len())
    } else {
        signed(body)
    };
    let began = Instant::now();
    let sent = paced_body(body, 16, Duration::from_secs(1));
    passed(&world.call(headers, sent).await.unwrap());
    assert!(began.elapsed() >= Duration::from_secs(15));
    assert_eq!(world.bodies(), 1);
    world.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_largest_message_that_flows_for_fifteen_seconds_passes() {
    a_steady_largest_message_passes(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_largest_message_without_a_length_that_flows_for_fifteen_seconds_passes() {
    a_steady_largest_message_passes(false).await;
}

/// Wywołanie, które zapowiedziało największe ciało i milczy; wraca, gdy zajęło całe miejsce na ciała.
async fn holds_every_byte(world: &World) -> JoinHandle<Answer> {
    let before = world.chain.queries();
    let headers = with_length(signed(BODY), MAX_BODY_BYTES);
    let silent = world.call(headers, endless_body(b"{"));
    world.asked(before + PERSON).await;
    while other_passes(world).await {
        assert!(
            !silent.is_finished(),
            "the silent call never held its bytes"
        );
    }
    silent
}

/// Czy przechodzi wywołanie innej tożsamości; jedyną odmową jest brak miejsca na ciało.
async fn other_passes(world: &World) -> bool {
    let answer = say_raw(&world.guard, BODY, &signed_with(&zosia_delegation(), BODY)).await;
    if answer.status != http::StatusCode::OK {
        refused(&answer, "resource_exhausted", "bodies_exhausted");
        return false;
    }
    true
}

/// Zapowiedziane bajty, które nie przychodzą, wracają po trzeciej części czasu i bierze je inna
/// tożsamość.
#[tokio::test(flavor = "multi_thread")]
async fn bytes_that_do_not_come_go_to_another_identity() {
    let world = World::new(room_for(MAX_BODY_BYTES)).await;
    let silent = holds_every_byte(&world).await;
    let answer = silent.await.unwrap();
    refused(&answer, "deadline_exceeded", "body_too_slow");
    assert!(other_passes(&world).await);
    world.end().await;
}

/// Kto przerywa wywołanie w połowie ciała, oddaje jego bajty od razu, a nie z terminem ciała, który
/// jest tu dłuższy niż cierpliwość testu.
#[tokio::test(flavor = "multi_thread")]
async fn bytes_of_a_sender_that_goes_away_go_to_another_identity() {
    let world = World::new(Settings {
        body_timeout: 6 * PATIENCE,
        ..room_for(MAX_BODY_BYTES)
    })
    .await;
    let gone = holds_every_byte(&world).await;
    gone.abort();
    assert!(gone.await.is_err_and(|error| error.is_cancelled()));
    tokio::time::timeout(PATIENCE, async { while !other_passes(&world).await {} })
        .await
        .expect("the bytes are free again");
    world.end().await;
}

/// Wywołania, których podpisu strażnik nie sprawdził, zapowiadają po największym ciele i wiszą, a
/// miejsca na ciała nie zajmują: podpisane przechodzi, choć jest go na jedno.
#[tokio::test(flavor = "multi_thread")]
async fn calls_without_a_good_signature_hold_no_bytes() {
    const HANGING: usize = 8;

    let world = World::new(room_for(MAX_BODY_BYTES)).await;
    for known in [1, 2] {
        world.chain.know(known);
    }
    world.chain.go_silent();
    let before = world.chain.queries();
    // Tożsamości z delegacji strażnik nie zna, więc czekają na łańcuch, zanim sprawdzi podpis.
    let hanging: Vec<_> = (0..HANGING)
        .map(|_| {
            let headers = signed_with(&zosia_delegation(), BODY);
            world.call(with_length(headers, MAX_BODY_BYTES), endless_body(b"{"))
        })
        .collect();
    world.asked(before + HANGING).await;
    // Bez podpisu odmowa jest od razu.
    let unsigned = with_length(Vec::new(), MAX_BODY_BYTES);
    let answer = world.call(unsigned, endless_body(b"{")).await.unwrap();
    refused(&answer, "unauthenticated", "header_missing");

    let body = vec![b' '; MAX_MESSAGE_BYTES];
    let headers = with_length(signed(&body), body.len());
    passed(&say_raw(&world.guard, &body, &headers).await);
    assert_eq!(world.bodies(), 1);

    for one in hanging {
        assert!(!one.is_finished());
        one.abort();
        let _ = one.await;
    }
    world.end().await;
}

/// Połączenie, które czeka na miejsce, dostaje je także po kliencie, który skończył wywołanie i nie kończy
/// zamykania połączenia.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_connection_gets_the_place_of_a_silent_client() {
    use tokio::io::AsyncWriteExt as _;

    let memory = Plan {
        connections: 1,
        ..plan()
    };
    let world = World::new(Settings {
        memory,
        ..settings()
    })
    .await;
    let mut silent = tokio::net::TcpStream::connect(world.guard.address())
        .await
        .unwrap();
    // Wywołanie bez podpisu: odmowa to też skończone wywołanie. 1: koniec strumienia.
    let call = [
        frames::preface(),
        frames::headers(1, &frames::head(SAY, &[])),
        frames::frame(0, 1, 1, BODY),
    ];
    silent.write_all(&call.concat()).await.unwrap();
    loop {
        let (kind, _, payload) = frames::next(&mut silent).await.expect("the call ends");
        if kind == 0 && !payload.is_empty() {
            break;
        }
    }

    let began = Instant::now();
    passed(&say_raw(&world.guard, BODY, &signed(BODY)).await);
    assert!(
        began.elapsed() >= HANDOVER,
        "the silent client left by itself"
    );
    drop(silent);
    world.end().await;
}

/// Zmiana na łańcuchu, która nic nie mówi o dzwoniącym, nie zatrzymuje wywołania, którego ciało właśnie
/// dochodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_root_does_not_stop_a_good_key_whose_body_is_coming() {
    let world = World::new(settings()).await;
    for (delegation, questions) in [(delegation(), PERSON), (calling(), SERVICE)] {
        let before = world.bodies();
        let call = world.begun(&delegation, questions).await;
        world.chain.revoke(5, &public(&DEVICE));
        world.chain.state(11);
        passed(&call.finish().await);
        assert_eq!(world.bodies(), before + 1);
    }
    world.end().await;
}

/// Kto stracił prawo do wywołania, zanim doszło jego ciało, dostaje tę samą odmowę co przed ciałem, a usługa
/// niczego nie dostaje.
#[tokio::test(flavor = "multi_thread")]
async fn a_right_lost_while_the_body_comes_stops_the_call_before_the_service() {
    type Change = fn(&FakeChain);
    let person = (delegation as fn() -> Vec<u8>, PERSON);
    let service = (calling as fn() -> Vec<u8>, SERVICE);
    let cases: [(_, Change, _, _); 8] = [
        (
            person,
            |chain| chain.revoke(1, &public(&DEVICE)),
            "unauthenticated",
            "delegation_revoked",
        ),
        (
            person,
            |chain| chain.change(1, |identity| identity.key = public(&STRANGER)),
            "unauthenticated",
            "delegation_invalid",
        ),
        (
            person,
            |chain| chain.gate(ready(2, ALLOW_NAMESPACE_99)),
            "permission_denied",
            "policy_denied",
        ),
        (
            service,
            |chain| chain.revoke(4, &public(&DEVICE)),
            "unauthenticated",
            "delegation_revoked",
        ),
        (
            service,
            |chain| chain.change(4, |identity| identity.service = Default::default()),
            "permission_denied",
            "caller_not_a_service",
        ),
        (
            service,
            |chain| chain.place(4, Ok(runs_on(LEASE, 4))),
            "failed_precondition",
            "caller_unbound",
        ),
        (
            service,
            |chain| {
                chain.place(
                    4,
                    Err(Idle::Lease {
                        bound: Box::new(runs_on(CALLER_LEASE, 3)),
                        why: Stopped::Unfunded,
                    }),
                );
            },
            "failed_precondition",
            "caller_lease",
        ),
        (
            service,
            |chain| chain.gate(ready(2, ALLOW_NAMESPACE_99)),
            "permission_denied",
            "policy_denied",
        ),
    ];
    let mut wrong = Vec::new();
    for (index, ((delegation, questions), change, code, reason)) in cases.into_iter().enumerate() {
        let world = World::new(settings()).await;
        let call = world.begun(&delegation(), questions).await;
        change(&world.chain);
        world.chain.state(11);
        let answer = call.finish().await;
        let body = String::from_utf8_lossy(&answer.body).into_owned();
        if answer.status == http::StatusCode::OK
            || answer.connect_error().0 != code
            || !answer.connect_error().1.starts_with(&format!("{reason}: "))
            || world.bodies() != 0
        {
            let bodies = world.bodies();
            wrong.push(format!(
                "case {index}, want {reason}: {} {body}, {bodies} to the service",
                answer.status
            ));
        }
        world.end().await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Odwołanie w następnym korzeniu, gdy strażnik sprawdza jeszcze klucz na poprzednim, też zatrzymuje
/// wywołanie. Rejestr odpowiedzi w toku, który sprawdza klucze osobno, o tym korzeniu jeszcze nie wie,
/// więc odmowa jest z powtórzonego sprawdzenia.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_revoked_during_the_second_check_stops_the_call() {
    let world = World::new(settings()).await;
    // Tożsamość strażnik zna, więc sprawdzenie po ciele stoi na pytaniu o odwołanie.
    world.chain.know_without_keys(1);
    let call = world.begun(&delegation(), PERSON - 1).await;
    world.chain.go_silent();
    world.chain.state(11);
    let before = world.chain.queries();
    call.go.send(()).unwrap();
    // Odpowiedź na to pytanie to jeszcze „nieodwołany”.
    world.asked(before + 1).await;
    world.chain.revoke(1, &public(&DEVICE));
    world.chain.state_untold(12);
    world.chain.speak();

    let answer = call.answer.await.unwrap();
    refused(&answer, "unauthenticated", "delegation_revoked");
    assert_eq!(world.bodies(), 0);
    world.end().await;
}

/// Odwołanie w korzeniu, który przyszedł już po tym, jak strażnik wziął bieżący do wpisu, też zatrzymuje
/// wywołanie: wpis porównuje korzenie jeszcze raz. Rejestr i tu nic o nowym korzeniu nie wie.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_revoked_right_before_the_entry_stops_the_call() {
    let world = World::new(settings()).await;
    let call = world.begun(&delegation(), PERSON).await;
    world.chain.after_view(revoked_untold);
    refused(
        &call.finish().await,
        "unauthenticated",
        "delegation_revoked",
    );
    assert_eq!(world.bodies(), 0);
    world.end().await;
}

/// To samo, gdy wywołanie nie ma ciała: na nic nie czeka, a korzeń przychodzi po widoku, który bierze do
/// wpisu, drugim z kolei. Na jednym korzeniu to samo wywołanie przechodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_revoked_right_before_the_entry_stops_a_call_without_a_body() {
    let world = World::new(settings()).await;
    passed(&say_raw(&world.guard, b"", &signed(b"")).await);
    assert_eq!(world.bodies(), 1);

    world
        .chain
        .after_view(|chain| chain.after_view(revoked_untold));
    let answer = say_raw(&world.guard, b"", &signed(b"")).await;
    refused(&answer, "unauthenticated", "delegation_revoked");
    assert_eq!(world.bodies(), 1);
    world.end().await;
}

/// Nowy korzeń z odwołanym kluczem urządzenia, o którym rejestr jeszcze nie wie.
fn revoked_untold(chain: &FakeChain) {
    chain.revoke(1, &public(&DEVICE));
    chain.state_untold(11);
}

/// Korzenie, które przychodzą szybciej, niż strażnik zdąży sprawdzić klucz, nie trzymają wywołania dłużej
/// niż jeden limit czasu.
#[tokio::test(flavor = "multi_thread")]
async fn roots_that_never_stop_coming_end_the_call_in_one_limit() {
    let world = World::new(Settings {
        chain_timeout: Duration::from_secs(1),
        ..settings()
    })
    .await;
    let call = world.begun(&delegation(), PERSON).await;
    world.chain.root_with_every_answer();
    world.chain.state(11);
    let answer = tokio::time::timeout(PATIENCE, call.finish())
        .await
        .expect("the guard stops asking");
    refused(&answer, "unavailable", "chain_unavailable");
    assert_eq!(world.bodies(), 0);
    world.end().await;
}

/// Wywołanie, którego nie wpuszcza zmieniona polityka, nie zużywa jednorazowego numeru: gdy polityka znów
/// wpuszcza, to samo wywołanie przechodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_refused_at_its_entry_does_not_use_its_nonce() {
    let world = World::new(settings()).await;
    let headers = signed(BODY);
    let (go, may_go) = oneshot::channel();
    let before = world.chain.queries();
    let answer = world.call(headers.clone(), gated_body(BODY, may_go));
    world.asked(before + PERSON).await;
    world.chain.gate(ready(2, ALLOW_NAMESPACE_99));
    go.send(()).unwrap();
    refused(&answer.await.unwrap(), "permission_denied", "policy_denied");

    world.chain.gate(ready(2, ALLOW_ANYONE));
    passed(&say_raw(&world.guard, BODY, &headers).await);
    assert_eq!(world.bodies(), 1);
    world.end().await;
}

/// Korzeń, na którym zaczęło się wywołanie, kończy życie w trakcie ciała, a następny żyje: wywołanie
/// przechodzi, bo klucz jest sprawdzony na następnym.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_outlives_the_root_it_began_on() {
    let world = World::new(settings()).await;
    let life = Duration::from_secs(1);
    world.chain.root_expires_in(life);
    let first_ends = Instant::now() + life;
    let call = world.begun(&delegation(), PERSON).await;
    world.chain.root_expires_in(Duration::from_secs(3600));
    until("the first root ends", || {
        Instant::now() > first_ends + Duration::from_millis(100)
    })
    .await;
    passed(&call.finish().await);
    assert_eq!(world.bodies(), 1);
    world.end().await;
}

/// Gdy po nowym korzeniu łańcuch nie odpowiada, nie wiadomo, czy klucz jest dobry, więc wywołanie nie
/// przechodzi.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_nobody_can_check_again_stops_the_call() {
    let world = World::new(Settings {
        chain_timeout: Duration::from_secs(2),
        ..settings()
    })
    .await;
    let call = world.begun(&delegation(), PERSON).await;
    world.chain.go_silent();
    world.chain.state(11);
    refused(&call.finish().await, "unavailable", "chain_unavailable");
    assert_eq!(world.bodies(), 0);
    world.chain.speak();
    world.end().await;
}

/// Limit czasu jest jeden na całe drugie sprawdzenie: trzy odpowiedzi, z których każda mieści się w nim
/// osobno, a razem nie, to łańcuch, który nie odpowiada.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_check_has_one_limit_for_all_its_questions() {
    let world = World::new(Settings {
        chain_timeout: Duration::from_secs(3),
        ..settings()
    })
    .await;
    let call = world.begun(&calling(), SERVICE).await;
    world.chain.answer_after(Duration::from_millis(1_500));
    world.chain.state(11);
    refused(&call.finish().await, "unavailable", "chain_unavailable");
    assert_eq!(world.bodies(), 0);
    world.end().await;
}

/// Drugie sprawdzenie czeka na łańcuch w przydziale swojej tożsamości: gdy zajmują go jej inne wywołania,
/// odmowa jest od razu.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_check_waits_in_the_line_of_its_caller() {
    /// Tyle wywołań jednej tożsamości czeka naraz na łańcuch.
    const LINE: usize = 16;

    // Każde wywołanie testu ma swoje połączenie.
    let memory = Plan {
        connections: 2 * LINE,
        ..plan()
    };
    let world = World::new(Settings {
        memory,
        ..settings()
    })
    .await;
    world.chain.know_without_keys(1);
    let call = world.begun(&delegation(), PERSON - 1).await;
    world.chain.go_silent();
    world.chain.state(11);
    let before = world.chain.queries();
    let waiting: Vec<_> = (0..LINE)
        .map(|_| world.call(signed(BODY), full_body(BODY.into())))
        .collect();
    world.asked(before + LINE).await;
    refused(
        &call.finish().await,
        "resource_exhausted",
        "calls_exhausted",
    );
    assert_eq!(world.bodies(), 0);

    world.chain.speak();
    for one in waiting {
        passed(&one.await.unwrap());
    }
    world.end().await;
}

/// Delegacja, która kończy się w trakcie ciała, działa do ostatniej milisekundy przed swoim końcem, a w
/// chwili końca już nie, tak samo jak przy sprawdzeniu przed ciałem.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegation_ends_at_its_last_moment_also_after_the_body() {
    let seconds = now().seconds;
    let end = seconds + 3600;
    let end_ms = u64::try_from(end).unwrap() * 1000;
    for (after_body, passes) in [(end_ms - 1, true), (end_ms, false)] {
        let guard_time = Arc::new(AtomicU64::new(end_ms - 1000));
        let clock: Clock = {
            let time = guard_time.clone();
            Arc::new(move || UNIX_EPOCH + Duration::from_millis(time.load(Ordering::SeqCst)))
        };
        let world = World::on_clock(settings(), clock).await;
        let delegation = delegation_of(1, &MANIA, seconds - 60, end);
        let signature = Signature {
            time_ms: end_ms - 1000,
            ..Signature::new()
        };
        let headers = vec![
            ("aura-delegation", call::encode_header(&delegation)),
            ("aura-signature", signature.header(SAY, &delegation, BODY)),
        ];
        let (go, may_go) = oneshot::channel();
        let before = world.chain.queries();
        let answer = world.call(headers, gated_body(BODY, may_go));
        world.asked(before + PERSON).await;
        guard_time.store(after_body, Ordering::SeqCst);
        go.send(()).unwrap();
        let answer = answer.await.unwrap();
        if passes {
            passed(&answer);
        } else {
            refused(&answer, "unauthenticated", "delegation_expired");
        }
        assert_eq!(world.bodies(), usize::from(passes));
        world.end().await;
    }
}

/// Odczyty drugiego sprawdzenia zostają w pamięci korzenia: drugie wywołanie tej samej tożsamości, którego
/// ciało dochodzi po tym samym nowym korzeniu, nie pyta węzła od nowa.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_check_reads_a_caller_once_per_root() {
    let world = World::new(settings()).await;
    let first = world.begun(&delegation(), PERSON).await;
    let second = world.begun(&delegation(), PERSON).await;
    world.chain.keep_reads();
    world.chain.state(11);
    let before = world.chain.queries();
    passed(&first.finish().await);
    let after_first = world.chain.queries();
    assert!(after_first > before);
    passed(&second.finish().await);
    assert_eq!(world.chain.queries(), after_first);
    assert_eq!(world.bodies(), 2);
    world.end().await;
}

/// Ciało niezgodne z podpisem odpada przed drugim sprawdzeniem klucza: po nowym korzeniu nie kosztuje ani
/// jednego pytania.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_is_not_the_signed_one_costs_no_question() {
    let world = World::new(settings()).await;
    let (go, may_go) = oneshot::channel();
    let before = world.chain.queries();
    let answer = world.call(signed(b"another body"), gated_body(BODY, may_go));
    world.asked(before + PERSON).await;
    world.chain.state(11);
    go.send(()).unwrap();
    refused(
        &answer.await.unwrap(),
        "unauthenticated",
        "signature_invalid",
    );
    assert_eq!(world.chain.queries(), before + PERSON);
    assert_eq!(world.bodies(), 0);
    world.end().await;
}

/// Bez nowego korzenia ciało, które dochodzi długo, nie kosztuje ani jednego pytania więcej.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_new_root_a_late_body_costs_no_question() {
    let world = World::new(settings()).await;
    for (delegation, questions) in [(delegation(), PERSON), (calling(), SERVICE)] {
        let before = world.chain.queries();
        let call = world.begun(&delegation, questions).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        passed(&call.finish().await);
        assert_eq!(world.chain.queries(), before + questions);
    }
    world.end().await;
}

/// Wywołanie odrzucone po wpisie do rejestru odpowiedzi nie zostaje w nim: nowy korzeń nie kosztuje
/// pytania o jego klucz.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_refused_after_its_entry_leaves_the_registry() {
    let world = World::new(settings()).await;
    let headers = signed(BODY);
    let (go, may_go) = oneshot::channel();
    let before = world.chain.queries();
    let late = world.call(headers.clone(), gated_body(BODY, may_go));
    world.asked(before + PERSON).await;
    // Te same nagłówki przechodzą, zanim dojdzie ciało pierwszego wywołania.
    passed(&say_raw(&world.guard, BODY, &headers).await);
    go.send(()).unwrap();
    refused(&late.await.unwrap(), "unauthenticated", "nonce_used");

    let before = world.chain.queries();
    world.chain.state(11);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(world.chain.queries(), before);
    world.end().await;
}
