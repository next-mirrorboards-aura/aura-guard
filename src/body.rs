//! Odbiór ciała żądania: jeden bufor w przydziale bajtów tożsamości, z terminem od tempa.
//!
//! Termin rośnie z tym, co przyszło: ciało, które płynie, ma czas do końca, a cisza kończy się po
//! trzeciej części najdłuższego czasu, więc miejsce w przydziale trzyma tylko ten, kto naprawdę wysyła.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::time::Instant;

use aura_chain_sdk::guard::Reason;

use crate::MAX_BODY_BYTES;
use crate::quota::{Quota, QuotaError, Share};
use crate::refusal::Refusal;

/// Ciało bez `Content-Length` rośnie w przydziale o tyle bajtów.
const STEP: usize = 64 * 1024;

/// Ile po początku mija termin ciała, z którego przyszło `received` bajtów, gdy największe ma na całość
/// `longest`: trzecia część od razu, a reszta w miarę, jak przychodzą bajty.
fn patience(longest: Duration, received: usize) -> Duration {
    let part = |bytes: usize| u32::try_from(bytes).expect("a body has fewer bytes than u32");
    let silent = longest / 3;
    silent + (longest - silent) * part(received) / part(MAX_BODY_BYTES)
}

/// Całe ciało `body` tożsamości `identity` w jednym buforze, z udziałem w `bodies`, który liczy jego
/// bajty. `length` to `Content-Length`: tyle bajtów strażnik bierze od razu i najwyżej tyle przyjmuje.
/// Bez niego bierze po [`STEP`], najwyżej [`MAX_BODY_BYTES`]. Termin wyznacza [`patience`]
/// z `longest`; po nim udział wraca razem z odmową.
pub(crate) async fn receive<B>(
    body: B,
    length: Option<usize>,
    identity: u64,
    bodies: &Quota,
    longest: Duration,
) -> Result<(Bytes, Share), Refusal>
where
    B: http_body::Body<Data = Bytes>,
{
    let too_large = || {
        Refusal::new(
            Reason::BodyTooLarge,
            format!("the body has more than {MAX_BODY_BYTES} bytes"),
        )
    };
    let exhausted = |error| {
        Refusal::new(
            Reason::BodiesExhausted,
            match error {
                QuotaError::Identity => "this identity has too many body bytes in flight",
                QuotaError::Total => "this guard has too many body bytes in flight",
            },
        )
    };
    if length.is_some_and(|length| length > MAX_BODY_BYTES) {
        return Err(too_large());
    }
    let limit = length.unwrap_or(MAX_BODY_BYTES);
    let mut share = bodies
        .take(identity, length.unwrap_or(STEP))
        .map_err(exhausted)?;
    let mut whole = Vec::with_capacity(share.amount());
    let mut body = std::pin::pin!(body);
    let began = Instant::now();
    let mut late = std::pin::pin!(tokio::time::sleep_until(began + patience(longest, 0)));
    loop {
        // Najpierw ciało: to, co już przyszło, strażnik bierze także po terminie.
        let frame = tokio::select! {
            biased;
            frame = body.frame() => frame,
            () = &mut late => {
                return Err(Refusal::new(
                    Reason::BodyTooSlow,
                    "the body did not arrive in time",
                ));
            }
        };
        let Some(frame) = frame else {
            return Ok((Bytes::from(whole), share));
        };
        let frame = frame
            .map_err(|_| Refusal::new(Reason::BodyUnreadable, "the body could not be read"))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > limit - whole.len() {
            return Err(match length {
                Some(_) => Refusal::new(
                    Reason::BodyTooLarge,
                    "the body is longer than its Content-Length",
                ),
                None => too_large(),
            });
        }
        while whole.len() + data.len() > share.amount() {
            share
                .grow(STEP.min(limit - share.amount()))
                .map_err(exhausted)?;
            whole.reserve_exact(share.amount() - whole.len());
        }
        whole.extend_from_slice(&data);
        late.as_mut().reset(began + patience(longest, whole.len()));
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::time::Duration;

    use bytes::Bytes;
    use futures::StreamExt as _;
    use http_body::Frame;
    use http_body_util::StreamBody;
    use tokio::time::Instant;

    use super::{Quota, Reason, Refusal, Share, receive};
    use crate::{BODY_TIMEOUT, MAX_BODY_BYTES, MAX_MESSAGE_BYTES};

    /// Największa ramka, w której klient wysyła ciało.
    const FRAME: usize = 16 * 1024;

    /// Ciało, którego kolejne ramki przychodzą po czasie od poprzedniej i mają tyle bajtów, a po ostatniej
    /// koniec albo cisza.
    fn body(
        frames: Vec<(Duration, usize)>,
        ends: bool,
    ) -> impl http_body::Body<Data = Bytes, Error = Infallible> {
        let sent = futures::stream::iter(frames).then(|(after, bytes)| async move {
            tokio::time::sleep(after).await;
            Ok(Frame::data(Bytes::from(vec![b' '; bytes])))
        });
        let silence = futures::stream::pending().take_while(move |_| async move { !ends });
        StreamBody::new(if ends {
            sent.left_stream()
        } else {
            sent.chain(silence).right_stream()
        })
    }

    fn reason(answer: Result<(Bytes, Share), Refusal>) -> Reason {
        answer.expect_err("the guard refuses the body").reason()
    }

    /// Wynik i czas odbioru największej wiadomości z `body`, która zapowiada swoją długość.
    async fn received(
        body: impl http_body::Body<Data = Bytes, Error = Infallible>,
    ) -> (Result<(Bytes, Share), Refusal>, Duration) {
        let bodies = Quota::new(MAX_BODY_BYTES, MAX_BODY_BYTES);
        let began = Instant::now();
        let answer = receive(body, Some(MAX_MESSAGE_BYTES), 1, &bodies, BODY_TIMEOUT).await;
        (answer, began.elapsed())
    }

    /// Czas sterowany mierzy z dokładnością do milisekund, a bajty z ułamków sekundy dodają swoje.
    fn about(took: Duration, wanted: Duration) {
        let more = took.checked_sub(wanted);
        assert!(
            more.is_some_and(|more| more <= Duration::from_millis(5)),
            "{took:?}, not {wanted:?}"
        );
    }

    /// Kto nie wysyła niczego albo wysyła bajt co chwilę, kończy po trzeciej części czasu, a jego bajty
    /// w przydziale bierze inna tożsamość.
    #[tokio::test(start_paused = true)]
    async fn silence_and_drops_end_after_a_third_of_the_time() {
        let drops = vec![(Duration::from_millis(100), 1); 1_000];
        for frames in [Vec::new(), drops] {
            let bodies = Quota::new(MAX_BODY_BYTES, MAX_BODY_BYTES);
            let began = Instant::now();
            let silent = body(frames, false);
            let mut held = std::pin::pin!(receive(
                silent,
                Some(MAX_MESSAGE_BYTES),
                1,
                &bodies,
                BODY_TIMEOUT
            ));
            let early = tokio::time::timeout(Duration::from_millis(9_990), held.as_mut()).await;
            assert!(early.is_err(), "it ended after {:?}", began.elapsed());
            assert!(bodies.take(2, MAX_MESSAGE_BYTES).is_err(), "it holds bytes");
            assert_eq!(reason(held.await), Reason::BodyTooSlow);
            about(began.elapsed(), Duration::from_secs(10));
            assert!(bodies.take(2, MAX_BODY_BYTES).is_ok());
        }
    }

    /// Termin rośnie z bajtami: połowa największego ciała ma dwie trzecie czasu, bez względu na to, kiedy
    /// przyszła, a całe bez końca cały czas.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_grows_with_what_came() {
        for after in [0, 9] {
            for (bytes, wanted) in [(MAX_BODY_BYTES.div_ceil(2), 20), (MAX_MESSAGE_BYTES, 30)] {
                let first = (Duration::from_secs(after), bytes);
                let (answer, took) = received(body(vec![first], false)).await;
                assert_eq!(reason(answer), Reason::BodyTooSlow);
                about(took + Duration::from_millis(1), Duration::from_secs(wanted));
            }
        }
    }

    /// Największa wiadomość w ramkach po 16 KiB przechodzi przy 36 KB/s, a ginie przy 35.
    #[tokio::test(start_paused = true)]
    async fn the_slowest_steady_body_has_thirty_six_kilobytes_a_second() {
        let steady = |rate: u32| {
            let each = Duration::from_secs(1) * u32::try_from(FRAME).unwrap() / rate;
            body(vec![(each, FRAME); MAX_MESSAGE_BYTES / FRAME], true)
        };
        let (answer, _) = received(steady(36_000)).await;
        assert_eq!(answer.unwrap().0.len(), MAX_MESSAGE_BYTES);
        let (answer, took) = received(steady(35_000)).await;
        assert_eq!(reason(answer), Reason::BodyTooSlow);
        assert!(took > Duration::from_secs(29), "{took:?}");
    }

    /// Bajty, które są w chwili terminu, liczą się. Prób jest dużo, bo przy losowym wyborze między ciałem
    /// a terminem jedna mogłaby się udać.
    #[tokio::test(start_paused = true)]
    async fn what_is_there_at_the_deadline_counts() {
        for _ in 0..40 {
            let last = (Duration::from_secs(10), MAX_MESSAGE_BYTES);
            let (answer, took) = received(body(vec![last], true)).await;
            assert_eq!(answer.unwrap().0.len(), MAX_MESSAGE_BYTES);
            about(took, Duration::from_secs(10));
        }
    }

    /// Bez `Content-Length` ciało bierze przydział w miarę, jak przychodzi, z tym samym terminem.
    #[tokio::test(start_paused = true)]
    async fn a_body_without_a_length_has_the_same_deadline() {
        let bodies = Quota::new(MAX_BODY_BYTES, MAX_BODY_BYTES);
        let half = (Duration::from_secs(9), MAX_BODY_BYTES.div_ceil(2));
        let began = Instant::now();
        let slow = receive(body(vec![half], false), None, 1, &bodies, BODY_TIMEOUT).await;
        assert_eq!(reason(slow), Reason::BodyTooSlow);
        about(began.elapsed(), Duration::from_secs(20));
        assert!(bodies.take(2, MAX_BODY_BYTES).is_ok());
    }
}
