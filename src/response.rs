//! Ciało odpowiedzi usługi, które strażnik przekazuje dzwoniącemu (FW-262). Trzyma miejsce
//! wywołania i wpis w rejestrze ([`crate::registry`]), czeka naraz na usługę i na werdykt,
//! a po werdykcie kończy odpowiedź.
//!
//! Łagodny koniec: strażnik kończy bieżącą wiadomość usługi i dopisuje własny koniec z błędem
//! (Connect: wiadomość końca strumienia, gRPC: trailery, gRPC-Web: wiadomość trailerów; bez
//! kompresji). Nowej wiadomości usługi już nie przekazuje.
//!
//! Twarde cięcie (błąd ciała: RST_STREAM w HTTP/2, zerwanie połączenia w HTTP/1.1), gdy łagodny
//! koniec nie jest możliwy:
//! - bieżąca wiadomość nie skończy się w [`DRAIN_BYTES`] albo w [`DRAIN_TIME`];
//! - strumień usługi stracił porządek (nieznana flaga koperty, coś po końcu strumienia, trailery
//!   w złym miejscu);
//! - odpowiedź nie jest strumieniem tej rodziny protokołu co wywołanie, jest w
//!   `application/grpc-web-text` albo jest skompresowana w całości.
//!
//! Strażnik nie dekoduje wiadomości: śledzi tylko koperty (flaga i długość), a niepełny nagłówek
//! koperty, najwyżej 4 bajty, zatrzymuje, aż przyjdzie cały.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, StatusCode, header};
use http_body::{Body as _, Frame};

use crate::guard::{BoxError, GuardBody};
use crate::quota::Share;
use aura_chain_sdk::guard::Reason;

use crate::refusal::Refusal;
use crate::registry::{Open, Ticket};

/// Najwięcej bajtów bieżącej wiadomości, które strażnik przekazuje po werdykcie.
pub(crate) const DRAIN_BYTES: u64 = 64 * 1024;

/// Najdłużej, ile strażnik czeka po werdykcie na koniec bieżącej wiadomości.
pub(crate) const DRAIN_TIME: Duration = Duration::from_secs(1);

use crate::{ENVELOPE, MAX_MESSAGE_BYTES};

/// Rodzina strumienia, który strażnik umie zakończyć.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Connect,
    Grpc,
    GrpcWeb,
}

/// Typ treści z `headers` bez parametrów (po `;`) i spacji, małymi literami, tak jak go widzi
/// connectrpc; `None` bez nagłówka albo z nagłówkiem spoza ASCII.
fn media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let base = value.split(';').next().unwrap_or_default();
    Some(base.trim().to_ascii_lowercase())
}

/// Rodzina strumienia typu treści z `headers` (bez parametrów, [`media_type`]); `None`, gdy to
/// nie strumień, który strażnik umie zakończyć (wywołanie Connect bez strumienia,
/// `application/grpc-web-text`, inny typ).
pub(crate) fn family(headers: &HeaderMap) -> Option<Family> {
    let value = media_type(headers)?;
    let is = |base: &str| {
        value
            .strip_prefix(base)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('+'))
    };
    // `application/grpc-web-text` nie przechodzi żadnego `is`: strażnik nie dekoduje base64.
    if is("application/grpc-web") {
        Some(Family::GrpcWeb)
    } else if is("application/grpc") {
        Some(Family::Grpc)
    } else if value.starts_with("application/connect+") {
        Some(Family::Connect)
    } else {
        None
    }
}

/// Czy wywołanie o nagłówkach `headers` to strumień: każde poza wywołaniem Connect bez strumienia,
/// czyli poza typem treści (bez parametrów, [`media_type`]) dokładnie `application/proto` albo
/// `application/json`. W gRPC i gRPC-Web nagłówki nie mówią, czy metoda jest strumieniem,
/// a strażnik nie czyta deskryptora usługi, więc unarne jest tylko to, co na pewno unarne
/// (przegląd zagrożeń K18.6, 4); typ, którego strażnik nie zna, też jest strumieniem. Ta sama
/// klasyfikacja wybiera limit otwarcia ([`crate::Settings::stream_timeout`]) albo całej akcji
/// ([`crate::Settings::unary_timeout`]) i decyduje, co dzieje się z wywołaniem w toku przy utracie
/// wiązania ([`crate::registry`]).
pub(crate) fn streams(headers: &HeaderMap) -> bool {
    !matches!(
        media_type(headers).as_deref(),
        Some("application/proto" | "application/json")
    )
}

/// Jak strażnik zakończy odpowiedź o statusie `status` i nagłówkach `response` na wywołanie
/// rodziny `asked` ([`family`] jego nagłówków): rodzina łagodnego końca albo powód twardego
/// cięcia.
pub(crate) fn ending(
    asked: Option<Family>,
    status: StatusCode,
    response: &HeaderMap,
) -> Result<Family, &'static str> {
    let asked = asked.ok_or("the call is not a stream the guard can end")?;
    if status != StatusCode::OK || family(response) != Some(asked) {
        return Err("the answer of the service is not a stream of the protocol of the call");
    }
    Ok(asked)
}

/// Gdzie w strumieniu usługi jest strażnik.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Między wiadomościami; `have` bajtów nagłówka następnej koperty czeka w `header`.
    Header { header: [u8; ENVELOPE], have: usize },
    /// W treści koperty; `last`, gdy to koperta końca strumienia.
    Payload { remaining: u64, last: bool },
    /// Po końcu strumienia od usługi.
    Ended,
    /// Koperta, której strażnik nie przekazuje (FW-294): ani bajtu z niej, ani nic po niej.
    Refused(Excess),
    /// Trailery HTTP w miejscu, w którym strumień ich nie ma: strażnik nie wie, gdzie jest. Po
    /// trailerach HTTP nic już nie przychodzi.
    Lost,
}

/// Dlaczego strażnik nie przekazuje koperty usługi (FW-294).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Excess {
    /// Wiadomość ma więcej niż [`MAX_MESSAGE_BYTES`].
    TooLarge,
    /// Wiadomość jest skompresowana.
    Compressed,
    /// Flaga koperty ma bity, których rodzina nie zna: strażnik nie wie, co niesie, więc nie
    /// liczy jej jak wiadomości.
    Unknown,
    /// Bajty po końcu strumienia: koniec już przeszedł, więc strażnik kończy ciało bez nich.
    AfterEnd,
}

impl Excess {
    /// Odmowa, którą strażnik kończy odpowiedź zamiast tej koperty.
    pub(crate) fn refusal(self) -> Refusal {
        match self {
            Self::TooLarge => Refusal::new(
                Reason::AnswerTooLarge,
                format!(
                    "a message of the service has more than {MAX_MESSAGE_BYTES} bytes (FW-294)"
                ),
            ),
            Self::Compressed => Refusal::new(
                Reason::AnswerNotSupported,
                "a message of the service is compressed (FW-294)",
            ),
            Self::Unknown => Refusal::new(
                Reason::AnswerNotSupported,
                "an envelope of the service has flags the guard does not know (FW-294)",
            ),
            Self::AfterEnd => Refusal::new(
                Reason::AnswerNotSupported,
                "the service sent bytes after the end of its stream (FW-294)",
            ),
        }
    }
}

const BETWEEN: At = At::Header {
    header: [0; ENVELOPE],
    have: 0,
};

/// Koperty strumienia jednej rodziny.
#[derive(Debug)]
struct Framer {
    family: Family,
    at: At,
}

impl Framer {
    fn new(family: Family) -> Self {
        Self {
            family,
            at: BETWEEN,
        }
    }

    /// Bajty do przekazania po `data`: wszystko poza niepełnym nagłówkiem koperty na końcu,
    /// razem z nagłówkiem zatrzymanym wcześniej, jeśli się dopełnił. Przy kopercie, której
    /// strażnik nie przekazuje ([`At::Refused`]), tylko bajty przed jej nagłówkiem.
    fn feed(&mut self, data: &Bytes) -> Bytes {
        if matches!(self.at, At::Refused(_)) {
            return Bytes::new();
        }
        let held = match self.at {
            At::Header { header, have } => header[..have].to_vec(),
            _ => Vec::new(),
        };
        // Gdzie w bajtach `held` i `data` zaczyna się nagłówek bieżącej koperty: zatrzymany
        // początek nagłówka to całe `held`.
        let mut start = 0;
        let mut refused = None;
        let mut index = 0;
        while index < data.len() {
            match &mut self.at {
                At::Lost | At::Refused(_) => index = data.len(),
                At::Ended => {
                    self.at = At::Refused(Excess::AfterEnd);
                    refused = Some(held.len() + index);
                    index = data.len();
                }
                At::Payload { remaining, last } => {
                    let available =
                        u64::try_from(data.len() - index).expect("a length fits in u64");
                    let take = (*remaining).min(available);
                    index += usize::try_from(take).expect("the take is at most a length");
                    *remaining -= take;
                    if *remaining == 0 {
                        self.at = if *last { At::Ended } else { BETWEEN };
                    }
                }
                At::Header { header, have } => {
                    if *have == 0 {
                        start = held.len() + index;
                    }
                    let take = (ENVELOPE - *have).min(data.len() - index);
                    header[*have..*have + take].copy_from_slice(&data[index..index + take]);
                    *have += take;
                    index += take;
                    if *have == ENVELOPE {
                        let header = *header;
                        self.at = envelope(self.family, header);
                        if matches!(self.at, At::Refused(_)) {
                            refused = Some(start);
                        }
                    }
                }
            }
        }
        let keep = match self.at {
            At::Header { have, .. } => have,
            _ => 0,
        };
        let total = refused.map_or(held.len() + data.len(), |start| start + keep);
        if held.is_empty() {
            data.slice(..total - keep)
        } else {
            let mut out = BytesMut::with_capacity(total);
            out.extend_from_slice(&held);
            out.extend_from_slice(data);
            out.truncate(total - keep);
            out.freeze()
        }
    }

    /// Trailery HTTP od usługi: koniec strumienia gRPC między wiadomościami, a w każdym innym
    /// miejscu i w innych rodzinach utrata porządku.
    /// Czy strażnik trzyma początek nagłówka następnej koperty.
    fn holds(&self) -> bool {
        matches!(self.at, At::Header { have, .. } if have > 0)
    }

    /// Koperta, której strażnik nie przekazuje, jeśli do niej doszedł.
    fn refused(&self) -> Option<Excess> {
        match self.at {
            At::Refused(excess) => Some(excess),
            _ => None,
        }
    }

    fn trailers(&mut self) {
        self.at = match (self.family, self.at) {
            (Family::Grpc, At::Header { have: 0, .. }) => At::Ended,
            (_, At::Refused(excess)) => At::Refused(excess),
            _ => At::Lost,
        };
    }
}

/// Stan po pełnym nagłówku koperty `header` strumienia rodziny `family`.
fn envelope(family: Family, header: [u8; ENVELOPE]) -> At {
    let flag = header[0];
    let length = u64::from(u32::from_be_bytes([
        header[1], header[2], header[3], header[4],
    ]));
    // Znane bity flagi i bit końca strumienia (gRPC nie ma końca w ciele, tylko trailery HTTP).
    let (known, end) = match family {
        Family::Connect => (0x03, 0x02),
        Family::Grpc => (0x01, 0x00),
        Family::GrpcWeb => (0x81, 0x80),
    };
    if flag & !known != 0 {
        return At::Refused(Excess::Unknown);
    }
    // Bit kompresji to 0x01 we wszystkich rodzinach: wywołania przez strażnika idą bez niej.
    if flag & 0x01 != 0 {
        return At::Refused(Excess::Compressed);
    }
    if length > MAX_MESSAGE_BYTES as u64 {
        return At::Refused(Excess::TooLarge);
    }
    let last = flag & end != 0;
    match (length, last) {
        (0, true) => At::Ended,
        (0, false) => BETWEEN,
        (remaining, last) => At::Payload { remaining, last },
    }
}

/// Faza ciała.
enum Phase {
    /// Przekazuje odpowiedź usługi i czeka na werdykt.
    Open,
    /// Po werdykcie: przekazuje resztę bieżącej wiadomości, potem kończy.
    Draining {
        remaining: u64,
        last: bool,
        end: Frame<Bytes>,
        deadline: Pin<Box<tokio::time::Sleep>>,
    },
    /// Własny koniec do wysłania.
    Ending(Frame<Bytes>),
    /// Twarde cięcie do wysłania.
    Cut(&'static str),
    /// Koniec ciała.
    Done,
}

/// Ciało odpowiedzi usługi za strażnikiem.
pub(crate) struct Held {
    open: Arc<Open>,
    held: Arc<Mutex<Option<Resources>>>,
    framer: Result<Framer, &'static str>,
    phase: Phase,
}

/// Co odpowiedź trzyma: strumień usługi, wpis w rejestrze i miejsce wywołania. Zwalnia je koniec
/// odpowiedzi albo, [`DRAIN_TIME`] po werdykcie, rejestr (gdy dzwoniący nie odbiera).
struct Resources {
    body: GuardBody,
    _ticket: Ticket,
    _slot: Share,
}

impl Held {
    /// Ciało `body` odpowiedzi z wpisem `ticket`, kończone jak każe `ending`; trzyma miejsce
    /// wywołania `slot`.
    pub(crate) fn new(
        body: GuardBody,
        ticket: Ticket,
        ending: Result<Family, &'static str>,
        slot: Share,
    ) -> Self {
        let open = ticket.shared();
        let held = Arc::new(Mutex::new(Some(Resources {
            body,
            _ticket: ticket,
            _slot: slot,
        })));
        let reaped = Arc::downgrade(&held);
        open.reap_after_verdict(
            DRAIN_TIME,
            Box::new(move || {
                if let Some(held) = reaped.upgrade() {
                    let resources = held.lock().expect("the answer lock is not poisoned").take();
                    if resources.is_some() {
                        tracing::warn!("released an answer that the caller did not take");
                    }
                }
            }),
        );
        Self {
            open,
            held,
            framer: ending.map(Framer::new),
            phase: Phase::Open,
        }
    }

    fn resources(&self) -> MutexGuard<'_, Option<Resources>> {
        self.held.lock().expect("the answer lock is not poisoned")
    }

    /// Faza po werdykcie `refusal`.
    fn close(&self, refusal: &Refusal) -> Phase {
        tracing::info!(reason = refusal.reason().as_str(), "closing an answer");
        let framer = match &self.framer {
            Ok(framer) => framer,
            Err(reason) => return Phase::Cut(reason),
        };
        let end = end_of(framer.family, refusal);
        match framer.at {
            At::Header { .. } => Phase::Ending(end),
            At::Payload { remaining, .. } if remaining > DRAIN_BYTES => {
                Phase::Cut("the message of the service is longer than the guard drains")
            }
            At::Payload { remaining, last } => Phase::Draining {
                remaining,
                last,
                end,
                deadline: Box::pin(tokio::time::sleep(DRAIN_TIME)),
            },
            At::Ended | At::Refused(_) => Phase::Done,
            At::Lost => Phase::Cut("the stream of the service lost its order"),
        }
    }
}

/// Własny koniec strumienia rodziny `family` z odmową `refusal`.
fn end_of(family: Family, refusal: &Refusal) -> Frame<Bytes> {
    match family {
        Family::Connect => Frame::data(refusal.connect_end()),
        Family::Grpc => Frame::trailers(refusal.grpc_trailers()),
        Family::GrpcWeb => Frame::data(refusal.grpc_web_trailers()),
    }
}

/// Usuwa z nagłówków albo trailerów odpowiedzi usługi każdy `Aura-*`, także trailer unarnej
/// odpowiedzi Connect (`Trailer-Aura-*`), z `_` jak z `-` (FW-295): dzwoniący nie bierze ich za
/// słowa strażnika.
pub(crate) fn strip_aura(headers: &mut HeaderMap) {
    let dropped: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str().replace('_', "-");
            name.starts_with("aura-") || name.starts_with("trailer-aura-")
        })
        .cloned()
        .collect();
    for name in dropped {
        headers.remove(name);
    }
}

/// Twarde cięcie z powodem `reason`.
fn cut(reason: &'static str) -> BoxError {
    tracing::warn!(reason, "cutting an answer");
    reason.into()
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            match &mut this.phase {
                Phase::Done => return Poll::Ready(None),
                Phase::Ending(_) => {
                    let Phase::Ending(end) = std::mem::replace(&mut this.phase, Phase::Done) else {
                        unreachable!("the phase is an ending")
                    };
                    return Poll::Ready(Some(Ok(end)));
                }
                Phase::Cut(reason) => {
                    let reason = *reason;
                    this.phase = Phase::Done;
                    return Poll::Ready(Some(Err(cut(reason))));
                }
                Phase::Open => {
                    if let Some(refusal) = this.open.verdict(context.waker()) {
                        this.phase = this.close(&refusal);
                        continue;
                    }
                }
                Phase::Draining { deadline, .. } => {
                    if deadline.as_mut().poll(context).is_ready() {
                        this.phase = Phase::Cut("the message of the service did not end in time");
                        continue;
                    }
                }
            }

            let polled = this
                .held
                .lock()
                .expect("the answer lock is not poisoned")
                .as_mut()
                .map(|resources| Pin::new(&mut resources.body).poll_frame(context));
            let Some(polled) = polled else {
                this.phase = Phase::Cut("the answer did not end in time after the verdict");
                continue;
            };
            let frame = match polled {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => frame,
                Poll::Ready(None)
                    if matches!(this.phase, Phase::Open)
                        && this.framer.as_ref().is_ok_and(Framer::holds) =>
                {
                    this.phase = Phase::Cut("the stream of the service ended inside an envelope");
                    continue;
                }
                // Powód zerwania zna tylko dziennik: z powodem h2 usługi brama uznałaby wywołanie za
                // odrzucone i powtórzyłaby je, choć usługa już je dostała.
                Poll::Ready(Some(Err(error))) => {
                    tracing::warn!(%error, "the service broke off its answer");
                    this.phase = Phase::Cut("the service broke off its answer");
                    this.resources().take();
                    continue;
                }
                Poll::Ready(None) => {
                    this.phase = Phase::Done;
                    this.resources().take();
                    return Poll::Ready(None);
                }
            };
            // Werdykt, który przyszedł, gdy ramka była w drodze: ramka idzie już po nowej fazie,
            // więc nie przenosi więcej niż reszty bieżącej wiadomości.
            if matches!(this.phase, Phase::Open)
                && let Some(refusal) = this.open.verdict(context.waker())
            {
                this.phase = this.close(&refusal);
            }
            match &mut this.phase {
                Phase::Open => match &mut this.framer {
                    Err(_) => return Poll::Ready(Some(Ok(stripped(frame)))),
                    Ok(framer) => match frame.into_data() {
                        Ok(data) => {
                            let out = framer.feed(&data);
                            if let Some(excess) = framer.refused() {
                                let refusal = excess.refusal();
                                tracing::warn!(
                                    reason = refusal.reason().as_str(),
                                    "ending an answer before a message of the service"
                                );
                                // Po bajtach za końcem strumienia koniec już przeszedł: drugiego
                                // nie ma.
                                this.phase = if excess == Excess::AfterEnd {
                                    Phase::Done
                                } else {
                                    Phase::Ending(end_of(framer.family, &refusal))
                                };
                                // Usługa dostaje zamknięcie strumienia od razu.
                                this.resources().take();
                            }
                            if !out.is_empty() {
                                return Poll::Ready(Some(Ok(Frame::data(out))));
                            }
                        }
                        Err(_) if framer.holds() => {
                            this.phase =
                                Phase::Cut("the stream of the service ended inside an envelope");
                        }
                        Err(frame) => {
                            framer.trailers();
                            return Poll::Ready(Some(Ok(stripped(frame))));
                        }
                    },
                },
                Phase::Draining {
                    remaining, last, ..
                } => match frame.into_data() {
                    Ok(data) => {
                        let available = u64::try_from(data.len()).expect("a length fits in u64");
                        let take = (*remaining).min(available);
                        *remaining -= take;
                        let (drained, last) = (*remaining == 0, *last);
                        if drained {
                            let drained = std::mem::replace(&mut this.phase, Phase::Done);
                            if let (Phase::Draining { end, .. }, false) = (drained, last) {
                                this.phase = Phase::Ending(end);
                            }
                        }
                        let out = data
                            .slice(..usize::try_from(take).expect("the take is at most a length"));
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(out))));
                        }
                    }
                    Err(_) => {
                        this.phase = Phase::Cut("the stream of the service lost its order");
                    }
                },
                // Werdykt po ramce bez łagodnego końca w środku wiadomości: ramka przepada.
                Phase::Ending(_) | Phase::Cut(_) | Phase::Done => {}
            }
        }
    }

    /// Odpowiedź, która jest już cała (np. gRPC Trailers-Only), kończy się w nagłówkach: łagodnego
    /// końca nie ma do czego dopisać, a klient czyta status z tych nagłówków.
    fn is_end_stream(&self) -> bool {
        match (&self.phase, &self.framer) {
            (Phase::Done, _) => true,
            (Phase::Open, Err(_)) => self.body_ends(),
            (Phase::Open, Ok(framer)) => !framer.holds() && self.body_ends(),
            _ => false,
        }
    }

    /// Dokładny rozmiar tylko dla odpowiedzi, którą strażnik najwyżej tnie: łagodny koniec
    /// dopisuje bajty.
    fn size_hint(&self) -> http_body::SizeHint {
        match (&self.phase, &self.framer) {
            (Phase::Open, Err(_)) => self
                .resources()
                .as_ref()
                .map_or_else(http_body::SizeHint::default, |held| held.body.size_hint()),
            _ => http_body::SizeHint::default(),
        }
    }
}

/// `frame` bez trailerów `Aura-*` (FW-295).
fn stripped(frame: Frame<Bytes>) -> Frame<Bytes> {
    match frame.into_trailers() {
        Ok(mut trailers) => {
            strip_aura(&mut trailers);
            Frame::trailers(trailers)
        }
        Err(frame) => frame,
    }
}

impl Held {
    fn body_ends(&self) -> bool {
        self.resources()
            .as_ref()
            .is_some_and(|held| held.body.is_end_stream())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::{BufMut, BytesMut};
    use http::HeaderValue;
    use http_body_util::{BodyExt, Channel, Empty};
    use tokio::sync::watch;

    use super::*;
    use crate::gate::GateState;
    use crate::ledger::Published;
    use crate::quota::Quota;
    use crate::registry::Registry;
    use crate::registry::tests::{ALLOW_ANYONE, judged, len, published, ready};
    use aura_policy::pinned::Unready;

    const LONG: Duration = Duration::from_secs(3600);

    /// Koperta z flagą `flag` i treścią `payload`.
    fn envelope(flag: u8, payload: &[u8]) -> Bytes {
        let mut out = BytesMut::new();
        out.put_u8(flag);
        out.put_u32(u32::try_from(payload.len()).unwrap());
        out.put_slice(payload);
        out.freeze()
    }

    fn content_type(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(value));
        headers
    }

    #[test]
    fn the_family_of_a_call_comes_from_its_content_type() {
        for (value, expected) in [
            ("application/grpc", Some(Family::Grpc)),
            ("application/grpc+proto", Some(Family::Grpc)),
            ("Application/GRPC+json", Some(Family::Grpc)),
            ("application/grpc-web", Some(Family::GrpcWeb)),
            ("application/grpc-web+proto", Some(Family::GrpcWeb)),
            ("application/grpc-web-text", None),
            ("application/grpc-web-text+proto", None),
            ("application/grpcx", None),
            ("application/connect+proto", Some(Family::Connect)),
            ("application/connect+json", Some(Family::Connect)),
            ("application/proto", None),
            ("application/json", None),
            // Parametry po `;` odcina connectrpc, więc strażnik też (przegląd kodu K18.6).
            ("application/grpc; charset=utf-8", Some(Family::Grpc)),
            ("application/grpc+proto ;a=b", Some(Family::Grpc)),
            ("application/grpc-web+proto; a=b", Some(Family::GrpcWeb)),
            (
                "application/connect+json; charset=utf-8",
                Some(Family::Connect),
            ),
            ("application/grpc-web-text; a=b", None),
            ("application/json; charset=utf-8", None),
        ] {
            assert_eq!(family(&content_type(value)), expected, "{value}");
        }
        assert_eq!(family(&HeaderMap::new()), None);
    }

    #[test]
    fn only_a_stream_of_the_family_of_the_call_ends_softly() {
        let grpc = content_type("application/grpc");
        assert_eq!(
            ending(Some(Family::Grpc), StatusCode::OK, &grpc),
            Ok(Family::Grpc)
        );
        assert!(ending(None, StatusCode::OK, &grpc).is_err());
        assert!(ending(Some(Family::Grpc), StatusCode::BAD_GATEWAY, &grpc).is_err());
        assert!(ending(Some(Family::GrpcWeb), StatusCode::OK, &grpc).is_err());
        assert!(
            ending(
                Some(Family::Connect),
                StatusCode::OK,
                &content_type("application/json")
            )
            .is_err()
        );
    }

    /// Strumień każdej rodziny, pocięty w każdym miejscu na trzy kawałki, przechodzi bajt w bajt,
    /// a strażnik wie, gdzie jest.
    #[test]
    fn the_framer_passes_every_split_and_keeps_its_place() {
        for (family, stream, end) in [
            (
                Family::Connect,
                [envelope(0, b"abc"), envelope(0, b""), envelope(2, b"{}")].concat(),
                At::Ended,
            ),
            (
                Family::Grpc,
                [envelope(0, b"abc"), envelope(0, b"de")].concat(),
                BETWEEN,
            ),
            (
                Family::GrpcWeb,
                [envelope(0, b"abc"), envelope(0x80, b"grpc-status: 0\r\n")].concat(),
                At::Ended,
            ),
        ] {
            let stream = Bytes::from(stream);
            for first in 0..=stream.len() {
                for second in first..=stream.len() {
                    let mut framer = Framer::new(family);
                    let mut out = Vec::new();
                    for part in [
                        stream.slice(..first),
                        stream.slice(first..second),
                        stream.slice(second..),
                    ] {
                        out.extend_from_slice(&framer.feed(&part));
                    }
                    assert_eq!(out, stream.to_vec(), "{family:?} {first} {second}");
                    assert_eq!(framer.at, end, "{family:?} {first} {second}");
                }
            }
        }
    }

    /// Koperta ponad wiadomość albo skompresowana (FW-294), w strumieniu pociętym w każdym miejscu
    /// na trzy kawałki: przechodzą tylko bajty przed jej nagłówkiem, ani bajt nagłówka, ani nic
    /// po nim, także gdy poprawna wiadomość, nagłówek i treść leżą w jednym kawałku.
    #[test]
    fn the_framer_passes_nothing_from_a_refused_envelope_on_every_split() {
        let too_large = u32::try_from(MAX_MESSAGE_BYTES + 1).unwrap().to_be_bytes();
        let large_header = [0, too_large[0], too_large[1], too_large[2], too_large[3]];
        for (family, refused, excess) in [
            (Family::Connect, envelope(1, b"zz"), Excess::Compressed),
            (Family::Connect, envelope(3, b"{}"), Excess::Compressed),
            (Family::Grpc, envelope(1, b"zz"), Excess::Compressed),
            (Family::GrpcWeb, envelope(0x81, b"zz"), Excess::Compressed),
            (Family::GrpcWeb, envelope(1, b"zz"), Excess::Compressed),
            (
                Family::Connect,
                Bytes::from([&large_header[..], b"abcdef"].concat()),
                Excess::TooLarge,
            ),
            (
                Family::Grpc,
                Bytes::from([&large_header[..], b"abcdef"].concat()),
                Excess::TooLarge,
            ),
            (
                Family::GrpcWeb,
                Bytes::from([&large_header[..], b"abcdef"].concat()),
                Excess::TooLarge,
            ),
            // Nieznany bit z długością ponad limit: ani bajtu z niej.
            (
                Family::Connect,
                Bytes::from([&[0x04][..], &large_header[1..], b"abcdef"].concat()),
                Excess::Unknown,
            ),
            (Family::Grpc, envelope(0x80, b"zz"), Excess::Unknown),
            (Family::GrpcWeb, envelope(0x40, b"zz"), Excess::Unknown),
        ] {
            let good = envelope(0, b"abc");
            let stream =
                Bytes::from([good.to_vec(), refused.to_vec(), envelope(0, b"x").to_vec()].concat());
            for first in 0..=stream.len() {
                for second in first..=stream.len() {
                    let mut framer = Framer::new(family);
                    let mut out = Vec::new();
                    for part in [
                        stream.slice(..first),
                        stream.slice(first..second),
                        stream.slice(second..),
                    ] {
                        out.extend_from_slice(&framer.feed(&part));
                    }
                    assert_eq!(out, good.to_vec(), "{family:?} {excess:?} {first} {second}");
                    assert_eq!(
                        framer.refused(),
                        Some(excess),
                        "{family:?} {first} {second}"
                    );
                }
            }
        }

        // Po końcu strumienia nic: przechodzi wiadomość i koniec, nie bajt więcej.
        for (family, end) in [
            (Family::Connect, envelope(2, b"{}")),
            (Family::GrpcWeb, envelope(0x80, b"grpc-status: 0\r\n")),
        ] {
            let good = Bytes::from([envelope(0, b"abc"), end].concat());
            let stream = Bytes::from([good.to_vec(), envelope(0, b"after").to_vec()].concat());
            for first in 0..=stream.len() {
                for second in first..=stream.len() {
                    let mut framer = Framer::new(family);
                    let mut out = Vec::new();
                    for part in [
                        stream.slice(..first),
                        stream.slice(first..second),
                        stream.slice(second..),
                    ] {
                        out.extend_from_slice(&framer.feed(&part));
                    }
                    assert_eq!(out, good.to_vec(), "{family:?} {first} {second}");
                    assert_eq!(framer.refused(), Some(Excess::AfterEnd));
                }
            }
        }

        // Wiadomość równa limitowi przechodzi.
        let at_limit = u32::try_from(MAX_MESSAGE_BYTES).unwrap().to_be_bytes();
        let mut framer = Framer::new(Family::Grpc);
        let header =
            Bytes::copy_from_slice(&[0, at_limit[0], at_limit[1], at_limit[2], at_limit[3]]);
        assert_eq!(framer.feed(&header), header);
        assert_eq!(framer.refused(), None);
    }

    #[test]
    fn the_framer_holds_an_unfinished_header_and_loses_its_order_on_anomalies() {
        let mut framer = Framer::new(Family::Connect);
        assert_eq!(framer.feed(&Bytes::from_static(&[0, 0, 0])), Bytes::new());
        assert_eq!(
            framer.feed(&Bytes::from_static(&[0, 2, 7])),
            Bytes::from_static(&[0, 0, 0, 0, 2, 7])
        );
        assert_eq!(
            framer.at,
            At::Payload {
                remaining: 1,
                last: false
            }
        );

        for (family, flag) in [
            (Family::Connect, 0x04),
            (Family::Connect, 0x80),
            (Family::Grpc, 0x02),
            (Family::Grpc, 0x80),
            (Family::GrpcWeb, 0x02),
            (Family::GrpcWeb, 0x40),
        ] {
            let mut framer = Framer::new(family);
            assert_eq!(framer.feed(&envelope(flag, b"x")), Bytes::new());
            assert_eq!(
                framer.at,
                At::Refused(Excess::Unknown),
                "{family:?} {flag:#x}"
            );
        }

        // Koniec strumienia bez treści też jest końcem, w obu rodzinach z końcem w ciele.
        for (family, flag) in [(Family::Connect, 0x02), (Family::GrpcWeb, 0x80)] {
            let mut framer = Framer::new(family);
            framer.feed(&envelope(flag, b""));
            assert_eq!(framer.at, At::Ended, "{family:?}");
        }

        let mut framer = Framer::new(Family::Connect);
        framer.feed(&envelope(2, b"{}"));
        assert_eq!(framer.at, At::Ended);
        assert_eq!(framer.feed(&Bytes::from_static(b"x")), Bytes::new());
        assert_eq!(framer.at, At::Refused(Excess::AfterEnd));

        // Trailery HTTP: koniec gRPC między wiadomościami, a poza tym utrata porządku.
        let mut framer = Framer::new(Family::Grpc);
        framer.trailers();
        assert_eq!(framer.at, At::Ended);
        let mut framer = Framer::new(Family::Grpc);
        framer.feed(&Bytes::from_static(&[0, 0, 0, 0, 2, 7]));
        framer.trailers();
        assert_eq!(framer.at, At::Lost);
        let mut framer = Framer::new(Family::Grpc);
        framer.feed(&Bytes::from_static(&[0, 0]));
        framer.trailers();
        assert_eq!(framer.at, At::Lost);
        for family in [Family::Connect, Family::GrpcWeb] {
            let mut framer = Framer::new(family);
            framer.trailers();
            assert_eq!(framer.at, At::Lost, "{family:?}");
        }
    }

    /// Odpowiedź za strażnikiem w rodzinie `ending`, z kanałem do usługi i nadawcą migawek.
    struct Answer {
        held: Held,
        service: http_body_util::channel::Sender<Bytes, BoxError>,
        published: watch::Sender<Option<Published>>,
        registry: Arc<Registry>,
    }

    fn open(ending: Result<Family, &'static str>) -> Answer {
        let (published, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, crate::registry::tests::serving(), 1);
        let ticket = crate::registry::tests::enter(&registry, judged(1, 7, 5)).unwrap();
        let (service, body) = Channel::<Bytes, BoxError>::new(16);
        let slot = Quota::new(1, 1).take(7, 1).unwrap();
        Answer {
            held: Held::new(body.boxed_unsync(), ticket, ending, slot),
            service,
            published,
            registry,
        }
    }

    impl Answer {
        /// Bramka przestaje wpuszczać: odpięcie i ponowna ocena.
        fn unpin(&self) {
            self.published.send_replace(published(
                2,
                GateState::Unready(Unready::Unpinned { sequence: 2 }),
                LONG,
            ));
            self.registry.review();
        }

        async fn send(&mut self, data: Bytes) {
            self.service.send_data(data).await.unwrap();
        }

        /// Następna ramka: dane, trailery, błąd albo koniec.
        async fn next(&mut self) -> Option<Result<Frame<Bytes>, String>> {
            tokio::time::timeout(Duration::from_secs(5), self.held.frame())
                .await
                .expect("the answer moves")
                .map(|frame| frame.map_err(|error| error.to_string()))
        }

        async fn data(&mut self) -> Bytes {
            self.next().await.unwrap().unwrap().into_data().unwrap()
        }

        async fn cut(&mut self) -> String {
            let error = self.next().await.unwrap().unwrap_err();
            assert!(self.next().await.is_none());
            error
        }
    }

    /// Koniec Connect z odmową odpięcia.
    fn connect_end() -> Bytes {
        crate::refusal::Refusal::new(
            aura_chain_sdk::guard::Reason::PolicyUnavailable,
            Unready::Unpinned { sequence: 2 }.to_string(),
        )
        .connect_end()
    }

    /// Koperta ponad wiadomość albo skompresowana (FW-294) kończy odpowiedź własnym końcem
    /// rodziny z odmową, bez bajtu z niej, a usługa od razu traci strumień; w gRPC trailery
    /// usługi tracą `Aura-*` (FW-295).
    #[tokio::test]
    async fn bytes_after_the_end_of_the_stream_end_the_answer_and_release_the_service() {
        let mut answer = open(Ok(Family::Connect));
        let good = Bytes::from([envelope(0, b"abc"), envelope(2, b"{}")].concat());
        answer
            .send(Bytes::from([good.clone(), envelope(0, b"after")].concat()))
            .await;
        assert_eq!(answer.data().await, good);
        assert!(answer.next().await.is_none());
        assert!(
            answer.service.send_data(envelope(0, b"x")).await.is_err(),
            "the service still has its stream"
        );
    }

    #[tokio::test]
    async fn a_refused_envelope_ends_the_answer_and_releases_the_service() {
        for (family, refused, reason, code) in [
            (
                Family::Connect,
                envelope(0x04, b"zz"),
                "answer_not_supported",
                "internal",
            ),
            (
                Family::Connect,
                envelope(1, b"zz"),
                "answer_not_supported",
                "internal",
            ),
            (
                Family::Grpc,
                envelope(1, b"zz"),
                "answer_not_supported",
                "13",
            ),
            (
                Family::GrpcWeb,
                envelope(0x81, b"zz"),
                "answer_not_supported",
                "13",
            ),
            (
                Family::Grpc,
                Bytes::from_static(&[0, 0, 0x10, 0, 1]),
                "answer_too_large",
                "8",
            ),
        ] {
            let mut answer = open(Ok(family));
            // Poprawna wiadomość i odmówiona koperta w jednym kawałku.
            answer
                .send(Bytes::from([envelope(0, b"abc"), refused].concat()))
                .await;
            assert_eq!(answer.data().await, envelope(0, b"abc"), "{family:?}");
            let end = answer.next().await.unwrap().unwrap();
            let text = match family {
                Family::Connect => {
                    String::from_utf8(end.into_data().unwrap()[5..].to_vec()).unwrap()
                }
                Family::Grpc => {
                    let trailers = end.into_trailers().unwrap();
                    format!(
                        "{}: {}",
                        trailers["grpc-status"].to_str().unwrap(),
                        trailers["grpc-message"].to_str().unwrap()
                    )
                }
                Family::GrpcWeb => {
                    String::from_utf8(end.into_data().unwrap()[5..].to_vec()).unwrap()
                }
            };
            assert!(
                text.contains(reason) && text.contains(code),
                "{family:?}: {text}"
            );
            assert!(answer.next().await.is_none(), "{family:?}");
            assert!(
                answer.service.send_data(envelope(0, b"x")).await.is_err(),
                "{family:?}: the service still has its stream"
            );
        }

        let mut answer = open(Ok(Family::Grpc));
        answer.send(envelope(0, b"abc")).await;
        assert_eq!(answer.data().await, envelope(0, b"abc"));
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        trailers.insert(
            "aura-caller-identity",
            HeaderValue::from_static("mania/ala"),
        );
        trailers.insert("aura_guard", HeaderValue::from_static("x"));
        answer.service.send_trailers(trailers).await.unwrap();
        let trailers = answer
            .next()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers.len(), 1, "{trailers:?}");
        assert_eq!(trailers["grpc-status"], "0");
    }

    /// Odpowiedź bez kopert (np. unarna gRPC poza rodziną wywołania) też traci `Aura-*`
    /// z trailerów (FW-295).
    #[tokio::test]
    async fn the_trailers_of_an_answer_without_envelopes_lose_aura_headers() {
        let mut answer = open(Err("the call is not a stream the guard can end"));
        answer.send(Bytes::from_static(b"{}")).await;
        assert_eq!(answer.data().await, Bytes::from_static(b"{}"));
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        trailers.insert(
            "aura-caller-identity",
            HeaderValue::from_static("mania/ala"),
        );
        trailers.insert("aura_guard", HeaderValue::from_static("x"));
        answer.service.send_trailers(trailers).await.unwrap();
        let trailers = answer
            .next()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers.len(), 1, "{trailers:?}");
        assert_eq!(trailers["grpc-status"], "0");
    }

    #[test]
    fn aura_headers_and_connect_trailers_leave_an_answer() {
        let mut headers = HeaderMap::new();
        for name in [
            "aura-caller-identity",
            "Aura_Guard_Token",
            "trailer-aura-refusal",
            "trailer_aura_x",
            "trailer-grpc-x",
            "auraless",
            "content-type",
        ] {
            headers.insert(
                http::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()).unwrap(),
                HeaderValue::from_static("1"),
            );
        }
        strip_aura(&mut headers);
        let mut left: Vec<&str> = headers.keys().map(http::HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["auraless", "content-type", "trailer-grpc-x"]);
    }

    #[tokio::test]
    async fn a_closed_answer_ends_with_its_own_end_in_every_family() {
        for family in [Family::Connect, Family::Grpc, Family::GrpcWeb] {
            let mut answer = open(Ok(family));
            answer.send(envelope(0, b"abc")).await;
            assert_eq!(answer.data().await, envelope(0, b"abc"));
            answer.unpin();
            let end = answer.next().await.unwrap().unwrap();
            match family {
                Family::Connect => assert_eq!(end.into_data().unwrap(), connect_end()),
                Family::Grpc => {
                    let trailers = end.into_trailers().unwrap();
                    assert_eq!(trailers["grpc-status"], "9");
                    assert!(
                        trailers["grpc-message"]
                            .to_str()
                            .unwrap()
                            .starts_with("policy_unavailable: ")
                    );
                }
                Family::GrpcWeb => {
                    let data = end.into_data().unwrap();
                    assert_eq!(data[0], 0x80);
                    let lines = std::str::from_utf8(&data[5..]).unwrap();
                    assert!(
                        lines.starts_with("grpc-status: 9\r\ngrpc-message: policy_unavailable: "),
                        "{lines}"
                    );
                }
            }
            assert!(answer.next().await.is_none(), "{family:?}");
            assert!(answer.held.is_end_stream());
        }
    }

    /// Werdykt budzi odpowiedź, która czeka na usługę, choć usługa nic nie wysyła.
    #[tokio::test]
    async fn a_verdict_wakes_an_idle_answer() {
        let mut answer = open(Ok(Family::Connect));
        let registry = Arc::clone(&answer.registry);
        let published = answer.published.clone();
        let closing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            published.send_replace(super::tests::unpinned());
            registry.review();
        });
        assert_eq!(answer.data().await, connect_end());
        closing.await.unwrap();
    }

    fn unpinned() -> Option<Published> {
        published(
            2,
            GateState::Unready(Unready::Unpinned { sequence: 2 }),
            LONG,
        )
    }

    /// Po werdykcie strażnik kończy bieżącą wiadomość, nie przekazuje następnej i dopisuje koniec;
    /// niepełny nagłówek następnej koperty nie wychodzi wcale.
    #[tokio::test]
    async fn the_current_message_ends_before_the_end_of_the_guard() {
        let mut answer = open(Ok(Family::Connect));
        let message = envelope(0, b"abcdef");
        answer.send(message.slice(..8)).await;
        assert_eq!(answer.data().await, message.slice(..8));
        answer.unpin();
        let next = envelope(0, b"zz");
        answer
            .send(Bytes::from([&message[8..], &next[..]].concat()))
            .await;
        assert_eq!(answer.data().await, message.slice(8..));
        assert_eq!(answer.data().await, connect_end());
        assert!(answer.next().await.is_none());

        let mut answer = with_header().await;
        answer.unpin();
        assert_eq!(answer.data().await, connect_end());
        assert!(answer.next().await.is_none());
    }

    /// Odpowiedź z wysłanymi trzema bajtami nagłówka następnej koperty.
    async fn with_header() -> Answer {
        let mut answer = open(Ok(Family::Connect));
        answer.send(Bytes::from_static(&[0, 0, 0])).await;
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        assert!(
            Pin::new(&mut answer.held)
                .poll_frame(&mut context)
                .is_pending()
        );
        answer
    }

    /// Koniec strumienia od usługi w trakcie: po nim strażnik nic nie dopisuje.
    #[tokio::test]
    async fn the_end_of_the_service_in_flight_is_the_end() {
        let mut answer = open(Ok(Family::Connect));
        let end = envelope(2, b"{}");
        answer.send(end.slice(..6)).await;
        assert_eq!(answer.data().await, end.slice(..6));
        answer.unpin();
        answer.send(end.slice(6..)).await;
        assert_eq!(answer.data().await, end.slice(6..));
        assert!(answer.next().await.is_none());
    }

    /// Werdykt po końcu strumienia od usługi: strażnik nic nie dopisuje.
    #[tokio::test]
    async fn a_verdict_after_the_end_of_the_service_adds_nothing() {
        let mut answer = open(Ok(Family::Connect));
        answer.send(envelope(2, b"{}")).await;
        assert_eq!(answer.data().await, envelope(2, b"{}"));
        answer.unpin();
        assert!(answer.next().await.is_none());
    }

    #[tokio::test]
    async fn a_message_longer_than_the_drain_or_a_lost_order_is_cut() {
        let mut answer = open(Ok(Family::Connect));
        let mut header = BytesMut::new();
        header.put_u8(0);
        header.put_u32(u32::try_from(DRAIN_BYTES).unwrap() + 1);
        answer.send(header.freeze()).await;
        answer.data().await;
        answer.unpin();
        assert_eq!(
            answer.cut().await,
            "the message of the service is longer than the guard drains"
        );

        // Dokładnie budżet: przechodzi.
        let mut answer = open(Ok(Family::Connect));
        let payload = vec![7; usize::try_from(DRAIN_BYTES).unwrap()];
        let message = envelope(0, &payload);
        answer.send(message.slice(..5)).await;
        answer.data().await;
        answer.unpin();
        answer.send(message.slice(5..)).await;
        assert_eq!(answer.data().await, message.slice(5..));
        assert_eq!(answer.data().await, connect_end());

        let mut answer = open(Ok(Family::Connect));
        answer.send(Bytes::from_static(&[0, 0, 0, 0, 3, 1])).await;
        answer.data().await;
        answer.unpin();
        answer
            .service
            .send_trailers(HeaderMap::new())
            .await
            .unwrap();
        assert_eq!(
            answer.cut().await,
            "the stream of the service lost its order"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_message_that_does_not_end_in_time_is_cut() {
        let mut answer = open(Ok(Family::Grpc));
        answer.send(Bytes::from_static(&[0, 0, 0, 0, 3, 1])).await;
        answer.data().await;
        answer.unpin();
        let started = tokio::time::Instant::now();
        assert_eq!(
            answer.cut().await,
            "the message of the service did not end in time"
        );
        assert_eq!(started.elapsed(), DRAIN_TIME);
    }

    /// Odpowiedź, której strażnik nie umie zakończyć łagodnie, przechodzi bez zmian, a po
    /// werdykcie jest cięta.
    #[tokio::test]
    async fn an_answer_that_cannot_end_softly_is_cut() {
        let mut answer = open(Err("the call is not a stream the guard can end"));
        answer.send(Bytes::from_static(b"{\"a\":")).await;
        assert_eq!(answer.data().await, Bytes::from_static(b"{\"a\":"));
        answer.unpin();
        assert_eq!(
            answer.cut().await,
            "the call is not a stream the guard can end"
        );
    }

    /// Odpowiedź gRPC Trailers-Only (status w nagłówkach, bez ciała) kończy się w nagłówkach,
    /// więc klient czyta z nich status; strumień, który trwa, nie.
    #[tokio::test]
    async fn an_answer_that_is_whole_ends_in_its_headers() {
        let (_published, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, crate::registry::tests::serving(), 1);
        let quota = Quota::new(2, 2);
        let whole = Held::new(
            Empty::new().map_err(Into::into).boxed_unsync(),
            crate::registry::tests::enter(&registry, judged(1, 7, 5)).unwrap(),
            Ok(Family::Grpc),
            quota.take(7, 1).unwrap(),
        );
        assert!(whole.is_end_stream());
        assert!(!open(Ok(Family::Grpc)).held.is_end_stream());
    }

    /// Usługa, która kończy strumień w środku nagłówka koperty: strażnik nie udaje czystego
    /// końca, tylko tnie, także gdy po tych bajtach przychodzą trailery.
    #[tokio::test]
    async fn a_stream_that_ends_inside_an_envelope_is_cut() {
        let mut answer = open(Ok(Family::Connect));
        answer.send(Bytes::from_static(&[0, 0])).await;
        // Nowy nadawca w miejsce starego: stary znika, więc usługa kończy ciało.
        answer.service = Channel::<Bytes, BoxError>::new(1).0;
        let error = answer.next().await.unwrap().unwrap_err();
        assert_eq!(error, "the stream of the service ended inside an envelope");
        assert!(answer.next().await.is_none());

        let mut answer = open(Ok(Family::Grpc));
        answer.send(Bytes::from_static(&[0])).await;
        answer
            .service
            .send_trailers(HeaderMap::new())
            .await
            .unwrap();
        assert_eq!(
            answer.cut().await,
            "the stream of the service ended inside an envelope"
        );
    }

    /// Odpowiedź, której nikt nie odbiera po werdykcie, zwalnia miejsce, wpis i strumień usługi
    /// po [`DRAIN_TIME`]; gdy dzwoniący wróci w środku wiadomości, dostaje cięcie.
    #[tokio::test(start_paused = true)]
    async fn an_answer_nobody_takes_is_released_after_the_verdict() {
        let (published_sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, crate::registry::tests::serving(), 1);
        let quota = Quota::new(1, 1);
        let (mut service, body) = Channel::<Bytes, BoxError>::new(16);
        let mut held = Held::new(
            body.boxed_unsync(),
            crate::registry::tests::enter(&registry, judged(1, 7, 5)).unwrap(),
            Ok(Family::Connect),
            quota.take(7, 1).unwrap(),
        );
        assert!(quota.take(7, 1).is_err(), "the answer holds its slot");
        service
            .send_data(Bytes::from_static(&[0, 0, 0, 0, 3]))
            .await
            .unwrap();
        let header = held.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(header, Bytes::from_static(&[0, 0, 0, 0, 3]));

        published_sender.send_replace(published(
            2,
            GateState::Unready(Unready::Unpinned { sequence: 2 }),
            LONG,
        ));
        registry.review();
        tokio::time::sleep(DRAIN_TIME / 2).await;
        assert!(quota.take(7, 1).is_err(), "the drain is still open");
        tokio::time::sleep(DRAIN_TIME).await;
        assert!(quota.take(7, 1).is_ok(), "the slot is free");
        assert_eq!(len(&registry), 0);
        assert!(
            service.send_data(Bytes::from_static(b"x")).await.is_err(),
            "the stream of the service is dropped"
        );

        let error = held.frame().await.unwrap().unwrap_err().to_string();
        assert_eq!(error, "the answer did not end in time after the verdict");
        assert!(held.frame().await.is_none());
    }

    /// Ciało, które w chwili oddawania ramki woła `during`: werdykt przychodzi, gdy ramka jest
    /// w drodze.
    struct Racing {
        during: Option<Box<dyn FnOnce() + Send>>,
        frames: std::collections::VecDeque<Bytes>,
    }

    impl http_body::Body for Racing {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            // Pierwsza ramka bez werdyktu, w drodze drugiej przychodzi werdykt.
            if self.frames.len() == 1
                && let Some(during) = self.during.take()
            {
                during();
            }
            Poll::Ready(self.frames.pop_front().map(|data| Ok(Frame::data(data))))
        }

        fn is_end_stream(&self) -> bool {
            self.frames.is_empty()
        }
    }

    /// Ciało, które po ostatniej ramce mówi, że się skończyło, a strażnik trzyma jeszcze początek
    /// nagłówka koperty: odpowiedź nie kończy się w nagłówkach, tylko czeka na cięcie.
    #[tokio::test]
    async fn an_answer_that_holds_bytes_does_not_end_by_itself() {
        let (_published, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, crate::registry::tests::serving(), 1);
        let quota = Quota::new(1, 1);
        let mut frame = BytesMut::new();
        frame.put_slice(&envelope(0, b"abc"));
        frame.put_slice(&[0, 0]);
        let mut held = Held::new(
            Racing {
                during: None,
                frames: [frame.freeze()].into(),
            }
            .boxed_unsync(),
            crate::registry::tests::enter(&registry, judged(1, 7, 5)).unwrap(),
            Ok(Family::Connect),
            quota.take(7, 1).unwrap(),
        );
        let data = held.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(data, envelope(0, b"abc"));
        assert!(!held.is_end_stream());
        let error = held.frame().await.unwrap().unwrap_err().to_string();
        assert_eq!(error, "the stream of the service ended inside an envelope");
    }

    /// Werdykt w trakcie ramki: z ramki przechodzi tylko bieżąca wiadomość, potem koniec
    /// strażnika; następna wiadomość z tej samej ramki przepada.
    #[tokio::test]
    async fn a_verdict_while_a_frame_comes_lets_only_the_current_message_through() {
        let (published_sender, receiver) = watch::channel(published(1, ready(ALLOW_ANYONE), LONG));
        let registry = Registry::new(receiver, crate::registry::tests::serving(), 1);
        let quota = Quota::new(1, 1);
        let mut rest = BytesMut::new();
        rest.put_slice(b"abc");
        rest.put_slice(&envelope(0, b"next"));

        let reviewed = Arc::clone(&registry);
        let mut held = Held::new(
            Racing {
                during: Some(Box::new(move || {
                    published_sender.send_replace(published(
                        2,
                        GateState::Unready(Unready::Unpinned { sequence: 2 }),
                        LONG,
                    ));
                    reviewed.review();
                })),
                frames: [Bytes::from_static(&[0, 0, 0, 0, 3]), rest.freeze()].into(),
            }
            .boxed_unsync(),
            crate::registry::tests::enter(&registry, judged(1, 7, 5)).unwrap(),
            Ok(Family::Connect),
            quota.take(7, 1).unwrap(),
        );
        let header = held.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(header, Bytes::from_static(&[0, 0, 0, 0, 3]));
        let data = held.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(data, Bytes::from_static(b"abc"));
        let end = held.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(end, connect_end());
        assert!(held.frame().await.is_none());
    }

    /// Zerwana odpowiedź usługi kończy się błędem strażnika: jej powód h2 nie wychodzi dalej.
    #[tokio::test]
    async fn an_answer_the_service_breaks_off_does_not_carry_its_reason() {
        let mut answer = open(Ok(Family::Grpc));
        answer.send(envelope(0, b"abc")).await;
        assert_eq!(answer.data().await, envelope(0, b"abc"));
        let Answer {
            mut held, service, ..
        } = answer;
        service.abort(std::io::Error::other("a stream that was refused").into());
        let error = held.frame().await.unwrap().unwrap_err();
        assert!(!error.is::<std::io::Error>() && error.source().is_none());
        assert_eq!(error.to_string(), "the service broke off its answer");
        assert!(held.frame().await.is_none());
    }

    /// Bez werdyktu odpowiedź przechodzi do końca usługi.
    #[tokio::test]
    async fn an_open_answer_passes_until_the_service_ends() {
        let Answer {
            mut held,
            mut service,
            published: _published,
            registry: _registry,
        } = open(Ok(Family::Grpc));
        service.send_data(envelope(0, b"abc")).await.unwrap();
        service.send_trailers(HeaderMap::new()).await.unwrap();
        drop(service);
        let data = held.frame().await.unwrap().unwrap();
        assert_eq!(data.into_data().unwrap(), envelope(0, b"abc"));
        assert!(held.frame().await.unwrap().unwrap().is_trailers());
        assert!(held.frame().await.is_none());
    }
}
