//! Odmowy strażnika: powody, ich kody i nagłówki z tabeli SDK (`aura_chain_sdk::guard`, AF-Q185,
//! P6, wektor `testdata/guard/refusals.json`) i odpowiedź w protokole żądania (gRPC, gRPC-Web,
//! Connect).
//!
//! Komunikat to `<powód>: <szczegół>`. Szczegół nazywa nagłówek albo regułę, nigdy wartości
//! z żądania. Typ treści odpowiedzi pochodzi ze stałego zbioru, nigdy wprost z żądania.

use aura_chain_sdk::guard::{BINDING_SEQUENCE_HEADER, CALLER_BINDING_SEQUENCE_HEADER, Reason};
use bytes::{BufMut, Bytes, BytesMut};
use connectrpc::{ConnectError, ErrorCode};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body_util::Full;

/// Kod Connect i gRPC powodu `reason` dla `connectrpc`: ta sama tabela co
/// `aura_chain_sdk::guard::Reason::code` (test `every_reason_has_the_code_of_the_sdk`).
pub fn error_code(reason: Reason) -> ErrorCode {
    match reason {
        Reason::HeaderMissing
        | Reason::HeaderRepeated
        | Reason::HeaderInvalid
        | Reason::DelegationInvalid
        | Reason::DelegationNotYetValid
        | Reason::DelegationExpired
        | Reason::DelegationRevoked
        | Reason::IdentityUnknown
        | Reason::SignatureInvalid
        | Reason::TimeOutsideWindow
        | Reason::NonceUsed => ErrorCode::Unauthenticated,
        Reason::TargetUnknown
        | Reason::TargetNotHere
        | Reason::PolicyDenied
        | Reason::ClientOfAService
        | Reason::CallerInstallation
        | Reason::CallerNotAService => ErrorCode::PermissionDenied,
        Reason::PolicyUnavailable
        | Reason::CallerUnbound
        | Reason::CallerLease
        | Reason::OtherGuard
        | Reason::OtherLease
        | Reason::OtherPlace
        | Reason::NoCatalogEntry
        | Reason::Unbound => ErrorCode::FailedPrecondition,
        Reason::Moved => ErrorCode::Aborted,
        Reason::ServiceNotHere | Reason::RequestNotSupported => ErrorCode::Unimplemented,
        Reason::CallOvertaken
        | Reason::CallsExhausted
        | Reason::BodiesExhausted
        | Reason::BodyTooLarge
        | Reason::AnswerTooLarge => ErrorCode::ResourceExhausted,
        Reason::AnswerNotSupported => ErrorCode::Internal,
        Reason::BodyUnreadable => ErrorCode::InvalidArgument,
        Reason::BodyTooSlow => ErrorCode::DeadlineExceeded,
        Reason::ChainUnavailable | Reason::ServiceUnavailable | Reason::NotServing => {
            ErrorCode::Unavailable
        }
    }
}

/// Szczegół odmowy [`Reason::Unbound`] przy liczniku wiązania `sequence`: bez wiązania albo
/// z wiązaniem, które wskazuje coś innego niż ten strażnik.
pub fn unbound_detail(sequence: u64) -> &'static str {
    match sequence {
        0 => "no binding of the service to this guard",
        _ => "the binding of the service does not point to this guard",
    }
}

/// Odmowa: powód, szczegół bez wartości z żądania i nagłówki z faktami strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    reason: Reason,
    detail: String,
    headers: Vec<(&'static str, u64)>,
}

impl Refusal {
    /// Odmowa z powodem `reason`; `detail` nie może zawierać wartości z żądania.
    pub fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
            headers: Vec::new(),
        }
    }

    /// Odmowa [`Reason::Unbound`], gdy strażnik widzi wiązanie o liczniku `sequence` (0: żadne),
    /// z [`BINDING_SEQUENCE_HEADER`]. Szczegół nie niesie najmu ani wpisu wiązania.
    pub fn unbound(sequence: u64) -> Self {
        Self::new(Reason::Unbound, unbound_detail(sequence))
            .with_header(BINDING_SEQUENCE_HEADER, sequence)
    }

    /// Odmowa [`Reason::CallerUnbound`], gdy strażnik widzi wiązanie dzwoniącej usługi o liczniku
    /// `sequence` (0: żadne), z [`CALLER_BINDING_SEQUENCE_HEADER`]. Szczegół nie mówi, dokąd wskazuje.
    pub fn caller_unbound(sequence: u64) -> Self {
        Self::new(
            Reason::CallerUnbound,
            "the service that calls does not run where its delegation says",
        )
        .with_header(CALLER_BINDING_SEQUENCE_HEADER, sequence)
    }

    /// Odmowa [`Reason::Moved`], którą strażnik kończy strumień w toku przy utracie wiązania albo
    /// zmianie instancji.
    pub fn moved() -> Self {
        Self::new(
            Reason::Moved,
            "the service moved; the stream may have done its work",
        )
    }

    /// Ta odmowa z nagłówkiem `name` o liczbie `value` w każdej postaci odpowiedzi.
    pub fn with_header(mut self, name: &'static str, value: u64) -> Self {
        self.headers.push((name, value));
        self
    }

    /// Liczba z nagłówka `name` tej odmowy.
    pub fn header(&self, name: &str) -> Option<u64> {
        self.headers
            .iter()
            .find(|(header, _)| *header == name)
            .map(|(_, value)| *value)
    }

    /// Powód.
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// Komunikat: `<powód>: <szczegół>`.
    pub fn message(&self) -> String {
        format!("{}: {}", self.reason.as_str(), self.detail)
    }

    /// Koniec strumienia Connect z tą odmową: koperta końca strumienia z błędem w JSON.
    pub(crate) fn connect_end(&self) -> Bytes {
        connect_end(&self.error())
    }

    /// Trailery gRPC z tą odmową.
    pub(crate) fn grpc_trailers(&self) -> HeaderMap {
        let mut trailers = HeaderMap::new();
        grpc_status(&mut trailers, &self.error());
        trailers
    }

    /// Koniec strumienia gRPC-Web z tą odmową: koperta trailerów bez kompresji.
    pub(crate) fn grpc_web_trailers(&self) -> Bytes {
        let error = self.error();
        let lines = format!(
            "grpc-status: {}\r\ngrpc-message: {}\r\n",
            error.code.grpc_code(),
            percent_encode(error.message.as_deref().unwrap_or_default())
        );
        let mut body = BytesMut::with_capacity(lines.len() + 5);
        body.put_u8(0x80);
        body.put_u32(u32::try_from(lines.len()).expect("a refusal is short"));
        body.put_slice(lines.as_bytes());
        body.freeze()
    }

    fn error(&self) -> ConnectError {
        ConnectError::new(error_code(self.reason), self.message())
    }

    /// Odpowiedź w protokole żądania o nagłówkach `request`, z nagłówkami odmowy.
    pub fn response(&self, request: &HeaderMap) -> Response<Full<Bytes>> {
        let mut response = self.bare_response(request);
        for (name, value) in &self.headers {
            response
                .headers_mut()
                .insert(*name, HeaderValue::from(*value));
        }
        response
    }

    fn bare_response(&self, request: &HeaderMap) -> Response<Full<Bytes>> {
        let error = self.error();
        let content_type = request
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();

        if content_type.starts_with("application/grpc-web-text") {
            trailers_only(error, "application/grpc-web-text")
        } else if content_type.starts_with("application/grpc-web+json") {
            trailers_only(error, "application/grpc-web+json")
        } else if content_type.starts_with("application/grpc-web") {
            trailers_only(error, "application/grpc-web+proto")
        } else if content_type.starts_with("application/grpc") {
            trailers_only(error, "application/grpc")
        } else if content_type.starts_with("application/connect+json") {
            connect_end_stream(&error, "application/connect+json")
        } else if content_type.starts_with("application/connect+") {
            connect_end_stream(&error, "application/connect+proto")
        } else {
            connect_unary(&error)
        }
    }
}

/// gRPC i gRPC-Web: odpowiedź bez ciała, ze statusem w nagłówkach (trailers-only).
fn trailers_only(error: ConnectError, content_type: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    grpc_status(headers, &error);
    response
}

/// `grpc-status` i `grpc-message` błędu `error` w `headers`.
fn grpc_status(headers: &mut HeaderMap, error: &ConnectError) {
    headers.insert("grpc-status", HeaderValue::from(error.code.grpc_code()));
    let message = percent_encode(error.message.as_deref().unwrap_or_default());
    headers.insert(
        "grpc-message",
        HeaderValue::from_str(&message).expect("a percent-encoded message is a header value"),
    );
}

/// Connect, strumień: status 200 i jedna wiadomość końca strumienia z błędem w JSON.
fn connect_end_stream(error: &ConnectError, content_type: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(connect_end(error)));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

/// Koperta końca strumienia Connect z błędem `error` w JSON.
fn connect_end(error: &ConnectError) -> Bytes {
    let error = error.to_json();
    let mut end = BytesMut::with_capacity(error.len() + 16);
    end.put_slice(b"{\"error\":");
    end.put_slice(&error);
    end.put_slice(b"}");

    let mut body = BytesMut::with_capacity(end.len() + 5);
    body.put_u8(0x02);
    body.put_u32(u32::try_from(end.len()).expect("a refusal is short"));
    body.put_slice(&end);
    body.freeze()
}

/// Connect, wywołanie: status HTTP z kodu i błąd w JSON.
fn connect_unary(error: &ConnectError) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(error.to_json()));
    *response.status_mut() = error.http_status();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if response.status() == StatusCode::OK {
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    }
    response
}

/// Kodowanie `grpc-message`: bajty spoza 0x20–0x7E i `%` jako `%XX`.
fn percent_encode(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
