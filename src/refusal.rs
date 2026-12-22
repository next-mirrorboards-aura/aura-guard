//! Odmowy strażnika: jedna tabela powodów i ich kodów (AF-Q185, P6) i odpowiedź w protokole
//! żądania (gRPC, gRPC-Web, Connect).
//!
//! Komunikat to `<powód>: <szczegół>`. Szczegół nazywa nagłówek albo regułę, nigdy wartości
//! z żądania. Typ treści odpowiedzi pochodzi ze stałego zbioru, nigdy wprost z żądania.

use bytes::{BufMut, Bytes, BytesMut};
use connectrpc::{ConnectError, ErrorCode};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body_util::Full;

/// Powód odmowy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Brak nagłówka `Aura-Signature` albo `Aura-Delegation`.
    HeaderMissing,
    /// Nagłówek `Aura-Signature` albo `Aura-Delegation` jest więcej niż raz.
    HeaderRepeated,
    /// Nagłówek nie jest base64 w postaci kanonicznej.
    HeaderInvalid,
    /// Delegacja nie przechodzi sprawdzenia: kształt, podpis, łańcuch, rodzaj, klucz, okres.
    DelegationInvalid,
    /// Delegacja jeszcze nie obowiązuje.
    DelegationNotYetValid,
    /// Delegacja wygasła.
    DelegationExpired,
    /// Tożsamość odwołała delegację tego klucza.
    DelegationRevoked,
    /// Tożsamości z delegacji nie ma na łańcuchu.
    IdentityUnknown,
    /// Podpis wywołania nie przechodzi: podpis, kształt, łańcuch, metoda, delegacja, ciało,
    /// nonce.
    SignatureInvalid,
    /// Czas podpisu leży poza oknem.
    TimeOutsideWindow,
    /// Ten nonce już był.
    NonceUsed,
    /// Przydział nonce tożsamości dzwoniącego jest pełny żywych wpisów.
    NonceMemoryFull,
    /// Tożsamość albo strażnik ma pełny limit wywołań w locie.
    CallsExhausted,
    /// Strażnik ma pełny limit bajtów ciał w locie.
    BodiesExhausted,
    /// Usługi strażnika nie ma na łańcuchu.
    TargetUnknown,
    /// Cel z podpisu nie jest usługą za tym strażnikiem albo ona nie jest na łańcuchu usługą
    /// tego typu w tej instalacji.
    TargetNotHere,
    /// Ścieżka nie jest metodą usługi za tym strażnikiem.
    ServiceNotHere,
    /// Żądanie nie jest POST bez zapytania: metoda i zapytanie leżą poza podpisem.
    RequestNotSupported,
    /// Ciało żądania jest za długie.
    BodyTooLarge,
    /// Ciała żądania nie da się przeczytać.
    BodyUnreadable,
    /// Ciało żądania nie doszło w czasie.
    BodyTooSlow,
    /// Usługa nie ma ważnej przypiętej polityki (FW-249): stan trwały, ponowienie nic nie da,
    /// dopóki usługa nie przypnie polityki.
    PolicyUnavailable,
    /// Przypięta polityka usługi nie wpuszcza dzwoniącego do tej metody.
    PolicyDenied,
    /// Łańcuch Mirrorboards nie odpowiada.
    ChainUnavailable,
    /// Usługa za strażnikiem nie odpowiada.
    ServiceUnavailable,
    /// Wiadomość odpowiedzi usługi ma więcej niż `MAX_MESSAGE_BYTES` (FW-294).
    AnswerTooLarge,
    /// Odpowiedź usługi łamie kontrakt strażnika (FW-294): kompresja albo unarna odpowiedź bez
    /// dokładnego `Content-Length`.
    AnswerNotSupported,
    /// Strażnik jeszcze nie obsługuje wywołań (czeka na sekrety albo na zaufaną aurę) albo już
    /// tylko odmawia ([`crate::stage::Stage`]); szczegół mówi, który stan.
    NotServing,
    /// Wywołanie podpisane dla innej wersji katalogu albo innej instancji strażnika (FW-311,
    /// FW-321): podpisane dla innego uruchomienia, które mogło je wykonać, więc dzwoniący nie
    /// ponawia go sam. Odmowa podaje wersję, którą strażnik obsługuje.
    OtherGuard,
    /// Katalog aury nie ma wpisu typu usługi w wersji, którą strażnik obsługuje (FW-311).
    NoCatalogEntry,
    /// Podpis wywołania jest dla innego najmu niż najem tej komórki (K18.7 §5, FW-321): wywołanie
    /// dla strażnika innej komórki. Jak [`Reason::OtherGuard`] stała dla tego podpisu: dzwoniący
    /// nie ponawia go sam, bo mogło wykonać się tam, dla kogo je podpisał.
    OtherLease,
    /// Wiązanie usługi nie wskazuje tego strażnika (FW-316, K18.6): strażnik odmawia przed
    /// usługą. Odmowa podaje licznik wiązania, które strażnik widzi ([`BINDING_SEQUENCE_HEADER`]).
    /// TLS kończy się u providera, który mógłby podrobić tę odmowę po wykonaniu (FW-321), więc
    /// dzwoniący nie bierze jej za dowód, że wywołanie się nie wykonało, i nie ponawia sam.
    Unbound,
    /// Strumień otwarty przed utratą wiązania albo przed zmianą instancji strażnika (K18.6):
    /// mógł już zrobić swoje, więc dzwoniący go nie powtarza w ciemno.
    Moved,
}

impl Reason {
    /// Stała nazwa powodu, na początku komunikatu.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HeaderMissing => "header_missing",
            Self::HeaderRepeated => "header_repeated",
            Self::HeaderInvalid => "header_invalid",
            Self::DelegationInvalid => "delegation_invalid",
            Self::DelegationNotYetValid => "delegation_not_yet_valid",
            Self::DelegationExpired => "delegation_expired",
            Self::DelegationRevoked => "delegation_revoked",
            Self::IdentityUnknown => "identity_unknown",
            Self::SignatureInvalid => "signature_invalid",
            Self::TimeOutsideWindow => "time_outside_window",
            Self::NonceUsed => "nonce_used",
            Self::NonceMemoryFull => "nonce_memory_full",
            Self::CallsExhausted => "calls_exhausted",
            Self::BodiesExhausted => "bodies_exhausted",
            Self::TargetUnknown => "target_unknown",
            Self::TargetNotHere => "target_not_here",
            Self::ServiceNotHere => "service_not_here",
            Self::RequestNotSupported => "request_not_supported",
            Self::BodyTooLarge => "body_too_large",
            Self::BodyUnreadable => "body_unreadable",
            Self::BodyTooSlow => "body_too_slow",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::PolicyDenied => "policy_denied",
            Self::ChainUnavailable => "chain_unavailable",
            Self::ServiceUnavailable => "service_unavailable",
            Self::AnswerTooLarge => "answer_too_large",
            Self::AnswerNotSupported => "answer_not_supported",
            Self::NotServing => "not_serving",
            Self::OtherGuard => "other_guard",
            Self::OtherLease => "other_lease",
            Self::NoCatalogEntry => "no_catalog_entry",
            Self::Unbound => "unbound",
            Self::Moved => "moved",
        }
    }

    /// Kod Connect i gRPC powodu.
    pub fn code(self) -> ErrorCode {
        match self {
            Self::HeaderMissing
            | Self::HeaderRepeated
            | Self::HeaderInvalid
            | Self::DelegationInvalid
            | Self::DelegationNotYetValid
            | Self::DelegationExpired
            | Self::DelegationRevoked
            | Self::IdentityUnknown
            | Self::SignatureInvalid
            | Self::TimeOutsideWindow
            | Self::NonceUsed => ErrorCode::Unauthenticated,
            Self::TargetUnknown | Self::TargetNotHere | Self::PolicyDenied => {
                ErrorCode::PermissionDenied
            }
            Self::PolicyUnavailable
            | Self::OtherGuard
            | Self::OtherLease
            | Self::NoCatalogEntry
            | Self::Unbound => ErrorCode::FailedPrecondition,
            Self::Moved => ErrorCode::Aborted,
            Self::ServiceNotHere | Self::RequestNotSupported => ErrorCode::Unimplemented,
            Self::NonceMemoryFull
            | Self::CallsExhausted
            | Self::BodiesExhausted
            | Self::BodyTooLarge
            | Self::AnswerTooLarge => ErrorCode::ResourceExhausted,
            Self::AnswerNotSupported => ErrorCode::Internal,
            Self::BodyUnreadable => ErrorCode::InvalidArgument,
            Self::BodyTooSlow => ErrorCode::DeadlineExceeded,
            Self::ChainUnavailable | Self::ServiceUnavailable | Self::NotServing => {
                ErrorCode::Unavailable
            }
        }
    }
}

/// Nagłówek odmowy [`Reason::OtherGuard`]: wersja katalogu, którą strażnik obsługuje, dziesiętnie.
pub const CATALOG_VERSION_HEADER: &str = "aura-catalog-version";

/// Nagłówek odmowy [`Reason::Unbound`]: licznik wiązania usługi, które strażnik widzi,
/// dziesiętnie; 0, gdy nie widzi żadnego. Strażnik zdejmuje każdy nagłówek `aura-*` z odpowiedzi
/// usługi, więc sama usługa go nie poda; dzwoniący mówi z nim, czemu odmowa, ale skutek wywołania
/// zostaje dla niego nieznany (jak przy [`CATALOG_VERSION_HEADER`]).
pub const BINDING_SEQUENCE_HEADER: &str = "aura-binding-sequence";

/// Nagłówek odmowy [`Reason::TimeOutsideWindow`]: czas strażnika w milisekundach od epoki Unix,
/// dziesiętnie, żeby dzwoniący wiedział, o ile rozjechał się jego zegar.
pub const GUARD_TIME_HEADER: &str = "aura-guard-time";

/// Szczegół odmowy [`Reason::Unbound`] przy liczniku wiązania `sequence`: bez wiązania albo
/// z wiązaniem, które wskazuje coś innego niż ten strażnik.
pub fn unbound_detail(sequence: u64) -> &'static str {
    match sequence {
        0 => "no binding of the service to this lease",
        _ => "the service is bound to another lease",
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
        ConnectError::new(self.reason.code(), self.message())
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
