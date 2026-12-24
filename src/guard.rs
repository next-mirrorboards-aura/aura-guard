//! Serwis strażnika: sprawdza dzwoniącego i przekazuje wywołanie usłudze za sobą. Pod tym samym
//! adresem odpowiada sam, bez uwierzytelnienia, na pytanie o swój widok (`aura.guard.v1.Guard`).

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use aura_chain_sdk::proto::aura::guard::v1::{
    GUARD_SERVICE_NAME, Guard as GuardService, ViewRequest, ViewResponse,
};
use bytes::Bytes;
use connectrpc::client::{ClientBody, ClientTransport, Http2Connection, SharedHttp2Connection};
use connectrpc::{
    ConnectError, ConnectRpcService, RequestContext, Router, ServiceRequest, ServiceResult,
};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited};

use crate::check::{self, Run};
use crate::clock::Clock;
use crate::ledger::Ledger;
use crate::nonces::Nonces;
use crate::paced::Paced;
use crate::quota::{Quota, QuotaError, Share};
use aura_chain_sdk::guard::Reason;
use aura_chain_sdk::resource::lifecycle;

use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::response::{self, Held};
use crate::stage::Stage;
use crate::waiting::Waiting;
use crate::{
    ENVELOPE, Here, MAX_BODY_BYTES, MAX_MESSAGE_BYTES, SERVICE_STREAM_WINDOW, Settings,
    service_connection_window,
};

/// Błąd ciała odpowiedzi.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Ciało odpowiedzi strażnika: odmowa albo strumień od usługi.
pub type GuardBody = UnsyncBoxBody<Bytes, BoxError>;

/// Ciało bez `Content-Length` rośnie w przydziale o tyle bajtów.
const BODY_STEP: usize = 64 * 1024;

/// Przedrostek nagłówków Aury: od dzwoniącego żaden nie przechodzi (FW-184).
const AURA_PREFIX: &str = "aura-";

/// Przedrostek nagłówków pośredników: od dzwoniącego żaden nie przechodzi.
const FORWARDED_PREFIX: &str = "x-forwarded-";

/// Nagłówki połączenia, których nie przekazuje się dalej (RFC 9110, 7.6.1).
const HOP_BY_HOP: [HeaderName; 6] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::HOST,
];

/// Strażnik: `tower_service::Service` dla `korea::server::Server::serve_http` w granicach
/// [`Guard::limits`].
pub struct Guard<L> {
    inner: Arc<Inner<L>>,
}

impl<L> std::fmt::Debug for Guard<L> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Guard")
            .field("settings", &self.inner.settings)
            .field("service", &self.inner.service_uri)
            .finish_non_exhaustive()
    }
}

impl<L> Clone for Guard<L> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct Inner<L> {
    settings: Settings,
    stage: tokio::sync::watch::Receiver<Stage>,
    clock: Clock,
    ledger: Arc<L>,
    view: ConnectRpcService,
    held: check::Held,
    calls: Quota,
    bodies: Quota,
    service: SharedHttp2Connection,
    service_uri: Uri,
    registry: Arc<Registry>,
}

impl<L: Ledger> Guard<L> {
    /// Ustawienia, z którymi strażnik sprawdza wywołania.
    pub fn settings(&self) -> &Settings {
        &self.inner.settings
    }

    /// Granice portu, na którym serwer ma postawić tego strażnika
    /// (`korea::server::Server::serve_http`).
    pub fn limits(&self) -> korea::server::Limits {
        self.inner.settings.memory.limits()
    }

    /// Strażnik programu pod adresem `upstream` (h2c), z łańcuchem `ledger`, w stanie życia ze
    /// `stage` i z zegarem strażnika `clock` ([`crate::clock`]). Widok podaje ostatni wynik
    /// `listens`: czy program przyjął połączenie przy ostatniej próbie, którą strażnik robi sam
    /// ([`crate::listens::follow`]), nigdy na żądanie widoku.
    ///
    /// # Panics
    ///
    /// Gdy okna wszystkich wywołań w locie ([`Settings::max_calls`] razy
    /// [`crate::SERVICE_STREAM_WINDOW`]) nie mieszczą się w oknie połączenia HTTP/2, gdy jedno
    /// ciało nie mieści się w przydziale bajtów ciał tożsamości albo przydział
    /// tożsamości (wywołań albo bajtów) w limicie strażnika, i poza środowiskiem tokio: strażnik
    /// uruchamia w nim ponowną ocenę odpowiedzi w locie, która trwa, póki ledger publikuje.
    pub fn new(
        settings: Settings,
        ledger: L,
        upstream: SocketAddr,
        listens: tokio::sync::watch::Receiver<bool>,
        stage: tokio::sync::watch::Receiver<Stage>,
        clock: Clock,
    ) -> Self {
        let service: Uri = format!("http://{upstream}")
            .parse()
            .expect("a socket address makes a URI");
        assert!(
            MAX_BODY_BYTES <= settings.memory.body_bytes_per_identity,
            "a body must fit in the body bytes of one identity"
        );
        let connection = Http2Connection::builder()
            .initial_stream_window_size(SERVICE_STREAM_WINDOW)
            .initial_connection_window_size(
                service_connection_window(settings.max_calls)
                    .expect("the windows of all calls fit in the window of one connection"),
            )
            .adaptive_window(false)
            .lazy_plaintext(service.clone())
            .shared(64);
        let registry = Registry::new(ledger.published(), stage.clone(), settings.catalog_version);
        tokio::spawn(Arc::clone(&registry).keep_reviewing());
        let ledger = Arc::new(ledger);
        tokio::spawn(Arc::clone(&registry).keep_rechecking(settings.clone(), Arc::clone(&ledger)));
        let view = ConnectRpcService::new(Router::new().add_service(Arc::new(View {
            ledger: Arc::clone(&ledger),
            stage: stage.clone(),
            catalog_version: settings.catalog_version,
            service_name: settings.service_identity.clone(),
            here: settings.here.clone(),
            listens,
        })))
        .with_compression(connectrpc::CompressionRegistry::new());
        Self {
            inner: Arc::new(Inner {
                held: check::Held {
                    waiting: Waiting::default(),
                    nonces: Mutex::new(Nonces::new(settings.memory.nonces)),
                },
                calls: Quota::new(settings.max_calls, settings.calls_per_identity),
                bodies: Quota::new(
                    settings.memory.body_bytes,
                    settings.memory.body_bytes_per_identity,
                ),
                settings,
                stage,
                clock,
                ledger,
                view,
                service: connection,
                service_uri: service,
                registry,
            }),
        }
    }
}

impl<L, B> tower_service::Service<Request<B>> for Guard<L>
where
    L: Ledger,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response<GuardBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        if request
            .uri()
            .path()
            .strip_prefix('/')
            .and_then(|path| path.split_once('/'))
            .is_some_and(|(service, _)| service == GUARD_SERVICE_NAME)
        {
            let mut view = self.inner.view.clone();
            return Box::pin(async move {
                let Ok(response) = tower_service::Service::call(&mut view, question(request)).await;
                Ok(response.map(|body| body.map_err(|never| match never {}).boxed_unsync()))
            });
        }
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            // Tylko to, czego potrzebuje odmowa, w osobnej kopii: wartość z żądania trzyma cały blok
            // jego nagłówków, a one nie żyją dłużej niż sprawdzenie.
            let headers = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|kind| HeaderValue::from_bytes(kind.as_bytes()).ok())
                .map(|kind| HeaderMap::from_iter([(header::CONTENT_TYPE, kind)]))
                .unwrap_or_default();
            match inner.handle(request).await {
                Ok(response) => Ok(response),
                Err(refusal) => {
                    tracing::info!(reason = refusal.reason().as_str(), "refused");
                    Ok(refusal
                        .response(&headers)
                        .map(|body| body.map_err(|never| match never {}).boxed_unsync()))
                }
            }
        })
    }
}

/// Widok strażnika dla `aura.guard.v1.Guard`: odpowiada zawsze, gdy strażnik ma żywy korzeń,
/// w każdym stanie (także bez wiązania, [`Stage::Unbound`]); bez korzenia `unavailable` z powodem
/// (K18.7 §3, kontrakt `ViewResponse`). Podaje usługę, jej miejsce, przypięcie bramki i to, czy program
/// słucha; instancję i licznik wiązania tylko w [`Stage::Serving`], poza nim pustą instancję
/// i licznik 0. Widok nie jest uwierzytelniony: dzwoniący bierze z niego tylko to, na co czeka.
struct View<L> {
    ledger: Arc<L>,
    stage: tokio::sync::watch::Receiver<Stage>,
    /// Wersja wpisu katalogu, którą strażnik obsługuje (FW-311).
    catalog_version: u64,
    /// Pełna nazwa tożsamości usługi z koperty.
    service_name: String,
    /// Gdzie działa strażnik.
    here: Here,
    /// Wynik ostatniej próby połączenia z programem ([`crate::listens::follow`]).
    listens: tokio::sync::watch::Receiver<bool>,
}

impl<L: Ledger> GuardService for View<L> {
    #[allow(refining_impl_trait)]
    async fn view(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ViewRequest>,
    ) -> ServiceResult<ViewResponse> {
        let standing = self
            .ledger
            .standing()
            .map_err(|error| ConnectError::unavailable(error.to_string()))?;
        // Wiązanie, którym strażnik obsługuje, tylko gdy ta sama migawka, która wpuszcza
        // wywołania, wiąże usługę z nim pod tym licznikiem: zanim stan dogoni migawkę z innym
        // wiązaniem, strażnik już odmawia, więc widok nie podaje starego licznika.
        let (instance, binding_sequence) = match &*self.stage.borrow() {
            Stage::Serving {
                instance, sequence, ..
            } if standing.ours == Some(*sequence) => (instance.to_vec(), *sequence),
            _ => (Vec::new(), 0),
        };
        let (lease, place) = self.here.at().fields();
        Ok(ViewResponse {
            installation: standing.installation,
            aura_height: standing.aura_height,
            mirrorboards_chain_id: standing.chain_id,
            mirrorboards_height: standing.mirrorboards_height,
            mirrorboards_time: standing.mirrorboards_time,
            catalog_version: self.catalog_version,
            guard_instance: instance,
            service: standing.service,
            service_name: self.service_name.clone(),
            lease: lease.to_owned(),
            place: place.to_owned(),
            binding_sequence,
            pin_sequence: standing.pin_sequence,
            service_listens: *self.listens.borrow(),
            policy_ready: standing.policy_ready,
            ..Default::default()
        }
        .into())
    }
}

/// Pytanie o widok bez czekania na jego ciało: pytanie jest puste, a dzwoniący niepodpisany, więc
/// ciała strażnik nie czyta, tylko wstawia pustą wiadomość w kodowaniu żądania.
fn question<B>(request: Request<B>) -> Request<Full<Bytes>> {
    let (mut parts, _) = request.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    let json = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"application/json"));
    let empty: &[u8] = match response::family(&parts.headers) {
        Some(_) => &[0; ENVELOPE],
        None if json => b"{}",
        None => b"",
    };
    Request::from_parts(parts, Full::new(Bytes::from_static(empty)))
}

impl<L: Ledger> Inner<L> {
    async fn handle<B>(&self, request: Request<B>) -> Result<Response<GuardBody>, Refusal>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        // Poza obsługą wywołanie nie dotyka łańcucha, ciała ani usługi.
        let (run, token) = match &*self.stage.borrow() {
            Stage::Serving {
                instance,
                token,
                sequence,
            } => (
                Run {
                    instance: *instance,
                    sequence: *sequence,
                },
                token.clone(),
            ),
            stage => return Err(stage.refused().expect("only serving has no refusal")),
        };
        let (parts, body) = request.into_parts();
        // Metoda i zapytanie leżą poza podpisem (Connect GET niesie wiadomość w zapytaniu).
        if parts.method != Method::POST || parts.uri.query().is_some() {
            return Err(Refusal::new(
                Reason::RequestNotSupported,
                "the guard takes only POST without a query",
            ));
        }
        let path = parts.uri.path().to_owned();
        let service = path
            .strip_prefix('/')
            .and_then(|rest| rest.rsplit_once('/'))
            .filter(|(service, method)| !service.is_empty() && !method.is_empty())
            .map(|(service, _)| service);
        // Usługa za strażnikiem ma metody swojego typu i cztery ścieżki cyklu życia zasobu
        // (FW-45), te same dla każdego typu: dokładne porównanie z listą z SDK, bez wzorca.
        // Podpis wiąże typ tej usługi, więc wywołanie cyklu życia dla innego typu odpada
        // w `call::screen`, a politykę usługi ocenia się na pełnej ścieżce jak przy każdej metodzie.
        let lifecycle = lifecycle::is_lifecycle(&path);
        if service != Some(self.settings.service_type.as_str()) && !lifecycle {
            return Err(Refusal::new(
                Reason::ServiceNotHere,
                "the path is not a method of the service behind this guard",
            ));
        }
        uncompressed(&parts.headers)?;
        if lifecycle {
            lifecycle_body(&parts.headers)?;
        }

        let pending = check::before_body(
            &self.settings,
            &self.clock,
            run,
            &self.ledger,
            &self.held,
            &parts.headers,
            &path,
        )
        .await?;

        // Miejsce wywołania przed ciałem: trzyma je czytanie ciała, przekazanie i cała odpowiedź.
        let slot = self.calls.take(pending.identity(), 1).map_err(|error| {
            Refusal::new(
                Reason::CallsExhausted,
                match error {
                    QuotaError::Identity => "this identity has too many calls in flight",
                    QuotaError::Total => "this guard has too many calls in flight",
                },
            )
        })?;

        // Bajty ciała przed ciałem (przegląd K8, B1): wszystkie, które zapowiada `Content-Length`,
        // a bez niego po trochu, w miarę jak przychodzą. Wracają, gdy usługa weźmie ciało.
        let (body, reserved) = tokio::time::timeout(
            self.settings.body_timeout,
            self.body(body, content_length(&parts.headers), pending.identity()),
        )
        .await
        .map_err(|_| Refusal::new(Reason::BodyTooSlow, "the body did not arrive in time"))??;
        whole_messages(response::family(&parts.headers), &body)?;

        let identity = pending.caller().to_owned();
        let (judged, proven) = (pending.judged().clone(), pending.proven().clone());
        let caller = check::after_body(pending, &body, &self.settings, &self.clock, &self.held)?;

        let mut headers = parts.headers;
        strip(&mut headers);
        caller.write(&mut headers, &token);
        // Odpowiedź bez kompresji (FW-294): bez nagłówka connectrpc wziąłby kodowanie żądania,
        // a przeglądarka dopisuje swoje `Accept-Encoding` sama.
        for name in ACCEPT_ENCODINGS {
            headers.insert(name, http::HeaderValue::from_static("identity"));
        }

        let uri = Uri::builder()
            .scheme("http")
            .authority(
                self.service_uri
                    .authority()
                    .expect("the service address has an authority")
                    .clone(),
            )
            .path_and_query(path.as_str())
            .build()
            .expect("the path of a request makes a URI");
        let timeout = if judged.streaming {
            self.settings.stream_timeout
        } else {
            self.settings.unary_timeout
        };
        let asked = response::family(&headers);
        let mut forwarded = Request::new(forwarded_body(body, reserved));
        *forwarded.method_mut() = parts.method;
        *forwarded.uri_mut() = uri;
        *forwarded.version_mut() = Version::HTTP_2;
        *forwarded.headers_mut() = headers;

        let unavailable = || {
            Refusal::new(
                Reason::ServiceUnavailable,
                "the service behind the guard did not answer",
            )
        };
        // Wpis przed przekazaniem: zmiana bramki od oceny wywołania (w trakcie ciała) albo
        // w trakcie czekania na nagłówki usługi kończy wywołanie odmową (FW-262).
        let ticket = self.registry.enter(judged, proven)?;
        let response = tokio::select! {
            biased;
            refusal = ticket.open().closed() => {
                tracing::info!(reason = refusal.reason().as_str(), "closing a call before its answer");
                return Err(refusal);
            }
            sent = tokio::time::timeout(timeout, self.service.send(forwarded)) => sent
                .map_err(|_| {
                    tracing::warn!("the service behind the guard did not answer in time");
                    unavailable()
                })?
                .map_err(|error| {
                    tracing::warn!(%error, "the service behind the guard did not answer");
                    unavailable()
                })?,
        };
        tracing::debug!(caller = identity, path, "forwarded");

        let (mut parts, body) = response.into_parts();
        for name in &HOP_BY_HOP {
            parts.headers.remove(name);
        }
        response::strip_aura(&mut parts.headers);
        if encoded(&parts.headers) {
            return Err(Refusal::new(
                Reason::AnswerNotSupported,
                "the answer of the service is compressed (FW-294)",
            ));
        }
        let ending = response::ending(asked, parts.status, &parts.headers);
        let body = body.map_err(Into::into).boxed_unsync();
        let body = if ending.is_ok() {
            // Łagodny koniec zmienia długość ciała; wiadomości liczy `Held` z ich kopert.
            parts.headers.remove(http::header::CONTENT_LENGTH);
            body
        } else {
            // Bez kopert (unarna odpowiedź Connect) strażnik zna rozmiar wiadomości tylko
            // z dokładnego `Content-Length` (FW-294); dłuższe ciało tnie `Limited`.
            let length = if http_body::Body::is_end_stream(&body) {
                Some(0)
            } else {
                content_length(&parts.headers)
            };
            match length {
                Some(length) if length <= MAX_MESSAGE_BYTES => Limited::new(body, length)
                    .map_err(Into::into)
                    .boxed_unsync(),
                Some(_) => {
                    return Err(Refusal::new(
                        Reason::AnswerTooLarge,
                        format!(
                            "the answer of the service has more than {MAX_MESSAGE_BYTES} bytes (FW-294)"
                        ),
                    ));
                }
                None => {
                    return Err(Refusal::new(
                        Reason::AnswerNotSupported,
                        "the answer of the service has no exact Content-Length (FW-294)",
                    ));
                }
            }
        };
        let body = Held::new(body, ticket, ending, slot);
        Ok(Response::from_parts(parts, Paced::new(body).boxed_unsync()))
    }

    /// Całe ciało `body` tożsamości `identity` w jednym buforze, z udziałem w przydziale bajtów, który
    /// je liczy. `length` to `Content-Length`: tyle bajtów strażnik bierze od razu i najwyżej tyle
    /// przyjmuje. Bez niego bierze po [`BODY_STEP`], najwyżej [`MAX_BODY_BYTES`].
    async fn body<B>(
        &self,
        body: B,
        length: Option<usize>,
        identity: u64,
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
        let mut share = self
            .bodies
            .take(identity, length.unwrap_or(BODY_STEP))
            .map_err(exhausted)?;
        let mut whole = Vec::with_capacity(share.amount());
        let mut body = std::pin::pin!(body);
        while let Some(frame) = body.frame().await {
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
                    .grow(BODY_STEP.min(limit - share.amount()))
                    .map_err(exhausted)?;
                whole.reserve_exact(share.amount() - whole.len());
            }
            whole.extend_from_slice(&data);
        }
        Ok((Bytes::from(whole), share))
    }
}

/// Nagłówki kodowania treści: HTTP, wiadomości Connect i wiadomości gRPC (i gRPC-Web).
const CONTENT_ENCODINGS: [HeaderName; 3] = [
    header::CONTENT_ENCODING,
    HeaderName::from_static("connect-content-encoding"),
    HeaderName::from_static("grpc-encoding"),
];

/// Nagłówki kodowań, które dzwoniący przyjmie w odpowiedzi.
const ACCEPT_ENCODINGS: [HeaderName; 3] = [
    header::ACCEPT_ENCODING,
    HeaderName::from_static("connect-accept-encoding"),
    HeaderName::from_static("grpc-accept-encoding"),
];

/// Wywołanie przez strażnika idzie bez kompresji (FW-294): każdy nagłówek kodowania treści
/// w `headers` to `identity`, a `application/grpc-web-text` odpada, bo strażnik nie dekoduje
/// base64 i nie zna długości jego wiadomości.
fn uncompressed(headers: &HeaderMap) -> Result<(), Refusal> {
    if encoded(headers) {
        return Err(Refusal::new(
            Reason::RequestNotSupported,
            "the guard takes calls without compression (FW-294)",
        ));
    }
    let text = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .get(..GRPC_WEB_TEXT.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(GRPC_WEB_TEXT))
        });
    if text {
        return Err(Refusal::new(
            Reason::RequestNotSupported,
            "the guard takes no application/grpc-web-text (FW-294)",
        ));
    }
    Ok(())
}

/// Jedyny typ treści wywołania cyklu życia zasobu: Connect unary z samą wiadomością protobuf.
const LIFECYCLE_CONTENT_TYPE: &[u8] = b"application/proto";

/// Odmowa wywołania cyklu życia zasobu w innej postaci niż [`LIFECYCLE_CONTENT_TYPE`].
const LIFECYCLE_REFUSAL: &str = concat!(
    "the guard takes a call of aura.kit.v1.Lifecycle only as application/proto ",
    "without Content-Encoding",
);

/// Wywołanie cyklu życia zasobu ma jeden typ treści, [`LIFECYCLE_CONTENT_TYPE`], dokładnie
/// i w jednym nagłówku: bez parametrów, bez innej wielkości liter, bez JSON, strumienia Connect
/// i gRPC. Skarbiec podpisuje te wywołania po numerze zasobu z ciała, czytanym jako sama
/// wiadomość protobuf (`aura_chain_sdk::resource::lifecycle`), więc usługa nie może dostać tego
/// ciała w kodowaniu, które czyta inaczej. Nagłówka `Content-Encoding` nie ma wcale, także
/// z `identity`: kompresji odmawia już [`uncompressed`], a tu wywołanie ma jedną postać.
fn lifecycle_body(headers: &HeaderMap) -> Result<(), Refusal> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let exact = types
        .next()
        .is_some_and(|value| value.as_bytes() == LIFECYCLE_CONTENT_TYPE)
        && types.next().is_none()
        && !headers.contains_key(header::CONTENT_ENCODING);
    if !exact {
        return Err(Refusal::new(Reason::RequestNotSupported, LIFECYCLE_REFUSAL));
    }
    Ok(())
}

/// Czy któryś nagłówek kodowania treści w `headers` nie jest `identity`.
fn encoded(headers: &HeaderMap) -> bool {
    CONTENT_ENCODINGS.iter().any(|name| {
        headers
            .get_all(name)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    })
}

/// Przedrostek typu treści gRPC-Web w base64.
const GRPC_WEB_TEXT: &str = "application/grpc-web-text";

/// Ciało żądania rodziny `family` ([`response::family`]) to całe wiadomości, każda najwyżej
/// [`MAX_MESSAGE_BYTES`] i bez kompresji (FW-294): w rodzinach z kopertą każda koperta, bez
/// koperty (wywołanie Connect bez strumienia) całe ciało.
fn whole_messages(family: Option<response::Family>, body: &[u8]) -> Result<(), Refusal> {
    let too_large = || {
        Refusal::new(
            Reason::BodyTooLarge,
            format!("a message has more than {MAX_MESSAGE_BYTES} bytes (FW-294)"),
        )
    };
    if family.is_none() {
        return if body.len() > MAX_MESSAGE_BYTES {
            Err(too_large())
        } else {
            Ok(())
        };
    }
    let mut rest = body;
    while !rest.is_empty() {
        let Some((header, payload)) = rest.split_first_chunk::<ENVELOPE>() else {
            return Err(Refusal::new(
                Reason::BodyUnreadable,
                "the body ends inside an envelope",
            ));
        };
        if header[0] & 0x01 != 0 {
            return Err(Refusal::new(
                Reason::RequestNotSupported,
                "the guard takes calls without compression (FW-294)",
            ));
        }
        let length = usize::try_from(u32::from_be_bytes([
            header[1], header[2], header[3], header[4],
        ]))
        .expect("a u32 fits in usize");
        if length > MAX_MESSAGE_BYTES {
            return Err(too_large());
        }
        if length > payload.len() {
            return Err(Refusal::new(
                Reason::BodyUnreadable,
                "the body ends inside an envelope",
            ));
        }
        rest = &payload[length..];
    }
    Ok(())
}

/// `Content-Length` żądania albo odpowiedzi: dokładnie jeden, liczba dziesiętna. HTTP/2 pilnuje,
/// by ciało miało tyle bajtów; bez niego (albo z niepoprawnym, którego HTTP/2 i tak nie
/// przepuści) strażnik liczy w żądaniu najwięcej, ile wolno, a odpowiedzi bez kopert odmawia.
fn content_length(headers: &HeaderMap) -> Option<usize> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Ciało dla usługi, którego bajty trzymają swój udział w przydziale: wraca, gdy znika ich ostatni
/// kawałek, czyli gdy usługa ma ciało, a nie dopiero z jej odpowiedzią. Póki usługa nie czyta,
/// bajty stoją w buforze połączenia i dalej się liczą.
fn forwarded_body(body: Bytes, share: Share) -> ClientBody {
    Full::new(Bytes::from_owner(Reserved {
        body,
        _share: share,
    }))
    .map_err(|never| match never {})
    .boxed()
}

struct Reserved {
    body: Bytes,
    _share: Share,
}

impl AsRef<[u8]> for Reserved {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

/// Usuwa nagłówki połączenia (także nazwane w `Connection`), `Forwarded`, każdy `X-Forwarded-*`
/// i każdy nagłówek `Aura-*` od dzwoniącego, także podpis, delegację i token (FW-184). Nazwę
/// z `_` traktuje jak z `-`: część serwerów i bibliotek ich nie rozróżnia.
fn strip(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named.iter().chain(&HOP_BY_HOP) {
        headers.remove(name);
    }
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::FORWARDED);
    let dropped: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str().replace('_', "-");
            name.starts_with(AURA_PREFIX) || name.starts_with(FORWARDED_PREFIX)
        })
        .cloned()
        .collect();
    for name in dropped {
        headers.remove(name);
    }
    // HTTP/2 przyjmuje tylko `te: trailers`; gRPC go wymaga, reszta go nie potrzebuje.
    if headers
        .get(header::TE)
        .is_some_and(|value| value != "trailers")
    {
        headers.remove(header::TE);
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderName, HeaderValue};

    use super::{
        LIFECYCLE_REFUSAL, MAX_MESSAGE_BYTES, Reason, Refusal, content_length, encoded,
        lifecycle_body, response, strip, uncompressed, whole_messages,
    };

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn strip_keeps_only_what_the_service_may_trust() {
        let mut map = headers(&[
            ("connection", "keep-alive, X-Hop , x_other"),
            ("x-hop", "1"),
            ("x_other", "1"),
            ("keep-alive", "timeout=5"),
            ("content-length", "7"),
            ("host", "guard"),
            ("aura-caller-identity", "zosia"),
            ("aura_caller_identity", "zosia"),
            ("aura-guard-token", "0"),
            ("aura-signature", "AA=="),
            ("Aura_Anything", "x"),
            ("forwarded", "for=10.0.0.1"),
            ("x-forwarded-for", "10.0.0.1"),
            ("x_forwarded_proto", "https"),
            ("te", "trailers"),
            ("content-type", "application/grpc"),
            ("x-request-id", "7"),
            ("auraless", "x"),
        ]);
        strip(&mut map);
        let mut left: Vec<&str> = map.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["auraless", "content-type", "te", "x-request-id"]);
    }

    #[test]
    fn a_lifecycle_call_comes_only_as_application_proto() {
        assert_eq!(
            lifecycle_body(&headers(&[("content-type", "application/proto")])),
            Ok(())
        );
        let refused = Err(Refusal::new(Reason::RequestNotSupported, LIFECYCLE_REFUSAL));
        assert_eq!(lifecycle_body(&HeaderMap::new()), refused);
        for value in [
            "application/json",
            "application/connect+proto",
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web+proto",
            "application/proto; charset=utf-8",
            "application/proto ",
            "Application/Proto",
            "application/protobuf",
            "",
        ] {
            assert_eq!(
                lifecycle_body(&headers(&[("content-type", value)])),
                refused,
                "{value:?}"
            );
        }
        // Bez nagłówka `Content-Encoding`, także z `identity`.
        for encoding in ["identity", "IDENTITY", "gzip", ""] {
            assert_eq!(
                lifecycle_body(&headers(&[
                    ("content-type", "application/proto"),
                    ("content-encoding", encoding),
                ])),
                refused,
                "{encoding:?}"
            );
        }
        // Dwa nagłówki to dwa odczyty: także dwa razy ten sam typ.
        assert_eq!(
            lifecycle_body(&headers(&[
                ("content-type", "application/proto"),
                ("content-type", "application/proto"),
            ])),
            refused
        );
        assert_eq!(
            lifecycle_body(&headers(&[
                ("content-type", "application/proto"),
                ("content-type", "application/json"),
            ])),
            refused
        );
    }

    #[test]
    fn strip_drops_te_other_than_trailers() {
        let mut map = headers(&[("te", "gzip")]);
        strip(&mut map);
        assert!(map.is_empty());
    }

    /// Koperta `flag` z zapowiedzianą długością `length` i treścią `payload`.
    fn envelope(flag: u8, length: usize, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(length).unwrap().to_be_bytes();
        [&[flag][..], &length, payload].concat()
    }

    #[test]
    fn a_request_is_whole_messages_within_the_limit_and_uncompressed() {
        use response::Family;
        let full = vec![b'a'; MAX_MESSAGE_BYTES];
        let reason = |result: Result<(), Refusal>| result.map_err(|refusal| refusal.reason());
        // Bez koperty (Connect bez strumienia): całe ciało.
        assert_eq!(reason(whole_messages(None, &full)), Ok(()));
        assert_eq!(
            reason(whole_messages(None, &[full.as_slice(), b"a"].concat())),
            Err(Reason::BodyTooLarge)
        );
        for family in [Family::Connect, Family::Grpc, Family::GrpcWeb] {
            for (body, expected) in [
                (Vec::new(), Ok(())),
                (envelope(0, MAX_MESSAGE_BYTES, &full), Ok(())),
                ([envelope(0, 1, b"a"), envelope(0, 0, b"")].concat(), Ok(())),
                (
                    envelope(0, MAX_MESSAGE_BYTES + 1, b"a"),
                    Err(Reason::BodyTooLarge),
                ),
                (envelope(1, 1, b"a"), Err(Reason::RequestNotSupported)),
                (envelope(0, 2, b"a"), Err(Reason::BodyUnreadable)),
                (vec![0, 0, 0], Err(Reason::BodyUnreadable)),
            ] {
                assert_eq!(
                    reason(whole_messages(Some(family), &body)),
                    expected,
                    "{family:?} {:?}",
                    &body[..body.len().min(8)]
                );
            }
        }
    }

    #[test]
    fn the_connection_window_holds_the_stream_windows_of_all_calls() {
        use aura_chain_sdk::cell::guard_envelope::{DEFAULT_MAX_CALLS, MOST_CALLS};

        use crate::{SERVICE_STREAM_WINDOW, service_connection_window};

        let calls = |calls: u64| usize::try_from(calls).unwrap();
        assert_eq!(service_connection_window(1), Some(SERVICE_STREAM_WINDOW));
        assert_eq!(
            service_connection_window(calls(DEFAULT_MAX_CALLS)),
            Some(4 * 1024 * 1024)
        );
        // Najwyższy limit, który przyjmuje koperta, mieści się w jednym połączeniu.
        assert_eq!(
            service_connection_window(calls(MOST_CALLS)),
            Some(8191 * SERVICE_STREAM_WINDOW)
        );
        for calls in [1 << 16, usize::MAX] {
            assert_eq!(service_connection_window(calls), None, "{calls}");
        }
    }

    #[test]
    fn only_identity_encodings_pass() {
        assert!(!encoded(&headers(&[])));
        assert!(!encoded(&headers(&[
            ("content-encoding", "identity"),
            ("connect-content-encoding", "IDENTITY"),
            ("grpc-encoding", "identity"),
        ])));
        for name in [
            "content-encoding",
            "connect-content-encoding",
            "grpc-encoding",
        ] {
            for value in ["gzip", "br", "zstd", "deflate", "x-unknown", ""] {
                assert!(encoded(&headers(&[(name, value)])), "{name}: {value}");
            }
        }
        assert!(
            uncompressed(&headers(&[(
                "content-type",
                "application/grpc-web-text+proto"
            )]))
            .is_err()
        );
        assert!(uncompressed(&headers(&[("content-type", "application/grpc-web+proto")])).is_ok());
    }

    #[test]
    fn content_length_is_one_decimal_number() {
        assert_eq!(
            content_length(&headers(&[("content-length", "10")])),
            Some(10)
        );
        assert_eq!(
            content_length(&headers(&[("content-length", "0")])),
            Some(0)
        );
        assert_eq!(content_length(&headers(&[])), None);
        for bad in [
            "",
            "+10",
            "-1",
            "1e3",
            " 10",
            "0x10",
            "99999999999999999999999",
        ] {
            assert_eq!(
                content_length(&headers(&[("content-length", bad)])),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            content_length(&headers(&[
                ("content-length", "10"),
                ("content-length", "10")
            ])),
            None
        );
    }

    /// Unarne jest tylko wywołanie Connect bez strumienia; strumień Connect, gRPC i gRPC-Web to
    /// strumień, bo strażnik nie zna rodzaju metody (przegląd zagrożeń K18.6, 4).
    #[test]
    fn only_a_connect_call_without_a_stream_is_unary() {
        for stream in [
            "application/connect+proto",
            "application/connect+json",
            "Application/Connect+JSON",
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web",
            "application/grpc-web+proto",
            // Parametry po `;` nie robią z gRPC wywołania unarnego (przegląd kodu K18.6).
            "application/grpc; charset=utf-8",
            "application/grpc-web+proto; a=b",
            "application/connect+json;charset=utf-8",
            // Typ, którego strażnik nie zna, też.
            "application/connect",
            "application/grpcx",
            "application/proto+x",
            "",
        ] {
            assert!(
                response::streams(&headers(&[("content-type", stream)])),
                "{stream}"
            );
        }
        for unary in [
            "application/proto",
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/proto ; a=b",
        ] {
            assert!(
                !response::streams(&headers(&[("content-type", unary)])),
                "{unary}"
            );
        }
        assert!(response::streams(&headers(&[])));
    }
}
