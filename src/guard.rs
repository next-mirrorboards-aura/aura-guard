//! Serwis strażnika: sprawdza dzwoniącego i przekazuje wywołanie usłudze za sobą.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use buffa_types::google::protobuf::Timestamp;
use bytes::Bytes;
use connectrpc::client::{ClientTransport, Http2Connection, SharedHttp2Connection, full_body};
use http::header::{self, HeaderMap, HeaderName};
use http::{Request, Response, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Limited};

use crate::Settings;
use crate::check;
use crate::ledger::Ledger;
use crate::nonces::Nonces;
use crate::refusal::{Reason, Refusal};

/// Błąd ciała odpowiedzi.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Ciało odpowiedzi strażnika: odmowa albo strumień od usługi.
pub type GuardBody = UnsyncBoxBody<Bytes, BoxError>;

/// Przedrostek nagłówków Aury: od dzwoniącego żaden nie przechodzi (FW-184).
const AURA_PREFIX: &str = "aura-";

/// Nagłówki połączenia, których nie przekazuje się dalej (RFC 9110, 7.6.1).
const HOP_BY_HOP: [HeaderName; 6] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::HOST,
];

/// Strażnik: `tower_service::Service` dla `korea::server::run_http`.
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
    ledger: L,
    nonces: Mutex<Nonces>,
    service: SharedHttp2Connection,
    service_uri: Uri,
}

impl<L: Ledger> Guard<L> {
    /// Strażnik usługi pod adresem `service` (h2c), z łańcuchem `ledger`.
    pub fn new(settings: Settings, ledger: L, service: Uri) -> Self {
        let connection = Http2Connection::lazy_plaintext(service.clone()).shared(64);
        Self {
            inner: Arc::new(Inner {
                nonces: Mutex::new(Nonces::new(settings.nonce_capacity)),
                settings,
                ledger,
                service: connection,
                service_uri: service,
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
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let headers = request.headers().clone();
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

impl<L: Ledger> Inner<L> {
    async fn handle<B>(&self, request: Request<B>) -> Result<Response<GuardBody>, Refusal>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let (parts, body) = request.into_parts();
        let path = parts.uri.path().to_owned();
        let service = path
            .strip_prefix('/')
            .and_then(|rest| rest.rsplit_once('/'))
            .filter(|(service, method)| !service.is_empty() && !method.is_empty())
            .map(|(service, _)| service);
        if service != Some(self.settings.service_type.as_str()) {
            return Err(Refusal::new(
                Reason::ServiceNotHere,
                "the path is not a method of the service behind this guard",
            ));
        }

        let body = Limited::new(body, self.settings.max_body_bytes)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<http_body_util::LengthLimitError>() {
                    Refusal::new(
                        Reason::BodyTooLarge,
                        format!(
                            "the body has more than {} bytes",
                            self.settings.max_body_bytes
                        ),
                    )
                } else {
                    Refusal::new(Reason::BodyUnreadable, "the body could not be read")
                }
            })?
            .to_bytes();

        let now = now();
        let caller = check::caller(
            &self.settings,
            &self.ledger,
            &self.nonces,
            &parts.headers,
            &path,
            &body,
            &now,
        )
        .await?;

        let mut headers = parts.headers;
        strip(&mut headers);
        caller.write(&mut headers);

        let path_and_query = parts
            .uri
            .path_and_query()
            .map_or(path.as_str(), |value| value.as_str());
        let uri = Uri::builder()
            .scheme("http")
            .authority(
                self.service_uri
                    .authority()
                    .expect("the service address has an authority")
                    .clone(),
            )
            .path_and_query(path_and_query)
            .build()
            .expect("the path of a request makes a URI");
        let mut forwarded = Request::new(full_body(body));
        *forwarded.method_mut() = parts.method;
        *forwarded.uri_mut() = uri;
        *forwarded.version_mut() = Version::HTTP_2;
        *forwarded.headers_mut() = headers;

        let response = self.service.send(forwarded).await.map_err(|error| {
            tracing::warn!(%error, "the service behind the guard did not answer");
            Refusal::new(
                Reason::ServiceUnavailable,
                "the service behind the guard did not answer",
            )
        })?;
        tracing::debug!(caller = caller.identity(), path, "forwarded");

        let (mut parts, body) = response.into_parts();
        for name in &HOP_BY_HOP {
            parts.headers.remove(name);
        }
        Ok(Response::from_parts(
            parts,
            body.map_err(Into::into).boxed_unsync(),
        ))
    }
}

/// Usuwa nagłówki połączenia i każdy nagłówek `Aura-*` od dzwoniącego, także podpis
/// i delegację (FW-184).
fn strip(headers: &mut HeaderMap) {
    for name in &HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove(header::CONTENT_LENGTH);
    let aura: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(AURA_PREFIX))
        .cloned()
        .collect();
    for name in aura {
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

fn now() -> Timestamp {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970");
    Timestamp {
        seconds: i64::try_from(since.as_secs()).expect("the clock fits in i64"),
        nanos: i32::try_from(since.subsec_nanos()).expect("nanoseconds fit in i32"),
        ..Default::default()
    }
}
