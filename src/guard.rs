//! Serwis strażnika: sprawdza dzwoniącego i przekazuje wywołanie usłudze za sobą.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use connectrpc::client::{ClientTransport, Http2Connection, SharedHttp2Connection, full_body};
use http::header::{self, HeaderMap, HeaderName};
use http::{Method, Request, Response, Uri, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Limited};
use tokio::sync::Semaphore;

use crate::Settings;
use crate::calls::{Calls, Slot};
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
    calls: Calls,
    bodies: Arc<Semaphore>,
    service: SharedHttp2Connection,
    service_uri: Uri,
}

impl<L: Ledger> Guard<L> {
    /// Strażnik usługi pod adresem `service` (h2c), z łańcuchem `ledger`.
    ///
    /// # Panics
    ///
    /// Gdy jedno ciało nie mieści się w limicie bajtów ciał w locie.
    pub fn new(settings: Settings, ledger: L, service: Uri) -> Self {
        assert!(
            settings.max_body_bytes <= settings.body_bytes_in_flight,
            "a body must fit in the bytes of bodies in flight"
        );
        let connection = Http2Connection::lazy_plaintext(service.clone()).shared(64);
        Self {
            inner: Arc::new(Inner {
                nonces: Mutex::new(Nonces::new(settings.nonces_per_identity)),
                calls: Calls::new(settings.max_calls, settings.calls_per_identity),
                bodies: Arc::new(Semaphore::new(settings.body_bytes_in_flight)),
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
        if service != Some(self.settings.service_type.as_str()) {
            return Err(Refusal::new(
                Reason::ServiceNotHere,
                "the path is not a method of the service behind this guard",
            ));
        }

        let pending = check::before_body(
            &self.settings,
            &self.ledger,
            &self.nonces,
            &parts.headers,
            &path,
        )
        .await?;

        // Miejsce wywołania przed ciałem: trzyma je czytanie ciała, przekazanie i cała odpowiedź.
        let slot = self
            .calls
            .take(pending.identity())
            .map_err(|error| Refusal::new(Reason::CallsExhausted, error.to_string()))?;

        let max = self.settings.max_body_bytes;
        let reserved = Arc::clone(&self.bodies)
            .try_acquire_many_owned(u32::try_from(max).expect("the body limit fits in u32"))
            .map_err(|_| {
                Refusal::new(
                    Reason::BodiesExhausted,
                    "this guard has too many bodies in flight",
                )
            })?;
        let body = tokio::time::timeout(
            self.settings.body_timeout,
            Limited::new(body, max).collect(),
        )
        .await
        .map_err(|_| Refusal::new(Reason::BodyTooSlow, "the body did not arrive in time"))?
        .map_err(|error| {
            if error.is::<http_body_util::LengthLimitError>() {
                Refusal::new(
                    Reason::BodyTooLarge,
                    format!("the body has more than {max} bytes"),
                )
            } else {
                Refusal::new(Reason::BodyUnreadable, "the body could not be read")
            }
        })?
        .to_bytes();

        let identity = pending.caller().to_owned();
        let caller = check::after_body(pending, &body, &self.nonces)?;

        let mut headers = parts.headers;
        strip(&mut headers);
        caller.write(&mut headers, &self.settings.guard_token);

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
        let mut forwarded = Request::new(full_body(body));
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
        let response =
            tokio::time::timeout(self.settings.service_timeout, self.service.send(forwarded))
                .await
                .map_err(|_| {
                    tracing::warn!("the service behind the guard did not answer in time");
                    unavailable()
                })?
                .map_err(|error| {
                    tracing::warn!(%error, "the service behind the guard did not answer");
                    unavailable()
                })?;
        drop(reserved);
        tracing::debug!(caller = identity, path, "forwarded");

        let (mut parts, body) = response.into_parts();
        for name in &HOP_BY_HOP {
            parts.headers.remove(name);
        }
        let body = Held {
            body: body.map_err(Into::into).boxed_unsync(),
            _slot: slot,
        };
        Ok(Response::from_parts(parts, body.boxed_unsync()))
    }
}

/// Ciało odpowiedzi, które trzyma miejsce wywołania, aż się skończy albo zniknie.
struct Held {
    body: GuardBody,
    _slot: Slot,
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.body).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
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

    use super::strip;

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
    fn strip_drops_te_other_than_trailers() {
        let mut map = headers(&[("te", "gzip")]);
        strip(&mut map);
        assert!(map.is_empty());
    }
}
