//! Stand-ins for the providers' APIs, which know the objects of simulated chains, for handlers that
//! look the current object up instead of trusting the event.
//!
//! This is the server and what the providers have in common; `stripe_api` and `payment_api` answer
//! the requests. Anything they do not implement is refused and reported, never answered with
//! made-up data.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::header::AUTHORIZATION;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use webhook_testkit_core::Provider;
use webhook_testkit_core::simulate::{ApiObject, has_api};

use crate::payment_api::{PortOne, TossPayments};
use crate::stripe_api;

/// One request of the handler under test.
pub struct Call<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub query: &'a str,
    pub body: &'a [u8],
    pub authorization: Option<&'a str>,
}

/// An answer other than what was asked for, in no provider's format yet.
pub struct Refusal {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

pub trait Backend: Send {
    /// Adds a chain: the objects behind it, then what its events say about them. The API is always
    /// ahead of the deliveries: it returns every object as the last event left it.
    fn add_chain(&mut self, objects: Vec<ApiObject>, events: &[&[u8]]);

    /// Adds an event without letting it change its object: a repeated one tells nothing new.
    fn add_event(&mut self, _event: &[u8]) {}

    fn respond(&mut self, call: &Call<'_>) -> Result<Value, Refusal>;

    /// A refusal as this provider words its errors.
    fn error(&self, refusal: &Refusal) -> Response<Full<Bytes>>;
}

/// What the handler asked for, for the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub requests: u64,
    /// Requests that did not get what the provider would have returned, and how often.
    pub refused: BTreeMap<String, u64>,
}

impl Usage {
    /// The refused requests, one per line of a report.
    pub fn notes(&self) -> impl Iterator<Item = String> {
        self.refused
            .iter()
            .map(|(request, times)| format!("{request} ({times}×)"))
    }
}

pub struct State {
    pub backend: Box<dyn Backend>,
    pub usage: Usage,
    pub outage: bool,
}

impl State {
    pub fn new(backend: Box<dyn Backend>) -> Self {
        Self {
            backend,
            usage: Usage::default(),
            outage: false,
        }
    }

    pub fn respond(&mut self, call: &Call<'_>) -> Result<Value, Refusal> {
        self.usage.requests += 1;
        if self.outage {
            return Err(Refusal {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "webhook_testkit_outage",
                message: "webhook-testkit simulates an outage of this API".to_owned(),
            });
        }
        let result = self.backend.respond(call);
        if let Err(refusal) = &result {
            let note = format!("{} {}: {}", call.method, call.path, refusal.message);
            *self.usage.refused.entry(note).or_default() += 1;
        }
        result
    }
}

/// The API while it runs. It stops when this is dropped.
pub struct ProviderApi {
    pub provider: Provider,
    address: SocketAddr,
    state: Arc<Mutex<State>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for ProviderApi {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl ProviderApi {
    pub async fn start(provider: Provider, listen: SocketAddr) -> std::io::Result<Self> {
        let backend: Box<dyn Backend> = match provider {
            Provider::TossPayments => Box::<TossPayments>::default(),
            Provider::PortOne => Box::<PortOne>::default(),
            _ => Box::<stripe_api::Store>::default(),
        };
        let listener = TcpListener::bind(listen).await?;
        let address = listener.local_addr()?;
        let state = Arc::new(Mutex::new(State::new(backend)));
        let shared = Arc::clone(&state);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let state = Arc::clone(&shared);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| answer(Arc::clone(&state), req));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Ok(Self {
            provider,
            address,
            state,
            server,
        })
    }

    /// What a client takes as its API base.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.address)
    }

    /// What the API knows, to answer requests that arrive some other way.
    pub fn shared(&self) -> Arc<Mutex<State>> {
        Arc::clone(&self.state)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add_chain<'a>(
        &self,
        objects: Vec<ApiObject>,
        events: impl IntoIterator<Item = &'a [u8]>,
    ) {
        let events: Vec<&[u8]> = events.into_iter().collect();
        self.state().backend.add_chain(objects, &events);
    }

    pub fn add_event(&self, body: &[u8]) {
        self.state().backend.add_event(body);
    }

    /// While there is an outage, every request gets a 500.
    pub fn set_outage(&self, outage: bool) {
        self.state().outage = outage;
    }

    pub fn usage(&self) -> Usage {
        self.state().usage.clone()
    }
}

/// How messages call the provider.
pub const fn display_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Stripe => "Stripe",
        Provider::TossPayments => "Toss Payments",
        Provider::PortOne => "PortOne",
        other => other.as_str(),
    }
}

/// Where the provider's real API is.
pub const fn host(provider: Provider) -> &'static str {
    match provider {
        Provider::TossPayments => "api.tosspayments.com",
        Provider::PortOne => "api.portone.io",
        _ => "api.stripe.com",
    }
}

/// `STRIPE_API_BASE` for `stripe`, and so on.
pub fn default_env(provider: Provider) -> String {
    format!("{}_API_BASE", provider.as_str().to_ascii_uppercase())
}

/// Refuses `--api` for a provider whose API is not known.
pub fn check(listen: Option<SocketAddr>, provider: Provider) -> Result<(), String> {
    if listen.is_none() || has_api(provider) {
        return Ok(());
    }
    let known: Vec<&str> = Provider::ALL
        .into_iter()
        .filter(|provider| has_api(*provider))
        .map(Provider::as_str)
        .collect();
    Err(format!("--api knows only the APIs of {}", known.join(", ")))
}

pub async fn answer(
    state: Arc<Mutex<State>>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map_or_default(http_body_util::Collected::to_bytes);
    let call = Call {
        method: &parts.method,
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or_default(),
        body: &body,
        authorization: parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
    };
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(match state.respond(&call) {
        Ok(value) => crate::json_reply(StatusCode::OK, &value),
        Err(refusal) => state.backend.error(&refusal),
    })
}

pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%')
            .then(|| text.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(byte) = escaped {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
