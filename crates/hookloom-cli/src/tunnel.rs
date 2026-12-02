//! `hookloom connect`: attaches to a self-hosted relay Durable Object over WebSocket, forwards each
//! `webhook_ingress` body byte-for-byte to a local HTTP target, and reports the target's status and
//! latency back to the relay with `forward_ack`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{Sink, SinkExt as _, StreamExt as _};
use hookloom_core::{CaptureStore, CapturedDelivery, Provider, TunnelEnvelope, verify_webhook};
use http::header::{AUTHORIZATION, HeaderName, HeaderValue, USER_AGENT};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};

pub type HttpClient = Client<HttpConnector, Full<Bytes>>;

const USER_AGENT_VALUE: &str = concat!("hookloom/", env!("CARGO_PKG_VERSION"));

/// Largest inbound frame/message accepted from the relay: the relay's 16 MiB body cap after base64
/// inflation plus envelope overhead, rounded up to the Durable Object 32 MiB message limit.
const MAX_RELAY_MESSAGE_BYTES: usize = 32 << 20;

/// Headers that describe the relay hop rather than the webhook and must not reach the target.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    #[error("invalid relay URL `{0}`: expected an absolute ws://, wss://, http:// or https:// URL")]
    InvalidRelayUrl(String),
    #[error("invalid endpoint ID `{0}`: use 1-64 characters from [A-Za-z0-9_-]")]
    InvalidEndpointId(String),
    #[error("invalid forward URL `{0}`: expected an absolute http:// URL")]
    InvalidForwardUrl(String),
    #[error("relay token contains characters that cannot be sent in an HTTP header")]
    InvalidToken,
    #[error("relay rejected the tunnel with HTTP {status}{}", handshake_hint(*status, body))]
    HandshakeRejected { status: u16, body: String },
    #[error("relay closed the tunnel for a policy violation: {0}")]
    PolicyClose(String),
}

fn handshake_hint(status: u16, body: &str) -> String {
    let hint = match status {
        401 => " (check HOOKLOOM_RELAY_TOKEN matches the Worker secret)",
        404 => " (check the relay URL and endpoint ID)",
        _ => "",
    };
    if body.is_empty() {
        hint.to_owned()
    } else {
        format!("{hint}: {body}")
    }
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    /// `ws(s)://<relay>/connect/<endpoint_id>`.
    pub connect_url: String,
    pub endpoint_id: String,
    pub token: String,
    pub forward: Uri,
    /// Signature scheme for local verification; detected from headers when `None`.
    pub provider: Option<Provider>,
    /// Webhook signing secret; deliveries are recorded as unverified without it.
    pub secret: Option<String>,
    pub tolerance_sec: i64,
    pub forward_timeout: Duration,
    pub handshake_timeout: Duration,
    pub ping_interval: Duration,
    /// Reconnect when nothing (not even a `pong`) arrives from the relay for this long.
    pub idle_timeout: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    /// A session that stayed up this long resets the backoff to `initial_backoff`.
    pub stable_after: Duration,
}

impl TunnelConfig {
    pub fn new(
        relay: &str,
        endpoint_id: &str,
        token: String,
        forward: &str,
    ) -> Result<Self, TunnelError> {
        if token.is_empty() || HeaderValue::from_str(&format!("Bearer {token}")).is_err() {
            return Err(TunnelError::InvalidToken);
        }
        Ok(Self {
            connect_url: connect_url(relay, endpoint_id)?,
            endpoint_id: endpoint_id.to_owned(),
            token,
            forward: parse_forward_url(forward)?,
            provider: None,
            secret: None,
            tolerance_sec: 300,
            forward_timeout: Duration::from_secs(25),
            handshake_timeout: Duration::from_secs(15),
            ping_interval: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(60),
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            stable_after: Duration::from_secs(30),
        })
    }

    /// The public URL webhook senders post to for this endpoint.
    pub fn ingest_url(&self) -> String {
        let http = if let Some(rest) = self.connect_url.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = self.connect_url.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            self.connect_url.clone()
        };
        http.replacen(
            &format!("/connect/{}", self.endpoint_id),
            &format!("/ingest/{}", self.endpoint_id),
            1,
        )
    }
}

pub fn is_valid_endpoint_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Builds `ws(s)://<host>[/<base path>]/connect/<endpoint_id>` from a relay base URL.
pub fn connect_url(relay: &str, endpoint_id: &str) -> Result<String, TunnelError> {
    if !is_valid_endpoint_id(endpoint_id) {
        return Err(TunnelError::InvalidEndpointId(endpoint_id.to_owned()));
    }
    let invalid = || TunnelError::InvalidRelayUrl(relay.to_owned());
    let uri: Uri = relay.trim().parse().map_err(|_| invalid())?;
    let scheme = match uri.scheme_str() {
        Some("wss" | "https") => "wss",
        Some("ws" | "http") => "ws",
        _ => return Err(invalid()),
    };
    let authority = uri.authority().ok_or_else(invalid)?;
    if uri.query().is_some() {
        return Err(invalid());
    }
    let base_path = uri.path().trim_end_matches('/');
    Ok(format!(
        "{scheme}://{authority}{base_path}/connect/{endpoint_id}"
    ))
}

pub fn parse_forward_url(forward: &str) -> Result<Uri, TunnelError> {
    let uri: Uri = forward
        .trim()
        .parse()
        .map_err(|_| TunnelError::InvalidForwardUrl(forward.to_owned()))?;
    if uri.scheme_str() != Some("http") || uri.authority().is_none() {
        return Err(TunnelError::InvalidForwardUrl(forward.to_owned()));
    }
    Ok(uri)
}

pub fn http_client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build_http()
}

enum SessionEnd {
    Shutdown,
    Disconnected { reason: String, lived: Duration },
}

enum SessionError {
    Fatal(TunnelError),
    Transient(String),
}

/// Runs the tunnel until `shutdown` resolves, reconnecting with capped exponential backoff.
///
/// Returns an error only for failures a retry cannot fix: a rejected token, an unknown route, or a
/// policy close from the relay.
pub async fn run_tunnel<F>(
    config: TunnelConfig,
    store: Option<Arc<Mutex<CaptureStore>>>,
    shutdown: F,
) -> Result<(), TunnelError>
where
    F: Future<Output = ()>,
{
    let config = Arc::new(config);
    let client = http_client();
    let mut shutdown = std::pin::pin!(shutdown);
    let mut backoff = config.initial_backoff;
    let mut attempt: u64 = 0;

    loop {
        let reason = match run_session(&config, &client, store.as_ref(), shutdown.as_mut()).await {
            Ok(SessionEnd::Shutdown) => return Ok(()),
            Err(SessionError::Fatal(err)) => return Err(err),
            Ok(SessionEnd::Disconnected { reason, lived }) => {
                if lived >= config.stable_after {
                    backoff = config.initial_backoff;
                }
                reason
            }
            Err(SessionError::Transient(reason)) => reason,
        };

        attempt += 1;
        let delay = with_jitter(backoff, attempt);
        eprintln!(
            "hookloom: tunnel down ({reason}); reconnecting in {} ms",
            delay.as_millis()
        );
        tokio::select! {
            () = shutdown.as_mut() => return Ok(()),
            () = tokio::time::sleep(delay) => {}
        }
        backoff = (backoff * 2).min(config.max_backoff);
    }
}

/// Adds up to +25% deterministic jitter so many CLIs restarting together do not reconnect in lockstep.
fn with_jitter(base: Duration, attempt: u64) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let spread = (base.as_millis() as u64 / 4).max(1);
    base + Duration::from_millis((nanos ^ attempt.wrapping_mul(0x9e37_79b9)) % spread)
}

async fn run_session<F>(
    config: &Arc<TunnelConfig>,
    client: &HttpClient,
    store: Option<&Arc<Mutex<CaptureStore>>>,
    mut shutdown: std::pin::Pin<&mut F>,
) -> Result<SessionEnd, SessionError>
where
    F: Future<Output = ()>,
{
    let mut request = config
        .connect_url
        .as_str()
        .into_client_request()
        .map_err(|_| {
            SessionError::Fatal(TunnelError::InvalidRelayUrl(config.connect_url.clone()))
        })?;
    let auth = HeaderValue::from_str(&format!("Bearer {}", config.token))
        .map_err(|_| SessionError::Fatal(TunnelError::InvalidToken))?;
    request.headers_mut().insert(AUTHORIZATION, auth);
    request
        .headers_mut()
        .insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));

    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_RELAY_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_RELAY_MESSAGE_BYTES));
    let handshake = tokio::time::timeout(
        config.handshake_timeout,
        tokio_tungstenite::connect_async_with_config(request, Some(ws_config), true),
    );
    let ws = tokio::select! {
        () = shutdown.as_mut() => return Ok(SessionEnd::Shutdown),
        result = handshake => match result {
            Err(_) => return Err(SessionError::Transient("handshake timed out".to_owned())),
            Ok(Err(tungstenite::Error::Http(response))) => {
                let status = response.status().as_u16();
                let body = response
                    .body()
                    .as_deref()
                    .map_or_default(|b| String::from_utf8_lossy(b).trim().to_owned());
                return Err(if matches!(status, 400 | 401 | 403 | 404 | 426) {
                    SessionError::Fatal(TunnelError::HandshakeRejected { status, body })
                } else {
                    SessionError::Transient(format!("relay answered HTTP {status} {body}"))
                });
            }
            Ok(Err(err)) => return Err(SessionError::Transient(err.to_string())),
            Ok(Ok((ws, _response))) => ws,
        },
    };

    let established = Instant::now();
    println!(
        "hookloom: tunnel up · {} -> {}",
        config.ingest_url(),
        config.forward
    );

    let (mut sink, mut stream) = ws.split();
    send_envelope(
        &mut sink,
        &TunnelEnvelope::BindEndpoint {
            endpoint_id: config.endpoint_id.clone(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        },
    )
    .await?;

    let (ack_tx, mut ack_rx) = mpsc::channel::<TunnelEnvelope>(256);
    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + config.ping_interval,
        config.ping_interval,
    );
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_inbound = Instant::now();
    let disconnected = |reason: String| SessionEnd::Disconnected {
        reason,
        lived: established.elapsed(),
    };

    loop {
        tokio::select! {
            () = shutdown.as_mut() => {
                let _ = sink
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: "client shutdown".into(),
                    })))
                    .await;
                return Ok(SessionEnd::Shutdown);
            }
            _ = ping.tick() => {
                if last_inbound.elapsed() >= config.idle_timeout {
                    return Ok(disconnected("relay stopped responding".to_owned()));
                }
                send_envelope(&mut sink, &TunnelEnvelope::Ping { ts_ms: unix_now_ms() }).await?;
            }
            Some(ack) = ack_rx.recv() => {
                send_envelope(&mut sink, &ack).await?;
            }
            frame = stream.next() => {
                let Some(frame) = frame else {
                    return Ok(disconnected("relay closed the connection".to_owned()));
                };
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(err) => return Ok(disconnected(err.to_string())),
                };
                last_inbound = Instant::now();
                match frame {
                    Message::Text(text) => match serde_json::from_str::<TunnelEnvelope>(text.as_str()) {
                        Ok(TunnelEnvelope::WebhookIngress {
                            delivery_id,
                            method,
                            headers,
                            body_base64,
                            received_at_ms,
                            ..
                        }) => {
                            spawn_delivery(
                                Arc::clone(config),
                                client.clone(),
                                store.cloned(),
                                ack_tx.clone(),
                                Ingress { delivery_id, method, headers, body_base64, received_at_ms },
                            );
                        }
                        Ok(TunnelEnvelope::Ping { ts_ms }) => {
                            send_envelope(&mut sink, &TunnelEnvelope::Pong { ts_ms }).await?;
                        }
                        Ok(_) => {}
                        Err(err) => eprintln!("hookloom: ignoring malformed relay frame: {err}"),
                    },
                    Message::Close(frame) => {
                        let (code, reason) = frame
                            .map_or((CloseCode::Status, String::new()), |f| {
                                (f.code, f.reason.to_string())
                            });
                        if code == CloseCode::Policy {
                            return Err(SessionError::Fatal(TunnelError::PolicyClose(reason)));
                        }
                        return Ok(disconnected(format!("relay closed the connection ({code}) {reason}")));
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn send_envelope<S>(sink: &mut S, envelope: &TunnelEnvelope) -> Result<(), SessionError>
where
    S: Sink<Message, Error = tungstenite::Error> + Unpin,
{
    let text = serde_json::to_string(envelope)
        .map_err(|err| SessionError::Transient(format!("encode envelope: {err}")))?;
    sink.send(Message::text(text))
        .await
        .map_err(|err| SessionError::Transient(format!("send to relay: {err}")))
}

struct Ingress {
    delivery_id: String,
    method: String,
    headers: BTreeMap<String, String>,
    body_base64: String,
    received_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardOutcome {
    pub status_code: u16,
    pub duration_ms: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verification {
    Verified,
    Invalid,
    Unchecked,
}

fn spawn_delivery(
    config: Arc<TunnelConfig>,
    client: HttpClient,
    store: Option<Arc<Mutex<CaptureStore>>>,
    ack_tx: mpsc::Sender<TunnelEnvelope>,
    ingress: Ingress,
) {
    tokio::spawn(async move {
        let Ingress {
            delivery_id,
            method,
            headers,
            body_base64,
            received_at_ms,
        } = ingress;

        let (outcome, raw_body) = match TunnelEnvelope::decode_body(&body_base64) {
            Ok(raw_body) => (
                forward_delivery(&client, &config, &method, &headers, raw_body.clone()).await,
                Some(raw_body),
            ),
            Err(err) => (
                ForwardOutcome {
                    status_code: 502,
                    duration_ms: 0,
                    error: Some(format!("invalid body_base64: {err}")),
                },
                None,
            ),
        };

        // Ack first: the webhook sender is waiting on this status.
        let _ = ack_tx
            .send(TunnelEnvelope::ForwardAck {
                delivery_id: delivery_id.clone(),
                status_code: outcome.status_code,
                duration_ms: outcome.duration_ms,
            })
            .await;

        let provider = config.provider.or_else(|| Provider::detect(&headers));
        let verification = match (&raw_body, provider, config.secret.as_deref()) {
            (Some(raw), Some(provider), Some(secret)) => {
                let now_sec = unix_now_ms() / 1_000;
                if verify_webhook(
                    provider,
                    secret,
                    &headers,
                    raw,
                    now_sec,
                    config.tolerance_sec,
                )
                .is_ok()
                {
                    Verification::Verified
                } else {
                    Verification::Invalid
                }
            }
            _ => Verification::Unchecked,
        };

        log_delivery(&method, &delivery_id, provider, verification, &outcome);

        if let (Some(store), Some(provider), Some(raw_body)) = (store, provider, raw_body) {
            let record = CapturedDelivery {
                delivery_id,
                provider,
                verified: verification == Verification::Verified,
                received_at_ms,
                target_status: Some(outcome.status_code),
                target_duration_ms: Some(outcome.duration_ms),
                headers,
                raw_body,
            };
            let result = store
                .lock()
                .map_err(|_| "capture store lock poisoned".to_owned())
                .and_then(|mut guard| guard.record(&record).map_err(|err| err.to_string()));
            if let Err(err) = result {
                eprintln!("hookloom: failed to record capture: {err}");
            }
        }
    });
}

fn log_delivery(
    method: &str,
    delivery_id: &str,
    provider: Option<Provider>,
    verification: Verification,
    outcome: &ForwardOutcome,
) {
    let signature = match (provider, verification) {
        (None, _) => "unknown provider".to_owned(),
        (Some(p), Verification::Verified) => format!("{} signature ok", p.as_str()),
        (Some(p), Verification::Invalid) => format!("{} signature INVALID", p.as_str()),
        (Some(p), Verification::Unchecked) => format!("{} signature not checked", p.as_str()),
    };
    match &outcome.error {
        None => println!(
            "hookloom: {method} {delivery_id} -> {} in {} ms [{signature}]",
            outcome.status_code, outcome.duration_ms
        ),
        Some(err) => println!(
            "hookloom: {method} {delivery_id} -> {} ({err}) [{signature}]",
            outcome.status_code
        ),
    }
}

/// Replays one delivery against the local target with the exact relay bytes and sender headers.
pub async fn forward_delivery(
    client: &HttpClient,
    config: &TunnelConfig,
    method: &str,
    headers: &BTreeMap<String, String>,
    raw_body: Vec<u8>,
) -> ForwardOutcome {
    let started = Instant::now();
    let elapsed_ms = || u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let failed = |status_code: u16, error: String| ForwardOutcome {
        status_code,
        duration_ms: elapsed_ms(),
        error: Some(error),
    };

    let Ok(method) = Method::from_bytes(method.as_bytes()) else {
        return failed(502, format!("invalid HTTP method `{method}`"));
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(config.forward.clone());
    for (name, value) in headers {
        if HOP_BY_HOP_HEADERS
            .iter()
            .any(|hop| name.eq_ignore_ascii_case(hop))
        {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(name, value);
        }
    }
    let request = match builder.body(Full::new(Bytes::from(raw_body))) {
        Ok(request) => request,
        Err(err) => return failed(502, format!("build request: {err}")),
    };

    let exchange = async {
        let response = client.request(request).await.map_err(|err| {
            let mut message = err.to_string();
            let mut source = std::error::Error::source(&err);
            while let Some(inner) = source {
                message = format!("{message}: {inner}");
                source = inner.source();
            }
            message
        })?;
        let status = response.status().as_u16();
        // Drain the body so the timing covers the full response, as the sender would see it.
        response
            .into_body()
            .collect()
            .await
            .map_err(|err| format!("read response body: {err}"))?;
        Ok::<u16, String>(status)
    };

    match tokio::time::timeout(config.forward_timeout, exchange).await {
        Ok(Ok(status_code)) => ForwardOutcome {
            status_code,
            duration_ms: elapsed_ms(),
            error: None,
        },
        Ok(Err(err)) => failed(502, format!("target unreachable: {err}")),
        Err(_) => failed(
            504,
            format!(
                "target timed out after {} ms",
                config.forward_timeout.as_millis()
            ),
        ),
    }
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
#[path = "tunnel_session_tests.rs"]
mod session_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_connect_and_ingest_urls_from_relay_base() {
        for (relay, expected) in [
            (
                "wss://relay.example.com",
                "wss://relay.example.com/connect/ep_1",
            ),
            (
                "https://relay.example.com/",
                "wss://relay.example.com/connect/ep_1",
            ),
            ("http://127.0.0.1:8787", "ws://127.0.0.1:8787/connect/ep_1"),
            (
                "wss://example.com/hookloom/",
                "wss://example.com/hookloom/connect/ep_1",
            ),
        ] {
            assert_eq!(connect_url(relay, "ep_1").expect(relay), expected);
        }
        for relay in ["relay.example.com", "ftp://x", "wss://x?token=1", ""] {
            assert!(connect_url(relay, "ep_1").is_err(), "{relay}");
        }
        for endpoint in ["", "a/b", "bad.id", &"a".repeat(65)] {
            assert!(matches!(
                connect_url("wss://x", endpoint),
                Err(TunnelError::InvalidEndpointId(_))
            ));
        }

        let config = TunnelConfig::new(
            "wss://relay.example.com",
            "ep_1",
            "t".to_owned(),
            "http://localhost:3000/hooks",
        )
        .expect("config");
        assert_eq!(config.ingest_url(), "https://relay.example.com/ingest/ep_1");
    }

    #[test]
    fn validates_forward_url_and_token() {
        assert!(parse_forward_url("http://localhost:3000/webhooks").is_ok());
        for bad in ["https://localhost:3000", "localhost:3000", "/webhooks", ""] {
            assert!(parse_forward_url(bad).is_err(), "{bad}");
        }
        for token in ["", "bad\ntoken"] {
            assert!(matches!(
                TunnelConfig::new("wss://x", "ep", token.to_owned(), "http://localhost:1"),
                Err(TunnelError::InvalidToken)
            ));
        }
    }

    #[test]
    fn jitter_stays_within_a_quarter_of_the_base_delay() {
        for attempt in 0..50 {
            let delay = with_jitter(Duration::from_millis(400), attempt);
            assert!(delay >= Duration::from_millis(400) && delay < Duration::from_millis(500));
        }
    }
}
