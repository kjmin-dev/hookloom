//! Socket-level tests: a fake relay WebSocket server and a local target that verifies Stripe HMACs
//! over the exact bytes it receives.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use webhook_testkit_core::{CaptureStore, Provider, TunnelEnvelope, sign_webhook, verify_webhook};

use super::{TunnelConfig, TunnelError, forward_delivery, run_tunnel};
use crate::outbound::build_client;

const TOKEN: &str = "relay-token-for-tests";
const SECRET: &str = "whsec_tunnel_e2e";
const STEP: Duration = Duration::from_secs(5);

type RelaySocket = WebSocketStream<TcpStream>;

#[derive(Debug, Clone)]
struct Received {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

/// Local app stand-in: verifies the Stripe signature over the raw bytes it was handed.
async fn start_target(delay: Duration) -> (SocketAddr, Arc<Mutex<Vec<Received>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let addr = listener.local_addr().expect("addr");
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&received);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let log = Arc::clone(&log);
                    async move {
                        let headers: BTreeMap<String, String> = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned())
                            })
                            .collect();
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        tokio::time::sleep(delay).await;
                        let now = super::unix_now_ms() / 1_000;
                        let ok =
                            verify_webhook(Provider::Stripe, SECRET, &headers, &body, now, 300)
                                .is_ok();
                        log.lock().expect("log").push(Received {
                            headers,
                            body: body.to_vec(),
                        });
                        let status = if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from_static(b"{\"handled\":true}")))
                                .expect("response"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, received)
}

/// Relay stand-in: enforces the bearer token and hands each accepted socket to the test.
async fn start_relay() -> (SocketAddr, mpsc::UnboundedReceiver<RelaySocket>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            let tx = tx.clone();
            tokio::spawn(async move {
                #[expect(
                    clippy::result_large_err,
                    reason = "tungstenite's handshake callback signature fixes the error type"
                )]
                let check =
                    |req: &WsRequest, resp: WsResponse| -> Result<WsResponse, ErrorResponse> {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok());
                        let path_ok = req.uri().path() == "/connect/ep_e2e";
                        if path_ok && auth == Some(&format!("Bearer {TOKEN}")) {
                            Ok(resp)
                        } else {
                            let mut err = ErrorResponse::new(Some(
                                "{\"error\":\"invalid_relay_token\"}".to_owned(),
                            ));
                            *err.status_mut() = StatusCode::UNAUTHORIZED;
                            Err(err)
                        }
                    };
                if let Ok(ws) = tokio_tungstenite::accept_hdr_async(stream, check).await {
                    let _ = tx.send(ws);
                }
            });
        }
    });
    (addr, rx)
}

fn config_for(relay: SocketAddr, target: SocketAddr, token: &str) -> TunnelConfig {
    let mut config = TunnelConfig::new(
        &format!("ws://{relay}"),
        "ep_e2e",
        token.to_owned(),
        &format!("http://{target}/webhooks/stripe"),
    )
    .expect("config");
    config.secret = Some(SECRET.to_owned());
    config.initial_backoff = Duration::from_millis(20);
    config.max_backoff = Duration::from_millis(50);
    config.forward_timeout = Duration::from_secs(2);
    config
}

/// Next JSON envelope from the CLI, skipping control frames.
async fn next_envelope(ws: &mut RelaySocket) -> TunnelEnvelope {
    loop {
        let frame = tokio::time::timeout(STEP, ws.next())
            .await
            .expect("frame in time")
            .expect("stream open")
            .expect("frame ok");
        if let Message::Text(text) = frame {
            return serde_json::from_str(text.as_str()).expect("envelope json");
        }
    }
}

/// Next envelope that is not a keepalive `ping`.
async fn next_data_envelope(ws: &mut RelaySocket) -> TunnelEnvelope {
    loop {
        match next_envelope(ws).await {
            TunnelEnvelope::Ping { .. } => {}
            other => return other,
        }
    }
}

async fn send(ws: &mut RelaySocket, envelope: &TunnelEnvelope) {
    ws.send(Message::text(
        serde_json::to_string(envelope).expect("encode"),
    ))
    .await
    .expect("send");
}

fn ingress(delivery_id: &str, headers: &BTreeMap<String, String>, body: &[u8]) -> TunnelEnvelope {
    TunnelEnvelope::WebhookIngress {
        delivery_id: delivery_id.to_owned(),
        endpoint_id: "ep_e2e".to_owned(),
        method: "POST".to_owned(),
        headers: headers.clone(),
        body_base64: TunnelEnvelope::encode_body(body),
        received_at_ms: 1_764_590_000_000,
    }
}

#[tokio::test]
async fn forwards_exact_bytes_acks_target_status_and_records_captures() {
    let (target, received) = start_target(Duration::ZERO).await;
    let (relay, mut sockets) = start_relay().await;
    let store = Arc::new(Mutex::new(CaptureStore::open_in_memory().expect("store")));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let tunnel = tokio::spawn(run_tunnel(
        config_for(relay, target, TOKEN),
        Some(Arc::clone(&store)),
        async {
            let _ = stop_rx.await;
        },
    ));

    let mut ws = tokio::time::timeout(STEP, sockets.recv())
        .await
        .expect("connect in time")
        .expect("socket");
    assert_eq!(
        next_data_envelope(&mut ws).await,
        TunnelEnvelope::BindEndpoint {
            endpoint_id: "ep_e2e".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    );

    // Whitespace, key order and a multi-byte character are all part of the signed bytes.
    let body =
        "{\n  \"id\": \"evt_1\" ,\"amount\":  49000, \"currency\": \"\u{20a9}\" }".as_bytes();
    let now = super::unix_now_ms() / 1_000;
    let mut headers = sign_webhook(Provider::Stripe, SECRET, body, now, "msg").expect("sign");
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("host".to_owned(), "relay.example.com".to_owned());
    headers.insert("content-length".to_owned(), "999".to_owned());
    headers.insert("connection".to_owned(), "keep-alive".to_owned());
    headers.insert("cf-ray".to_owned(), "8f00".to_owned());

    send(&mut ws, &ingress("del_ok", &headers, body)).await;
    let TunnelEnvelope::ForwardAck {
        delivery_id,
        status_code,
        ..
    } = next_data_envelope(&mut ws).await
    else {
        panic!("expected forward_ack");
    };
    assert_eq!((delivery_id.as_str(), status_code), ("del_ok", 200));

    let mut tampered = body.to_vec();
    tampered.insert(1, b' ');
    send(&mut ws, &ingress("del_tampered", &headers, &tampered)).await;
    let TunnelEnvelope::ForwardAck {
        delivery_id,
        status_code,
        ..
    } = next_data_envelope(&mut ws).await
    else {
        panic!("expected forward_ack");
    };
    assert_eq!((delivery_id.as_str(), status_code), ("del_tampered", 400));

    {
        let seen = received.lock().expect("received");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].body, body);
        assert_eq!(seen[1].body, tampered);
        let first = &seen[0].headers;
        assert_eq!(first.get("host"), Some(&target.to_string()));
        assert_eq!(first.get("content-length"), Some(&body.len().to_string()));
        assert_eq!(first.get("connection"), None);
        assert_eq!(first.get("cf-ray").map(String::as_str), Some("8f00"));
        assert_eq!(
            first.get("stripe-signature"),
            headers.get("stripe-signature")
        );
    }

    // A delivery with no recognized signature header is forwarded and still captured.
    let unsigned_headers = BTreeMap::from([("content-type".to_owned(), "text/plain".to_owned())]);
    let mut unsigned = ingress("del_unsigned", &unsigned_headers, b"plain=1");
    if let TunnelEnvelope::WebhookIngress { method, .. } = &mut unsigned {
        "PUT".clone_into(method);
    }
    send(&mut ws, &unsigned).await;
    assert!(matches!(
        next_data_envelope(&mut ws).await,
        TunnelEnvelope::ForwardAck { delivery_id, .. } if delivery_id == "del_unsigned"
    ));

    // Captures are written right after the ack; give the task a moment.
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = store.lock().expect("store").list_recent(10).expect("list");
        if rows.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rows.len(), 3);
    let by_id = |id: &str| rows.iter().find(|r| r.delivery_id == id).expect(id);
    let ok = by_id("del_ok");
    assert!(ok.verified);
    assert_eq!(ok.provider, Some(Provider::Stripe));
    assert_eq!(ok.method, "POST");
    assert_eq!(ok.path.as_deref(), Some("/webhooks/stripe"));
    assert_eq!(ok.target_status, Some(200));
    assert!(ok.target_duration_ms.is_some());
    assert_eq!(ok.raw_body, body);
    let bad = by_id("del_tampered");
    assert!(!bad.verified);
    assert_eq!(bad.target_status, Some(400));
    let plain = by_id("del_unsigned");
    assert_eq!(plain.provider, None);
    assert!(!plain.verified);
    assert_eq!(plain.method, "PUT");
    assert_eq!(plain.raw_body, b"plain=1");

    stop_tx.send(()).expect("stop");
    tokio::time::timeout(STEP, tunnel)
        .await
        .expect("tunnel stops")
        .expect("join")
        .expect("clean shutdown");
    // The CLI says goodbye with a normal close frame.
    loop {
        match tokio::time::timeout(STEP, ws.next())
            .await
            .expect("close in time")
        {
            Some(Ok(Message::Close(frame))) => {
                assert_eq!(frame.map(|f| f.code), Some(CloseCode::Normal));
                break;
            }
            Some(Ok(_)) => {}
            other => panic!("expected close frame, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn answers_relay_pings_and_reconnects_after_drops_and_idle_relays() {
    let (target, _) = start_target(Duration::ZERO).await;
    let (relay, mut sockets) = start_relay().await;
    let mut config = config_for(relay, target, TOKEN);
    config.ping_interval = Duration::from_millis(40);
    config.idle_timeout = Duration::from_millis(150);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let tunnel = tokio::spawn(run_tunnel(config, None, async {
        let _ = stop_rx.await;
    }));

    // 1st session: answers our ping, then the relay drops the connection.
    let mut first = sockets.recv().await.expect("first socket");
    assert!(matches!(
        next_data_envelope(&mut first).await,
        TunnelEnvelope::BindEndpoint { .. }
    ));
    send(&mut first, &TunnelEnvelope::Ping { ts_ms: 42 }).await;
    assert_eq!(
        next_data_envelope(&mut first).await,
        TunnelEnvelope::Pong { ts_ms: 42 }
    );
    first.close(None).await.expect("close");
    drop(first);

    // 2nd session: the CLI reconnects and keeps sending keepalive pings; the relay never answers,
    // so the CLI must give up on it and reconnect a third time.
    let mut second = tokio::time::timeout(STEP, sockets.recv())
        .await
        .expect("reconnect in time")
        .expect("second socket");
    assert!(matches!(
        next_envelope(&mut second).await,
        TunnelEnvelope::BindEndpoint { .. }
    ));
    assert!(matches!(
        next_envelope(&mut second).await,
        TunnelEnvelope::Ping { .. }
    ));
    let third = tokio::time::timeout(STEP, sockets.recv())
        .await
        .expect("idle reconnect in time")
        .expect("third socket");
    drop(third);

    stop_tx.send(()).expect("stop");
    tokio::time::timeout(STEP, tunnel)
        .await
        .expect("tunnel stops")
        .expect("join")
        .expect("clean shutdown");
}

#[tokio::test]
async fn stops_without_retrying_on_a_rejected_token_or_policy_close() {
    let (target, _) = start_target(Duration::ZERO).await;
    let (relay, mut sockets) = start_relay().await;

    let rejected = tokio::time::timeout(
        STEP,
        run_tunnel(
            config_for(relay, target, "wrong-token"),
            None,
            std::future::pending(),
        ),
    )
    .await
    .expect("fails fast");
    assert!(
        matches!(
            rejected,
            Err(TunnelError::HandshakeRejected { status: 401, ref body }) if body.contains("invalid_relay_token")
        ),
        "{rejected:?}"
    );
    assert!(sockets.try_recv().is_err());

    let tunnel = tokio::spawn(run_tunnel(
        config_for(relay, target, TOKEN),
        None,
        std::future::pending(),
    ));
    let mut ws = sockets.recv().await.expect("socket");
    let _bind = next_data_envelope(&mut ws).await;
    ws.close(Some(CloseFrame {
        code: CloseCode::Policy,
        reason: "endpoint_mismatch".into(),
    }))
    .await
    .expect("close");
    let result = tokio::time::timeout(STEP, tunnel)
        .await
        .expect("stops")
        .expect("join");
    assert!(
        matches!(result, Err(TunnelError::PolicyClose(ref reason)) if reason == "endpoint_mismatch"),
        "{result:?}"
    );
}

#[tokio::test]
async fn acks_502_for_unreachable_and_504_for_slow_targets() {
    let unused = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = unused.local_addr().expect("addr");
    drop(unused);
    let client = build_client(None).expect("client");
    let headers = BTreeMap::new();

    let dead = config_for(dead_addr, dead_addr, TOKEN);
    let outcome = forward_delivery(&client, &dead, "POST", &headers, b"{}".to_vec()).await;
    assert_eq!(outcome.status_code, 502);
    assert!(outcome.error.is_some());

    let (slow_target, _) = start_target(Duration::from_millis(500)).await;
    let mut slow = config_for(dead_addr, slow_target, TOKEN);
    slow.forward_timeout = Duration::from_millis(100);
    let outcome = forward_delivery(&client, &slow, "POST", &headers, b"{}".to_vec()).await;
    assert_eq!(outcome.status_code, 504);
    assert!(outcome.duration_ms >= 100);

    let outcome = forward_delivery(&client, &slow, "NOT A METHOD", &headers, Vec::new()).await;
    assert_eq!(outcome.status_code, 502);
}
