//! Milestone 5 exit criteria: a payload edited in the console is replayed at a local handler either
//! with a valid, freshly computed signature or with the captured (now invalid) one. Drives the real
//! `webhook-testkit listen` binary over the same HTTP API the console uses.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use webhook_testkit_core::{Provider, TunnelEnvelope, sign_webhook, verify_webhook};

/// Valid as a plain secret and as a Standard Webhooks / Svix base64 secret.
const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

fn now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `webhook-testkit listen` on a free port, killed when the test ends.
struct Wiretap {
    child: Child,
    base: String,
}

impl Drop for Wiretap {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_wiretap(dir: &std::path::Path) -> Wiretap {
    let mut child = Command::new(env!("CARGO_BIN_EXE_webhook-testkit"))
        .args(["listen", "--listen", "127.0.0.1:0", "--secret", SECRET])
        .arg("--db")
        .arg(dir.join("captures.db"))
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn webhook-testkit listen");
    let mut banner = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut banner)
        .expect("banner");
    let base = banner
        .split_whitespace()
        .find(|word| word.starts_with("http://"))
        .unwrap_or_else(|| panic!("no address in `{banner}`"))
        .to_owned();
    Wiretap { child, base }
}

type Seen = Arc<Mutex<Vec<(StatusCode, Vec<u8>)>>>;

/// `/webhooks/<provider>` verifies the raw bytes with a 60 s window, as a real handler would.
async fn spawn_handler() -> (SocketAddr, Seen) {
    let seen = Seen::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&shared);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let provider = req
                            .uri()
                            .path()
                            .strip_prefix("/webhooks/")
                            .and_then(Provider::parse)
                            .expect("captured route");
                        let headers: BTreeMap<String, String> = req
                            .headers()
                            .iter()
                            .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned())))
                            .collect();
                        let raw = req.into_body().collect().await.expect("body").to_bytes();
                        let verdict =
                            verify_webhook(provider, SECRET, &headers, &raw, now_sec(), 60);
                        let (status, text) = match verdict {
                            Ok(()) => (StatusCode::OK, "accepted".to_owned()),
                            Err(err) => (StatusCode::UNAUTHORIZED, err.to_string()),
                        };
                        seen.lock().expect("seen").push((status, raw.to_vec()));
                        let mut response = Response::new(Full::new(Bytes::from(text)));
                        *response.status_mut() = status;
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

async fn call(
    method: Method,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder().method(method).uri(url);
    for (name, value) in headers {
        req = req.header(name, value);
    }
    let response = client
        .request(req.body(Full::new(Bytes::from(body))).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = response.into_body().collect().await.expect("body");
    (
        status,
        serde_json::from_slice(&bytes.to_bytes()).expect("json"),
    )
}

async fn replay(base: &str, request: &Value) -> (StatusCode, Value) {
    let headers = BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]);
    call(
        Method::POST,
        &format!("{base}/api/replay"),
        &headers,
        request.to_string().into_bytes(),
    )
    .await
}

#[tokio::test]
async fn edited_payloads_replay_with_a_valid_or_a_preserved_invalid_signature() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wiretap = spawn_wiretap(dir.path());
    let (handler, seen) = spawn_handler().await;
    let target = format!("http://{handler}");

    for provider in Provider::ALL {
        let name = provider.as_str();
        let now = now_sec();
        let raw = format!(
            "{{\"id\":\"evt_1\",  \"plan\" : \"pro\",\"webhookTimestamp\":{}}}\n",
            now * 1_000
        );
        let headers = sign_webhook(provider, SECRET, raw.as_bytes(), now, "msg_1").expect("sign");
        let (status, captured) = call(
            Method::POST,
            &format!("{}/webhooks/{name}", wiretap.base),
            &headers,
            raw.clone().into_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{name}: {captured}");
        let id = &captured["deliveryId"];

        // Whitespace and key order around the edit must reach the handler untouched.
        let edited = raw.replace("\"pro\"", "\"enterprise ₩\"");
        let body = TunnelEnvelope::encode_body(edited.as_bytes());
        let (status, resigned) = replay(
            &wiretap.base,
            &json!({ "delivery_id": id, "target": target, "signature": "resign", "body_base64": body }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{name}: {resigned}");
        assert_eq!(resigned["status_code"], 200, "{name}: {resigned}");
        assert_eq!(resigned["signature_status"], "valid", "{name}");
        assert_eq!(resigned["body_changed"], true, "{name}");
        assert_eq!(
            resigned["url"],
            format!("{target}/webhooks/{name}"),
            "an origin target keeps the captured route"
        );

        let (status, preserved) = replay(
            &wiretap.base,
            &json!({ "delivery_id": id, "target": target, "signature": "preserve", "body_base64": body }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{name}: {preserved}");
        assert_eq!(preserved["status_code"], 401, "{name}: {preserved}");
        assert_eq!(preserved["signature_status"], "invalid", "{name}");
        assert_eq!(preserved["signature_error"], "HMAC digest mismatch");

        let received: Vec<(StatusCode, Vec<u8>)> = seen.lock().expect("seen").drain(..).collect();
        assert_eq!(received.len(), 2, "{name}");
        assert_eq!(received[0].0, StatusCode::OK, "{name}");
        assert_eq!(received[1].0, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(received[1].1, edited.as_bytes(), "{name}");
        if provider == Provider::Linear {
            // Linear signs a timestamp inside the body, so only its digits may differ.
            let sent = String::from_utf8(received[0].1.clone()).expect("utf-8");
            assert!(sent.contains("  \"plan\" : \"enterprise ₩\""), "{sent}");
        } else {
            assert_eq!(received[0].1, edited.as_bytes(), "{name}");
        }
    }

    // The vault still holds only what was really received.
    let (_, listed) = call(
        Method::GET,
        &format!("{}/api/captures", wiretap.base),
        &BTreeMap::new(),
        Vec::new(),
    )
    .await;
    let captures = listed["captures"].as_array().expect("captures");
    assert_eq!(captures.len(), Provider::ALL.len());
}

#[tokio::test]
async fn an_unreachable_handler_is_reported_and_remote_targets_are_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wiretap = spawn_wiretap(dir.path());
    let headers = sign_webhook(Provider::Github, SECRET, b"{}", now_sec(), "msg").expect("sign");
    let url = format!("{}/hooks", wiretap.base);
    let (_, captured) = call(Method::POST, &url, &headers, b"{}".to_vec()).await;
    let id = &captured["deliveryId"];

    // Bind and drop a listener so the port is known to be closed.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port");
    let (status, body) = replay(
        &wiretap.base,
        &json!({ "delivery_id": id, "target": format!("http://{closed}"), "signature": "resign" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status_code"], 502);
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("unreachable")),
        "{body}"
    );

    for (target, code) in [
        (json!("http://example.com/"), "target_not_local"),
        (Value::Null, "no_target"),
    ] {
        let (_, body) = replay(
            &wiretap.base,
            &json!({ "delivery_id": id, "target": target, "signature": "resign" }),
        )
        .await;
        assert_eq!(body["error"], code);
    }
}
