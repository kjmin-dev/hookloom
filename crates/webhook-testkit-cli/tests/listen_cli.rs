//! `webhook-testkit listen --forward` (the real binary) between a webhook sender and a local app: the app
//! gets the sender's exact bytes, the sender gets the app's answer, and the vault keeps both.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use tokio::net::TcpListener;
use webhook_testkit_core::{CaptureStore, CapturedDelivery, Provider, sign_webhook};

const SECRET: &str = "whsec_from_stripe_listen";
/// Re-serializing this would change it.
const BODY: &[u8] = b"{ \"id\":\"evt_1\",\r\n  \"type\" : \"invoice.paid\",\"amount\":1.0 }";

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

fn listen(vault: &Path, extra: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_webhook-testkit"));
    command
        .args(["listen", "--listen", "127.0.0.1:0", "--db"])
        .arg(vault)
        .args(extra)
        .env_remove("WEBHOOK_TESTKIT_SECRET");
    command
}

fn spawn_wiretap(vault: &Path, extra: &[&str]) -> Wiretap {
    let mut child = listen(vault, extra)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn webhook-testkit listen");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let banner = lines.next().expect("banner").expect("utf8");
    // Keep draining: the wiretap prints a line per delivery.
    std::thread::spawn(move || lines.for_each(drop));
    let base = banner
        .split_whitespace()
        .find(|word| word.starts_with("http://"))
        .unwrap_or_else(|| panic!("no address in `{banner}`"))
        .to_owned();
    Wiretap { child, base }
}

struct Received {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

type Seen = Arc<Mutex<Vec<Received>>>;

/// Answers `/slow` after two seconds, `/refuse` with 422, and the rest with an HTML 201.
async fn spawn_app() -> (SocketAddr, Seen) {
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
                    async move { Ok::<_, Infallible>(app(&seen, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

async fn app(seen: &Seen, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let received = Received {
        method: req.method().to_string(),
        path: req.uri().to_string(),
        headers: req
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned())))
            .collect(),
        body: Vec::new(),
    };
    let body = req.into_body().collect().await.expect("body").to_bytes();
    let path = received.path.clone();
    seen.lock().expect("seen").push(Received {
        body: body.to_vec(),
        ..received
    });
    if path == "/slow" {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let mut response = Response::new(Full::new(Bytes::from_static(b"<p>ok</p>")));
    *response.status_mut() = if path == "/refuse" {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::CREATED
    };
    response
        .headers_mut()
        .insert("content-type", "text/html".parse().expect("header"));
    response
}

struct Answer {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

async fn send(url: &str, method: &str, headers: &BTreeMap<String, String>) -> Answer {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut req = Request::builder().method(method).uri(url);
    for (name, value) in headers {
        req = req.header(name, value);
    }
    let response = client
        .request(
            req.body(Full::new(Bytes::from_static(BODY)))
                .expect("request"),
        )
        .await
        .expect("response");
    let (parts, body) = response.into_parts();
    Answer {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body: body.collect().await.expect("body").to_bytes().to_vec(),
    }
}

fn signed(secret: &str) -> BTreeMap<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let mut headers = sign_webhook(Provider::Stripe, secret, BODY, now, "").expect("sign");
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("user-agent".to_owned(), "Stripe/1.0".to_owned());
    headers
}

/// The `count` captures, oldest first. The sender is answered before they are written.
fn captures(vault: &Path, count: usize) -> Vec<CapturedDelivery> {
    let store = CaptureStore::open(vault).expect("vault");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut rows = store.list_recent(100).expect("list");
        if rows.len() >= count || std::time::Instant::now() > deadline {
            assert_eq!(rows.len(), count);
            rows.reverse();
            return rows;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_gets_the_exact_delivery_and_the_sender_its_answer() {
    let (addr, seen) = spawn_app().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path().join("vault.db");
    let origin = format!("http://{addr}");
    let wiretap = spawn_wiretap(&vault, &["--secret", SECRET, "--forward", &origin]);

    let good = signed(SECRET);
    let url = format!("{}/webhooks/stripe?tenant=a", wiretap.base);
    let answer = send(&url, "POST", &good).await;
    assert_eq!(answer.status, 201);
    assert_eq!(answer.headers["content-type"], "text/html");
    assert_eq!(answer.body, b"<p>ok</p>");
    let id = answer.headers["x-webhook-testkit-delivery-id"]
        .to_str()
        .expect("id")
        .to_owned();

    // The app does its own verification, so a delivery that fails here still reaches it.
    let refused = send(&format!("{}/refuse", wiretap.base), "PUT", &signed("other")).await;
    assert_eq!(refused.status, 422);

    {
        let seen = seen.lock().expect("seen");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].path, "/webhooks/stripe?tenant=a");
        assert_eq!(seen[0].body, BODY);
        for (name, value) in &good {
            assert_eq!(seen[0].headers.get(name), Some(value), "{name}");
        }
        assert_eq!(seen[0].headers["host"], addr.to_string());
        assert_eq!(
            (seen[1].method.as_str(), seen[1].path.as_str()),
            ("PUT", "/refuse")
        );
    }

    let rows = captures(&vault, 2);
    assert_eq!(rows[0].delivery_id, id);
    assert_eq!(rows[0].raw_body, BODY);
    assert_eq!(rows[0].path.as_deref(), Some("/webhooks/stripe?tenant=a"));
    assert_eq!((rows[0].verified, rows[0].target_status), (true, Some(201)));
    assert_eq!(
        (rows[1].verified, rows[1].target_status),
        (false, Some(422))
    );

    // The console replays at the same app.
    let defaults = send(
        &format!("{}/api/replay", wiretap.base),
        "GET",
        &BTreeMap::new(),
    )
    .await;
    let defaults: Value = serde_json::from_slice(&defaults.body).expect("json");
    assert_eq!(defaults["default_target"], format!("{origin}/"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_does_not_answer_becomes_a_gateway_error() {
    let (addr, _seen) = spawn_app().await;
    let dir = tempfile::tempdir().expect("tempdir");

    let slow = dir.path().join("slow.db");
    let target = format!("http://{addr}/slow");
    let wiretap = spawn_wiretap(&slow, &["--forward", &target, "--forward-timeout-sec", "1"]);
    let answer = send(&format!("{}/any", wiretap.base), "POST", &signed(SECRET)).await;
    assert_eq!(answer.status, 504);
    let row = captures(&slow, 1).remove(0);
    assert_eq!(row.target_status, Some(504));
    assert_eq!(row.path.as_deref(), Some("/slow"), "a target path wins");
    // Without --secret nothing was checked, so nothing is marked as verified.
    assert!(!row.verified);

    // Nothing listens on port 1. A port that was just closed is not safe to use here: on macOS a
    // process started by another test at that moment can inherit the listener and keep it open.
    let target = "http://127.0.0.1:1";
    let down = dir.path().join("down.db");
    let wiretap = spawn_wiretap(&down, &["--forward", target]);
    let answer = send(&format!("{}/any", wiretap.base), "POST", &signed(SECRET)).await;
    assert_eq!(answer.status, 502);
    let text = String::from_utf8_lossy(&answer.body).into_owned();
    assert!(text.contains("target unreachable"), "{text}");
    // The delivery is kept, ready for a replay.
    assert_eq!(captures(&down, 1)[0].target_status, Some(502));
}

#[test]
fn refuses_to_forward_to_itself() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Rarely the same in two runs, and below the ports that Linux (from 32768) and macOS (from
    // 49152) hand to outgoing connections.
    let port = 10_000 + std::process::id() % 10_000;
    let output = Command::new(env!("CARGO_BIN_EXE_webhook-testkit"))
        .args(["listen", "--listen", &format!("127.0.0.1:{port}")])
        .args(["--forward", &format!("http://localhost:{port}/webhooks")])
        .arg("--db")
        .arg(dir.path().join("v.db"))
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("this wiretap listens on"), "{stderr}");
}
