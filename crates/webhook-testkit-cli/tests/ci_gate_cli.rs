//! Milestone 6 exit criteria: `webhook-testkit ci-gate` (the real binary) boots a server from a shell
//! command, passes an idempotent and verifying handler for every provider, and exits 3 when the
//! route regresses on idempotency, event order or signature checks.
//!
//! The server under test is this test binary: `--target` re-runs it with [`fixture_server`]
//! selected and `FIXTURE` naming the behavior, so the gate supervises a real process.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use webhook_testkit_core::{Provider, verify_webhook};

/// Opens the race window that concurrent duplicates fall into.
const SIDE_EFFECT: Duration = Duration::from_millis(20);

#[derive(Default)]
struct State {
    orders: Mutex<HashMap<String, usize>>,
    customers: Mutex<BTreeSet<String>>,
    created: Mutex<usize>,
    /// Background jobs not finished yet.
    jobs: Arc<Mutex<usize>>,
}

fn now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn reply(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
}

/// What a handler for `provider` dedupes on: the delivery-ID header, or the ID in the body.
fn event_key(provider: Provider, headers: &BTreeMap<String, String>, event: &Value) -> String {
    provider
        .delivery_id_header()
        .and_then(|name| headers.get(name).cloned())
        .or_else(|| event["id"].as_str().map(str::to_owned))
        .or_else(|| event["event_id"].as_str().map(str::to_owned))
        .or_else(|| event["eventId"].as_str().map(str::to_owned))
        // Toss Payments names no payment event: what changed, and to what, is the key.
        .or_else(|| {
            let payment = event.get("data").unwrap_or(event);
            Some(format!(
                "{}:{}:{}",
                event["createdAt"].as_str()?,
                payment["status"],
                payment["transactionKey"]
            ))
        })
        .unwrap_or_else(|| format!("{}:{}", event["type"], event["data"]["conversation_id"]))
}

fn record(ledger: &str, key: &str) {
    let mut ledger = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger)
        .expect("ledger");
    writeln!(ledger, "{key}").expect("ledger line");
}

async fn handle(fixture: &str, state: &State, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let Some(provider) = req
        .uri()
        .path()
        .strip_prefix("/webhooks/")
        .and_then(Provider::parse)
    else {
        return reply(StatusCode::NOT_FOUND, "no route".to_owned());
    };
    let headers: BTreeMap<String, String> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned())))
        .collect();
    let raw = req.into_body().collect().await.expect("body").to_bytes();
    let secret = std::env::var(format!(
        "{}_WEBHOOK_SECRET",
        provider.as_str().to_uppercase()
    ))
    .expect("the gate passes the secret");

    let signed = provider
        .signature_headers()
        .iter()
        .any(|name| headers.contains_key(*name));
    let tolerance = if fixture == "accepts-expired" {
        i64::MAX / 4_000
    } else {
        300
    };
    let trusted = match fixture {
        "accepts-anything" => true,
        "accepts-unsigned" if !signed => true,
        // Verifies a re-serialized body instead of the received bytes.
        "reserializes" => {
            let value: Value = serde_json::from_slice(&raw).expect("json");
            let pretty = serde_json::to_vec_pretty(&value).expect("json");
            verify_webhook(provider, &secret, &headers, &pretty, now_sec(), 300).is_ok()
        }
        _ => verify_webhook(provider, &secret, &headers, &raw, now_sec(), tolerance).is_ok(),
    };
    if !trusted {
        return reply(StatusCode::UNAUTHORIZED, "bad signature".to_owned());
    }

    let event: Value = serde_json::from_slice(&raw).expect("json");
    let key = match headers.get("tosspayments-webhook-transmission-id") {
        // A mistake the name of the header invites: it is new for every retry.
        Some(id) if fixture == "dedupes-transmissions" => id.clone(),
        _ => event_key(provider, &headers, &event),
    };
    let object = &event["data"]["object"];
    if fixture == "needs-customer-first" {
        let customer = object["customer"].as_str().or(object["id"].as_str());
        let customer = customer.unwrap_or_default().to_owned();
        let mut customers = state.customers.lock().expect("customers");
        if event["type"] == "customer.created" {
            customers.insert(customer);
        } else if !customers.contains(&customer) {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("customer {customer} not found"),
            );
        }
    }
    // Never recovers from an invoice that came before its customer.
    if fixture == "rejects-second-order" {
        let customer = object["customer"].as_str().or(object["id"].as_str());
        let customer = customer.unwrap_or_default().to_owned();
        let mut customers = state.customers.lock().expect("customers");
        let poisoned = format!("poisoned {customer}");
        if event["type"] == "customer.created" && !customers.contains(&poisoned) {
            customers.insert(customer);
        } else if !customers.contains(&customer) {
            customers.insert(poisoned);
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "poisoned".to_owned());
        }
    }
    if fixture == "needs-user"
        && event["type"] == "checkout.session.completed"
        && object["client_reference_id"] != "user_1"
    {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, "no such user".to_owned());
    }
    if fixture == "payment" {
        return match handle_payment(provider, &event).await {
            Ok(()) => reply(StatusCode::OK, "{\"ok\":true}".to_owned()),
            Err(reason) => reply(StatusCode::INTERNAL_SERVER_ERROR, reason),
        };
    }
    if fixture.starts_with("ledger") {
        // Long enough to crash in between.
        tokio::time::sleep(SIDE_EFFECT).await;
        return handle_ledger(fixture, state, &event);
    }
    if fixture.starts_with("store") {
        return handle_stored(fixture, state, &event).await;
    }
    let create_order = || {
        let mut created = state.created.lock().expect("created");
        *created += 1;
        if let Ok(path) = std::env::var("FIXTURE_LEDGER") {
            record(&path, &key);
        }
        *created
    };
    match fixture {
        "duplicates" => {
            tokio::time::sleep(SIDE_EFFECT).await;
            reply(StatusCode::OK, format!("{{\"order\":{}}}", create_order()))
        }
        // Writes once per copy but always gives the same answer, like most Stripe examples.
        "silent-duplicates" => {
            create_order();
            reply(StatusCode::OK, "{\"received\":true}".to_owned())
        }
        // Dedupes, and tells the sender so.
        "reports-duplicates" => {
            let new = state
                .orders
                .lock()
                .expect("orders")
                .insert(key, 1)
                .is_none();
            reply(StatusCode::OK, format!("{{\"duplicate\":{}}}", !new))
        }
        // Answers at once and lets a worker do the work, once per copy.
        "queues-duplicates" => {
            let ledger = std::env::var("FIXTURE_LEDGER").expect("ledger");
            let pending = format!("{ledger}.pending");
            let jobs = Arc::clone(&state.jobs);
            {
                let mut jobs = jobs.lock().expect("jobs");
                *jobs += 1;
                std::fs::write(&pending, "").expect("pending");
            }
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1_500)).await;
                record(&ledger, &key);
                let mut jobs = jobs.lock().expect("jobs");
                *jobs -= 1;
                if *jobs == 0 {
                    std::fs::remove_file(&pending).expect("done");
                }
            });
            reply(StatusCode::OK, "{\"received\":true}".to_owned())
        }
        // Check-then-insert: concurrent copies pass the check together.
        "racy" => {
            let known = state.orders.lock().expect("orders").contains_key(&key);
            if !known {
                tokio::time::sleep(SIDE_EFFECT).await;
                if state
                    .orders
                    .lock()
                    .expect("orders")
                    .insert(key, 1)
                    .is_some()
                {
                    return reply(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "UNIQUE constraint failed".to_owned(),
                    );
                }
            }
            reply(StatusCode::OK, "{\"ok\":true}".to_owned())
        }
        _ => {
            let mut orders = state.orders.lock().expect("orders");
            let order = *orders.entry(key.clone()).or_insert_with(create_order);
            reply(StatusCode::OK, format!("{{\"order\":{order}}}"))
        }
    }
}

/// `GET` from the API the gate names in `env`, as an SDK would.
async fn fetch(env: &str, authorization: &str, path: &str) -> Result<Value, String> {
    let base = std::env::var(env).map_err(|_| "no API base".to_owned())?;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let request = Request::get(format!("{base}{path}"))
        .header("authorization", authorization)
        .body(Full::default())
        .expect("request");
    let response = client
        .request(request)
        .await
        .map_err(|err| err.to_string())?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|err| err.to_string())?;
    if status != StatusCode::OK {
        return Err(format!("{env}: {status}"));
    }
    serde_json::from_slice(&body.to_bytes()).map_err(|err| err.to_string())
}

/// `GET` from `https://api.stripe.com`, which is all this client knows. Like most, it follows
/// `HTTPS_PROXY`, and trusts what `SSL_CERT_FILE` names unless it has roots of its own.
async fn fetch_fixed(path: &str, system_roots: bool) -> Result<Value, String> {
    const HOST: &str = "api.stripe.com";
    let text = |err: &dyn std::fmt::Display| err.to_string();
    let proxy = std::env::var("HTTPS_PROXY").map_err(|_| "no proxy, and no network here")?;
    let mut stream = tokio::net::TcpStream::connect(proxy.trim_start_matches("http://"))
        .await
        .map_err(|err| text(&err))?;
    let hello = format!("CONNECT {HOST}:443 HTTP/1.1\r\nhost: {HOST}:443\r\n\r\n");
    stream
        .write_all(hello.as_bytes())
        .await
        .map_err(|err| text(&err))?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.map_err(|err| text(&err))?);
    }
    let mut roots = rustls::RootCertStore::empty();
    if system_roots {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| text(&err))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(HOST.try_into().expect("host name"), stream)
        .await
        .map_err(|err| text(&err))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|err| text(&err))?;
    tokio::spawn(connection);
    let request = Request::get(path)
        .header("host", HOST)
        .header("authorization", "Bearer sk_test_x")
        .body(Full::<Bytes>::default())
        .expect("request");
    let response = sender
        .send_request(request)
        .await
        .map_err(|err| text(&err))?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|err| text(&err))?;
    if status != StatusCode::OK {
        return Err(format!("{HOST}: {status}"));
    }
    serde_json::from_slice(&body.to_bytes()).map_err(|err| text(&err))
}

/// The handler the documentation of Toss Payments and PortOne describes: finds its own order, looks
/// the payment up, compares the amounts, and keeps what the payment is now.
async fn handle_payment(provider: Provider, event: &Value) -> Result<(), String> {
    let store = std::path::PathBuf::from(std::env::var("FIXTURE_STORE").expect("store"));
    let id = ["/data/orderId", "/orderId", "/data/paymentId"]
        .iter()
        .find_map(|pointer| event.pointer(pointer)?.as_str())
        .ok_or("the event names no order")?;
    let amount = |payment: &Value| {
        let total = payment.pointer("/amount/total");
        total.or_else(|| payment.get("totalAmount")).cloned()
    };
    let orders = std::fs::read_to_string(store.join("orders")).unwrap_or_default();
    let ordered = orders
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .flat_map(|chains| chains.as_array().cloned().unwrap_or_default())
        .flat_map(|chain| chain["objects"].as_array().cloned().unwrap_or_default())
        .find(|order| order["orderId"] == id || order["id"] == id)
        .ok_or("no such order")?;
    let payment = if provider == Provider::PortOne {
        let path = format!("/payments/{id}");
        fetch("PORTONE_API_BASE", "PortOne secret", &path).await?
    } else {
        // `test_sk_x:`
        let path = format!("/v1/payments/orders/{id}");
        fetch("TOSSPAYMENTS_API_BASE", "Basic dGVzdF9za194Og==", &path).await?
    };
    if amount(&payment) != amount(&ordered) {
        return Err("the amounts differ".to_owned());
    }
    let line = format!("order {id} {}\n", payment["status"]);
    std::fs::write(store.join(format!("paid-{id}")), line).map_err(|err| err.to_string())
}

/// Handlers that keep what customers paid, got back and disputed, one file per payment or refund.
fn handle_ledger(fixture: &str, state: &State, event: &Value) -> Response<Full<Bytes>> {
    const DISPUTE: [&str; 4] = ["needs_response", "under_review", "lost", "won"];
    let store = std::path::PathBuf::from(std::env::var("FIXTURE_STORE").expect("store"));
    let object = &event["data"]["object"];
    let text = |field: &str| object[field].as_str().unwrap_or_default().to_owned();
    let _writing = state.orders.lock().expect("one writer");
    let write = |name: String, line: String| std::fs::write(store.join(name), line).expect("line");
    let payment = text("payment_intent");
    let known = store.join(format!("paid-{payment}")).exists();
    match event["type"].as_str().unwrap_or_default() {
        "checkout.session.completed" => {
            let line = format!("paid {payment} {}\n", object["amount_total"]);
            write(format!("paid-{payment}"), line);
        }
        // Rejects what it is not registered for, as a strict router does.
        kind if fixture == "ledger-strict" && kind != "refund.created" => {
            return reply(StatusCode::BAD_REQUEST, format!("unexpected {kind}"));
        }
        // On purpose: Stripe sends it again, and by then the payment is there.
        "refund.created" | "charge.dispute.closed"
            if fixture == "ledger-waits-for-payment" && !known =>
        {
            return reply(StatusCode::CONFLICT, format!("no payment {payment} yet"));
        }
        "refund.created" => {
            let id = text("id");
            write(
                format!("refund-{id}"),
                format!("refund {id} of {payment} {}\n", object["amount"]),
            );
        }
        kind if kind.starts_with("charge.dispute.") => {
            let path = store.join(format!("dispute-{}", text("id")));
            let rank = |line: &str| DISPUTE.iter().position(|s| line.trim_end().ends_with(s));
            let line = format!("dispute {} {}\n", text("id"), text("status"));
            let before = std::fs::read_to_string(&path).unwrap_or_default();
            if fixture == "ledger-overwrites" || rank(&line) > rank(&before) {
                std::fs::write(path, line).expect("dispute");
            }
        }
        _ => {}
    }
    reply(StatusCode::OK, "{\"received\":true}".to_owned())
}

/// Handlers that keep subscriptions and credits on disk, one file per fact, as a database would.
async fn handle_stored(fixture: &str, state: &State, event: &Value) -> Response<Full<Bytes>> {
    const ORDER: [&str; 4] = ["incomplete", "active", "past_due", "canceled"];
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let store = std::path::PathBuf::from(std::env::var("FIXTURE_STORE").expect("store"));
    let object = &event["data"]["object"];
    let (event_id, id) = (text(&event["id"]), text(&object["id"]));
    let accepted = || reply(StatusCode::OK, "{\"received\":true}".to_owned());

    if fixture == "store-marks-first" {
        let seen = store.join(format!("seen-{event_id}"));
        if std::fs::File::create_new(seen).is_err() {
            return accepted();
        }
    }
    // Trusts the API instead of the event, whose data may be out of date.
    let mut object = object.clone();
    if fixture.starts_with("store-fetches") && object["object"] == "subscription" {
        if fixture == "store-fetches-late" {
            let seen = store.join(format!("seen-{event_id}"));
            if std::fs::File::create_new(seen).is_err() {
                return accepted();
            }
        }
        let path = format!("/v1/subscriptions/{id}");
        let fetched = match fixture {
            "store-fetches-fixed" => fetch_fixed(&path, true).await,
            "store-fetches-own-roots" => fetch_fixed(&path, false).await,
            _ => fetch("STRIPE_API_BASE", "Bearer sk_test_x", &path).await,
        };
        object = match fetched {
            Ok(object) => object,
            Err(reason) => return reply(StatusCode::INTERNAL_SERVER_ERROR, reason),
        };
    }
    tokio::time::sleep(SIDE_EFFECT).await;
    let _writing = state.orders.lock().expect("one writer");
    match text(&event["type"]).as_str() {
        _ if fixture == "store-ignores" => {}
        "invoice.paid" => {
            let key = if fixture == "store-per-event" {
                &event_id
            } else {
                &id
            };
            std::fs::write(
                store.join(format!("credit-{key}")),
                format!("credit {id}\n"),
            )
            .expect("credit");
        }
        kind if kind.starts_with("customer.subscription.") => {
            let path = store.join(format!("sub-{id}"));
            let rank = |line: &str| {
                ORDER
                    .iter()
                    .position(|status| line.trim_end().ends_with(status))
            };
            let line = format!("sub {id} {}\n", text(&object["status"]));
            let known = std::fs::read_to_string(&path).unwrap_or_default();
            if fixture == "store-overwrites"
                || fixture.starts_with("store-fetches")
                || rank(&line) > rank(&known)
            {
                std::fs::write(path, line).expect("subscription");
            }
        }
        _ => {}
    }
    accepted()
}

/// Not a test: the server process that `--target` starts.
#[test]
#[ignore = "started by the gate as the server under test"]
fn fixture_server() {
    let Ok(fixture) = std::env::var("FIXTURE") else {
        return;
    };
    let port: u16 = std::env::var("FIXTURE_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .expect("FIXTURE_PORT");
    println!("fixture `{fixture}` booting");
    if fixture == "crashes" {
        eprintln!("Error: DATABASE_URL is not set");
        std::process::exit(9);
    }
    if fixture == "store-resets" {
        let store = std::env::var("FIXTURE_STORE").expect("store");
        std::fs::remove_dir_all(&store).expect("reset");
        std::fs::create_dir(&store).expect("reset");
    }
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.block_on(async move {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
        let state = Arc::new(State::default());
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let (state, fixture) = (Arc::clone(&state), fixture.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let (state, fixture) = (Arc::clone(&state), fixture.clone());
                    async move { Ok::<_, Infallible>(handle(&fixture, &state, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
}

/// A free port no other test in this process gets. It stays below the ephemeral range, from which
/// the system could hand it to an outgoing connection before the server binds it. Asks by
/// connecting: a listener opened here could be inherited by a process that another test starts at
/// the same moment (macOS cannot open one close-on-exec), and would then stay open.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + (std::process::id() % 100) as u16 * 100;
    loop {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed);
        if !is_listening(port) {
            return port;
        }
    }
}

/// The command a user would pass as `--target`. The trailing `:` keeps the shell from replacing
/// itself with the server, so the server is a grandchild of the gate, as with `npm start`.
fn server_command(fixture: &str, port: u16) -> String {
    let exe = std::env::current_exe().expect("test binary");
    format!(
        "FIXTURE={fixture} FIXTURE_PORT={port} '{}' --ignored --exact fixture_server --nocapture; status=$?; : ; exit $status",
        exe.display()
    )
}

struct Run {
    code: Option<i32>,
    report: Value,
    stderr: String,
}

impl Run {
    fn check(&self, name: &str) -> &Value {
        self.report["checks"]
            .as_array()
            .and_then(|checks| checks.iter().find(|c| c["check"] == name))
            .unwrap_or_else(|| panic!("no check `{name}`: {}\n{}", self.report, self.stderr))
    }

    fn failed(&self) -> Vec<&str> {
        self.report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .filter(|c| c["status"] == "failed")
            .filter_map(|c| c["check"].as_str())
            .collect()
    }

    fn kinds(&self, name: &str) -> BTreeSet<&str> {
        self.check(name)["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .filter_map(|f| f["kind"].as_str())
            .collect()
    }
}

fn gate_command(command: &str, provider: Provider, port: u16) -> Command {
    let mut gate = Command::new(env!("CARGO_BIN_EXE_webhook-testkit"));
    gate.args(["ci-gate", "--json", "--copies", "4", "--provider"])
        .arg(provider.as_str())
        .arg("--url")
        .arg(format!(
            "http://127.0.0.1:{port}/webhooks/{}",
            provider.as_str()
        ))
        .args(["--target", command])
        .env_remove("WEBHOOK_TESTKIT_SECRET")
        .env_remove("STRIPE_WEBHOOK_SECRET")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy");
    gate
}

fn finish(mut gate: Command) -> Run {
    let output = gate.output().expect("run webhook-testkit");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Run {
        code: output.status.code(),
        report: serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
        stderr,
    }
}

fn run_fixture(fixture: &str, extra: &[&str]) -> Run {
    let port = free_port();
    let mut gate = gate_command(&server_command(fixture, port), Provider::Stripe, port);
    gate.args(["--scenario", "subscription-lifecycle"])
        .args(extra);
    finish(gate)
}

fn is_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

#[test]
fn a_correct_handler_passes_for_every_provider() {
    let runs: Vec<_> = Provider::ALL
        .into_iter()
        .map(|provider| {
            std::thread::spawn(move || {
                let port = free_port();
                let run = finish(gate_command(
                    &server_command("correct", port),
                    provider,
                    port,
                ));
                (provider, port, run)
            })
        })
        .collect();
    for run in runs {
        let (provider, port, run) = run.join().expect("gate thread");
        let name = provider.as_str();
        assert_eq!(run.code, Some(0), "{name}: {}\n{}", run.report, run.stderr);
        assert_eq!(run.report["passed"], true, "{name}");
        assert_eq!(run.report["secret_source"], "built-in test secret");
        let expired = if matches!(
            provider,
            Provider::Github | Provider::Shopify | Provider::ShopifyEvents
        ) {
            "skipped"
        } else {
            "passed"
        };
        assert_eq!(run.check("expired-timestamp")["status"], expired, "{name}");
        for check in [
            "baseline",
            "duplicate-storm",
            "out-of-order",
            "tampered-body",
            "missing-signature",
        ] {
            assert_eq!(run.check(check)["status"], "passed", "{name} {check}");
        }
        assert!(!is_listening(port), "{name}: the server is still running");
    }
}

#[test]
fn each_regression_fails_exactly_the_check_that_covers_it() {
    let cases: [(&str, &[&str], &[&str]); 7] = [
        ("duplicates", &["duplicate-storm"], &["body_divergence"]),
        (
            "racy",
            &["duplicate-storm"],
            &["body_divergence", "server_error", "status_divergence"],
        ),
        ("needs-customer-first", &["out-of-order"], &["server_error"]),
        (
            "accepts-expired",
            &["expired-timestamp"],
            &["accepted_expired_signature"],
        ),
        (
            "accepts-unsigned",
            &["missing-signature"],
            &["accepted_unsigned"],
        ),
        // Pretty-printing hides the extra space, so the forged bytes verify.
        (
            "reserializes",
            &["tampered-body"],
            &["accepted_tampered_body"],
        ),
        (
            "accepts-anything",
            &["expired-timestamp", "tampered-body", "missing-signature"],
            &["accepted_expired_signature"],
        ),
    ];
    let runs: Vec<_> = cases
        .into_iter()
        .map(|case| (case, std::thread::spawn(move || run_fixture(case.0, &[]))))
        .collect();
    for ((fixture, checks, kinds), run) in runs {
        let run = run.join().expect("gate thread");
        assert_eq!(
            run.code,
            Some(3),
            "{fixture}: {}\n{}",
            run.report,
            run.stderr
        );
        assert_eq!(run.failed(), checks, "{fixture}: {}", run.stderr);
        assert_eq!(
            run.kinds(checks[0]),
            kinds.iter().copied().collect(),
            "{fixture}"
        );
        assert!(
            run.stderr.contains(&format!("fixture `{fixture}` booting")),
            "a failure shows the server's output: {}",
            run.stderr
        );
    }

    // A known limitation can be left out without hiding the others.
    let skipped = run_fixture("needs-customer-first", &["--skip", "out-of-order"]);
    assert_eq!(skipped.code, Some(0), "{}", skipped.stderr);
    assert_eq!(skipped.check("out-of-order")["status"], "skipped");
}

#[test]
fn an_assertion_catches_duplicate_writes_that_responses_hide() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = |fixture: &str, ledger: &Path, assert: bool| {
        let port = free_port();
        let mut gate = gate_command(&server_command(fixture, port), Provider::Stripe, port);
        gate.env("FIXTURE_LEDGER", ledger);
        if assert {
            gate.args([
                "--assert",
                r#"dupes=$(sort "$FIXTURE_LEDGER" | uniq -d | wc -l); echo "$dupes duplicated events"; test "$dupes" -eq 0"#,
            ]);
        }
        finish(gate)
    };

    let blind = gate("silent-duplicates", &dir.path().join("a"), false);
    assert_eq!(blind.code, Some(0), "responses alone look idempotent");
    assert!(blind.stderr.contains("--state"), "{}", blind.stderr);

    let caught = gate("silent-duplicates", &dir.path().join("b"), true);
    assert_eq!(caught.code, Some(3), "{}", caught.stderr);
    assert_eq!(caught.failed(), ["assert"]);
    assert_eq!(caught.kinds("assert"), BTreeSet::from(["assertion_failed"]));
    assert!(
        caught.stderr.contains("duplicated events"),
        "{}",
        caught.stderr
    );

    let clean = gate("correct", &dir.path().join("c"), true);
    assert_eq!(clean.code, Some(0), "{}", clean.stderr);
    assert_eq!(clean.check("assert")["status"], "passed");
}

/// Saying "duplicate" to a duplicate is not a regression.
#[test]
fn a_handler_that_reports_duplicates_passes_with_a_warning() {
    let run = run_fixture("reports-duplicates", &[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let storm = run.check("duplicate-storm");
    assert_eq!(storm["status"], "passed");
    assert_eq!(storm["warnings"].as_array().map(Vec::len), Some(7));
    assert!(
        run.stderr.contains("warning (7 event(s))"),
        "{}",
        run.stderr
    );
}

/// Runs a fixture that stores its data, and compares that data after every check.
fn run_stored(fixture: &str, extra: &[&str]) -> Run {
    let store = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let mut gate = gate_command(&server_command(fixture, port), Provider::Stripe, port);
    gate.env("FIXTURE_STORE", store.path())
        .args([
            "--state",
            r#"cat "$FIXTURE_STORE"/[cs]*-*_* 2>/dev/null; true"#,
        ])
        .args(extra);
    finish(gate)
}

/// Every one of these answers `{"received":true}` to everything.
#[test]
fn the_stored_state_shows_what_the_responses_hide() {
    let cases: [(&str, &str, &str); 4] = [
        (
            "store-overwrites",
            "out-of-order",
            "+ sub <sub_1> incomplete",
        ),
        ("store-per-event", "twin-events", "+ credit <in_1>"),
        ("store-marks-first", "crash-retry", "- credit <in_1>"),
        ("store-ignores", "baseline", "no line with an ID"),
    ];
    let crash = [
        "--scenario",
        "subscription-lifecycle",
        "--crash-points",
        "2",
    ];
    let correct = std::thread::spawn(move || run_stored("store", &crash));
    let runs: Vec<_> = cases
        .into_iter()
        .map(|case| (case, std::thread::spawn(move || run_stored(case.0, &crash))))
        .collect();

    let correct = correct.join().expect("gate thread");
    assert_eq!(correct.code, Some(0), "{}", correct.stderr);
    for check in [
        "duplicate-storm",
        "twin-events",
        "out-of-order",
        "crash-retry",
    ] {
        assert_eq!(correct.check(check)["status"], "passed", "{check}");
    }
    for ((fixture, check, evidence), run) in runs {
        let run = run.join().expect("gate thread");
        assert_eq!(run.code, Some(3), "{fixture}: {}", run.stderr);
        assert_eq!(run.failed(), [check], "{fixture}: {}", run.stderr);
        assert!(run.stderr.contains(evidence), "{fixture}: {}", run.stderr);
    }

    // Without --state nobody notices, and the report says what was not looked at.
    let blind = run_fixture("reports-duplicates", &[]);
    assert_eq!(blind.check("twin-events")["status"], "skipped");
    assert!(blind.stderr.contains("Pass --state"), "{}", blind.stderr);
}

/// Fetching the current object makes the order of events irrelevant, but needs an API that knows
/// the simulated ones.
#[test]
fn a_handler_that_fetches_from_stripe_is_tested_against_a_stand_in() {
    let one = ["--scenario", "subscription-lifecycle"];
    let without = std::thread::spawn(move || run_stored("store-fetches", &one));
    let api = |fixture: &'static str| {
        std::thread::spawn(move || {
            run_stored(
                fixture,
                &[&one[..], &["--stripe-api", "--crash-points", "1"]].concat(),
            )
        })
    };
    let (correct, late) = (api("store-fetches"), api("store-fetches-late"));
    let unused =
        std::thread::spawn(move || run_stored("store", &[&one[..], &["--stripe-api"]].concat()));

    let without = without.join().expect("gate thread");
    assert_eq!(without.failed(), ["baseline"], "{}", without.stderr);
    assert!(without.stderr.contains("(--api)"), "{}", without.stderr);

    let correct = correct.join().expect("gate thread");
    assert_eq!(correct.code, Some(0), "{}", correct.stderr);
    for check in ["out-of-order", "twin-events", "api-outage", "stripe-api"] {
        assert_eq!(correct.check(check)["status"], "passed", "{check}");
    }
    assert_eq!(
        correct.check("stripe-api")["warnings"],
        serde_json::json!([])
    );

    // Marks the event as processed, then asks Stripe. The retry is taken for a duplicate.
    let late = late.join().expect("gate thread");
    assert_eq!(late.code, Some(3), "{}", late.stderr);
    assert_eq!(
        late.kinds("api-outage"),
        BTreeSet::from(["state_divergence"])
    );

    let unused = unused.join().expect("gate thread");
    assert_eq!(unused.code, Some(0), "{}", unused.stderr);
    assert_eq!(unused.check("api-outage")["status"], "skipped");
    assert!(
        unused.stderr.contains("never called it"),
        "{}",
        unused.stderr
    );
}

/// The same handler, but the address of the API is fixed in its code.
#[test]
fn a_fixed_api_address_leads_to_the_stand_in_through_the_proxy() {
    let one = ["--scenario", "subscription-lifecycle", "--api-proxy"];
    let run = |fixture: &'static str, extra: &'static [&'static str]| {
        std::thread::spawn(move || run_stored(fixture, &[&one[..], extra].concat()))
    };
    let fixed = run("store-fetches-fixed", &["--crash-points", "1"]);
    let own_roots = run("store-fetches-own-roots", &[]);
    let unused = run("store", &[]);

    let fixed = fixed.join().expect("gate thread");
    assert_eq!(fixed.code, Some(0), "{}", fixed.stderr);
    for check in ["out-of-order", "api-outage", "crash-retry", "stripe-api"] {
        assert_eq!(fixed.check(check)["status"], "passed", "{check}");
    }
    assert_eq!(fixed.check("stripe-api")["warnings"], serde_json::json!([]));

    // The report tells the two reasons apart why nothing reached the stand-in.
    let own_roots = own_roots.join().expect("gate thread");
    assert_eq!(own_roots.failed(), ["baseline"], "{}", own_roots.stderr);
    assert!(
        own_roots.stderr.contains("refused the certificate"),
        "{}",
        own_roots.stderr
    );
    let unused = unused.join().expect("gate thread");
    assert_eq!(unused.code, Some(0), "{}", unused.stderr);
    assert!(
        unused.stderr.contains("never connected to api.stripe.com"),
        "{}",
        unused.stderr
    );

    let mut live = gate_command("true", Provider::Stripe, free_port());
    live.arg("--api-proxy")
        .env("STRIPE_SECRET_KEY", "rk_live_x");
    let live = finish(live);
    assert_eq!(live.code, Some(1), "{}", live.stderr);
    assert!(live.stderr.contains("STRIPE_SECRET_KEY"), "{}", live.stderr);
}

/// Refunds and disputes are about a payment that a reordered delivery brings later.
#[test]
fn a_ledger_of_payments_refunds_and_disputes_is_compared() {
    let run = |fixture: &'static str, extra: &'static [&'static str]| {
        std::thread::spawn(move || {
            let store = tempfile::tempdir().expect("tempdir");
            let port = free_port();
            let mut gate = gate_command(&server_command(fixture, port), Provider::Stripe, port);
            gate.env("FIXTURE_STORE", store.path())
                .args(["--state", r#"cat "$FIXTURE_STORE"/* 2>/dev/null; true"#])
                .args(["--scenario", "refund", "--scenario", "dispute-won"])
                .args(["--amount", "42000", "--currency", "krw"])
                .args(extra);
            finish(gate)
        })
    };
    let correct = run("ledger", &["--crash-points", "1"]);
    let overwrites = run("ledger-overwrites", &[]);
    let waits = run("ledger-waits-for-payment", &[]);
    let redelivered = run("ledger-waits-for-payment", &["--redeliver"]);
    let strict = run("ledger-strict", &[]);
    let registered = run(
        "ledger-strict",
        &["--events", "checkout.session.completed,refund.created"],
    );
    let typo = run("ledger", &["--events", "charge.refund"]);

    let correct = correct.join().expect("gate thread");
    assert_eq!(correct.code, Some(0), "{}", correct.stderr);
    assert_eq!(correct.check("crash-retry")["status"], "passed");

    let overwrites = overwrites.join().expect("gate thread");
    assert_eq!(
        overwrites.failed(),
        ["out-of-order"],
        "{}",
        overwrites.stderr
    );
    assert!(
        overwrites
            .stderr
            .contains("+ dispute <du_1> needs_response"),
        "{}",
        overwrites.stderr
    );

    // Asking for the event again is a finding unless the user says that it is on purpose.
    let waits = waits.join().expect("gate thread");
    assert_eq!(waits.failed(), ["out-of-order"], "{}", waits.stderr);
    assert!(waits.stderr.contains("--redeliver"), "{}", waits.stderr);
    let redelivered = redelivered.join().expect("gate thread");
    assert_eq!(redelivered.code, Some(0), "{}", redelivered.stderr);
    let summary = redelivered.check("out-of-order")["summary"].to_string();
    assert!(summary.contains("accepted when sent again"), "{summary}");

    let strict = strict.join().expect("gate thread");
    assert_eq!(strict.failed(), ["baseline"], "{}", strict.stderr);
    let registered = registered.join().expect("gate thread");
    assert_eq!(registered.code, Some(0), "{}", registered.stderr);
    let typo = typo.join().expect("gate thread");
    assert_eq!(typo.code, Some(1), "{}", typo.stderr);
    assert!(typo.stderr.contains("matches no event"), "{}", typo.stderr);
}

/// `--redeliver` forgives an event that was rejected once, not one that is never accepted.
#[test]
fn a_handler_that_keeps_rejecting_an_event_fails_even_with_redelivery() {
    let run = run_fixture("needs-customer-first", &["--redeliver"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let run = run_fixture("rejects-second-order", &["--redeliver"]);
    assert_eq!(run.failed(), ["out-of-order"], "{}", run.stderr);
    assert_eq!(
        run.kinds("out-of-order"),
        BTreeSet::from(["retry_rejected"])
    );
}

/// Runs a gate for a payment gateway, whose handler needs an order in the database and an API to
/// look the payment up.
fn run_payment(provider: Provider, prepare: Option<&str>, extra: &[&str]) -> Run {
    let store = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let mut gate = gate_command(&server_command("payment", port), provider, port);
    gate.env("FIXTURE_STORE", store.path())
        .args([
            "--state",
            r#"cat "$FIXTURE_STORE"/paid-* 2>/dev/null; true"#,
        ])
        .args(["--scenario", "payment-cancellation"])
        .args(["--scenario", "virtual-account"])
        .args(
            prepare
                .map(|command| ["--prepare", command])
                .iter()
                .flatten(),
        )
        .args(extra);
    finish(gate)
}

#[test]
fn a_payment_handler_finds_its_order_and_the_payment() {
    const PREPARE: &str = r#"(cat; echo) >> "$FIXTURE_STORE/orders""#;
    let spawn = |provider, prepare, extra: &'static [&'static str]| {
        std::thread::spawn(move || run_payment(provider, prepare, extra))
    };
    let correct = [Provider::TossPayments, Provider::PortOne].map(|provider| {
        let extra = &["--api", "--amount", "42000"];
        (provider, spawn(provider, Some(PREPARE), extra))
    });
    let no_order = spawn(Provider::PortOne, None, &["--api"]);
    let no_api = spawn(Provider::TossPayments, Some(PREPARE), &[]);
    let broken = spawn(
        Provider::TossPayments,
        Some("echo no database >&2; exit 7"),
        &["--api"],
    );

    for (provider, run) in correct {
        let name = provider.as_str();
        let run = run.join().expect("gate thread");
        assert_eq!(run.code, Some(0), "{name}: {}", run.stderr);
        let api = format!("{name}-api");
        for check in ["duplicate-storm", "out-of-order", "api-outage", &api] {
            assert_eq!(run.check(check)["status"], "passed", "{name} {check}");
        }
        assert_eq!(run.check(&api)["warnings"], serde_json::json!([]));
    }
    let no_order = no_order.join().expect("gate thread");
    assert_eq!(no_order.failed(), ["baseline"], "{}", no_order.stderr);
    assert!(
        no_order.stderr.contains("(--prepare)"),
        "{}",
        no_order.stderr
    );
    let no_api = no_api.join().expect("gate thread");
    assert_eq!(no_api.failed(), ["baseline"], "{}", no_api.stderr);
    assert!(
        no_api.stderr.contains("Toss Payments") && no_api.stderr.contains("(--api)"),
        "{}",
        no_api.stderr
    );
    let broken = broken.join().expect("gate thread");
    assert_eq!(broken.code, Some(1), "{}", broken.stderr);
    assert!(broken.stderr.contains("no database"), "{}", broken.stderr);
}

/// Toss Payments sends every retry with a new transmission ID.
#[test]
fn deduping_on_the_transmission_id_is_caught() {
    let port = free_port();
    let mut gate = gate_command(
        &server_command("dedupes-transmissions", port),
        Provider::TossPayments,
        port,
    );
    gate.args(["--scenario", "card-payment"]);
    let run = finish(gate);
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert_eq!(run.failed(), ["duplicate-storm"], "{}", run.stderr);
}

#[test]
fn a_crash_needs_a_foreground_server_with_lasting_data() {
    let one = [
        "--scenario",
        "subscription-lifecycle",
        "--crash-points",
        "1",
    ];
    let reset = run_stored("store-resets", &one);
    assert_eq!(reset.code, Some(3), "{}", reset.stderr);
    assert_eq!(reset.kinds("crash-retry"), BTreeSet::from(["state_lost"]));

    let store = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let command = format!("({}) &", server_command("store", port));
    let mut gate = gate_command(&command, Provider::Stripe, port);
    gate.env("FIXTURE_STORE", store.path())
        .args(["--state", r#"cat "$FIXTURE_STORE"/*"#])
        .args(one);
    let background = finish(gate);
    assert_eq!(background.code, Some(1), "{}", background.stderr);
    assert!(
        background.stderr.contains("foreground"),
        "{}",
        background.stderr
    );
    assert!(!is_listening(port), "the background server was stopped too");

    let broken = run_fixture("correct", &["--state", "echo no such table >&2; exit 1"]);
    assert_eq!(broken.code, Some(1), "{}", broken.stderr);
    assert!(broken.stderr.contains("no such table"), "{}", broken.stderr);
}

/// A worker that writes twice does so after the last response.
#[test]
fn an_assertion_waits_for_background_work_to_settle() {
    const NO_DUPLICATES: &str = r#"test -z "$(sort "$FIXTURE_LEDGER" | uniq -d)""#;
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = |name: &str, extra: &[&str]| {
        let port = free_port();
        let ledger = dir.path().join(name);
        std::fs::write(&ledger, "").expect("ledger");
        let command = server_command("queues-duplicates", port);
        let mut gate = gate_command(&command, Provider::Stripe, port);
        gate.env("FIXTURE_LEDGER", &ledger)
            .args(["--scenario", "payment-failure", "--assert", NO_DUPLICATES])
            .args(extra);
        finish(gate)
    };
    let caught = gate("a", &["--settle", r#"test ! -e "$FIXTURE_LEDGER.pending""#]);
    assert_eq!(caught.code, Some(3), "{}", caught.stderr);
    assert_eq!(caught.failed(), ["assert"]);
    assert_eq!(caught.kinds("assert"), BTreeSet::from(["assertion_failed"]));

    let stuck = gate(
        "b",
        &[
            "--settle",
            "echo 3 jobs left; false",
            "--settle-timeout-sec",
            "1",
        ],
    );
    assert_eq!(stuck.code, Some(3), "{}", stuck.stderr);
    assert_eq!(stuck.kinds("assert"), BTreeSet::from(["not_settled"]));
    assert!(stuck.stderr.contains("3 jobs left"), "{}", stuck.stderr);
}

/// A handler that looks up its own data accepts events that carry it.
#[test]
fn events_can_carry_the_data_the_handler_looks_up() {
    let unknown = run_fixture("needs-user", &[]);
    assert_eq!(unknown.code, Some(3), "{}", unknown.stderr);
    assert_eq!(unknown.failed(), ["baseline"]);

    let set = "checkout.session.completed:data.object.client_reference_id=user_1";
    let known = run_fixture("needs-user", &["--set", set]);
    assert_eq!(known.code, Some(0), "{}", known.stderr);

    let typo = run_fixture("needs-user", &["--set", "checkout.completed:a=1"]);
    assert_eq!(typo.code, Some(1), "{}", typo.stderr);
    assert!(typo.stderr.contains("matches no event"), "{}", typo.stderr);

    // Every check would be about the same subscription, which was handled long ago.
    let pinned = run_fixture("correct", &["--id", "subscription=sub_1"]);
    assert_eq!(pinned.code, Some(1), "{}", pinned.stderr);
    assert!(pinned.stderr.contains("subscription"), "{}", pinned.stderr);
    let pinned = run_fixture("correct", &["--id", "price=price_1"]);
    assert_eq!(pinned.code, Some(0), "{}", pinned.stderr);
}

#[test]
fn recorded_events_are_fired_with_new_ids_in_every_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (fixture, ledger) = (dir.path().join("refund.json"), dir.path().join("ledger"));
    std::fs::write(
        &fixture,
        r#"[
            {"id":"evt_1","type":"charge.refunded","data":{"object":{"id":"ch_1"}}},
            {"id":"evt_2","type":"charge.dispute.created","data":{"object":{"id":"dp_1","charge":"ch_1"}}}
        ]"#,
    )
    .expect("fixture");
    let port = free_port();
    let mut gate = gate_command(&server_command("correct", port), Provider::Stripe, port);
    gate.env("FIXTURE_LEDGER", &ledger)
        .arg("--fixture")
        .arg(&fixture);
    let run = finish(gate);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["scenarios"], serde_json::json!(["refund"]));

    let handled = std::fs::read_to_string(&ledger).expect("ledger");
    let distinct: BTreeSet<&str> = handled.lines().collect();
    // Two events in the baseline, the storm, and both reorderings. None is handled twice.
    assert_eq!((handled.lines().count(), distinct.len()), (8, 8));
    assert!(
        distinct
            .iter()
            .all(|id| id.starts_with("evt_") && id.len() > 20)
    );
}

#[test]
fn a_rejecting_route_fails_the_baseline_and_skips_the_rest() {
    let port = free_port();
    let mut gate = gate_command(&server_command("correct", port), Provider::Stripe, port);
    // The server reads STRIPE_WEBHOOK_SECRET, but the gate is told to set another variable.
    gate.env("STRIPE_WEBHOOK_SECRET", "whsec_the_real_one")
        .args(["--secret-env", "PAYMENTS_SECRET", "--assert", "exit 1"]);
    let run = finish(gate);
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert_eq!(run.failed(), ["baseline"]);
    assert_eq!(run.check("duplicate-storm")["status"], "skipped");
    assert_eq!(run.check("assert")["status"], "skipped");
    assert!(run.stderr.contains("PAYMENTS_SECRET"), "{}", run.stderr);

    // With the default variable, the gate signs with the secret the server already has.
    let port = free_port();
    let mut gate = gate_command(&server_command("correct", port), Provider::Stripe, port);
    gate.env("STRIPE_WEBHOOK_SECRET", "whsec_the_real_one");
    let run = finish(gate);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(
        run.report["secret_source"],
        "STRIPE_WEBHOOK_SECRET from the environment"
    );
    let printed = format!("{}{}", run.report, run.stderr);
    assert!(!printed.contains("whsec_the_real_one"), "{printed}");
}

#[test]
fn a_gate_that_cannot_run_exits_1_and_says_why() {
    let run = run_fixture("crashes", &[]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("exit status: 9"), "{}", run.stderr);
    assert!(
        run.stderr.contains("DATABASE_URL is not set"),
        "{}",
        run.stderr
    );

    let port = free_port();
    let mut gate = gate_command("sleep 30", Provider::Stripe, port);
    gate.args(["--ready-timeout-sec", "1"]);
    let started = Instant::now();
    let run = finish(gate);
    assert_eq!(run.code, Some(1));
    assert!(run.stderr.contains("within 1 s"), "{}", run.stderr);
    assert!(started.elapsed() < Duration::from_secs(8), "did not hang");

    // Another server on the port would be tested instead of the user's.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = busy.local_addr().expect("addr").port();
    let run = finish(gate_command("true", Provider::Stripe, port));
    assert_eq!(run.code, Some(1));
    assert!(run.stderr.contains("already accepts"), "{}", run.stderr);

    let run = finish(gate_command(
        "http://localhost:3000",
        Provider::Stripe,
        port,
    ));
    assert_eq!(run.code, Some(1));
    assert!(run.stderr.contains("--url"), "{}", run.stderr);
    let mut gate = gate_command("true", Provider::Stripe, free_port());
    gate.args(["--scenario", "nope"]);
    let run = finish(gate);
    assert_eq!(run.code, Some(1));
    assert!(run.stderr.contains("payment-failure"), "{}", run.stderr);
}

/// A canceled CI job sends SIGTERM to the gate only; the server must not outlive it.
#[test]
fn an_interrupted_gate_stops_the_server_it_started() {
    let port = free_port();
    let mut gate = gate_command(&server_command("correct", port), Provider::Stripe, port);
    // Keeps the gate busy after the checks, while the server is up.
    gate.args(["--assert", "sleep 30"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut gate = gate.spawn().expect("spawn gate");
    let wait_for = |what: &str, ready: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    wait_for("the server to start", &|| is_listening(port));
    let killed = Command::new("sh")
        .args(["-c", &format!("kill -TERM {}", gate.id())])
        .status()
        .expect("kill");
    assert!(killed.success());
    wait_for("the server to stop", &|| !is_listening(port));
    assert_eq!(gate.wait().expect("gate exit").code(), Some(1));
}
