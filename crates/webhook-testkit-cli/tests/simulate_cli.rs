//! Milestone 4 exit criteria: `webhook-testkit simulate <provider> <scenario>` (the real binary) fires
//! signed, realistic event chains offline at a handler that verifies every provider's signature,
//! and its recorded deliveries feed straight into `webhook-testkit chaos run`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use tokio::net::TcpListener;
use webhook_testkit_core::simulate::SCENARIOS;
use webhook_testkit_core::{CaptureStore, Provider, verify_webhook};

const SVIX_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const DEV_SECRET: &str = "dev_secret_for_simulate";

fn secret_for(provider: Provider) -> &'static str {
    match provider {
        Provider::StandardWebhooks | Provider::Clerk => SVIX_SECRET,
        _ => DEV_SECRET,
    }
}

fn now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[derive(Default)]
struct Receiver {
    /// `(provider, exact body)` of every delivery that verified, in arrival order.
    verified: Mutex<Vec<(Provider, Vec<u8>)>>,
    counter: AtomicU64,
}

fn reply(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
}

/// `/hooks/<provider>` verifies with that provider's scheme and a 60 s window; `/dedupe` answers
/// with the event's own ID (idempotent); `/counter` answers with a fresh number per delivery.
async fn handle(receiver: Arc<Receiver>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let headers: BTreeMap<String, String> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let raw = req
        .into_body()
        .collect()
        .await
        .map_or_default(|c| c.to_bytes().to_vec());

    if let Some(name) = path.strip_prefix("/hooks/") {
        let Some(provider) = Provider::parse(name) else {
            return reply(StatusCode::NOT_FOUND, "unknown provider".to_owned());
        };
        return match verify_webhook(
            provider,
            secret_for(provider),
            &headers,
            &raw,
            now_sec(),
            60,
        ) {
            Ok(()) => {
                receiver
                    .verified
                    .lock()
                    .expect("verified")
                    .push((provider, raw));
                reply(StatusCode::OK, "{\"ok\":true}".to_owned())
            }
            Err(err) => reply(StatusCode::UNAUTHORIZED, err.to_string()),
        };
    }
    // Fetches the event's object from the Stripe API on this port, as an SDK would.
    if let Some(port) = path.strip_prefix("/fetch/") {
        let event: Value = serde_json::from_slice(&raw).expect("json");
        let object = &event["data"]["object"];
        let (kind, id) = (object["object"].as_str(), object["id"].as_str());
        let collection = format!("{}s", kind.unwrap_or_default().replace('.', "/"));
        let request = Request::get(format!(
            "http://127.0.0.1:{port}/v1/{collection}/{}",
            id.unwrap_or_default()
        ))
        .header("authorization", "Bearer sk_test_x")
        .body(Full::<Bytes>::default())
        .expect("request");
        let client = Client::builder(TokioExecutor::new()).build_http();
        let status = client
            .request(request)
            .await
            .map_or(StatusCode::BAD_GATEWAY, |response| response.status());
        return reply(status, String::new());
    }
    let event_id = serde_json::from_slice::<Value>(&raw)
        .ok()
        .and_then(|v| v["id"].as_str().map(str::to_owned))
        .unwrap_or_default();
    match path.as_str() {
        "/dedupe" => reply(StatusCode::OK, format!("{{\"event\":\"{event_id}\"}}")),
        "/counter" => {
            let n = receiver.counter.fetch_add(1, Ordering::SeqCst);
            reply(StatusCode::OK, format!("{{\"order_id\":{n}}}"))
        }
        _ => reply(StatusCode::NOT_FOUND, "no route".to_owned()),
    }
}

async fn spawn_receiver() -> (SocketAddr, Arc<Receiver>) {
    let receiver = Arc::new(Receiver::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let shared = Arc::clone(&receiver);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let receiver = Arc::clone(&shared);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let receiver = Arc::clone(&receiver);
                    async move { Ok::<_, Infallible>(handle(receiver, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, receiver)
}

struct Run {
    code: i32,
    stdout: Value,
    stderr: String,
}

async fn run_cli(args: Vec<String>) -> Run {
    tokio::task::spawn_blocking(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_webhook-testkit"))
            .args(&args)
            .env_remove("WEBHOOK_TESTKIT_SECRET")
            .output()
            .expect("run webhook-testkit");
        Run {
            code: output.status.code().unwrap_or(-1),
            stdout: serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    })
    .await
    .expect("join")
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_scenario_reaches_a_verifying_handler_in_order() {
    let (addr, receiver) = spawn_receiver().await;
    let at = now_sec().to_string();

    for info in SCENARIOS {
        let provider = info.provider.as_str();
        let common = strings(&[
            "simulate",
            provider,
            info.name,
            "--secret",
            secret_for(info.provider),
            "--seed",
            "9",
            "--at",
            &at,
        ]);

        let dry = run_cli([&common[..], &strings(&["--dry-run"])].concat()).await;
        assert_eq!(dry.code, 0, "{provider}/{}: {}", info.name, dry.stderr);
        let planned: Vec<String> = dry
            .stdout
            .as_array()
            .expect("dry-run array")
            .iter()
            .map(|d| d["body"].as_str().expect("body").to_owned())
            .collect();

        receiver.verified.lock().expect("verified").clear();
        let target = format!("http://{addr}/hooks/{provider}");
        let sent =
            run_cli([&common[..], &strings(&["--target", &target, "--json"])].concat()).await;
        assert_eq!(sent.code, 0, "{provider}/{}: {}", info.name, sent.stderr);
        let statuses: Vec<u64> = sent.stdout["deliveries"]
            .as_array()
            .expect("deliveries")
            .iter()
            .map(|d| d["status_code"].as_u64().expect("status"))
            .collect();
        assert_eq!(
            statuses,
            vec![200; planned.len()],
            "{provider}/{}",
            info.name
        );

        // The handler verified every delivery, in chain order, over exactly the planned bytes.
        let verified = receiver.verified.lock().expect("verified").clone();
        let bodies: Vec<String> = verified
            .iter()
            .map(|(p, body)| {
                assert_eq!(*p, info.provider);
                String::from_utf8(body.clone()).expect("utf8")
            })
            .collect();
        assert_eq!(bodies, planned, "{provider}/{}", info.name);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handler_with_another_secret_fails_the_run() {
    let (addr, _receiver) = spawn_receiver().await;
    let run = run_cli(strings(&[
        "simulate",
        "shopify",
        "order-lifecycle",
        "--secret",
        "not_the_handlers_secret",
        "--target",
        &format!("http://{addr}/hooks/shopify"),
        "--json",
    ]))
    .await;
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert!(run.stderr.contains("FAIL: 4 of 4"), "{}", run.stderr);
    assert_eq!(run.stdout["deliveries"][0]["status_code"], 401);

    let missing = run_cli(strings(&[
        "simulate",
        "stripe",
        "payment-failure",
        "--dry-run",
    ]))
    .await;
    assert_eq!(missing.code, 1);
    assert!(missing.stderr.contains("--secret"), "{}", missing.stderr);
}

fn vault_rows(path: &Path) -> Vec<webhook_testkit_core::CapturedDelivery> {
    CaptureStore::open(path)
        .expect("vault")
        .list_recent(100)
        .expect("list")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulated_chains_feed_chaos_run() {
    let (addr, _receiver) = spawn_receiver().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path().join("vault.db");
    let vault_arg = vault.display().to_string();

    let recorded = run_cli(strings(&[
        "simulate",
        "stripe",
        "subscription-lifecycle",
        "--secret",
        DEV_SECRET,
        "--target",
        &format!("http://{addr}/hooks/stripe"),
        "--db",
        &vault_arg,
    ]))
    .await;
    assert_eq!(recorded.code, 0, "{}", recorded.stderr);
    let rows = vault_rows(&vault);
    assert_eq!(rows.len(), 7);
    assert!(rows.iter().all(|r| r.provider == Some(Provider::Stripe)
        && r.method == "POST"
        && r.path.as_deref() == Some("/hooks/stripe")
        && r.target_status == Some(200)));

    let chaos = |route: &str| {
        strings(&[
            "chaos",
            "run",
            "--json",
            "--db",
            &vault_arg,
            "--count",
            "7",
            "--copies",
            "3",
            "--secret",
            DEV_SECRET,
            "--target",
            &format!("http://{addr}{route}"),
        ])
    };
    // Origin-only target: every replay goes back to the recorded `/hooks/stripe` and verifies.
    let replayed = run_cli(chaos("")).await;
    assert_eq!(replayed.code, 0, "{}", replayed.stderr);
    let deliveries = replayed.stdout["deliveries"]
        .as_array()
        .expect("deliveries");
    assert_eq!(deliveries.len(), 21);
    assert!(
        deliveries
            .iter()
            .all(|d| d["url"] == format!("http://{addr}/hooks/stripe") && d["status_code"] == 200)
    );

    assert_eq!(run_cli(chaos("/dedupe")).await.code, 0);
    let counter = run_cli(chaos("/counter")).await;
    assert_eq!(counter.code, 3, "{}", counter.stderr);
    assert!(
        counter.stderr.contains("body_divergence"),
        "{}",
        counter.stderr
    );
}

fn dry_run_bodies(run: &Run) -> Vec<Value> {
    run.stdout
        .as_array()
        .unwrap_or_else(|| panic!("no dry-run output: {}", run.stderr))
        .iter()
        .map(|d| serde_json::from_str(d["body"].as_str().expect("body")).expect("json"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stripe_events_take_the_users_api_version_ids_and_fields() {
    let base = ["simulate", "stripe", "subscription-lifecycle", "--dry-run"];
    let with = |extra: &[&str]| {
        run_cli(strings(
            &[&base[..], &["--secret", DEV_SECRET], extra].concat(),
        ))
    };
    let run = with(&[
        "--api-version",
        "2025-02-24.acacia",
        "--id",
        "price=price_pro",
        "--set",
        "checkout.session.completed:data.object.client_reference_id=user_1",
        "--set",
        "customer.subscription.*:data.object.metadata.seats=3",
    ])
    .await;
    assert_eq!(run.code, 0, "{}", run.stderr);
    let events = dry_run_bodies(&run);
    assert!(
        events
            .iter()
            .all(|e| e["api_version"] == "2025-02-24.acacia")
    );
    let object = |i: usize| &events[i]["data"]["object"];
    assert_eq!(object(1)["client_reference_id"], "user_1");
    assert_eq!(object(2)["metadata"], serde_json::json!({ "seats": 3 }));
    assert_eq!(object(6)["metadata"], object(2)["metadata"]);
    assert_eq!(object(5)["metadata"], serde_json::json!({}));
    assert_eq!(object(5)["lines"]["data"][0]["price"]["id"], "price_pro");
    assert_eq!(object(5)["subscription"], object(2)["id"]);

    // An option that would silently do nothing is an error.
    let typo = with(&["--set", "checkout.session.complete:livemode=true"]).await;
    assert_eq!(typo.code, 1);
    assert!(
        typo.stderr.contains("matches no event") && typo.stderr.contains("invoice.paid"),
        "{}",
        typo.stderr
    );
    assert_eq!(with(&["--api-version", "latest"]).await.code, 2);
    let paddle = run_cli(strings(&[
        "simulate",
        "paddle",
        "subscription-lifecycle",
        "--dry-run",
        "--secret",
        DEV_SECRET,
        "--id",
        "price=pri_1",
    ]))
    .await;
    assert_eq!(paddle.code, 1);
    assert!(paddle.stderr.contains("Stripe only"), "{}", paddle.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_events_replay_from_an_exported_fixture() {
    let (addr, receiver) = spawn_receiver().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path().join("vault.db").display().to_string();
    let target = format!("http://{addr}/hooks/stripe");
    let send = |what: &[&str]| {
        run_cli(strings(
            &[
                &["simulate", "stripe"],
                what,
                &["--secret", DEV_SECRET, "--target", &target],
            ]
            .concat(),
        ))
    };
    let taken = || std::mem::take(&mut *receiver.verified.lock().expect("verified"));

    let recorded = send(&["payment-failure", "--db", &vault]).await;
    assert_eq!(recorded.code, 0, "{}", recorded.stderr);
    let original = taken();
    assert_eq!(original.len(), 5);

    let export = run_cli(strings(&["export", "--db", &vault])).await;
    assert_eq!(export.code, 0, "{}", export.stderr);
    assert!(export.stderr.contains("customer data"), "{}", export.stderr);
    let fixture = dir.path().join("dunning.json");
    std::fs::write(&fixture, export.stdout.to_string()).expect("write fixture");

    // The handler receives the recorded events byte for byte, under a new signature.
    let path = fixture.display().to_string();
    let replayed = send(&["--fixture", &path]).await;
    assert_eq!(replayed.code, 0, "{}", replayed.stderr);
    assert_eq!(taken(), original);

    let both = send(&["payment-failure", "--fixture", &path]).await;
    assert_eq!(both.code, 2, "{}", both.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handler_can_fetch_the_simulated_objects() {
    let (addr, _receiver) = spawn_receiver().await;
    // Rarely the same in two runs, and below the ports that Linux (from 32768) and macOS (from
    // 49152) hand to outgoing connections.
    let port = 10_000 + std::process::id() % 10_000;
    let run = |provider: &str, scenario: &str, api: &str| {
        run_cli(strings(&[
            "simulate",
            provider,
            scenario,
            "--secret",
            DEV_SECRET,
            "--target",
            &format!("http://{addr}/fetch/{port}"),
            api,
        ]))
    };
    let api = format!("--stripe-api=127.0.0.1:{port}");
    for scenario in ["subscription-lifecycle", "payment-failure"] {
        let known = run("stripe", scenario, &api).await;
        assert_eq!(known.code, 0, "{scenario}: {}", known.stderr);
    }
    let closed = run("stripe", "payment-failure", "--json").await;
    assert_eq!(closed.code, 3, "the API is gone with the run");

    let paddle = run("paddle", "subscription-lifecycle", &api).await;
    assert_eq!(paddle.code, 1);
    assert!(paddle.stderr.contains("Stripe only"), "{}", paddle.stderr);
}
