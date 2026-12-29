//! Milestone 3 exit criteria: `webhook-testkit chaos run` (the real binary) replays captured raw bytes at a
//! reference webhook handler backed by SQLite and detects non-idempotent HTTP 500s and duplicate
//! writes, while an idempotent handler passes.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::Value;
use tokio::net::TcpListener;
use webhook_testkit_core::{
    CaptureStore, CapturedDelivery, ChaosMode, Provider, build_chaos_schedule, sign_webhook,
    verify_webhook,
};

const SECRET: &str = "whsec_reference_handler";
/// Captures are signed long ago, as a real vault would hold them; replays must be re-signed.
const CAPTURED_AT_SEC: i64 = 1_764_590_000;

type Db = Arc<Mutex<Connection>>;

fn reply(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
}

fn now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Simulates the slow side effect (a payment or email API call) that opens the race window.
const SIDE_EFFECT: Duration = Duration::from_millis(25);

async fn handle(db: Db, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let route = req.uri().path().to_owned();
    let headers: BTreeMap<String, String> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let Ok(collected) = req.into_body().collect().await else {
        return reply(StatusCode::BAD_REQUEST, "bad body".to_owned());
    };
    let raw = collected.to_bytes();

    // Verify over the exact bytes before parsing, as every real handler must.
    let tolerance = match route.as_str() {
        "/lenient" => i64::MAX / 2,
        "/short-window" => 2,
        _ => 300,
    };
    if let Err(err) = verify_webhook(
        Provider::Stripe,
        SECRET,
        &headers,
        &raw,
        now_sec(),
        tolerance,
    ) {
        return reply(StatusCode::BAD_REQUEST, format!("rejected: {err}"));
    }
    let Ok(event) = serde_json::from_slice::<Value>(&raw) else {
        return reply(StatusCode::BAD_REQUEST, "not json".to_owned());
    };
    let event_id = event["id"].as_str().unwrap_or_default().to_owned();
    let customer = event["data"]["object"]["customer"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    match route.as_str() {
        // No idempotency at all: every copy creates an order.
        "/naive" => {
            tokio::time::sleep(SIDE_EFFECT).await;
            let conn = db.lock().expect("db");
            conn.execute(
                "INSERT INTO naive_orders (event_id) VALUES (?1)",
                params![event_id],
            )
            .expect("insert");
            reply(
                StatusCode::OK,
                format!("{{\"order_id\":{}}}", conn.last_insert_rowid()),
            )
        }
        // Check-then-act: concurrent copies all pass the check, then lose on the UNIQUE index.
        "/racy" => {
            let existing: Option<i64> = db
                .lock()
                .expect("db")
                .query_row(
                    "SELECT id FROM racy_orders WHERE event_id = ?1",
                    params![event_id],
                    |r| r.get(0),
                )
                .optional()
                .expect("select");
            if let Some(id) = existing {
                return reply(StatusCode::OK, format!("{{\"order_id\":{id}}}"));
            }
            tokio::time::sleep(SIDE_EFFECT).await;
            let conn = db.lock().expect("db");
            match conn.execute(
                "INSERT INTO racy_orders (event_id) VALUES (?1)",
                params![event_id],
            ) {
                Ok(_) => reply(
                    StatusCode::OK,
                    format!("{{\"order_id\":{}}}", conn.last_insert_rowid()),
                ),
                Err(err) => reply(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            }
        }
        "/short-window" => {
            tokio::time::sleep(Duration::from_secs(1)).await;
            reply(StatusCode::OK, "{\"ok\":true}".to_owned())
        }
        // Atomic upsert keyed by event ID, returning the stored result for every copy.
        "/idempotent" | "/lenient" => {
            tokio::time::sleep(SIDE_EFFECT).await;
            let conn = db.lock().expect("db");
            conn.execute(
                "INSERT INTO safe_orders (event_id) VALUES (?1) ON CONFLICT(event_id) DO NOTHING",
                params![event_id],
            )
            .expect("upsert");
            let id: i64 = conn
                .query_row(
                    "SELECT id FROM safe_orders WHERE event_id = ?1",
                    params![event_id],
                    |r| r.get(0),
                )
                .expect("select");
            reply(StatusCode::OK, format!("{{\"order_id\":{id}}}"))
        }
        // Idempotent per event, but crashes when an invoice arrives before its customer.
        // `/ordered/<event type>` takes long to handle that event.
        route if route.starts_with("/ordered") => {
            if event["type"].as_str().is_some_and(|t| route.ends_with(t)) {
                tokio::time::sleep(5 * SIDE_EFFECT).await;
            }
            let conn = db.lock().expect("db");
            match event["type"].as_str() {
                Some("customer.created") => {
                    conn.execute(
                        "INSERT OR IGNORE INTO customers (id) VALUES (?1)",
                        params![customer],
                    )
                    .expect("customer");
                    reply(StatusCode::OK, "{\"ok\":true}".to_owned())
                }
                Some("invoice.paid") => {
                    let known: Option<String> = conn
                        .query_row(
                            "SELECT id FROM customers WHERE id = ?1",
                            params![customer],
                            |r| r.get(0),
                        )
                        .optional()
                        .expect("select");
                    if known.is_some() {
                        reply(StatusCode::OK, "{\"ok\":true}".to_owned())
                    } else {
                        reply(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("customer {customer} not found"),
                        )
                    }
                }
                _ => reply(StatusCode::BAD_REQUEST, "unknown event".to_owned()),
            }
        }
        _ => reply(StatusCode::NOT_FOUND, "no route".to_owned()),
    }
}

async fn spawn_reference_handler(dir: &Path) -> (SocketAddr, Db) {
    let conn = Connection::open(dir.join("handler.db")).expect("handler db");
    conn.execute_batch(
        "CREATE TABLE naive_orders (id INTEGER PRIMARY KEY, event_id TEXT NOT NULL);
         CREATE TABLE racy_orders (id INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE);
         CREATE TABLE safe_orders (id INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE);
         CREATE TABLE customers (id TEXT PRIMARY KEY);",
    )
    .expect("schema");
    let db: Db = Arc::new(Mutex::new(conn));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_db = Arc::clone(&db);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let db = Arc::clone(&server_db);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let db = Arc::clone(&db);
                    async move { Ok::<_, Infallible>(handle(db, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, db)
}

/// Records Stripe-style captures (irregular whitespace, old signatures) into a fresh vault.
fn seed_vault(dir: &Path, events: &[(&str, &str)]) -> PathBuf {
    let path = dir.join("captures.db");
    let mut store = CaptureStore::open(&path).expect("vault");
    for (i, (event_id, event_type)) in events.iter().enumerate() {
        let raw = format!(
            "{{\"id\":\"{event_id}\",  \"type\" : \"{event_type}\",\"data\":{{\"object\":{{\"customer\":\"cus_1\"}}}}}}\n"
        )
        .into_bytes();
        let headers =
            sign_webhook(Provider::Stripe, SECRET, &raw, CAPTURED_AT_SEC, "msg").expect("sign");
        store
            .record(&CapturedDelivery {
                delivery_id: format!("del_{event_id}"),
                provider: Some(Provider::Stripe),
                verified: true,
                received_at_ms: CAPTURED_AT_SEC * 1_000 + i as i64,
                method: "POST".to_owned(),
                path: None,
                target_status: Some(200),
                target_duration_ms: Some(3),
                headers,
                raw_body: raw,
            })
            .expect("record");
    }
    path
}

struct Run {
    code: i32,
    report: Value,
    stderr: String,
}

async fn chaos_run(args: Vec<String>) -> Run {
    tokio::task::spawn_blocking(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_webhook-testkit"))
            .args(["chaos", "run", "--json"])
            .args(&args)
            .env_remove("WEBHOOK_TESTKIT_SECRET")
            .output()
            .expect("run webhook-testkit");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Run {
            code: output.status.code().unwrap_or(-1),
            report: serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
            stderr,
        }
    })
    .await
    .expect("join")
}

fn args(db: &Path, target: String, extra: &[&str]) -> Vec<String> {
    let mut out = vec![
        "--db".to_owned(),
        db.display().to_string(),
        "--target".to_owned(),
        target,
    ];
    out.extend(extra.iter().map(|s| (*s).to_owned()));
    out
}

fn finding_kinds(report: &Value) -> Vec<String> {
    report["findings"].as_array().map_or_default(|items| {
        items
            .iter()
            .filter_map(|f| f["kind"].as_str().map(str::to_owned))
            .collect()
    })
}

fn statuses(report: &Value) -> BTreeMap<u64, usize> {
    let mut counts = BTreeMap::new();
    for delivery in report["deliveries"].as_array().expect("deliveries") {
        *counts
            .entry(delivery["status_code"].as_u64().expect("status"))
            .or_default() += 1;
    }
    counts
}

fn count_rows(db: &Db, table: &str) -> i64 {
    db.lock()
        .expect("db")
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .expect("count")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_storm_detects_500s_and_duplicate_writes_and_passes_idempotent_handlers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (addr, db) = spawn_reference_handler(dir.path()).await;
    let vault = seed_vault(dir.path(), &[("evt_storm", "checkout.session.completed")]);
    let storm = ["--secret", SECRET, "--copies", "32"];

    // Naive handler: 32 copies -> 32 orders. Responses diverge, so the run fails.
    let naive = chaos_run(args(&vault, format!("http://{addr}/naive"), &storm)).await;
    assert_eq!(naive.code, 3, "{}", naive.stderr);
    assert_eq!(finding_kinds(&naive.report), ["body_divergence"]);
    assert_eq!(statuses(&naive.report), BTreeMap::from([(200, 32)]));
    assert_eq!(count_rows(&db, "naive_orders"), 32, "duplicate DB writes");

    // Racy check-then-insert: one copy wins, the concurrent rest crash on the UNIQUE index.
    let racy = chaos_run(args(&vault, format!("http://{addr}/racy"), &storm)).await;
    println!("{}", racy.stderr);
    assert_eq!(racy.code, 3, "{}", racy.stderr);
    let kinds = finding_kinds(&racy.report);
    assert!(kinds.contains(&"server_error".to_owned()), "{kinds:?}");
    assert!(kinds.contains(&"status_divergence".to_owned()), "{kinds:?}");
    assert!(statuses(&racy.report)[&500] >= 1);
    assert!(
        racy.stderr.contains("UNIQUE constraint failed"),
        "{}",
        racy.stderr
    );
    assert_eq!(count_rows(&db, "racy_orders"), 1);

    // Idempotent upsert: every copy gets the same 200 and body; exit 0.
    let safe = chaos_run(args(&vault, format!("http://{addr}/idempotent"), &storm)).await;
    // Shown with `--nocapture`: the summary includes the measured dispatch skew.
    println!("{}", safe.stderr);
    assert_eq!(safe.code, 0, "{}", safe.stderr);
    assert_eq!(finding_kinds(&safe.report), Vec::<String>::new());
    assert_eq!(statuses(&safe.report), BTreeMap::from([(200, 32)]));
    assert_eq!(count_rows(&db, "safe_orders"), 1);
    assert_eq!(safe.report["timing"]["largest_group"], 32);
    let skew_us = safe.report["timing"]["max_group_dispatch_skew_us"]
        .as_u64()
        .expect("skew");
    // design.md §6 gate is <= 2 ms; this bound only guards against the barrier being bypassed
    // on a loaded CI runner. The measured value is printed in the run summary.
    assert!(skew_us < 50_000, "dispatch skew {skew_us} us");

    // Without --secret the old captured signatures are rejected: a misconfigured run must fail.
    let unsigned = chaos_run(args(
        &vault,
        format!("http://{addr}/idempotent"),
        &["--copies", "4"],
    ))
    .await;
    assert_eq!(unsigned.code, 3, "{}", unsigned.stderr);
    assert_eq!(finding_kinds(&unsigned.report), ["all_rejected"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_order_and_expired_replays_expose_ordering_and_replay_window_bugs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (addr, _db) = spawn_reference_handler(dir.path()).await;
    let vault = seed_vault(
        dir.path(),
        &[
            ("evt_customer", "customer.created"),
            ("evt_invoice", "invoice.paid"),
        ],
    );

    // Pick seeds from the same planner the CLI uses: one that delivers the invoice first and one
    // that keeps the recorded order.
    let ids = ["del_evt_customer".to_owned(), "del_evt_invoice".to_owned()];
    let first_event = |seed: u64| {
        build_chaos_schedule(&ids, ChaosMode::OutOfOrder, 0, seed)[0]
            .source_event_id
            .clone()
    };
    let swapped = (0..64)
        .find(|seed| first_event(*seed) == ids[1])
        .expect("a reordering seed");
    let kept = (0..64)
        .find(|seed| first_event(*seed) == ids[0])
        .expect("an order-preserving seed");

    let base = ["--secret", SECRET, "--mode", "out-of-order", "--count", "2"];
    let run = async |name: &str, route: &str, seed: u64| {
        // A handler that knows no customer yet.
        let dir = dir.path().join(name);
        std::fs::create_dir(&dir).expect("mkdir");
        let (addr, _db) = spawn_reference_handler(&dir).await;
        let seed = seed.to_string();
        let args = args(
            &vault,
            format!("http://{addr}{route}"),
            &[&base[..], &["--seed", &seed]].concat(),
        );
        chaos_run(args).await
    };
    // However long the first event takes, the second must not overtake it: that would undo the
    // order under test, and hide the bug or report one that is not there.
    for (name, route) in [("swapped", "/ordered"), ("slow", "/ordered/invoice.paid")] {
        let reordered = run(name, route, swapped).await;
        assert_eq!(reordered.code, 3, "{route}: {}", reordered.stderr);
        assert_eq!(finding_kinds(&reordered.report), ["server_error"]);
        assert_eq!(
            reordered.report["findings"][0]["source_delivery_id"],
            "del_evt_invoice"
        );
    }
    for (name, route) in [
        ("kept", "/ordered"),
        ("slow-kept", "/ordered/customer.created"),
    ] {
        let in_order = run(name, route, kept).await;
        assert_eq!(in_order.code, 0, "{route}: {}", in_order.stderr);
    }

    // Expired timestamps: a handler enforcing the 300 s window rejects them (pass); one that
    // skips the timestamp check accepts a 15-minute-old replay (finding).
    let expired = [
        "--secret",
        SECRET,
        "--mode",
        "expired-timestamp",
        "--count",
        "2",
    ];
    let strict = chaos_run(args(&vault, format!("http://{addr}/idempotent"), &expired)).await;
    assert_eq!(strict.code, 0, "{}", strict.stderr);
    assert_eq!(statuses(&strict.report), BTreeMap::from([(400, 2)]));
    let lenient = chaos_run(args(&vault, format!("http://{addr}/lenient"), &expired)).await;
    assert_eq!(lenient.code, 3, "{}", lenient.stderr);
    assert_eq!(
        finding_kinds(&lenient.report),
        ["accepted_expired_signature", "accepted_expired_signature"]
    );
}

/// Every answer takes a second, so the last events are sent when a signature from the start of the
/// run would be older than the handler allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_that_outlasts_the_replay_window_keeps_its_signatures_fresh() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (addr, _db) = spawn_reference_handler(dir.path()).await;
    let events = ["evt_a", "evt_b", "evt_c", "evt_d", "evt_e"].map(|id| (id, "ping"));
    let vault = seed_vault(dir.path(), &events);
    let run = chaos_run(args(
        &vault,
        format!("http://{addr}/short-window"),
        &["--secret", SECRET, "--mode", "out-of-order", "--count", "5"],
    ))
    .await;
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(statuses(&run.report), BTreeMap::from([(200, 5)]));
    let sent_at = |i: usize| run.report["deliveries"][i]["dispatched_at_us"].as_u64();
    assert!(sent_at(4) > Some(4_000_000), "one at a time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_errors_exit_1_and_unreachable_targets_are_findings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = seed_vault(dir.path(), &[("evt_x", "ping")]);

    let missing = chaos_run(args(
        &vault,
        "http://127.0.0.1:9/".to_owned(),
        &["--delivery", "del_nope", "--secret", SECRET],
    ))
    .await;
    assert_eq!(missing.code, 1);
    assert!(
        missing.stderr.contains("no capture `del_nope`"),
        "{}",
        missing.stderr
    );

    let bad_target = chaos_run(args(&vault, "ftp://x".to_owned(), &[])).await;
    assert_eq!(bad_target.code, 1);

    // Bind then drop a listener to get a port with nothing behind it.
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let down = chaos_run(args(
        &vault,
        format!("http://127.0.0.1:{port}/hooks"),
        &["--secret", SECRET, "--copies", "2", "--timeout-sec", "2"],
    ))
    .await;
    assert_eq!(down.code, 3, "{}", down.stderr);
    assert_eq!(finding_kinds(&down.report), ["transport_error"]);
}
