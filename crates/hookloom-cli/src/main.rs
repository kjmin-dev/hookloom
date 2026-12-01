use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use hookloom_core::{
    CaptureStore, CapturedDelivery, ChaosMode, HookloomError, Provider, build_chaos_schedule,
    sign_webhook, verify_webhook,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "hookloom",
    version,
    about = "Local-first webhook wiretap, HMAC verifier, and idempotency chaos studio."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign a JSON payload string for a provider (`stripe`, `paddle`, `github`, `standard_webhooks`).
    Sign {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        secret: String,
        #[arg(long)]
        payload: String,
    },
    /// Generate a deterministic idempotency chaos schedule as JSON.
    ChaosPlan {
        /// Comma-separated event IDs.
        #[arg(long, default_value = "evt_created,evt_paid,evt_fulfilled")]
        events: String,
        #[arg(long, default_value_t = 5)]
        copies: u32,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Seed a SQLite capture vault with signed demo webhook deliveries.
    Seed { db: PathBuf },
    /// Listen as a local HTTP webhook wiretap verifying signatures and storing raw bytes.
    Listen {
        #[arg(long, default_value = "hookloom.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:4242")]
        listen: SocketAddr,
        #[arg(long, default_value = "stripe")]
        provider: String,
        #[arg(long, default_value = "whsec_local_dev")]
        secret: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Sign {
            provider,
            secret,
            payload,
        } => {
            let p = Provider::parse(&provider).unwrap_or(Provider::Stripe);
            let now_sec = unix_now_sec();
            let headers = sign_webhook(p, &secret, payload.as_bytes(), now_sec, "msg_cli_01")?;
            println!("{}", serde_json::to_string_pretty(&headers)?);
        }
        Command::ChaosPlan {
            events,
            copies,
            seed,
        } => {
            let ids: Vec<String> = events.split(',').map(|s| s.trim().to_owned()).collect();
            let storm = build_chaos_schedule(
                &ids,
                ChaosMode::DuplicateStorm { copies },
                unix_now_sec(),
                seed,
            );
            println!("{}", serde_json::to_string_pretty(&storm)?);
        }
        Command::Seed { db } => {
            let mut store = CaptureStore::open(&db)?;
            seed_captures(&mut store)?;
            println!("Seeded webhook capture vault at {}", db.display());
        }
        Command::Listen {
            db,
            listen,
            provider,
            secret,
        } => {
            let p = Provider::parse(&provider).unwrap_or(Provider::Stripe);
            let store = Arc::new(Mutex::new(CaptureStore::open(&db)?));
            let secret = Arc::new(secret);
            let listener = TcpListener::bind(listen).await?;
            println!(
                "hookloom wiretap listening on http://{listen} (provider={})",
                p.as_str()
            );

            loop {
                let (stream, _) = listener.accept().await?;
                let store = Arc::clone(&store);
                let secret = Arc::clone(&secret);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let store = Arc::clone(&store);
                        let secret = Arc::clone(&secret);
                        async move { handle_wiretap(req, p, &secret, store).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_wiretap(
    req: Request<Incoming>,
    provider: Provider,
    secret: &str,
    store: Arc<Mutex<CaptureStore>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() == Method::GET && req.uri().path() == "/healthz" {
        return Ok(json_reply(StatusCode::OK, &json!({"ok": true})));
    }

    let mut headers = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_owned(), val.to_owned());
        }
    }

    let raw_body = match req.into_body().collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => {
            return Ok(json_reply(
                StatusCode::BAD_REQUEST,
                &json!({"error": "bad_body"}),
            ));
        }
    };

    let now_sec = unix_now_sec();
    let verified = verify_webhook(provider, secret, &headers, &raw_body, now_sec, 300).is_ok();
    let delivery_id = format!("del_{now_sec}_{}", raw_body.len());

    if let Ok(mut guard) = store.lock() {
        let _ = guard.record(&CapturedDelivery {
            delivery_id: delivery_id.clone(),
            provider,
            verified,
            received_at_ms: now_sec * 1_000,
            target_status: Some(if verified { 200 } else { 401 }),
            target_duration_ms: Some(1),
            headers,
            raw_body,
        });
    }

    let status = if verified {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    Ok(json_reply(
        status,
        &json!({ "deliveryId": delivery_id, "verified": verified }),
    ))
}

fn seed_captures(store: &mut CaptureStore) -> Result<(), HookloomError> {
    let body =
        br#"{"id":"evt_01jdx","type":"customer.subscription.updated","data":{"plan":"pro"}}"#;
    let headers = sign_webhook(
        Provider::Stripe,
        "whsec_demo",
        body,
        1_764_590_000,
        "msg_01",
    )?;
    store.record(&CapturedDelivery {
        delivery_id: "del_demo_01".to_owned(),
        provider: Provider::Stripe,
        verified: true,
        received_at_ms: 1_764_590_000_000,
        target_status: Some(200),
        target_duration_ms: Some(24),
        headers,
        raw_body: body.to_vec(),
    })
}

fn unix_now_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn json_reply(status: StatusCode, payload: &serde_json::Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(payload).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_captures_persists_verified_stripe_delivery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("hooks.db");
        let mut store = CaptureStore::open(&db).expect("open");
        seed_captures(&mut store).expect("seed");
        let list = store.list_recent(5).expect("list");
        assert_eq!(list.len(), 1);
        assert!(list[0].verified);
    }
}
