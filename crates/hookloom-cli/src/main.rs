mod api;
mod outbound;
mod tunnel;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use hookloom_core::{
    CaptureStore, CapturedDelivery, ChaosMode, HookloomError, Provider, build_chaos_schedule,
    new_delivery_id, sign_webhook, verify_webhook,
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
    /// Attach to a self-hosted relay and forward its webhooks, byte-for-byte, to a local URL.
    Connect {
        /// Relay base URL, e.g. `wss://hookloom-relay.<account>.workers.dev`.
        #[arg(long, env = "HOOKLOOM_RELAY_URL")]
        relay: String,
        /// Local URL that receives every delivery, e.g. `http://localhost:3000/webhooks/stripe`
        /// (`https://` works too).
        #[arg(long)]
        forward: String,
        /// PEM file with extra CA certificates to trust for an `https://` forward target, such as
        /// a self-signed or mkcert development certificate.
        #[arg(long)]
        forward_ca: Option<PathBuf>,
        /// Endpoint ID; webhook senders post to `<relay>/ingest/<endpoint>`.
        #[arg(long, env = "HOOKLOOM_ENDPOINT", default_value = "default")]
        endpoint: String,
        /// Relay token (`HOOKLOOM_RELAY_TOKEN` secret on the Worker). Prefer the environment variable.
        #[arg(long, env = "HOOKLOOM_RELAY_TOKEN", hide_env_values = true)]
        token: String,
        /// Signature scheme for local verification; detected from headers when omitted.
        #[arg(long)]
        provider: Option<String>,
        /// Webhook signing secret used to mark captures as verified.
        #[arg(long, env = "HOOKLOOM_WEBHOOK_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// SQLite capture vault.
        #[arg(long, default_value = "hookloom.db")]
        db: PathBuf,
        /// Address for the console capture API (`GET /api/captures`).
        #[arg(long, default_value = "127.0.0.1:4242")]
        api: SocketAddr,
        /// Do not start the console capture API.
        #[arg(long)]
        no_api: bool,
        /// Seconds to wait for the local target before acknowledging 504.
        #[arg(long, default_value_t = 25)]
        forward_timeout_sec: u64,
    },
}

fn parse_provider(raw: &str) -> Result<Provider, String> {
    Provider::parse(raw).ok_or_else(|| {
        format!("unknown provider `{raw}` (expected stripe, paddle, github, standard_webhooks)")
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("hookloom: error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Sign {
            provider,
            secret,
            payload,
        } => {
            let p = parse_provider(&provider)?;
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
            let p = parse_provider(&provider)?;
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
        Command::Connect {
            relay,
            forward,
            forward_ca,
            endpoint,
            token,
            provider,
            secret,
            db,
            api,
            no_api,
            forward_timeout_sec,
        } => {
            let provider = provider.as_deref().map(parse_provider).transpose()?;
            let mut config = tunnel::TunnelConfig::new(&relay, &endpoint, token, &forward)?;
            config.forward_ca = forward_ca;
            config.provider = provider;
            config.secret = secret.filter(|s| !s.is_empty());
            config.forward_timeout = Duration::from_secs(forward_timeout_sec.max(1));

            let store = Arc::new(Mutex::new(CaptureStore::open(&db)?));
            if !no_api {
                spawn_capture_api(api, Arc::clone(&store)).await;
            }
            println!(
                "hookloom: connecting {} (captures -> {})",
                config.connect_url,
                db.display()
            );
            if config.secret.is_none() {
                println!(
                    "hookloom: no --secret given; captures are recorded without signature verification"
                );
            }
            let shutdown = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            tunnel::run_tunnel(config, Some(store), shutdown).await?;
            println!("hookloom: tunnel closed");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Serves the console capture API in the background; a busy port only disables the API.
async fn spawn_capture_api(addr: SocketAddr, store: Arc<Mutex<CaptureStore>>) {
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("hookloom: capture API disabled, cannot bind {addr}: {err}");
            return;
        }
    };
    println!(
        "hookloom: capture API on http://{addr}{}",
        api::CAPTURES_PATH
    );
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let store = Arc::clone(&store);
                    async move {
                        let reply = if req.method() == Method::GET
                            && req.uri().path() == api::CAPTURES_PATH
                        {
                            let (status, body) = api::captures_response(&req, &store);
                            json_reply(status, &body)
                        } else if req.method() == Method::GET && req.uri().path() == "/healthz" {
                            json_reply(StatusCode::OK, &json!({"ok": true}))
                        } else {
                            json_reply(StatusCode::NOT_FOUND, &json!({"error": "not_found"}))
                        };
                        Ok::<_, Infallible>(reply)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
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
    if req.method() == Method::GET && req.uri().path() == api::CAPTURES_PATH {
        let (status, body) = api::captures_response(&req, &store);
        return Ok(json_reply(status, &body));
    }

    let started = Instant::now();
    let now_ms = unix_now_ms();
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

    let verified =
        verify_webhook(provider, secret, &headers, &raw_body, now_ms / 1_000, 300).is_ok();
    let delivery_id = new_delivery_id(now_ms);
    let status = if verified {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };

    let record = CapturedDelivery {
        delivery_id: delivery_id.clone(),
        provider,
        verified,
        received_at_ms: now_ms,
        target_status: Some(status.as_u16()),
        target_duration_ms: Some(u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)),
        headers,
        raw_body,
    };
    let recorded = store
        .lock()
        .map_err(|_| "capture store lock poisoned".to_owned())
        .and_then(|mut guard| guard.record(&record).map_err(|err| err.to_string()));
    if let Err(err) = recorded {
        eprintln!("hookloom: failed to record capture {delivery_id}: {err}");
    }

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
    unix_now_ms() / 1_000
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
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
