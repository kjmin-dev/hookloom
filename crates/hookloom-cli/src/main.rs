mod api;
mod chaos;
mod ci_gate;
mod outbound;
mod replay;
mod server_process;
mod simulate;
mod tunnel;
mod wiretap;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use hookloom_core::{
    CaptureStore, CapturedDelivery, ChaosMode, HookloomError, Provider, build_chaos_schedule,
    sign_webhook,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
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
    /// Sign a JSON payload string for a provider and print the signature headers.
    Sign {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        secret: String,
        #[arg(long)]
        payload: String,
    },
    /// Plan or run seeded idempotency chaos against a webhook handler.
    #[command(subcommand)]
    Chaos(ChaosCommand),
    /// Deprecated alias of `chaos plan --mode duplicate-storm`.
    #[command(hide = true)]
    ChaosPlan {
        /// Comma-separated event IDs.
        #[arg(long, default_value = "evt_created,evt_paid,evt_fulfilled")]
        events: String,
        #[arg(long, default_value_t = 5)]
        copies: u32,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Fire a signed, realistic provider event chain at a handler, in order and offline.
    ///
    /// Exits 0 when every delivery got a 2xx and 3 otherwise. `--list` shows the scenarios.
    Simulate {
        /// stripe, paddle, github, standard_webhooks, clerk, linear, shopify or elevenlabs.
        #[arg(required_unless_present = "list")]
        provider: Option<String>,
        /// Scenario name, e.g. `subscription-lifecycle`.
        #[arg(required_unless_present = "list")]
        scenario: Option<String>,
        /// List every provider scenario and exit.
        #[arg(long)]
        list: bool,
        /// Handler URL, e.g. `http://localhost:3000/webhooks/stripe`.
        #[arg(long, required_unless_present_any = ["list", "dry_run"])]
        target: Option<String>,
        /// Dev signing secret the handler verifies with (`whsec_` base64 for clerk and
        /// standard_webhooks).
        #[arg(long, env = "HOOKLOOM_WEBHOOK_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// Seed for the generated IDs.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Date the last event at this Unix time instead of now, for reproducible bodies.
        #[arg(long)]
        at: Option<i64>,
        /// Pause between deliveries.
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        /// Print the signed deliveries as JSON without sending them.
        #[arg(long)]
        dry_run: bool,
        /// Print the delivery report as JSON on stdout (the summary goes to stderr).
        #[arg(long)]
        json: bool,
        /// Record every delivery in this capture vault, ready for `chaos run`.
        #[arg(long)]
        db: Option<PathBuf>,
        /// PEM file with extra CA certificates to trust for an `https://` target.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_sec: u64,
    },
    /// Start your server and fail when its webhook route is not idempotent or accepts forgeries.
    ///
    /// Fires simulated provider chains: valid in order, as concurrent duplicates, shuffled, expired,
    /// tampered with, and unsigned. Exits 0 when every check passed, 3 when the server produced
    /// findings, and 1 when the gate itself could not run.
    CiGate {
        /// Shell command that starts your server, e.g. `npm start`.
        #[arg(long, value_name = "COMMAND")]
        target: String,
        /// stripe, paddle, github, `standard_webhooks`, clerk, linear, shopify or elevenlabs.
        #[arg(long)]
        provider: String,
        /// Webhook route. Defaults to `http://localhost:3000/webhooks/<provider>`.
        #[arg(long)]
        url: Option<String>,
        /// Provider scenario to fire (repeatable). Defaults to all of them; see `simulate --list`.
        #[arg(long = "scenario", value_name = "NAME")]
        scenarios: Vec<String>,
        /// Signing secret. Defaults to the value your server already has in `--secret-env`, or a
        /// built-in test secret.
        #[arg(long, env = "HOOKLOOM_WEBHOOK_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// Variable your server reads the signing secret from (repeatable). The gate sets it.
        /// Defaults to `<PROVIDER>_WEBHOOK_SECRET`, e.g. `STRIPE_WEBHOOK_SECRET`.
        #[arg(long, value_name = "NAME")]
        secret_env: Vec<String>,
        /// Concurrent copies of each event in the duplicate storm.
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(2..=256))]
        copies: u32,
        /// Seed for the shuffled order. Event IDs are new in every run.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Check to leave out (repeatable).
        #[arg(long, value_enum, value_name = "CHECK")]
        skip: Vec<ci_gate::SkippableCheck>,
        /// Shell command to run after the checks, while the server is still up. A non-zero exit
        /// fails the gate. Use it to look for duplicate rows, which responses cannot reveal.
        #[arg(long, value_name = "COMMAND")]
        assert: Option<String>,
        /// Compare only status codes across copies, not response bodies.
        #[arg(long)]
        status_only: bool,
        /// PEM file with extra CA certificates to trust for an `https://` URL.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Seconds to wait for the server to accept connections.
        #[arg(long, default_value_t = 60)]
        ready_timeout_sec: u64,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_sec: u64,
        /// Print the full report as JSON on stdout (the summary goes to stderr).
        #[arg(long)]
        json: bool,
    },
    /// Seed a SQLite capture vault with signed demo webhook deliveries.
    Seed { db: PathBuf },
    /// Listen as a local HTTP webhook wiretap verifying signatures and storing raw bytes.
    Listen {
        #[arg(long, default_value = "hookloom.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:4242")]
        listen: SocketAddr,
        /// Signature scheme to verify; detected from each delivery's headers when omitted.
        #[arg(long)]
        provider: Option<String>,
        /// Webhook signing secret to verify with. Without `--forward` it defaults to
        /// `whsec_local_dev`, and a delivery signed with another one is answered with 401.
        #[arg(long, env = "HOOKLOOM_WEBHOOK_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// Pass every delivery on to your app, byte for byte, and answer with its response, e.g.
        /// `http://localhost:3000`. An origin alone keeps the path of the delivery.
        #[arg(long, value_name = "URL")]
        forward: Option<String>,
        /// PEM file with extra CA certificates to trust for an `https://` forward target.
        #[arg(long, requires = "forward")]
        forward_ca: Option<PathBuf>,
        /// Seconds to wait for your app before answering 504.
        #[arg(long, default_value_t = 25)]
        forward_timeout_sec: u64,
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
        /// Address for the console API (`/api/captures`, `/api/replay`).
        #[arg(long, default_value = "127.0.0.1:4242")]
        api: SocketAddr,
        /// Do not start the console API.
        #[arg(long)]
        no_api: bool,
        /// Seconds to wait for the local target before acknowledging 504.
        #[arg(long, default_value_t = 25)]
        forward_timeout_sec: u64,
    },
}

#[derive(Debug, Subcommand)]
enum ChaosCommand {
    /// Print a deterministic chaos schedule as JSON without sending anything.
    Plan {
        /// Comma-separated event IDs.
        #[arg(long, default_value = "evt_created,evt_paid,evt_fulfilled")]
        events: String,
        #[command(flatten)]
        plan: ChaosPlanArgs,
    },
    /// Replay captured raw bytes at a target on a chaos schedule and diff the responses.
    ///
    /// Exits 0 when every replay behaved idempotently, 3 when the target produced findings
    /// (5xx, diverging statuses or bodies across copies, accepted expired signatures, transport
    /// failures, or every copy rejected with 4xx), and 1 when the run itself failed.
    Run {
        /// SQLite capture vault recorded by `listen` or `connect`.
        #[arg(long, default_value = "hookloom.db")]
        db: PathBuf,
        /// Handler URL, e.g. `http://localhost:3000/webhooks/stripe`.
        #[arg(long)]
        target: String,
        #[command(flatten)]
        plan: ChaosPlanArgs,
        /// Capture to replay (repeatable). Defaults to the most recent `--count` captures.
        #[arg(long = "delivery", value_name = "DELIVERY_ID")]
        deliveries: Vec<String>,
        /// Number of most recent captures to replay when no `--delivery` is given.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=500))]
        count: u32,
        /// Dev signing secret: re-sign each replay over its exact bytes with a fresh timestamp.
        /// Without it the captured signature headers are sent unchanged.
        #[arg(long, env = "HOOKLOOM_WEBHOOK_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// PEM file with extra CA certificates to trust for an `https://` target.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_sec: u64,
        /// Compare only status codes across copies, not response bodies.
        #[arg(long)]
        status_only: bool,
        /// Print the full report as JSON on stdout (the summary goes to stderr).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ChaosModeArg {
    /// Fire `--copies` identical copies of each event at once.
    DuplicateStorm,
    /// Deliver the events once each in a seeded shuffled order, 15 ms apart.
    OutOfOrder,
    /// Re-sign each event with a timestamp `--rewind-sec` in the past.
    ExpiredTimestamp,
    /// Deliver each event once after a seeded delay of up to `--max-delay-ms`.
    LatencyJitter,
}

#[derive(Debug, Args)]
struct ChaosPlanArgs {
    #[arg(long, value_enum, default_value_t = ChaosModeArg::DuplicateStorm)]
    mode: ChaosModeArg,
    /// Copies per event in `duplicate-storm` mode.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..=256))]
    copies: u32,
    /// Seconds to rewind the signature timestamp in `expired-timestamp` mode.
    #[arg(long, default_value_t = 900)]
    rewind_sec: u64,
    /// Largest delay in `latency-jitter` mode.
    #[arg(long, default_value_t = 250)]
    max_delay_ms: u32,
    #[arg(long, default_value_t = 42)]
    seed: u64,
}

impl ChaosPlanArgs {
    fn mode(&self) -> ChaosMode {
        match self.mode {
            ChaosModeArg::DuplicateStorm => ChaosMode::DuplicateStorm {
                copies: self.copies,
            },
            ChaosModeArg::OutOfOrder => ChaosMode::OutOfOrderBurst,
            ChaosModeArg::ExpiredTimestamp => ChaosMode::ExpiredTimestampReplay {
                rewind_sec: self.rewind_sec,
            },
            ChaosModeArg::LatencyJitter => ChaosMode::LatencyJitter {
                max_delay_ms: self.max_delay_ms,
            },
        }
    }
}

fn parse_provider(raw: &str) -> Result<Provider, String> {
    Provider::parse(raw).ok_or_else(|| {
        let known = Provider::ALL.map(Provider::as_str).join(", ");
        format!("unknown provider `{raw}` (expected {known})")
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
        Command::Chaos(ChaosCommand::Plan { events, plan }) => {
            let ids: Vec<String> = events
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let schedule = build_chaos_schedule(&ids, plan.mode(), unix_now_sec(), plan.seed);
            println!("{}", serde_json::to_string_pretty(&schedule)?);
        }
        Command::Chaos(ChaosCommand::Run {
            db,
            target,
            plan,
            deliveries,
            count,
            secret,
            ca,
            timeout_sec,
            status_only,
            json,
        }) => {
            let config = chaos::ChaosRunConfig {
                target: outbound::parse_target_url(&target)?,
                mode: plan.mode(),
                seed: plan.seed,
                secret: secret.filter(|s| !s.is_empty()),
                timeout: Duration::from_secs(timeout_sec.max(1)),
                compare_bodies: !status_only,
            };
            if !db.exists() {
                return Err(format!("capture vault {} does not exist", db.display()).into());
            }
            let store = CaptureStore::open(&db)?;
            let sources = if deliveries.is_empty() {
                let mut recent = store.list_recent(count)?;
                recent.reverse();
                recent
            } else {
                deliveries
                    .iter()
                    .map(|id| {
                        store
                            .get(id)?
                            .ok_or_else(|| format!("no capture `{id}` in {}", db.display()).into())
                    })
                    .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?
            };
            drop(store);
            if sources.len() < 2 && plan.mode == ChaosModeArg::OutOfOrder {
                eprintln!(
                    "hookloom: out-of-order with one capture cannot reorder anything; pass --count or several --delivery"
                );
            }
            if config.secret.is_none() {
                eprintln!(
                    "hookloom: no --secret; replaying captured signature headers unchanged (a verifying target rejects them once they leave its replay window)"
                );
            }

            let client = outbound::build_client(ca.as_deref())?;
            let report = chaos::run_chaos(&client, &config, &sources, unix_now_sec()).await?;
            let summary = chaos::render_report(&report);
            if json {
                eprint!("{summary}");
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{summary}");
            }
            if !report.passed() {
                return Ok(ExitCode::from(chaos::EXIT_FINDINGS));
            }
        }
        Command::Simulate {
            provider,
            scenario,
            list,
            target,
            secret,
            seed,
            at,
            delay_ms,
            dry_run,
            json,
            db,
            ca,
            timeout_sec,
        } => {
            if list {
                print!("{}", simulate::render_catalog());
                return Ok(ExitCode::SUCCESS);
            }
            let (Some(provider), Some(scenario)) = (provider, scenario) else {
                return Err("simulate needs <PROVIDER> <SCENARIO> (see --list)".into());
            };
            let provider = parse_provider(&provider)?;
            let secret = secret.filter(|s| !s.is_empty()).ok_or(
                "simulate signs every delivery: pass --secret or set HOOKLOOM_WEBHOOK_SECRET",
            )?;
            let events = hookloom_core::simulate::build_scenario(
                provider,
                &scenario,
                seed,
                at.unwrap_or_else(unix_now_sec),
            )?;
            let chain = simulate::sign_chain(provider, &secret, &events)?;
            if dry_run {
                println!("{}", serde_json::to_string_pretty(&chain)?);
                return Ok(ExitCode::SUCCESS);
            }
            let target = outbound::parse_target_url(target.as_deref().unwrap_or_default())?;
            let store = db
                .map(|path| CaptureStore::open(&path).map(|s| Arc::new(Mutex::new(s))))
                .transpose()?;
            let client = outbound::build_client(ca.as_deref())?;
            let deliveries = simulate::deliver_chain(
                &client,
                &target,
                provider,
                &chain,
                Duration::from_millis(delay_ms),
                Duration::from_secs(timeout_sec.max(1)),
                store.as_ref(),
            )
            .await;
            let report = simulate::SimulateReport {
                provider,
                scenario,
                seed,
                target: target.to_string(),
                deliveries,
            };
            let summary = simulate::render_report(&report);
            if json {
                eprint!("{summary}");
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{summary}");
            }
            if !report.passed() {
                return Ok(ExitCode::from(simulate::EXIT_REJECTED));
            }
        }
        Command::CiGate {
            target,
            provider,
            url,
            scenarios,
            secret,
            mut secret_env,
            copies,
            seed,
            skip,
            assert,
            status_only,
            ca,
            ready_timeout_sec,
            timeout_sec,
            json,
        } => {
            if outbound::parse_target_url(&target).is_ok() {
                return Err(
                    "--target is the command that starts your server; pass the webhook route as --url"
                        .into(),
                );
            }
            let provider = parse_provider(&provider)?;
            let url = url
                .unwrap_or_else(|| format!("http://localhost:3000/webhooks/{}", provider.as_str()));
            if secret_env.is_empty() {
                secret_env.push(ci_gate::default_secret_env(provider));
            }
            let config = ci_gate::GateConfig {
                command: target,
                url: outbound::parse_target_url(&url)?,
                provider,
                scenarios,
                secret: ci_gate::SecretSource::resolve(secret, &secret_env, |name| {
                    std::env::var(name).ok()
                }),
                secret_env,
                copies,
                seed,
                skip,
                assert,
                compare_bodies: !status_only,
                ready_timeout: Duration::from_secs(ready_timeout_sec.max(1)),
                timeout: Duration::from_secs(timeout_sec.max(1)),
            };
            let client = outbound::build_client(ca.as_deref())?;
            let report = ci_gate::run_gate(&client, &config).await?;
            let summary = ci_gate::render_report(&report, config.assert.is_some());
            if json {
                eprint!("{summary}");
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{summary}");
            }
            if !report.passed {
                return Ok(ExitCode::from(ci_gate::EXIT_FINDINGS));
            }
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
            forward,
            forward_ca,
            forward_timeout_sec,
        } => {
            let provider = provider.as_deref().map(parse_provider).transpose()?;
            let target = forward
                .as_deref()
                .map(outbound::parse_target_url)
                .transpose()?;
            let secret = secret
                .or_else(|| target.is_none().then(|| "whsec_local_dev".to_owned()))
                .filter(|s| !s.is_empty());
            let store = Arc::new(Mutex::new(CaptureStore::open(&db)?));
            let listener = TcpListener::bind(listen).await?;
            let address = listener.local_addr()?;
            if let Some(target) = &target
                && wiretap::is_own_address(target, address)
            {
                return Err(format!(
                    "--forward {target} is the address this wiretap listens on; pass your app's"
                )
                .into());
            }
            println!(
                "hookloom wiretap listening on http://{address} (provider={}){}",
                provider.map_or("auto-detect", Provider::as_str),
                target
                    .as_ref()
                    .map_or_else(String::new, |target| format!(" -> {target}"))
            );
            let state = Arc::new(wiretap::Wiretap {
                api: api::ApiState {
                    store,
                    client: outbound::LazyClient::new(forward_ca),
                    secret,
                    default_target: target.clone(),
                },
                provider,
                forward: target.map(|target| wiretap::Forward {
                    target,
                    timeout: Duration::from_secs(forward_timeout_sec.max(1)),
                }),
            });

            loop {
                let (stream, peer) = listener.accept().await?;
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| Arc::clone(&state).handle(req, peer));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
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
                let state = api::ApiState {
                    store: Arc::clone(&store),
                    client: outbound::LazyClient::new(config.forward_ca.clone()),
                    secret: config.secret.clone(),
                    default_target: Some(config.forward.clone()),
                };
                spawn_console_api(api, Arc::new(state)).await;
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

/// Serves the console API in the background; a busy port only disables the API.
async fn spawn_console_api(addr: SocketAddr, state: Arc<api::ApiState>) {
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
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = Arc::clone(&state);
                    async move {
                        let reply = if api::is_api_route(req.method(), req.uri().path()) {
                            let (status, body) =
                                api::respond(req, peer, &state, unix_now_ms()).await;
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
        provider: Some(Provider::Stripe),
        verified: true,
        received_at_ms: 1_764_590_000_000,
        method: "POST".to_owned(),
        path: Some("/webhooks/stripe".to_owned()),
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
