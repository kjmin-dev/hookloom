mod api;
mod api_proxy;
mod chaos;
mod ci_gate;
mod outbound;
mod payment_api;
mod provider_api;
mod replay;
mod server_process;
mod simulate;
mod stripe_api;
mod tunnel;
mod wiretap;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;
use webhook_testkit_core::simulate::{
    ApiVersion, Interval, ObjectKind, OrderOptions, Override, PinnedId, ScenarioOptions,
    StripeOptions, StripePrice, api_objects, build_scenario, check_overrides, check_prices,
    scenarios_for,
};
use webhook_testkit_core::{
    CaptureStore, CapturedDelivery, ChaosMode, Provider, build_chaos_schedule, sign_webhook,
};

#[derive(Debug, Parser)]
#[command(
    name = "webhook-testkit",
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
        /// stripe, paddle, polar, tosspayments, portone, shopify, `shopify_events`, github,
        /// `standard_webhooks`, clerk, linear or elevenlabs.
        #[arg(required_unless_present = "list")]
        provider: Option<String>,
        /// Scenario name, e.g. `subscription-lifecycle`.
        #[arg(required_unless_present_any = ["list", "fixture"], conflicts_with = "fixture")]
        scenario: Option<String>,
        /// Send recorded events from this JSON file instead of a scenario: one event, an array in
        /// delivery order, or the output of `webhook-testkit export` or of the provider's own tool
        /// (`stripe events list`, `paddle simulation-run-events list`, `polar webhooks
        /// list_webhook_deliveries`, `gh api …/hooks/HOOK/deliveries/DELIVERY`).
        #[arg(long, value_name = "FILE")]
        fixture: Option<PathBuf>,
        #[command(flatten)]
        data: SimulatedDataArgs,
        /// List every provider scenario and exit.
        #[arg(long)]
        list: bool,
        /// Handler URL, e.g. `http://localhost:3000/webhooks/stripe`.
        #[arg(long, required_unless_present_any = ["list", "dry_run"])]
        target: Option<String>,
        /// Dev signing secret the handler verifies with (`whsec_` base64 for clerk, portone and
        /// standard_webhooks).
        #[arg(long, env = "WEBHOOK_TESTKIT_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// Run a stand-in for the provider's API (stripe, tosspayments or portone) that knows the
        /// simulated objects while the chain is delivered, for a handler that fetches them. Point
        /// your app at it.
        #[arg(long, alias = "stripe-api", value_name = "ADDR", num_args = 0..=1, require_equals = true, default_missing_value = "127.0.0.1:12111", conflicts_with = "dry_run")]
        api: Option<SocketAddr>,
        /// The order that a tosspayments or portone payment is for: your `orderId` or `paymentId`,
        /// so that your handler finds it.
        #[arg(long, value_name = "ID", conflicts_with = "fixture")]
        order_id: Option<String>,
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
        /// stripe, paddle, polar, tosspayments, portone, shopify, `shopify_events`, github,
        /// `standard_webhooks`, clerk, linear or elevenlabs.
        #[arg(long)]
        provider: String,
        /// Webhook route. Defaults to `http://localhost:3000/webhooks/<provider>`.
        #[arg(long)]
        url: Option<String>,
        /// Provider scenario to fire (repeatable). Defaults to all of them, or to none with
        /// `--fixture`; see `simulate --list`.
        #[arg(long = "scenario", value_name = "NAME")]
        scenarios: Vec<String>,
        /// JSON file of recorded events to fire as a chain (repeatable), in the formats
        /// `simulate --fixture` reads. Each check sends them with new event and object IDs.
        #[arg(long = "fixture", value_name = "FILE")]
        fixtures: Vec<PathBuf>,
        #[command(flatten)]
        data: SimulatedDataArgs,
        /// Run a stand-in for the provider's API (stripe, tosspayments or portone) that knows the
        /// simulated objects, for a handler that fetches them. Your server gets its address in
        /// `--api-env` and must use it as the API base. Listens on a free loopback port unless ADDR
        /// is given.
        #[arg(long, alias = "stripe-api", value_name = "ADDR", num_args = 0..=1, require_equals = true, default_missing_value = "127.0.0.1:0")]
        api: Option<SocketAddr>,
        /// Variable your server reads the address of that API from. Defaults to
        /// `<PROVIDER>_API_BASE`, e.g. `STRIPE_API_BASE`.
        #[arg(long, alias = "stripe-api-env", value_name = "NAME")]
        api_env: Option<String>,
        /// Run that API also for a server whose code has the provider's address fixed. Your server
        /// gets an HTTPS proxy and a certificate for this run in its environment (`HTTPS_PROXY`,
        /// `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, …). The proxy leads the provider's API host to
        /// the stand-in and passes everything else on. The report says so if your server's HTTP
        /// client ignores the proxy or does not trust the certificate.
        #[arg(long)]
        api_proxy: bool,
        /// Shell command that creates what the events refer to, such as the orders being paid. It
        /// runs before every check and reads what is about to be sent from its standard input: a
        /// JSON array with `scenario`, `events` (`name` and `body`) and `objects` (what the API
        /// returns) for each chain.
        #[arg(long, value_name = "COMMAND")]
        prepare: Option<String>,
        /// Signing secret. Defaults to the value your server already has in `--secret-env`, or a
        /// built-in test secret.
        #[arg(long, env = "WEBHOOK_TESTKIT_SECRET", hide_env_values = true)]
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
        /// In `out-of-order`, send an event again that your handler rejected, after the others, as
        /// the provider does. For a handler that answers with an error on purpose when what the
        /// event is about has not arrived yet. Fails only if it keeps rejecting the event.
        #[arg(long)]
        redeliver: bool,
        /// Shell command that prints what your handler stored, one fact per line and in any order,
        /// e.g. `psql "$DATABASE_URL" -Atc 'select id, status from subscriptions'`. Every way of
        /// delivering the events must leave the same lines about them as delivering them once and
        /// in order. Leave out row IDs and write times, which differ anyway.
        #[arg(long, value_name = "COMMAND")]
        state: Option<String>,
        /// Also kill the server at this many points while it handles each event, start it again,
        /// and redeliver the event. Restarts it up to once per point and event.
        #[arg(long, value_name = "COUNT", default_value_t = 0, requires = "state", value_parser = clap::value_parser!(u32).range(0..=10))]
        crash_points: u32,
        /// Shell command to run after the checks, while the server is still up. A non-zero exit
        /// fails the gate. Use it to look for duplicate rows, which responses cannot reveal.
        #[arg(long, value_name = "COMMAND")]
        assert: Option<String>,
        /// Shell command that exits 0 once your background jobs are done, e.g. when the queue is
        /// empty and no worker is busy. It is repeated until then, before `--state` or `--assert`
        /// runs. Without it, they run before a worker had the chance to write anything twice.
        #[arg(long, value_name = "COMMAND")]
        settle: Option<String>,
        /// Seconds to wait for `--settle` to succeed.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        settle_timeout_sec: u64,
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
    /// Print captured events of one provider as a JSON array for `--fixture`, in delivery order.
    ///
    /// The bodies are what the provider sent, customer data included: review them before
    /// committing. Signatures are left out.
    Export {
        /// SQLite capture vault recorded by `listen` or `connect`.
        #[arg(long, default_value = "webhook-testkit.db")]
        db: PathBuf,
        /// Capture to export (repeatable). Defaults to the most recent `--count` captures.
        #[arg(long = "delivery", value_name = "DELIVERY_ID")]
        deliveries: Vec<String>,
        /// Number of most recent captures to export when no `--delivery` is given.
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=500))]
        count: u32,
        /// Export only this provider's events. Needed when the captures are from several, and for
        /// portone, whose deliveries look like any Standard Webhooks sender's.
        #[arg(long)]
        provider: Option<String>,
    },
    /// Seed a SQLite capture vault with signed demo webhook deliveries.
    Seed { db: PathBuf },
    /// Listen as a local HTTP webhook wiretap verifying signatures and storing raw bytes.
    Listen {
        #[arg(long, default_value = "webhook-testkit.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:4242")]
        listen: SocketAddr,
        /// Signature scheme to verify; detected from each delivery's headers when omitted.
        #[arg(long)]
        provider: Option<String>,
        /// Webhook signing secret to verify with. Without `--forward` it defaults to
        /// `whsec_local_dev`, and a delivery signed with another one is answered with 401.
        #[arg(long, env = "WEBHOOK_TESTKIT_SECRET", hide_env_values = true)]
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
        /// Relay base URL, e.g. `wss://webhook-testkit-relay.<account>.workers.dev`.
        #[arg(long, env = "WEBHOOK_TESTKIT_RELAY_URL")]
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
        #[arg(long, env = "WEBHOOK_TESTKIT_ENDPOINT", default_value = "default")]
        endpoint: String,
        /// Relay token (`WEBHOOK_TESTKIT_RELAY_TOKEN` secret on the Worker). Prefer the environment variable.
        #[arg(long, env = "WEBHOOK_TESTKIT_RELAY_TOKEN", hide_env_values = true)]
        token: String,
        /// Signature scheme for local verification; detected from headers when omitted.
        #[arg(long)]
        provider: Option<String>,
        /// Webhook signing secret used to mark captures as verified.
        #[arg(long, env = "WEBHOOK_TESTKIT_SECRET", hide_env_values = true)]
        secret: Option<String>,
        /// SQLite capture vault.
        #[arg(long, default_value = "webhook-testkit.db")]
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
        #[arg(long, default_value = "webhook-testkit.db")]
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
        #[arg(long, env = "WEBHOOK_TESTKIT_SECRET", hide_env_values = true)]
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

/// Makes simulated events match the handler under test.
#[derive(Debug, Args)]
struct SimulatedDataArgs {
    /// Stripe API version to render events in. Use the one your webhook endpoint or SDK is pinned
    /// to: the Go and .NET SDKs reject an event from another release train. Defaults to
    /// 2026-12-16.endive.
    #[arg(long, value_name = "VERSION")]
    api_version: Option<ApiVersion>,
    /// Use your own Stripe price, from a JSON file with a Price object as `stripe prices retrieve
    /// price_…` prints it: its ID, amount, currency, billing period and metadata, in every event
    /// and in what the API stand-in returns. Expand `product` to have the product's name and
    /// metadata too. Repeatable: subscriptions use a recurring price, payments a one-time one.
    #[arg(long = "price", value_name = "FILE", conflicts_with = "amount")]
    prices: Vec<PathBuf>,
    /// Use your own ID for a Stripe object (repeatable), e.g. `price=price_1Abc`.
    #[arg(long = "id", value_name = "NAME=ID")]
    ids: Vec<PinnedId>,
    /// Set a field in the events (repeatable), e.g.
    /// `checkout.session.completed:data.object.client_reference_id=user_1`. The event name is
    /// optional and may end in `*`; the value is JSON, or else text.
    #[arg(long = "set", value_name = "[EVENT:]PATH=VALUE")]
    overrides: Vec<Override>,
    /// Send only these events of each chain, comma-separated or repeated, as an endpoint gets only
    /// those it is registered for, e.g. `checkout.session.completed,charge.refunded`. A name may
    /// end in `*`. The API stand-in knows about the others too.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    events: Vec<String>,
    /// What is paid, in the smallest unit of the currency. For stripe it is the unit amount of the
    /// price: 4900 is $49.00, or 4,900 won with `--currency krw`. For tosspayments and portone it
    /// is the order's total in won, 15000 by default.
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    amount: Option<i64>,
    /// Currency of `--amount` for stripe, as an ISO code. Defaults to usd.
    #[arg(long, value_name = "CODE", requires = "amount", value_parser = parse_currency)]
    currency: Option<String>,
}

fn parse_currency(raw: &str) -> Result<String, String> {
    if raw.len() == 3 && raw.bytes().all(|b| b.is_ascii_alphabetic()) {
        Ok(raw.to_ascii_lowercase())
    } else {
        Err("expected a code of three letters, such as usd or krw".to_owned())
    }
}

impl SimulatedDataArgs {
    /// `scenarios` are the ones this run sends.
    fn stripe(&self, scenarios: &[&str]) -> Result<StripeOptions, Box<dyn std::error::Error>> {
        let prices = if let Some(amount) = self.amount {
            let currency = self.currency.as_deref().unwrap_or("usd");
            vec![
                StripePrice::recurring(currency, amount, Interval::Month),
                StripePrice::one_time(currency, amount),
            ]
        } else {
            let prices = self
                .prices
                .iter()
                .map(|path| simulate::read_price(path))
                .collect::<Result<Vec<_>, _>>()?;
            check_prices(&prices, scenarios)?;
            prices
        };
        Ok(StripeOptions {
            api_version: self.api_version.clone().unwrap_or_default(),
            pinned_ids: self.ids.clone(),
            prices,
        })
    }

    /// Refuses options that would silently do nothing.
    fn check(&self, provider: Provider, uses_scenarios: bool) -> Result<(), &'static str> {
        if let Some(amount) = self.amount {
            if has_orders(provider) {
                if amount < 100 {
                    return Err("--amount is in won here, and must be at least 100");
                }
            } else if provider != Provider::Stripe {
                return Err("--amount applies to stripe, tosspayments and portone only");
            }
            if !uses_scenarios {
                return Err("--amount shapes scenarios, but only a --fixture is sent; use --set");
            }
        }
        let about_price =
            |pinned: &PinnedId| matches!(pinned.kind, ObjectKind::Price | ObjectKind::Product);
        if !self.prices.is_empty() && self.ids.iter().any(about_price) {
            return Err("--price already names the price and its product; leave out their --id");
        }
        let shapes_stripe = self.api_version.is_some()
            || !self.ids.is_empty()
            || !self.prices.is_empty()
            || self.currency.is_some();
        if !shapes_stripe {
            Ok(())
        } else if provider != Provider::Stripe {
            Err(
                "--api-version, --id, --price and --currency apply to Stripe only; use --set for other providers",
            )
        } else if !uses_scenarios {
            Err(
                "--api-version, --id and --price shape scenarios, but only a --fixture is sent; use --set",
            )
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ChaosModeArg {
    /// Fire `--copies` identical copies of each event at once.
    DuplicateStorm,
    /// Deliver the events once each in a seeded shuffled order, each after the previous answer.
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
            ChaosModeArg::OutOfOrder => ChaosMode::OutOfOrder,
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
            eprintln!("webhook-testkit: error: {err}");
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
            let sources = select_captures(&db, &deliveries, count)?;
            if sources.len() < 2 && plan.mode == ChaosModeArg::OutOfOrder {
                eprintln!(
                    "webhook-testkit: out-of-order with one capture cannot reorder anything; pass --count or several --delivery"
                );
            }
            if config.secret.is_none() {
                eprintln!(
                    "webhook-testkit: no --secret; replaying captured signature headers unchanged (a verifying target rejects them once they leave its replay window)"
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
            fixture,
            data,
            api,
            order_id,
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
            let provider = parse_provider(&provider.unwrap_or_default())?;
            data.check(provider, fixture.is_none())?;
            if order_id.is_some() && !has_orders(provider) {
                return Err("--order-id applies to tosspayments and portone only".into());
            }
            provider_api::check(api, provider)?;
            let secret = secret.filter(|s| !s.is_empty()).ok_or(
                "simulate signs every delivery: pass --secret or set WEBHOOK_TESTKIT_SECRET",
            )?;
            let end_sec = at.unwrap_or_else(unix_now_sec);
            let mut objects = Vec::new();
            let (scenario, events) = if let Some(path) = fixture {
                let fixture = simulate::read_fixture(&path, provider)?;
                let events = fixture.events(end_sec, &data.overrides)?;
                (fixture.name, events)
            } else {
                let scenario = scenario.unwrap_or_default();
                let options = ScenarioOptions {
                    seed,
                    end_sec,
                    stripe: data.stripe(&[scenario.as_str()])?,
                    order: OrderOptions {
                        id: order_id,
                        amount: data.amount,
                    },
                    overrides: data.overrides.clone(),
                };
                let events = build_scenario(provider, &scenario, &options)?;
                if api.is_some() {
                    objects = api_objects(provider, &scenario, &options)?;
                }
                (scenario, events)
            };
            let names: Vec<&str> = events.iter().map(|event| event.name.as_str()).collect();
            simulate::check_registered(&data.events, &names)?;
            let history: Vec<Vec<u8>> = events.iter().map(|event| event.body.clone()).collect();
            let mut events = events;
            events.retain(|event| simulate::is_registered(&data.events, &event.name));
            check_overrides(&data.overrides, events.iter().map(|e| e.name.as_str()))?;
            if dry_run {
                let chain = simulate::sign_chain(provider, &secret, &events)?;
                println!("{}", serde_json::to_string_pretty(&chain)?);
                return Ok(ExitCode::SUCCESS);
            }
            let target = outbound::parse_target_url(target.as_deref().unwrap_or_default())?;
            let store = db
                .map(|path| CaptureStore::open(&path).map(|s| Arc::new(Mutex::new(s))))
                .transpose()?;
            let client = outbound::build_client(ca.as_deref())?;
            let api_name = provider_api::display_name(provider);
            let api = match api {
                Some(listen) => {
                    let api = provider_api::ProviderApi::start(provider, listen)
                        .await
                        .map_err(|err| {
                            format!("cannot run the {api_name} API stand-in at {listen}: {err}")
                        })?;
                    api.add_chain(objects, history.iter().map(Vec::as_slice));
                    eprintln!(
                        "webhook-testkit: {api_name} API stand-in at {}",
                        api.base_url()
                    );
                    Some(api)
                }
                None => None,
            };
            let delivery = simulate::Delivery {
                client: &client,
                target: &target,
                provider,
                secret: &secret,
                // `--at` asks for bytes that can be reproduced, signature included.
                sign_when_sent: at.is_none(),
                delay: Duration::from_millis(delay_ms),
                timeout: Duration::from_secs(timeout_sec.max(1)),
                store: store.as_ref(),
            };
            let deliveries = simulate::deliver_chain(&delivery, &events).await?;
            for note in api
                .iter()
                .flat_map(|api| api.usage().notes().collect::<Vec<_>>())
            {
                eprintln!("webhook-testkit: {api_name} API: {note}");
            }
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
            mut scenarios,
            fixtures,
            data,
            api,
            api_env,
            api_proxy,
            prepare,
            secret,
            mut secret_env,
            copies,
            seed,
            skip,
            redeliver,
            state,
            crash_points,
            assert,
            settle,
            settle_timeout_sec,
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
            if scenarios.is_empty() && fixtures.is_empty() {
                scenarios.extend(scenarios_for(provider).map(|info| info.name.to_owned()));
            }
            data.check(provider, !scenarios.is_empty())?;
            let sent: Vec<&str> = scenarios.iter().map(String::as_str).collect();
            let stripe = data.stripe(&sent)?;
            let api = api.or_else(|| {
                let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
                api_proxy.then_some(any_port)
            });
            provider_api::check(api, provider)?;
            if settle.is_some() && state.is_none() && assert.is_none() {
                return Err("--settle is for --state and --assert; pass one of them".into());
            }
            let config = ci_gate::GateConfig {
                command: target,
                url: outbound::parse_target_url(&url)?,
                provider,
                scenarios,
                fixtures: fixtures
                    .iter()
                    .map(|path| simulate::read_fixture(path, provider))
                    .collect::<Result<_, _>>()?,
                stripe,
                amount: data.amount,
                overrides: data.overrides,
                events: data.events,
                redeliver,
                api: api.map(|listen| ci_gate::ApiConfig {
                    listen,
                    env: api_env.unwrap_or_else(|| provider_api::default_env(provider)),
                    proxy: api_proxy,
                }),
                prepare,
                secret: ci_gate::SecretSource::resolve(secret, &secret_env, |name| {
                    std::env::var(name).ok()
                }),
                secret_env,
                copies,
                seed,
                skip,
                assert,
                settle: settle.map(|command| ci_gate::Settle {
                    command,
                    timeout: Duration::from_secs(settle_timeout_sec),
                }),
                state,
                crash_points,
                compare_bodies: !status_only,
                ready_timeout: Duration::from_secs(ready_timeout_sec.max(1)),
                timeout: Duration::from_secs(timeout_sec.max(1)),
            };
            let client = outbound::build_client(ca.as_deref())?;
            let report = ci_gate::run_gate(&client, &config).await?;
            let summary =
                ci_gate::render_report(&report, config.state.is_some() || config.assert.is_some());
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
        Command::Export {
            db,
            deliveries,
            count,
            provider,
        } => {
            let provider = provider.as_deref().map(parse_provider).transpose()?;
            let captures = select_captures(&db, &deliveries, count)?;
            let (provider, events) = simulate::export_events(&captures, provider)?;
            eprintln!(
                "webhook-testkit: exported {} {} event(s); they hold the customer data they were sent with, so review them before committing",
                events.len(),
                provider.as_str()
            );
            println!("{}", serde_json::to_string_pretty(&events)?);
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
                "webhook-testkit wiretap listening on http://{address} (provider={}){}",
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
                "webhook-testkit: connecting {} (captures -> {})",
                config.connect_url,
                db.display()
            );
            if config.secret.is_none() {
                println!(
                    "webhook-testkit: no --secret given; captures are recorded without signature verification"
                );
            }
            let shutdown = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            tunnel::run_tunnel(config, Some(store), shutdown).await?;
            println!("webhook-testkit: tunnel closed");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The gateways whose payments are for an order of the merchant.
const fn has_orders(provider: Provider) -> bool {
    matches!(provider, Provider::TossPayments | Provider::PortOne)
}

/// The captures named by `deliveries`, or else the `count` most recent ones, oldest first.
fn select_captures(
    db: &Path,
    deliveries: &[String],
    count: u32,
) -> Result<Vec<CapturedDelivery>, Box<dyn std::error::Error>> {
    if !db.exists() {
        return Err(format!("capture vault {} does not exist", db.display()).into());
    }
    let store = CaptureStore::open(db)?;
    if deliveries.is_empty() {
        let mut recent = store.list_recent(count)?;
        recent.reverse();
        return Ok(recent);
    }
    deliveries
        .iter()
        .map(|id| {
            store
                .get(id)?
                .ok_or_else(|| format!("no capture `{id}` in {}", db.display()).into())
        })
        .collect()
}

/// Serves the console API in the background; a busy port only disables the API.
async fn spawn_console_api(addr: SocketAddr, state: Arc<api::ApiState>) {
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("webhook-testkit: capture API disabled, cannot bind {addr}: {err}");
            return;
        }
    };
    println!(
        "webhook-testkit: capture API on http://{addr}{}",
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

fn seed_captures(store: &mut CaptureStore) -> Result<(), Box<dyn std::error::Error>> {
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
    })?;
    Ok(())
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
