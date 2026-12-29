//! `webhook-testkit ci-gate`: boots the user's server, fires simulated provider chains at its webhook
//! route, and fails when the route is not idempotent, depends on event order, or accepts a forged
//! signature.

mod state;

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use clap::ValueEnum;
use http::Uri;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use webhook_testkit_core::simulate::{
    ApiObject, Fixture, OrderOptions, Override, ScenarioOptions, SimulateError, SimulatedEvent,
    StripeOptions, api_objects, build_scenario, check_overrides, has_api,
};
use webhook_testkit_core::{
    CapturedDelivery, ChaosMode, Provider, SignedTimestamp, TestkitError, build_chaos_schedule,
};

use crate::api_proxy::{self, ApiProxy, ProxyError};
use crate::chaos::{
    ChaosError, ChaosReport, ChaosRunConfig, FindingKind, preview, replay_request, run_chaos,
};
use crate::outbound::{self, Exchange, HttpClient};
use crate::provider_api::{ProviderApi, default_env, display_name};
use crate::server_process::{ServerError, ServerProcess, accepts_connections, shell};
use crate::simulate::{check_registered, is_registered};
use state::Slots;

/// Exit code when the server misbehaved (same meaning as `chaos run` and `simulate`).
pub const EXIT_FINDINGS: u8 = 3;

/// Signs the chains when the user configures no secret. It protects nothing: it exists only in the
/// environment of the server under test. Valid as a plain and as a `whsec_` base64 secret.
const TEST_SECRET: &str = "whsec_aG9va2xvb20tY2ktZ2F0ZS10ZXN0LXNlY3JldCE=";
const SHARED_SECRET_ENV: &str = "WEBHOOK_TESTKIT_SECRET";
/// Far outside every provider's replay window.
const EXPIRED_BY_SEC: u64 = 900;
/// For one run of the `--prepare`, `--assert` or `--state` command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const SETTLE_POLL: Duration = Duration::from_millis(200);
const SERVER_LOG_LINES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SkippableCheck {
    /// Concurrent copies of each event must get one and the same answer.
    DuplicateStorm,
    /// Stripe may send two events with different IDs for one change; they must take effect once.
    TwinEvents,
    /// With `--api`: an event that arrives while the API fails must not get lost.
    ApiOutage,
    /// A reversed or shuffled chain must not crash the handler, or leave it in another state.
    OutOfOrder,
    /// A correctly signed but 15-minute-old delivery must be rejected.
    ExpiredTimestamp,
    /// A body changed after signing must be rejected.
    TamperedBody,
    /// A delivery without a signature must be rejected.
    MissingSignature,
}

#[derive(Debug, Clone)]
pub struct GateConfig {
    /// Shell command that starts the server.
    pub command: String,
    pub url: Uri,
    pub provider: Provider,
    /// Simulated chains to fire.
    pub scenarios: Vec<String>,
    /// Recorded chains, fired after the scenarios.
    pub fixtures: Vec<Fixture>,
    pub stripe: StripeOptions,
    /// What the simulated orders cost, for payment gateways.
    pub amount: Option<i64>,
    pub overrides: Vec<Override>,
    /// The events the endpoint is registered for; none means all.
    pub events: Vec<String>,
    /// Whether a rejected event may be accepted later when events arrive out of order.
    pub redeliver: bool,
    pub api: Option<ApiConfig>,
    /// Creates what the events refer to, before every check.
    pub prepare: Option<String>,
    pub secret: SecretSource,
    /// Variables the server reads its signing secret from.
    pub secret_env: Vec<String>,
    pub copies: u32,
    pub seed: u64,
    pub skip: Vec<SkippableCheck>,
    pub assert: Option<String>,
    pub settle: Option<Settle>,
    /// Prints what the handler stored, one fact per line.
    pub state: Option<String>,
    /// How many times to crash the server while it handles each event.
    pub crash_points: u32,
    pub compare_bodies: bool,
    pub ready_timeout: Duration,
    pub timeout: Duration,
}

/// Where to run the stand-in for the provider's API, and how the server learns its address.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub listen: SocketAddr,
    pub env: String,
    /// Whether requests to the provider's real address go to the stand-in as well.
    pub proxy: bool,
}

/// How to know that work the handler left to the background is done.
#[derive(Debug, Clone)]
pub struct Settle {
    /// Exits 0 once nothing is queued or in progress.
    pub command: String,
    pub timeout: Duration,
}

/// Where the signing secret came from. Reports name the source, never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    Given(String),
    Environment { name: String, value: String },
    BuiltIn,
}

impl SecretSource {
    /// `--secret` wins, then a secret the server would already read from its environment.
    pub fn resolve(
        given: Option<String>,
        names: &[String],
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Self {
        if let Some(secret) = given.filter(|s| !s.is_empty()) {
            return Self::Given(secret);
        }
        names
            .iter()
            .find_map(|name| {
                let value = lookup(name).filter(|v| !v.is_empty())?;
                Some(Self::Environment {
                    name: name.clone(),
                    value,
                })
            })
            .unwrap_or(Self::BuiltIn)
    }

    fn value(&self) -> &str {
        match self {
            Self::Given(value) | Self::Environment { value, .. } => value,
            Self::BuiltIn => TEST_SECRET,
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Given(_) => "--secret".to_owned(),
            Self::Environment { name, .. } => format!("{name} from the environment"),
            Self::BuiltIn => "built-in test secret".to_owned(),
        }
    }
}

/// `STRIPE_WEBHOOK_SECRET` for `stripe`, and so on.
pub fn default_secret_env(provider: Provider) -> String {
    format!("{}_WEBHOOK_SECRET", provider.as_str().to_ascii_uppercase())
}

#[derive(Debug, thiserror::Error)]
pub enum GateError {
    #[error(
        "something already accepts connections at {0}; stop it first, or the gate would test that server instead of yours"
    )]
    AddressInUse(String),
    #[error(transparent)]
    Server(#[from] ServerError),
    #[error(transparent)]
    Scenario(#[from] SimulateError),
    #[error(transparent)]
    Chaos(#[from] ChaosError),
    #[error("signing the simulated events failed ({source}); check the secret from {origin}")]
    Sign {
        origin: String,
        source: TestkitError,
    },
    #[error(
        "--id {0}=… would make every check reuse one object, and a handler that already processed it would pass without being tested; pin only customer, price or product here"
    )]
    PinnedChainObject(&'static str),
    #[error("cannot run `{command}`: {source}")]
    Command {
        command: String,
        source: std::io::Error,
    },
    #[error("cannot run the API stand-in at {0}: {1}")]
    Api(SocketAddr, std::io::Error),
    #[error(transparent)]
    ApiProxy(#[from] ProxyError),
    #[error("the --prepare command failed: {0}")]
    Prepare(String),
    #[error("the --state command failed: {0}")]
    State(String),
    #[error("{0}")]
    Events(String),
    #[error("interrupted")]
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateFinding {
    pub kind: &'static str,
    /// The simulated event, e.g. `subscription-lifecycle #6 invoice.paid`.
    pub event: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub check: &'static str,
    pub status: CheckStatus,
    /// What was tested, or why the check was skipped.
    pub summary: String,
    pub findings: Vec<GateFinding>,
    /// Worth a look, but no reason to fail.
    pub warnings: Vec<GateFinding>,
}

impl CheckReport {
    fn ran(check: &'static str, summary: String, findings: Vec<GateFinding>) -> Self {
        let status = if findings.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        };
        Self {
            check,
            status,
            summary,
            findings,
            warnings: Vec::new(),
        }
    }

    fn with_warnings(mut self, warnings: Vec<GateFinding>) -> Self {
        self.warnings = warnings;
        self
    }

    fn skipped(check: &'static str, reason: impl Into<String>) -> Self {
        Self {
            check,
            status: CheckStatus::Skipped,
            summary: reason.into(),
            findings: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GateReport {
    pub passed: bool,
    pub provider: Provider,
    pub url: String,
    pub command: String,
    pub scenarios: Vec<String>,
    pub seed: u64,
    pub copies: u32,
    pub secret_source: String,
    pub checks: Vec<CheckReport>,
    /// Last lines the server printed, kept only when a check failed.
    pub server_log: Vec<String>,
}

/// One simulated chain as replayable deliveries, in the provider's order.
struct Chain {
    scenario: String,
    event_names: Vec<String>,
    events: Vec<CapturedDelivery>,
    /// Name and body of everything that happened, including events the endpoint does not get.
    history: Vec<(String, Vec<u8>)>,
    /// What the provider's API returns about it.
    objects: Vec<ApiObject>,
}

struct Gate<'a> {
    config: &'a GateConfig,
    client: &'a HttpClient,
    /// Differs between runs, so a database that survives them has never seen these events.
    run_id: u64,
    /// One date for all chains, so that they differ in nothing but their IDs.
    end_sec: i64,
    /// What the server sees, for the user's commands.
    env: &'a [(String, String)],
    api: Option<ProviderApi>,
    api_proxy: Option<ApiProxy>,
    /// From the baseline, one per chain.
    references: Vec<Reference>,
}

/// How the handler left things after it got a chain once, in order.
struct Reference {
    slots: Slots,
    /// The chain it was measured with.
    events: Vec<CapturedDelivery>,
    /// Response time per event.
    durations: Vec<Duration>,
    lines: Vec<String>,
}

/// A chain that was delivered in some other way than in the baseline.
struct Delivered {
    how: String,
    chain: Chain,
    /// IDs of second events, each with the ID of the first.
    twins: Vec<(String, String)>,
}

impl Gate<'_> {
    /// The chains with an event that the endpoint is registered for. The others would test nothing.
    fn chains(&self, check: &str) -> Result<Vec<Chain>, GateError> {
        let mut chains = self.all_chains(check)?;
        chains.retain(|chain| !chain.events.is_empty());
        Ok(chains)
    }

    /// Builds every chain with event IDs that no other check of this run uses. A check that reused
    /// them would only see the target recognize events it already handled.
    fn all_chains(&self, check: &str) -> Result<Vec<Chain>, GateError> {
        let id_seed = check.bytes().fold(self.run_id, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        let options = ScenarioOptions {
            seed: id_seed,
            end_sec: self.end_sec,
            stripe: self.config.stripe.clone(),
            order: OrderOptions {
                id: None,
                amount: self.config.amount,
            },
            overrides: self.config.overrides.clone(),
        };
        let scenarios = self.config.scenarios.iter().map(|scenario| {
            let events = build_scenario(self.config.provider, scenario, &options)?;
            let objects = api_objects(self.config.provider, scenario, &options)?;
            self.chain(scenario, &events, objects)
        });
        let fixtures = self.config.fixtures.iter().enumerate().map(|(i, fixture)| {
            // Two fixtures may hold the same events.
            let fresh = fixture.with_fresh_ids(id_seed.wrapping_add(i as u64));
            let events = fresh.events(options.end_sec, &options.overrides)?;
            self.chain(&fixture.name, &events, Vec::new())
        });
        scenarios.chain(fixtures).collect()
    }

    /// The chains of a check, once everything a handler looks up for them exists: the objects in
    /// the provider's API, and what `--prepare` creates in the user's database.
    async fn prepared_chains(&self, check: &str) -> Result<Vec<Chain>, GateError> {
        let chains = self.chains(check)?;
        if let Some(api) = &self.api {
            for chain in &chains {
                api.add_chain(
                    chain.objects.clone(),
                    chain.history.iter().map(|(_, body)| body.as_slice()),
                );
            }
        }
        let Some(command) = &self.config.prepare else {
            return Ok(chains);
        };
        let input: Vec<Value> = chains
            .iter()
            .map(|chain| {
                let events: Vec<Value> = chain
                    .event_names
                    .iter()
                    .zip(&chain.events)
                    .map(|(name, event)| {
                        let body: Value =
                            serde_json::from_slice(&event.raw_body).unwrap_or_default();
                        json!({ "name": name, "body": body })
                    })
                    .collect();
                let objects: Vec<&Value> = chain.objects.iter().map(|o| &o.value).collect();
                json!({ "scenario": chain.scenario, "events": events, "objects": objects })
            })
            .collect();
        let input = json!(input).to_string().into_bytes();
        match run_command(command, self.env, input, COMMAND_TIMEOUT).await? {
            Some(output) if output.status.success() => Ok(chains),
            Some(output) => Err(GateError::Prepare(describe_failure(&output))),
            None => Err(GateError::Prepare(format!(
                "no result after {} s",
                COMMAND_TIMEOUT.as_secs()
            ))),
        }
    }

    fn chain(
        &self,
        scenario: &str,
        events: &[SimulatedEvent],
        objects: Vec<ApiObject>,
    ) -> Result<Chain, GateError> {
        let history = events
            .iter()
            .map(|event| (event.name.clone(), event.body.clone()))
            .collect();
        let sent = || {
            events
                .iter()
                .enumerate()
                .filter(|(_, event)| is_registered(&self.config.events, &event.name))
        };
        let event_names = sent().map(|(_, event)| event.name.clone()).collect();
        let events = sent()
            .map(|(i, event)| {
                let headers = event
                    .signed_headers(self.config.provider, self.config.secret.value())
                    .map_err(|source| GateError::Sign {
                        origin: self.config.secret.describe(),
                        source,
                    })?;
                Ok(CapturedDelivery {
                    delivery_id: format!("{scenario} #{} {}", i + 1, event.name),
                    provider: Some(self.config.provider),
                    verified: true,
                    received_at_ms: event.timestamp_sec * 1_000,
                    method: "POST".to_owned(),
                    path: None,
                    target_status: None,
                    target_duration_ms: None,
                    headers,
                    raw_body: event.body.clone(),
                })
            })
            .collect::<Result<Vec<_>, GateError>>()?;
        Ok(Chain {
            scenario: scenario.to_owned(),
            event_names,
            events,
            history,
            objects,
        })
    }

    async fn chaos(
        &self,
        mode: ChaosMode,
        seed: u64,
        sources: &[CapturedDelivery],
    ) -> Result<ChaosReport, ChaosError> {
        let config = ChaosRunConfig {
            target: self.config.url.clone(),
            mode,
            seed,
            secret: Some(self.config.secret.value().to_owned()),
            timeout: self.config.timeout,
            compare_bodies: self.config.compare_bodies,
        };
        run_chaos(self.client, &config, sources, unix_now_ms() / 1_000).await
    }

    /// Sends one freshly signed event after `forge` had a chance to break its signature.
    async fn send(
        &self,
        event: &CapturedDelivery,
        forge: impl FnOnce(&mut std::collections::BTreeMap<String, String>, &mut Vec<u8>),
    ) -> Result<Exchange, GateError> {
        let secret = Some(self.config.secret.value());
        let (mut headers, mut body) = replay_request(event, secret, unix_now_ms() / 1_000)?;
        forge(&mut headers, &mut body);
        Ok(outbound::send(
            self.client,
            &self.config.url,
            &event.method,
            &headers,
            body,
            self.config.timeout,
        )
        .await)
    }

    /// What the `--state` command prints once background work is done, or why it never was.
    async fn read_state(&self, command: &str) -> Result<Result<String, GateFinding>, GateError> {
        if let Some(settle) = &self.config.settle
            && let Some(finding) = wait_until_settled(settle, self.env).await?
        {
            return Ok(Err(finding));
        }
        match run_command(command, self.env, Vec::new(), COMMAND_TIMEOUT).await? {
            Some(output) if output.status.success() => {
                Ok(Ok(String::from_utf8_lossy(&output.stdout).into_owned()))
            }
            Some(output) => Err(GateError::State(describe_failure(&output))),
            None => Err(GateError::State(format!(
                "no result after {} s",
                COMMAND_TIMEOUT.as_secs()
            ))),
        }
    }

    /// Finds chains that left the handler in another state than the baseline did. `delivered` has
    /// the chains in the order of [`Self::chains`], possibly several times over.
    async fn compare_state(&self, delivered: &[Delivered]) -> Result<Vec<GateFinding>, GateError> {
        let Some(command) = &self.config.state else {
            return Ok(Vec::new());
        };
        let output = match self.read_state(command).await? {
            Ok(output) => output,
            Err(finding) => return Ok(vec![finding]),
        };
        Ok(delivered
            .iter()
            .zip(self.references.iter().cycle())
            .filter_map(|(run, reference)| {
                let values = reference.slots.values(&run.chain.events);
                let lines = state::lines_about(&output, &values, &run.twins);
                let difference = state::difference(&reference.lines, &lines)?;
                Some(GateFinding {
                    kind: "state_divergence",
                    event: run.chain.scenario.clone(),
                    detail: format!(
                        "{} left another state than one delivery in order (- expected, + found):\n      {}",
                        run.how,
                        difference.replace('\n', "\n      ")
                    ),
                })
            })
            .collect())
    }

    /// Keeps the state after the baseline for the other checks. A chain that left no trace there
    /// was probably ignored, and comparing nothing with nothing would always succeed.
    async fn take_references(
        &mut self,
        delivered: Vec<(Chain, Vec<Duration>)>,
    ) -> Result<(Vec<GateFinding>, Vec<GateFinding>), GateError> {
        let output = match &self.config.state {
            Some(command) => match self.read_state(command).await? {
                Ok(output) => Some(output),
                Err(finding) => return Ok((vec![finding], Vec::new())),
            },
            None => None,
        };
        let probes = self.chains("probe")?;
        let mut untraced = Vec::new();
        for ((chain, durations), probe) in delivered.into_iter().zip(probes) {
            let slots = Slots::find(&chain.events, &probe.events);
            let lines = output.as_ref().map_or_else(Vec::new, |output| {
                state::lines_about(output, &slots.values(&chain.events), &[])
            });
            if output.is_some() && lines.is_empty() {
                untraced.push(GateFinding {
                    kind: "state_unobserved",
                    event: chain.scenario,
                    detail: "--state printed no line with an ID of these events, so the handler ignored them or the command leaves them out".to_owned(),
                });
            }
            self.references.push(Reference {
                slots,
                events: chain.events,
                durations,
                lines,
            });
        }
        Ok(if untraced.len() == self.references.len() {
            (untraced, Vec::new())
        } else {
            (Vec::new(), untraced)
        })
    }

    /// Every other check is meaningless against a route that rejects valid events.
    async fn baseline(&mut self) -> Result<CheckReport, GateError> {
        let mut findings = Vec::new();
        let mut sent = 0;
        let mut statuses = Vec::new();
        let mut delivered = Vec::new();
        for chain in self.prepared_chains("baseline").await? {
            let mut durations = Vec::new();
            for event in &chain.events {
                let exchange = self.send(event, |_, _| {}).await?;
                sent += 1;
                statuses.push(exchange.status_code);
                durations.push(Duration::from_micros(exchange.duration_us));
                if exchange.error.is_some() || !is_success(exchange.status_code) {
                    findings.push(GateFinding {
                        kind: "not_accepted",
                        event: event.delivery_id.clone(),
                        detail: format!("expected a 2xx, got {}", describe(&exchange)),
                    });
                }
            }
            delivered.push((chain, durations));
        }
        let mut summary = format!("{sent} valid events in order");
        if findings.len() == sent {
            if statuses.iter().all(|s| *s == 404) {
                summary += "; every one got 404, so check --url";
            } else if statuses.iter().all(|s| matches!(s, 400 | 401 | 403)) {
                let _ = write!(
                    summary,
                    "; every one was rejected, so check that the server reads its signing secret from {} (--secret-env)",
                    self.config.secret_env.join(" or ")
                );
                if self.config.provider == Provider::Stripe {
                    let _ = write!(
                        summary,
                        ", and that its Stripe SDK expects API version {} (--api-version)",
                        self.config.stripe.api_version
                    );
                }
            }
        }
        if statuses.iter().any(|s| *s >= 500) {
            summary += &self.advice_on_crashes();
        }
        let mut warnings = Vec::new();
        if findings.is_empty() {
            (findings, warnings) = self.take_references(delivered).await?;
        }
        Ok(CheckReport::ran("baseline", summary, findings).with_warnings(warnings))
    }

    /// Why a handler that works in production may crash on simulated events.
    fn advice_on_crashes(&self) -> String {
        let provider = self.config.provider;
        let mut advice = match provider {
            Provider::Stripe => {
                "; if the handler looks up your own data, put that into the events (--set, --id)"
            }
            _ if self.config.prepare.is_none() => {
                "; if the handler looks up your own data, create it before the events arrive (--prepare), or put it into them (--set)"
            }
            _ => "",
        }
        .to_owned();
        if self.api.is_none() && has_api(provider) {
            let _ = write!(
                advice,
                ", and if it fetches objects from {}, give it an API that has them (--api)",
                display_name(provider)
            );
        }
        advice
    }

    /// Storms one event at a time, in chain order, so that a crash is about duplicates and not
    /// about events that arrived before the ones they depend on.
    async fn duplicate_storm(&self) -> Result<CheckReport, GateError> {
        let copies = self.config.copies;
        let mut findings = Vec::new();
        let mut warnings = Vec::new();
        let mut events = 0;
        let mut delivered = Vec::new();
        for chain in self.prepared_chains("duplicate-storm").await? {
            for event in &chain.events {
                events += 1;
                let mode = ChaosMode::DuplicateStorm { copies };
                let mut report = self
                    .chaos(mode, self.config.seed, std::slice::from_ref(event))
                    .await?;
                warnings.extend(std::mem::take(&mut report.warnings).into_iter().map(|w| {
                    GateFinding {
                        kind: w.kind.as_str(),
                        event: w.source_delivery_id,
                        detail: w.detail,
                    }
                }));
                findings.extend(chaos_findings(report));
            }
            delivered.push(Delivered::new(
                "delivering every event several times at once",
                chain,
            ));
        }
        findings.extend(self.compare_state(&delivered).await?);
        Ok(CheckReport::ran(
            "duplicate-storm",
            format!("{events} events, {copies} concurrent copies each"),
            findings,
        )
        .with_warnings(warnings))
    }

    /// Sends rejected events again, as a provider does, until all are accepted or a round changes
    /// nothing. Returns the ones that are still rejected, and the last answer to each.
    async fn redeliver<'e>(
        &self,
        mut rejected: Vec<&'e CapturedDelivery>,
    ) -> Result<Vec<(&'e CapturedDelivery, Exchange)>, GateError> {
        loop {
            let mut still = Vec::new();
            for event in &rejected {
                let exchange = self.send(event, |_, _| {}).await?;
                if exchange.error.is_some() || !is_success(exchange.status_code) {
                    still.push((*event, exchange));
                }
            }
            if still.is_empty() || still.len() == rejected.len() {
                return Ok(still);
            }
            rejected = still.iter().map(|(event, _)| *event).collect();
        }
    }

    /// Decides about the events of `chain` that were rejected when they arrived in another order.
    /// Without `--redeliver` they are findings. With it, only if they are rejected again.
    async fn judge_rejected(
        &self,
        chain: &Chain,
        found: Vec<GateFinding>,
        redelivered: &mut usize,
    ) -> Result<Vec<GateFinding>, GateError> {
        let rejected = |finding: &GateFinding| {
            [FindingKind::ServerError, FindingKind::AllRejected]
                .iter()
                .any(|kind| kind.as_str() == finding.kind)
        };
        if !self.config.redeliver {
            return Ok(found);
        }
        let (again, mut findings): (Vec<_>, Vec<_>) = found.into_iter().partition(rejected);
        let events = chain
            .events
            .iter()
            .filter(|event| again.iter().any(|f| f.event == event.delivery_id))
            .collect();
        let still = self.redeliver(events).await?;
        *redelivered += again.len() - still.len();
        findings.extend(still.into_iter().map(|(event, exchange)| GateFinding {
            kind: "retry_rejected",
            event: event.delivery_id.clone(),
            detail: format!(
                "rejected before the others had arrived, and again afterwards: {}",
                describe(&exchange)
            ),
        }));
        Ok(findings)
    }

    /// Delivers every chain backwards, then shuffled. Backwards puts each event ahead of everything
    /// it depends on, which a single shuffle may miss; the shuffle adds overlapping deliveries.
    async fn out_of_order(&self) -> Result<CheckReport, GateError> {
        const CHECK: &str = "out-of-order";
        let mut findings = Vec::new();
        let mut events = 0;
        let mut redelivered = 0;
        let mut delivered = Vec::new();
        for chain in self.prepared_chains("out-of-order/reversed").await? {
            if chain.events.len() > 1 {
                events += chain.events.len();
            }
            let mut found = Vec::new();
            for event in chain.events.iter().rev() {
                let exchange = self.send(event, |_, _| {}).await?;
                let kind = if exchange.error.is_some() {
                    FindingKind::TransportError
                } else if exchange.status_code >= 500 {
                    FindingKind::ServerError
                } else if exchange.status_code >= 400 {
                    FindingKind::AllRejected
                } else {
                    continue;
                };
                found.push(GateFinding {
                    kind: kind.as_str(),
                    event: event.delivery_id.clone(),
                    detail: format!("in reverse order: {}", describe(&exchange)),
                });
            }
            findings.extend(self.judge_rejected(&chain, found, &mut redelivered).await?);
            delivered.push(Delivered::new("the reverse order", chain));
        }
        for chain in self.prepared_chains("out-of-order/shuffled").await? {
            // A single event has no other order; it is delivered to keep the chains aligned.
            let seed = reordering_seed(&chain, self.config.seed).unwrap_or_default();
            let report = self
                .chaos(ChaosMode::OutOfOrderBurst, seed, &chain.events)
                .await?;
            let found = chaos_findings(report)
                .map(|finding| GateFinding {
                    detail: format!("shuffled: {}", finding.detail),
                    ..finding
                })
                .collect();
            findings.extend(self.judge_rejected(&chain, found, &mut redelivered).await?);
            delivered.push(Delivered::new("a shuffled order", chain));
        }
        if events == 0 {
            return Ok(CheckReport::skipped(
                CHECK,
                "no scenario has two events to reorder",
            ));
        }
        let mut summary =
            format!("{events} events, reversed and then shuffled within their scenario");
        if redelivered > 0 {
            let _ = write!(
                summary,
                "; {redelivered} rejected at first and accepted when sent again"
            );
        } else if !self.config.redeliver && !findings.is_empty() {
            summary += "; if the handler rejects an event on purpose until what it is about has arrived, allow that with --redeliver";
        }
        findings.extend(self.compare_state(&delivered).await?);
        Ok(CheckReport::ran(CHECK, summary, findings))
    }

    /// "In some cases, two separate Event objects are generated and sent" (Stripe's webhook docs):
    /// one change, two event IDs. Deduping on the event ID alone lets the second one through.
    async fn twin_events(&self) -> Result<CheckReport, GateError> {
        const CHECK: &str = "twin-events";
        if self.config.state.is_none() {
            return Ok(CheckReport::skipped(
                CHECK,
                "needs --state: the responses would not show it",
            ));
        }
        let mut findings = Vec::new();
        let mut events = 0;
        let mut delivered = Vec::new();
        let ids = self.chains("twin-events/ids")?;
        for (chain, other) in self.prepared_chains(CHECK).await?.into_iter().zip(ids) {
            let mut twins = Vec::new();
            for (event, other) in chain.events.iter().zip(&other.events) {
                events += 1;
                let (first, second) = (event_id(event), event_id(other));
                let twin = CapturedDelivery {
                    raw_body: String::from_utf8_lossy(&event.raw_body)
                        .replace(&first, &second)
                        .into_bytes(),
                    ..event.clone()
                };
                if let Some(api) = &self.api {
                    api.add_event(&twin.raw_body);
                }
                for (event, which) in [(event, "the first"), (&twin, "the second")] {
                    let exchange = self.send(event, |_, _| {}).await?;
                    if exchange.error.is_some() || !is_success(exchange.status_code) {
                        findings.push(GateFinding {
                            kind: "not_accepted",
                            event: event.delivery_id.clone(),
                            detail: format!("{which} of two events got {}", describe(&exchange)),
                        });
                    }
                }
                twins.push((second, first));
            }
            delivered.push(Delivered {
                how: "two events with different IDs per change".to_owned(),
                chain,
                twins,
            });
        }
        findings.extend(self.compare_state(&delivered).await?);
        Ok(CheckReport::ran(
            CHECK,
            format!("{events} events, each followed by another with a new event ID"),
            findings,
        ))
    }

    /// Lets the provider's API fail during each event, and redelivers the event if the handler asked
    /// for that with anything but a 2xx. The deterministic counterpart of [`Self::crash_retry`]:
    /// work that fails halfway must neither be lost nor be done twice.
    async fn api_outage(&self) -> Result<CheckReport, GateError> {
        const CHECK: &str = "api-outage";
        let Some(api) = &self.api else {
            return Ok(CheckReport::skipped(CHECK, "needs --api"));
        };
        let mut findings = Vec::new();
        let mut delivered = Vec::new();
        let (mut events, mut affected) = (0, 0);
        for chain in self.prepared_chains(CHECK).await? {
            for event in &chain.events {
                events += 1;
                let before = api.usage().requests;
                api.set_outage(true);
                let mut exchange = self.send(event, |_, _| {}).await?;
                api.set_outage(false);
                let asked = api.usage().requests > before;
                affected += usize::from(asked);
                if asked && !is_success(exchange.status_code) {
                    exchange = self.send(event, |_, _| {}).await?;
                }
                if exchange.error.is_some() || !is_success(exchange.status_code) {
                    findings.push(GateFinding {
                        kind: "retry_rejected",
                        event: event.delivery_id.clone(),
                        detail: format!(
                            "redelivered after an outage of the {} API, it got {}",
                            display_name(api.provider),
                            describe(&exchange)
                        ),
                    });
                }
            }
            delivered.push(Delivered::new(
                format!(
                    "an outage of the {} API during each event",
                    display_name(api.provider)
                ),
                chain,
            ));
        }
        if affected == 0 {
            return Ok(CheckReport::skipped(
                CHECK,
                format!(
                    "the handler did not call the {} API before it answered",
                    display_name(api.provider)
                ),
            ));
        }
        findings.extend(self.compare_state(&delivered).await?);
        Ok(CheckReport::ran(
            CHECK,
            format!("the API failed during {affected} of {events} events"),
            findings,
        ))
    }

    /// Requests the stand-in could not answer explain failures elsewhere, and are gaps in the test
    /// even when nothing failed.
    fn api_usage(&self, api: &ProviderApi) -> CheckReport {
        let name = display_name(api.provider);
        let (check, gap) = match api.provider {
            Provider::TossPayments => ("tosspayments-api", "tosspayments_api_gap"),
            Provider::PortOne => ("portone-api", "portone_api_gap"),
            _ => ("stripe-api", "stripe_api_gap"),
        };
        let usage = api.usage();
        let mut notes: Vec<String> = usage.notes().collect();
        if usage.requests == 0 {
            let env = self
                .config
                .api
                .as_ref()
                .map_or_else(|| default_env(api.provider), |api| api.env.clone());
            notes.push(match &self.api_proxy {
                Some(proxy) => proxy.explain(&env),
                None => format!(
                    "the server never called it; use ${env} as the base of its {name} API calls, or if its address is fixed in the code, try --api-proxy"
                ),
            });
        }
        CheckReport::ran(
            check,
            format!(
                "{} requests from your server to the {name} API",
                usage.requests
            ),
            Vec::new(),
        )
        .with_warnings(
            notes
                .into_iter()
                .map(|detail| GateFinding {
                    kind: gap,
                    event: format!("{name} API"),
                    detail,
                })
                .collect(),
        )
    }

    /// Whether the check means anything for this provider and configuration.
    fn applies(&self, check: SkippableCheck) -> bool {
        match check {
            SkippableCheck::TwinEvents => self.config.provider == Provider::Stripe,
            SkippableCheck::ApiOutage => self.api.is_some(),
            _ => true,
        }
    }

    /// Kills the server while it handles an event, starts it again, and redelivers the event as the
    /// provider would. A handler that marks an event as processed before it did the work loses it.
    async fn crash_retry(&self, server: &mut ServerProcess) -> Result<CheckReport, GateError> {
        const CHECK: &str = "crash-retry";
        let points = self.config.crash_points;
        let mut findings = Vec::new();
        let mut delivered = Vec::new();
        let (mut events, mut crashes) = (0, 0);
        for point in 1..=points {
            let chains = self.prepared_chains(&format!("{CHECK}/{point}")).await?;
            for (chain, reference) in chains.into_iter().zip(&self.references) {
                for (event, usual) in chain.events.iter().zip(&reference.durations) {
                    events += 1;
                    let mut delivery = std::pin::pin!(self.send(event, |_, _| {}));
                    tokio::select! {
                        biased;
                        exchange = &mut delivery => {
                            // Too late to crash. The provider got its answer and moves on.
                            exchange?;
                            continue;
                        }
                        () = wait_precisely(*usual * point / (points + 1)) => server.kill()?,
                    }
                    let interrupted = delivery.await?;
                    server
                        .restart(&self.config.url, self.config.ready_timeout)
                        .await?;
                    if interrupted.error.is_none() && is_success(interrupted.status_code) {
                        continue;
                    }
                    crashes += 1;
                    if crashes == 1
                        && let Some(finding) = self.check_persistence().await?
                    {
                        return Ok(CheckReport::ran(CHECK, "1 crash".to_owned(), vec![finding]));
                    }
                    let exchange = self.send(event, |_, _| {}).await?;
                    if exchange.error.is_some() || !is_success(exchange.status_code) {
                        findings.push(GateFinding {
                            kind: "retry_rejected",
                            event: event.delivery_id.clone(),
                            detail: format!(
                                "redelivered after a crash, it got {}",
                                describe(&exchange)
                            ),
                        });
                    }
                }
                delivered.push(Delivered::new(
                    "a crash and a redelivery of each event",
                    chain,
                ));
            }
        }
        if crashes == 0 {
            return Ok(CheckReport::skipped(
                CHECK,
                "every event was answered before the server could be killed",
            ));
        }
        findings.extend(self.compare_state(&delivered).await?);
        Ok(CheckReport::ran(
            CHECK,
            format!("{crashes} of {events} deliveries cut off by a crash, then redelivered"),
            findings,
        ))
    }

    /// A server that keeps its data in memory loses it with every crash, whatever the handler does.
    async fn check_persistence(&self) -> Result<Option<GateFinding>, GateError> {
        let Some(command) = &self.config.state else {
            return Ok(None);
        };
        let output = match self.read_state(command).await? {
            Ok(output) => output,
            Err(finding) => return Ok(Some(finding)),
        };
        let lost = self.references.iter().any(|reference| {
            let values = reference.slots.values(&reference.events);
            state::lines_about(&output, &values, &[]) != reference.lines
        });
        Ok(lost.then(|| GateFinding {
            kind: "state_lost",
            event: "server".to_owned(),
            detail: "after a crash and a restart, the data from before is gone; use a database that outlives the server, and do not reset it on start".to_owned(),
        }))
    }

    async fn expired_timestamp(&self) -> Result<CheckReport, GateError> {
        const CHECK: &str = "expired-timestamp";
        let provider = self.config.provider;
        if provider.signed_timestamp() == SignedTimestamp::None {
            return Ok(CheckReport::skipped(
                CHECK,
                format!("{} signatures carry no timestamp", provider.as_str()),
            ));
        }
        let mode = ChaosMode::ExpiredTimestampReplay {
            rewind_sec: EXPIRED_BY_SEC,
        };
        let mut findings = Vec::new();
        let mut events = 0;
        for chain in self.prepared_chains(CHECK).await? {
            events += chain.events.len();
            let report = self.chaos(mode, self.config.seed, &chain.events).await?;
            findings.extend(chaos_findings(report));
        }
        Ok(CheckReport::ran(
            CHECK,
            format!("{events} events signed {EXPIRED_BY_SEC} s ago"),
            findings,
        ))
    }

    /// Sends every event broken by `forge` and reports the ones the target accepts.
    async fn forged(
        &self,
        check: &'static str,
        kind: &'static str,
        what: &str,
        forge: impl Fn(&mut std::collections::BTreeMap<String, String>, &mut Vec<u8>),
    ) -> Result<CheckReport, GateError> {
        let mut findings = Vec::new();
        let mut events = 0;
        for chain in self.prepared_chains(check).await? {
            for event in &chain.events {
                events += 1;
                let exchange = self.send(event, &forge).await?;
                let (kind, detail) = if exchange.error.is_some() {
                    (FindingKind::TransportError.as_str(), describe(&exchange))
                } else if is_success(exchange.status_code) {
                    (
                        kind,
                        format!("{what} was accepted with {}", describe(&exchange)),
                    )
                } else {
                    continue;
                };
                findings.push(GateFinding {
                    kind,
                    event: event.delivery_id.clone(),
                    detail,
                });
            }
        }
        Ok(CheckReport::ran(
            check,
            format!("{events} events"),
            findings,
        ))
    }

    async fn check(&self, check: SkippableCheck) -> Result<CheckReport, GateError> {
        match check {
            SkippableCheck::DuplicateStorm => self.duplicate_storm().await,
            SkippableCheck::TwinEvents => self.twin_events().await,
            SkippableCheck::ApiOutage => self.api_outage().await,
            SkippableCheck::OutOfOrder => self.out_of_order().await,
            SkippableCheck::ExpiredTimestamp => self.expired_timestamp().await,
            SkippableCheck::TamperedBody => {
                self.forged(
                    "tampered-body",
                    "accepted_tampered_body",
                    "a body with one extra space",
                    |_, body| tamper(body),
                )
                .await
            }
            SkippableCheck::MissingSignature => {
                let names = self.config.provider.signature_headers();
                self.forged(
                    "missing-signature",
                    "accepted_unsigned",
                    "a delivery without a signature",
                    |headers, _| headers.retain(|name, _| !names.contains(&name.as_str())),
                )
                .await
            }
        }
    }

    async fn run(&mut self, server: &mut ServerProcess) -> Result<Vec<CheckReport>, GateError> {
        let baseline = self.baseline().await?;
        let accepted = baseline.status == CheckStatus::Passed;
        let mut checks = vec![baseline];
        for check in SkippableCheck::value_variants() {
            if !self.applies(*check) {
                continue;
            }
            let name = check_name(*check);
            checks.push(if !accepted {
                CheckReport::skipped(name, "the baseline failed")
            } else if self.config.skip.contains(check) {
                CheckReport::skipped(name, "--skip")
            } else {
                self.check(*check).await?
            });
        }
        if self.config.crash_points > 0 {
            checks.push(if accepted {
                self.crash_retry(server).await?
            } else {
                CheckReport::skipped("crash-retry", "the baseline failed")
            });
        }
        if let Some(api) = &self.api {
            checks.push(self.api_usage(api));
        }
        if !accepts_connections(&self.config.url).await {
            checks.push(CheckReport::ran(
                "server-alive",
                "after the checks".to_owned(),
                vec![GateFinding {
                    kind: "server_down",
                    event: "server".to_owned(),
                    detail: "the server no longer accepts connections".to_owned(),
                }],
            ));
        }
        if let Some(command) = &self.config.assert {
            checks.push(if accepted {
                run_assertion(command, self.config.settle.as_ref(), self.env).await?
            } else {
                CheckReport::skipped("assert", "the baseline failed")
            });
        }
        Ok(checks)
    }
}

impl Delivered {
    fn new(how: impl Into<String>, chain: Chain) -> Self {
        Self {
            how: how.into(),
            chain,
            twins: Vec::new(),
        }
    }
}

/// The ID a Stripe event carries in its body.
fn event_id(event: &CapturedDelivery) -> String {
    serde_json::from_slice::<Value>(&event.raw_body)
        .ok()
        .and_then(|body| body["id"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Waits with microsecond precision. Handlers take a few milliseconds, and the runtime's timer
/// counts in whole ones.
async fn wait_precisely(delay: Duration) {
    const SPIN: Duration = Duration::from_millis(2);
    let until = std::time::Instant::now() + delay;
    tokio::time::sleep(delay.saturating_sub(SPIN)).await;
    let _ = tokio::task::spawn_blocking(move || {
        while std::time::Instant::now() < until {
            std::hint::spin_loop();
        }
    })
    .await;
}

fn check_name(check: SkippableCheck) -> &'static str {
    match check {
        SkippableCheck::DuplicateStorm => "duplicate-storm",
        SkippableCheck::TwinEvents => "twin-events",
        SkippableCheck::ApiOutage => "api-outage",
        SkippableCheck::OutOfOrder => "out-of-order",
        SkippableCheck::ExpiredTimestamp => "expired-timestamp",
        SkippableCheck::TamperedBody => "tampered-body",
        SkippableCheck::MissingSignature => "missing-signature",
    }
}

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn describe(exchange: &Exchange) -> String {
    exchange.error.clone().unwrap_or_else(|| {
        format!("{}: {}", exchange.status_code, preview(&exchange.body))
            .trim_end_matches(": ")
            .to_owned()
    })
}

/// Adds one space inside the JSON. The payload means the same, so only a handler that verifies the
/// exact bytes it received notices.
fn tamper(body: &mut Vec<u8>) {
    let at = body.iter().position(|b| *b == b'{').map_or(0, |i| i + 1);
    body.insert(at, b' ');
}

fn chaos_findings(report: ChaosReport) -> impl Iterator<Item = GateFinding> {
    report.findings.into_iter().map(|finding| GateFinding {
        kind: finding.kind.as_str(),
        event: finding.source_delivery_id,
        // `chaos run` suspects the secret here, but the baseline already proved it right.
        detail: if finding.kind == FindingKind::AllRejected {
            "rejected with a 4xx, although the baseline accepted this event type".to_owned()
        } else {
            finding.detail
        },
    })
}

/// The first seed from `seed` on that really changes the order; a shuffle may be the identity.
fn reordering_seed(chain: &Chain, seed: u64) -> Option<u64> {
    if chain.events.len() < 2 {
        return None;
    }
    let ids: Vec<String> = chain.events.iter().map(|e| e.delivery_id.clone()).collect();
    (0..64).map(|i| seed.wrapping_add(i)).find(|seed| {
        build_chaos_schedule(&ids, ChaosMode::OutOfOrderBurst, 0, *seed)
            .iter()
            .map(|delivery| &delivery.source_event_id)
            .ne(ids.iter())
    })
}

/// Runs one of the user's commands as the server sees the world. `None` when it took too long.
async fn run_command(
    command: &str,
    env: &[(String, String)],
    input: Vec<u8>,
    timeout: Duration,
) -> Result<Option<std::process::Output>, GateError> {
    let failed = |source| GateError::Command {
        command: command.to_owned(),
        source,
    };
    let mut child = shell(command)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(failed)?;
    let stdin = child.stdin.take();
    // At the same time as the output is read, or two full pipes would wait for each other. A
    // command that does not read its input closes the pipe early, which is no error.
    let feed = async move {
        if let Some(mut stdin) = stdin {
            let _ = stdin.write_all(&input).await;
        }
    };
    let finished = async { tokio::join!(feed, child.wait_with_output()).1 };
    match tokio::time::timeout(timeout, finished).await {
        Ok(output) => output.map(Some).map_err(failed),
        Err(_) => Ok(None),
    }
}

fn describe_failure(output: &std::process::Output) -> String {
    let mut text = output.stdout.clone();
    text.extend_from_slice(&output.stderr);
    format!(
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&text).trim()
    )
    .trim_end_matches(": ")
    .to_owned()
}

/// Repeats the `--settle` command until it succeeds. Returns why it never did.
async fn wait_until_settled(
    settle: &Settle,
    env: &[(String, String)],
) -> Result<Option<GateFinding>, GateError> {
    let deadline = tokio::time::Instant::now() + settle.timeout;
    let mut last = "it did not finish".to_owned();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(output) = run_command(&settle.command, env, Vec::new(), left).await? {
            if output.status.success() {
                return Ok(None);
            }
            last = describe_failure(&output);
        }
        if tokio::time::Instant::now() + SETTLE_POLL >= deadline {
            return Ok(Some(GateFinding {
                kind: "not_settled",
                event: "settle".to_owned(),
                detail: format!(
                    "`{}` did not succeed within {} s ({last}), so unfinished work could not be checked",
                    settle.command,
                    settle.timeout.as_secs()
                ),
            }));
        }
        tokio::time::sleep(SETTLE_POLL).await;
    }
}

async fn run_assertion(
    command: &str,
    settle: Option<&Settle>,
    server_env: &[(String, String)],
) -> Result<CheckReport, GateError> {
    let summary = format!("`{command}`");
    if let Some(settle) = settle
        && let Some(finding) = wait_until_settled(settle, server_env).await?
    {
        return Ok(CheckReport::ran("assert", summary, vec![finding]));
    }
    let failure = match run_command(command, server_env, Vec::new(), COMMAND_TIMEOUT).await? {
        Some(output) if output.status.success() => None,
        Some(output) => Some(describe_failure(&output)),
        None => Some(format!("no result after {} s", COMMAND_TIMEOUT.as_secs())),
    };
    let findings = failure
        .map(|detail| GateFinding {
            kind: "assertion_failed",
            event: "assert".to_owned(),
            detail,
        })
        .into_iter()
        .collect();
    Ok(CheckReport::ran("assert", summary, findings))
}

/// Resolves on Ctrl-C, and on the SIGTERM a CI runner sends when a job is canceled.
async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

pub async fn run_gate(client: &HttpClient, config: &GateConfig) -> Result<GateReport, GateError> {
    if let Some(pinned) = config
        .stripe
        .pinned_ids
        .iter()
        .find(|pinned| !pinned.kind.predates_chain())
    {
        return Err(GateError::PinnedChainObject(pinned.kind.as_str()));
    }
    let mut env = vec![(
        SHARED_SECRET_ENV.to_owned(),
        config.secret.value().to_owned(),
    )];
    for name in &config.secret_env {
        env.push((name.clone(), config.secret.value().to_owned()));
    }
    let (mut api, mut api_proxy) = (None, None);
    if let Some(ApiConfig {
        listen,
        env: name,
        proxy,
    }) = &config.api
    {
        let started = ProviderApi::start(config.provider, *listen)
            .await
            .map_err(|err| GateError::Api(*listen, err))?;
        env.push((name.clone(), started.base_url()));
        if *proxy {
            let inherited = std::env::vars_os()
                .filter_map(|(name, value)| name.into_string().ok().zip(value.into_string().ok()));
            api_proxy::live_key(config.provider, inherited)?;
            let proxy = ApiProxy::start(&started, |name| std::env::var(name).ok()).await?;
            env.extend(proxy.env.iter().cloned());
            api_proxy = Some(proxy);
        }
        api = Some(started);
    }
    let mut gate = Gate {
        config,
        client,
        run_id: unix_now_ms() as u64,
        end_sec: unix_now_ms() / 1_000,
        env: &env,
        api,
        api_proxy,
        references: Vec::new(),
    };
    // Reject a bad scenario, event name, override or secret before starting anything.
    let everything = gate.all_chains("baseline")?;
    let happened: Vec<&str> = everything
        .iter()
        .flat_map(|chain| &chain.history)
        .map(|(name, _)| name.as_str())
        .collect();
    check_registered(&config.events, &happened).map_err(GateError::Events)?;
    let chains = gate.chains("baseline")?;
    let names = chains.iter().flat_map(|chain| &chain.event_names);
    check_overrides(&config.overrides, names.map(String::as_str))?;
    if accepts_connections(&config.url).await {
        return Err(GateError::AddressInUse(config.url.to_string()));
    }

    eprintln!("webhook-testkit: starting `{}`", config.command);
    let mut server = ServerProcess::spawn(&config.command, &env)?;
    let outcome = tokio::select! {
        outcome = async {
            server.wait_ready(&config.url, config.ready_timeout).await?;
            eprintln!("webhook-testkit: server is up, running checks");
            gate.run(&mut server).await
        } => outcome,
        () = interrupted() => Err(GateError::Interrupted),
    };
    let failed = outcome.as_ref().map_or(true, |checks| {
        checks.iter().any(|c| c.status == CheckStatus::Failed)
    });
    let server_log = if failed {
        server.log_tail(SERVER_LOG_LINES)
    } else {
        Vec::new()
    };
    server.stop().await;
    let checks = match outcome {
        Ok(checks) => checks,
        Err(err) => {
            eprint!("{}", render_server_log(&server_log));
            return Err(err);
        }
    };
    Ok(GateReport {
        passed: !failed,
        provider: config.provider,
        url: config.url.to_string(),
        command: config.command.clone(),
        scenarios: chains.into_iter().map(|c| c.scenario).collect(),
        seed: config.seed,
        copies: config.copies,
        secret_source: config.secret.describe(),
        checks,
        server_log,
    })
}

fn render_server_log(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = format!("--- last {} lines of server output ---\n", lines.len());
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    out.push_str("---\n");
    out
}

pub fn render_report(report: &GateReport, data_checked: bool) -> String {
    /// Enough to see the pattern; `--json` has all of them.
    const SHOWN: usize = 5;
    let mut out = String::new();
    out.push_str(&render_server_log(&report.server_log));
    let _ = writeln!(
        out,
        "webhook-testkit ci-gate: {} -> {} (seed {}, signed with {})",
        report.provider.as_str(),
        report.url,
        report.seed,
        report.secret_source
    );
    for check in &report.checks {
        let status = match check.status {
            CheckStatus::Passed => "ok",
            CheckStatus::Failed => "FAIL",
            CheckStatus::Skipped => "skip",
        };
        let _ = writeln!(out, "  {status:<4}  {:<18} {}", check.check, check.summary);
        for finding in check.findings.iter().take(SHOWN) {
            let _ = writeln!(
                out,
                "        [{}] {}: {}",
                finding.kind,
                finding.event,
                finding.detail.replace('\n', "\n    ")
            );
        }
        if check.findings.len() > SHOWN {
            let _ = writeln!(
                out,
                "        … and {} more (--json lists them all)",
                check.findings.len() - SHOWN
            );
        }
        if let Some(first) = check.warnings.first() {
            let _ = writeln!(
                out,
                "        warning ({} event(s)): {}: {}",
                check.warnings.len(),
                first.event,
                first.detail
            );
        }
    }
    let failed = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Failed)
        .count();
    if failed > 0 {
        let _ = writeln!(out, "FAIL: {failed} check(s) failed");
    } else {
        let _ = writeln!(out, "PASS");
        if !data_checked {
            out.push_str(
                "note: only responses were compared. Pass --state <command> to also compare what your handler stored.\n",
            );
        }
    }
    out
}

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use webhook_testkit_core::simulate::scenarios_for;

    use super::*;

    fn config(provider: Provider) -> GateConfig {
        GateConfig {
            command: "true".to_owned(),
            url: "http://localhost:1/hooks".parse().expect("uri"),
            provider,
            scenarios: scenarios_for(provider).map(|s| s.name.to_owned()).collect(),
            fixtures: Vec::new(),
            stripe: StripeOptions::default(),
            amount: None,
            overrides: Vec::new(),
            events: Vec::new(),
            redeliver: false,
            api: None,
            prepare: None,
            secret: SecretSource::BuiltIn,
            secret_env: vec![default_secret_env(provider)],
            copies: 4,
            seed: 42,
            skip: Vec::new(),
            assert: None,
            settle: None,
            state: None,
            crash_points: 0,
            compare_bodies: true,
            ready_timeout: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
        }
    }

    fn with_gate<T>(provider: Provider, run_id: u64, test: impl FnOnce(&Gate<'_>) -> T) -> T {
        let config = config(provider);
        let client = outbound::client_with_roots(rustls::RootCertStore::empty()).expect("client");
        test(&Gate {
            config: &config,
            client: &client,
            run_id,
            end_sec: 1_764_590_000,
            env: &[],
            api: None,
            api_proxy: None,
            references: Vec::new(),
        })
    }

    #[test]
    fn the_secret_comes_from_the_flag_then_the_servers_environment() {
        let names = ["A_SECRET".to_owned(), "B_SECRET".to_owned()];
        let env = |name: &str| (name == "B_SECRET").then(|| "from_env".to_owned());
        assert_eq!(
            SecretSource::resolve(Some("flag".to_owned()), &names, env),
            SecretSource::Given("flag".to_owned())
        );
        let from_env = SecretSource::resolve(Some(String::new()), &names, env);
        assert_eq!(from_env.value(), "from_env");
        assert_eq!(from_env.describe(), "B_SECRET from the environment");
        let built_in = SecretSource::resolve(None, &names, |_| Some(String::new()));
        assert_eq!(built_in, SecretSource::BuiltIn);
        assert_eq!(
            default_secret_env(Provider::Stripe),
            "STRIPE_WEBHOOK_SECRET"
        );
    }

    #[test]
    fn every_check_and_run_gets_event_bodies_nobody_has_seen() {
        for provider in Provider::ALL {
            let bodies = |run_id: u64, check: &str| -> Vec<Vec<u8>> {
                with_gate(provider, run_id, |gate| gate.chains(check))
                    .expect("the built-in secret signs for every provider")
                    .into_iter()
                    .flat_map(|chain| chain.events)
                    .map(|event| event.raw_body)
                    .collect()
            };
            let first = bodies(1, "baseline");
            for other in [bodies(1, "duplicate-storm"), bodies(2, "baseline")] {
                assert!(
                    first.iter().all(|body| !other.contains(body)),
                    "{provider:?}"
                );
            }
        }
    }

    #[test]
    fn shuffles_always_change_the_order_and_depend_only_on_the_seed() {
        for provider in Provider::ALL {
            let chains =
                with_gate(provider, 7, |gate| gate.chains("out-of-order")).expect("chains");
            for chain in chains {
                for seed in 0..50 {
                    let found = reordering_seed(&chain, seed);
                    assert_eq!(
                        found.is_some(),
                        chain.events.len() > 1,
                        "{}",
                        chain.scenario
                    );
                    assert_eq!(found, reordering_seed(&chain, seed));
                }
            }
        }
    }

    #[test]
    fn tampering_keeps_the_json_equivalent_but_changes_the_bytes() {
        let mut body = br#"{"id":"evt_1"}"#.to_vec();
        tamper(&mut body);
        assert_eq!(body, br#"{ "id":"evt_1"}"#);
    }
}
