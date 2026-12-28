//! `hookloom ci-gate`: boots the user's server, fires simulated provider chains at its webhook
//! route, and fails when the route is not idempotent, depends on event order, or accepts a forged
//! signature.

use std::fmt::Write as _;
use std::time::Duration;

use clap::ValueEnum;
use hookloom_core::simulate::{
    Fixture, Override, ScenarioOptions, SimulateError, SimulatedEvent, StripeOptions,
    build_scenario, check_overrides, scenarios_for,
};
use hookloom_core::{
    CapturedDelivery, ChaosMode, HookloomError, Provider, SignedTimestamp, build_chaos_schedule,
};
use http::Uri;
use serde::Serialize;

use crate::chaos::{
    ChaosError, ChaosReport, ChaosRunConfig, FindingKind, preview, replay_request, run_chaos,
};
use crate::outbound::{self, Exchange, HttpClient};
use crate::server_process::{ServerError, ServerProcess, accepts_connections, shell};

/// Exit code when the server misbehaved (same meaning as `chaos run` and `simulate`).
pub const EXIT_FINDINGS: u8 = 3;

/// Signs the chains when the user configures no secret. It protects nothing: it exists only in the
/// environment of the server under test. Valid as a plain and as a `whsec_` base64 secret.
const TEST_SECRET: &str = "whsec_aG9va2xvb20tY2ktZ2F0ZS10ZXN0LXNlY3JldCE=";
const SHARED_SECRET_ENV: &str = "HOOKLOOM_WEBHOOK_SECRET";
/// Far outside every provider's replay window.
const EXPIRED_BY_SEC: u64 = 900;
const ASSERT_TIMEOUT: Duration = Duration::from_secs(120);
const SETTLE_POLL: Duration = Duration::from_millis(200);
const SERVER_LOG_LINES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SkippableCheck {
    /// Concurrent copies of each event must get one and the same answer.
    DuplicateStorm,
    /// A reversed or shuffled chain must not crash the handler.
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
    /// Empty means every scenario of the provider, unless there are fixtures.
    pub scenarios: Vec<String>,
    /// Recorded Stripe chains, fired after the scenarios.
    pub fixtures: Vec<Fixture>,
    pub stripe: StripeOptions,
    pub overrides: Vec<Override>,
    pub secret: SecretSource,
    /// Variables the server reads its signing secret from.
    pub secret_env: Vec<String>,
    pub copies: u32,
    pub seed: u64,
    pub skip: Vec<SkippableCheck>,
    pub assert: Option<String>,
    pub settle: Option<Settle>,
    pub compare_bodies: bool,
    pub ready_timeout: Duration,
    pub timeout: Duration,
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
        source: HookloomError,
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
}

struct Gate<'a> {
    config: &'a GateConfig,
    client: &'a HttpClient,
    scenarios: Vec<String>,
    /// Differs between runs, so a database that survives them has never seen these events.
    run_id: u64,
}

impl Gate<'_> {
    /// Builds every chain with event IDs that no other check of this run uses. A check that reused
    /// them would only see the target recognize events it already handled.
    fn chains(&self, check: &str) -> Result<Vec<Chain>, GateError> {
        let id_seed = check.bytes().fold(self.run_id, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        let options = ScenarioOptions {
            seed: id_seed,
            end_sec: unix_now_ms() / 1_000,
            stripe: self.config.stripe.clone(),
            overrides: self.config.overrides.clone(),
        };
        let scenarios = self.scenarios.iter().map(|scenario| {
            let events = build_scenario(self.config.provider, scenario, &options)?;
            self.chain(scenario, &events)
        });
        let fixtures = self.config.fixtures.iter().enumerate().map(|(i, fixture)| {
            // Two fixtures may hold the same events.
            let fresh = fixture.with_fresh_ids(id_seed.wrapping_add(i as u64));
            let events = fresh.events(options.end_sec, &options.overrides)?;
            self.chain(&fixture.name, &events)
        });
        scenarios.chain(fixtures).collect()
    }

    fn chain(&self, scenario: &str, events: &[SimulatedEvent]) -> Result<Chain, GateError> {
        let event_names = events.iter().map(|event| event.name.clone()).collect();
        let events = events
            .iter()
            .enumerate()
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

    /// Every other check is meaningless against a route that rejects valid events.
    async fn baseline(&self) -> Result<CheckReport, GateError> {
        let mut findings = Vec::new();
        let mut sent = 0;
        let mut statuses = Vec::new();
        for chain in self.chains("baseline")? {
            for event in &chain.events {
                let exchange = self.send(event, |_, _| {}).await?;
                sent += 1;
                statuses.push(exchange.status_code);
                if exchange.error.is_some() || !is_success(exchange.status_code) {
                    findings.push(GateFinding {
                        kind: "not_accepted",
                        event: event.delivery_id.clone(),
                        detail: format!("expected a 2xx, got {}", describe(&exchange)),
                    });
                }
            }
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
        Ok(CheckReport::ran("baseline", summary, findings))
    }

    /// Storms one event at a time, in chain order, so that a crash is about duplicates and not
    /// about events that arrived before the ones they depend on.
    async fn duplicate_storm(&self) -> Result<CheckReport, GateError> {
        let copies = self.config.copies;
        let mut findings = Vec::new();
        let mut warnings = Vec::new();
        let mut events = 0;
        for chain in self.chains("duplicate-storm")? {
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
        }
        Ok(CheckReport::ran(
            "duplicate-storm",
            format!("{events} events, {copies} concurrent copies each"),
            findings,
        )
        .with_warnings(warnings))
    }

    /// Delivers every chain backwards, then shuffled. Backwards puts each event ahead of everything
    /// it depends on, which a single shuffle may miss; the shuffle adds overlapping deliveries.
    async fn out_of_order(&self) -> Result<CheckReport, GateError> {
        const CHECK: &str = "out-of-order";
        let mut findings = Vec::new();
        let mut events = 0;
        for chain in self.chains("out-of-order/reversed")? {
            if chain.events.len() < 2 {
                continue;
            }
            events += chain.events.len();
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
                findings.push(GateFinding {
                    kind: kind.as_str(),
                    event: event.delivery_id.clone(),
                    detail: format!("in reverse order: {}", describe(&exchange)),
                });
            }
        }
        for chain in self.chains("out-of-order/shuffled")? {
            let Some(seed) = reordering_seed(&chain, self.config.seed) else {
                continue;
            };
            let report = self
                .chaos(ChaosMode::OutOfOrderBurst, seed, &chain.events)
                .await?;
            findings.extend(chaos_findings(report).map(|finding| GateFinding {
                detail: format!("shuffled: {}", finding.detail),
                ..finding
            }));
        }
        if events == 0 {
            return Ok(CheckReport::skipped(
                CHECK,
                "no scenario has two events to reorder",
            ));
        }
        Ok(CheckReport::ran(
            CHECK,
            format!("{events} events, reversed and then shuffled within their scenario"),
            findings,
        ))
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
        for chain in self.chains(CHECK)? {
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
        for chain in self.chains(check)? {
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

    async fn run(&self, server_env: &[(String, String)]) -> Result<Vec<CheckReport>, GateError> {
        let baseline = self.baseline().await?;
        let accepted = baseline.status == CheckStatus::Passed;
        let mut checks = vec![baseline];
        for check in SkippableCheck::value_variants() {
            let name = check_name(*check);
            checks.push(if !accepted {
                CheckReport::skipped(name, "the baseline failed")
            } else if self.config.skip.contains(check) {
                CheckReport::skipped(name, "--skip")
            } else {
                self.check(*check).await?
            });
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
                run_assertion(command, self.config.settle.as_ref(), server_env).await?
            } else {
                CheckReport::skipped("assert", "the baseline failed")
            });
        }
        Ok(checks)
    }
}

fn check_name(check: SkippableCheck) -> &'static str {
    match check {
        SkippableCheck::DuplicateStorm => "duplicate-storm",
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
    timeout: Duration,
) -> Result<Option<std::process::Output>, GateError> {
    let mut shell = shell(command);
    shell
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(timeout, shell.output()).await {
        Ok(output) => output.map(Some).map_err(|source| GateError::Command {
            command: command.to_owned(),
            source,
        }),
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
        if let Some(output) = run_command(&settle.command, env, left).await? {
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
    let failure = match run_command(command, server_env, ASSERT_TIMEOUT).await? {
        Some(output) if output.status.success() => None,
        Some(output) => Some(describe_failure(&output)),
        None => Some(format!("no result after {} s", ASSERT_TIMEOUT.as_secs())),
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
    let scenarios = if config.scenarios.is_empty() && config.fixtures.is_empty() {
        scenarios_for(config.provider)
            .map(|s| s.name.to_owned())
            .collect()
    } else {
        config.scenarios.clone()
    };
    let gate = Gate {
        config,
        client,
        scenarios,
        run_id: unix_now_ms() as u64,
    };
    // Reject a bad scenario, override or secret before starting anything.
    let chains = gate.chains("baseline")?;
    let names = chains.iter().flat_map(|chain| &chain.event_names);
    check_overrides(&config.overrides, names.map(String::as_str))?;
    if accepts_connections(&config.url).await {
        return Err(GateError::AddressInUse(config.url.to_string()));
    }

    let mut env = vec![(
        SHARED_SECRET_ENV.to_owned(),
        config.secret.value().to_owned(),
    )];
    for name in &config.secret_env {
        env.push((name.clone(), config.secret.value().to_owned()));
    }
    eprintln!("hookloom: starting `{}`", config.command);
    let mut server = ServerProcess::spawn(&config.command, &env)?;
    let outcome = tokio::select! {
        outcome = async {
            server.wait_ready(&config.url, config.ready_timeout).await?;
            eprintln!("hookloom: server is up, running checks");
            gate.run(&env).await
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

pub fn render_report(report: &GateReport, asserted: bool) -> String {
    /// Enough to see the pattern; `--json` has all of them.
    const SHOWN: usize = 5;
    let mut out = String::new();
    out.push_str(&render_server_log(&report.server_log));
    let _ = writeln!(
        out,
        "hookloom ci-gate: {} -> {} (seed {}, signed with {})",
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
        if !asserted {
            out.push_str(
                "note: only responses were compared. Pass --assert <command> to also check your data for duplicate writes.\n",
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
    use super::*;

    fn config(provider: Provider) -> GateConfig {
        GateConfig {
            command: "true".to_owned(),
            url: "http://localhost:1/hooks".parse().expect("uri"),
            provider,
            scenarios: Vec::new(),
            fixtures: Vec::new(),
            stripe: StripeOptions::default(),
            overrides: Vec::new(),
            secret: SecretSource::BuiltIn,
            secret_env: vec![default_secret_env(provider)],
            copies: 4,
            seed: 42,
            skip: Vec::new(),
            assert: None,
            settle: None,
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
            scenarios: scenarios_for(provider).map(|s| s.name.to_owned()).collect(),
            run_id,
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
