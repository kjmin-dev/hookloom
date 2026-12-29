//! `webhook-testkit chaos run`: executes a seeded [`build_chaos_schedule`] plan against a live target with
//! captured raw bytes, releases each concurrent group through a barrier, and diffs the responses.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Barrier, oneshot};
use tokio::time::Instant;
use webhook_testkit_core::{
    CapturedDelivery, ChaosMode, Provider, ScheduledDelivery, SignedTimestamp, TestkitError,
    build_chaos_schedule, hex_encode, new_delivery_id, prepare_replay,
};

use crate::outbound::{self, HttpClient};

/// Exit code of `webhook-testkit chaos run` when the target misbehaved (distinct from 1 = run error and
/// 2 = usage error), so CI can tell "the handler is not idempotent" from "the tool failed".
pub const EXIT_FINDINGS: u8 = 3;

/// Lead time before the first release so every task is parked on its barrier when the clock starts.
const RELEASE_LEAD: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
pub struct ChaosRunConfig {
    pub target: Uri,
    pub mode: ChaosMode,
    pub seed: u64,
    /// Dev signing secret. When set, every replay is re-signed over its exact raw bytes with a
    /// fresh (or, for `expired-timestamp`, rewound) timestamp; otherwise captured headers are sent
    /// verbatim.
    pub secret: Option<String>,
    pub timeout: Duration,
    /// Also require identical response bodies across copies of one event.
    pub compare_bodies: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ChaosError {
    #[error(
        "no captures to replay: record some with `webhook-testkit listen` or `webhook-testkit connect` first"
    )]
    NoSources,
    #[error("duplicate source delivery `{0}`; list each capture once")]
    DuplicateSource(String),
    #[error("expired-timestamp mode re-signs with a rewound timestamp and needs --secret")]
    SecretRequired,
    #[error(
        "expired-timestamp mode cannot re-date `{delivery_id}`: {reason}; replays of it are caught only by delivery-ID dedupe, so test it with duplicate-storm"
    )]
    NoSignedTimestamp { delivery_id: String, reason: String },
    #[error("re-signing `{delivery_id}` failed: {source}")]
    Sign {
        delivery_id: String,
        source: TestkitError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A replay produced a 5xx: the handler crashes on redelivery, concurrency, or ordering.
    ServerError,
    /// Copies of one event got different status codes.
    StatusDivergence,
    /// Copies of one event got different response bodies: the handler did new work per copy.
    BodyDivergence,
    /// A delivery signed outside the replay window was accepted.
    AcceptedExpiredSignature,
    /// The target could not be reached or timed out.
    TransportError,
    /// Every copy was rejected with 4xx, so the handler logic never ran: usually a wrong or
    /// missing `--secret`. Reported so a misconfigured run cannot pass.
    AllRejected,
}

impl FindingKind {
    /// The `snake_case` name used in JSON reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerError => "server_error",
            Self::StatusDivergence => "status_divergence",
            Self::BodyDivergence => "body_divergence",
            Self::AcceptedExpiredSignature => "accepted_expired_signature",
            Self::TransportError => "transport_error",
            Self::AllRejected => "all_rejected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub source_delivery_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryResult {
    pub delivery_index: u32,
    pub source_delivery_id: String,
    pub method: String,
    pub url: String,
    pub concurrent_group: u32,
    pub offset_ms: u32,
    /// When the request was handed to the HTTP client, relative to the run's release instant.
    pub dispatched_at_us: u64,
    pub status_code: u16,
    pub duration_us: u64,
    pub response_sha256: String,
    pub response_preview: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimingSummary {
    /// Largest spread between the first and last dispatch inside one concurrent group.
    pub max_group_dispatch_skew_us: u64,
    /// Largest delay between a delivery's scheduled offset and its dispatch.
    pub max_dispatch_lateness_us: u64,
    pub largest_group: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChaosReport {
    pub mode: ChaosMode,
    pub target: String,
    pub seed: u64,
    pub resigned: bool,
    pub sources: Vec<String>,
    /// Sources replayed with their captured headers because their provider is unknown.
    pub verbatim_sources: Vec<String>,
    pub deliveries: Vec<DeliveryResult>,
    pub timing: TimingSummary,
    pub findings: Vec<Finding>,
    /// Differences that do not fail the run: see [`diff_responses`].
    pub warnings: Vec<Finding>,
}

impl ChaosReport {
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }
}

struct Prepared {
    plan: ScheduledDelivery,
    method: String,
    target: Uri,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

/// Where one replay goes: `--target` as given when it names a path, otherwise the target's
/// origin plus the path and query the capture was originally delivered to.
pub fn resolve_target(target: &Uri, recorded_path: Option<&str>) -> Uri {
    let origin_only = target.path() == "/" && target.query().is_none();
    let Some(path) = recorded_path.filter(|p| origin_only && p.starts_with('/')) else {
        return target.clone();
    };
    let mut parts = target.clone().into_parts();
    match path.parse() {
        Ok(path_and_query) => {
            parts.path_and_query = Some(path_and_query);
            Uri::from_parts(parts).unwrap_or_else(|_| target.clone())
        }
        Err(_) => target.clone(),
    }
}

/// Builds one replay: the captured headers and bytes, re-signed with a fresh (or rewound)
/// timestamp when a secret is configured and the provider is known. A Standard Webhooks / Svix
/// message ID is kept so duplicates stay recognizable to the target's dedupe logic; for Linear,
/// whose timestamp is signed inside the body, only that number is rewritten. A Toss Payments
/// transmission ID is new every time: Toss Payments issues one per attempt, so a handler that
/// dedupes on it does its work again for every retry.
pub fn replay_request(
    source: &CapturedDelivery,
    secret: Option<&str>,
    timestamp_sec: i64,
) -> Result<(BTreeMap<String, String>, Vec<u8>), ChaosError> {
    let mut headers: BTreeMap<String, String> = source
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    let (Some(secret), Some(provider)) = (secret, source.provider) else {
        return Ok((headers, source.raw_body.clone()));
    };
    let svix_like = provider.is_standard_webhooks();
    let msg_id = ["svix-id", "webhook-id"]
        .iter()
        .filter(|_| svix_like)
        .find_map(|name| headers.get(*name).cloned())
        .unwrap_or_else(|| {
            if provider == Provider::TossPayments {
                new_transmission_id()
            } else {
                source.delivery_id.clone()
            }
        });
    let stale: &[&str] = if svix_like {
        &[
            "svix-id",
            "svix-signature",
            "svix-timestamp",
            "webhook-id",
            "webhook-signature",
            "webhook-timestamp",
        ]
    } else {
        provider.signature_headers()
    };
    for name in stale {
        headers.remove(*name);
    }
    let (signed, body) = prepare_replay(provider, secret, &source.raw_body, timestamp_sec, &msg_id)
        .map_err(|err| ChaosError::Sign {
            delivery_id: source.delivery_id.clone(),
            source: err,
        })?;
    headers.extend(signed);
    Ok((headers, body))
}

/// `whtrans_` and 26 characters that no other transmission of this or an earlier run has.
fn new_transmission_id() -> String {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let digest = hex_encode(&Sha256::digest(new_delivery_id(now_ms).as_bytes()));
    format!("whtrans_{}", &digest[..26])
}

fn prepare(
    sources: &[CapturedDelivery],
    config: &ChaosRunConfig,
    now_sec: i64,
) -> Result<Vec<Prepared>, ChaosError> {
    if sources.is_empty() {
        return Err(ChaosError::NoSources);
    }
    let mut seen = BTreeSet::new();
    for source in sources {
        if !seen.insert(source.delivery_id.as_str()) {
            return Err(ChaosError::DuplicateSource(source.delivery_id.clone()));
        }
    }
    if matches!(config.mode, ChaosMode::ExpiredTimestampReplay { .. }) {
        if config.secret.is_none() {
            return Err(ChaosError::SecretRequired);
        }
        for source in sources {
            let reason = match source.provider {
                None => Some("its provider is unknown".to_owned()),
                Some(p) if p.signed_timestamp() == SignedTimestamp::None => {
                    Some(format!("{} signatures carry no timestamp", p.as_str()))
                }
                Some(_) => None,
            };
            if let Some(reason) = reason {
                return Err(ChaosError::NoSignedTimestamp {
                    delivery_id: source.delivery_id.clone(),
                    reason,
                });
            }
        }
    }

    let by_id: BTreeMap<&str, &CapturedDelivery> = sources
        .iter()
        .map(|s| (s.delivery_id.as_str(), s))
        .collect();
    let ids: Vec<String> = sources.iter().map(|s| s.delivery_id.clone()).collect();
    build_chaos_schedule(&ids, config.mode, now_sec, config.seed)
        .into_iter()
        .map(|plan| {
            let source = by_id[plan.source_event_id.as_str()];
            let timestamp = plan.timestamp_override_sec.unwrap_or(now_sec);
            let (headers, body) = replay_request(source, config.secret.as_deref(), timestamp)?;
            Ok(Prepared {
                method: source.method.clone(),
                target: resolve_target(&config.target, source.path.as_deref()),
                headers,
                body,
                plan,
            })
        })
        .collect()
}

pub fn preview(body: &[u8]) -> String {
    const MAX: usize = 160;
    let text = String::from_utf8_lossy(&body[..body.len().min(MAX)]).into_owned();
    if body.len() > MAX {
        format!("{text}…")
    } else {
        text
    }
}

/// Runs the plan. Every delivery in one `concurrent_group` waits on a shared barrier at
/// `release + offset_ms` and is dispatched the moment the last member arrives. In
/// [`ChaosMode::OutOfOrder`] it waits for the answer to the previous delivery first.
pub async fn run_chaos(
    client: &HttpClient,
    config: &ChaosRunConfig,
    sources: &[CapturedDelivery],
    now_sec: i64,
) -> Result<ChaosReport, ChaosError> {
    let started = Instant::now();
    let prepared = prepare(sources, config, now_sec)?;
    let secret: Option<Arc<str>> = config.secret.as_deref().map(Arc::from);
    let by_id: BTreeMap<&str, Arc<CapturedDelivery>> = sources
        .iter()
        .map(|s| (s.delivery_id.as_str(), Arc::new(s.clone())))
        .collect();

    let mut group_sizes: BTreeMap<u32, usize> = BTreeMap::new();
    for item in &prepared {
        *group_sizes.entry(item.plan.concurrent_group).or_default() += 1;
    }
    let barriers: BTreeMap<u32, Arc<Barrier>> = group_sizes
        .iter()
        .map(|(group, size)| (*group, Arc::new(Barrier::new(*size))))
        .collect();

    let release = Instant::now() + RELEASE_LEAD;
    let mut tasks = Vec::with_capacity(prepared.len());
    let mut previous: Option<oneshot::Receiver<()>> = None;
    for mut item in prepared {
        let client = client.clone();
        let source = Arc::clone(&by_id[item.plan.source_event_id.as_str()]);
        let secret = secret.clone();
        let (answered, answer) = oneshot::channel();
        let turn = previous
            .replace(answer)
            .filter(|_| config.mode == ChaosMode::OutOfOrder);
        let timeout = config.timeout;
        let barrier = Arc::clone(&barriers[&item.plan.concurrent_group]);
        tasks.push(tokio::spawn(async move {
            let mut scheduled = release + Duration::from_millis(u64::from(item.plan.offset_ms));
            tokio::time::sleep_until(scheduled).await;
            if let Some(turn) = turn {
                // Resolves when the sender is dropped, also if that task failed.
                let _ = turn.await;
                scheduled = scheduled.max(Instant::now());
            }
            // The wait may have outlasted the replay window: Paddle's SDKs allow 5 s.
            let waited_sec = started.elapsed().as_secs() as i64;
            if waited_sec > 0
                && item.plan.timestamp_override_sec.is_none()
                && let Ok(fresh) = replay_request(&source, secret.as_deref(), now_sec + waited_sec)
            {
                (item.headers, item.body) = fresh;
            }
            barrier.wait().await;
            let dispatched = Instant::now();
            let url = item.target.to_string();
            let exchange = outbound::send(
                &client,
                &item.target,
                &item.method,
                &item.headers,
                item.body,
                timeout,
            )
            .await;
            drop(answered);
            (item.plan, item.method, url, dispatched, scheduled, exchange)
        }));
    }

    let mut deliveries = Vec::with_capacity(tasks.len());
    let mut lateness_us = 0u64;
    let mut group_dispatch: BTreeMap<u32, (Instant, Instant)> = BTreeMap::new();
    for task in tasks {
        let Ok((plan, method, url, dispatched, scheduled, exchange)) = task.await else {
            continue;
        };
        lateness_us = lateness_us.max(micros(dispatched.saturating_duration_since(scheduled)));
        group_dispatch
            .entry(plan.concurrent_group)
            .and_modify(|(first, last)| {
                *first = (*first).min(dispatched);
                *last = (*last).max(dispatched);
            })
            .or_insert((dispatched, dispatched));
        deliveries.push(DeliveryResult {
            delivery_index: plan.delivery_index,
            source_delivery_id: plan.source_event_id,
            method,
            url,
            concurrent_group: plan.concurrent_group,
            offset_ms: plan.offset_ms,
            dispatched_at_us: micros(dispatched.saturating_duration_since(release)),
            status_code: exchange.status_code,
            duration_us: exchange.duration_us,
            response_sha256: hex_encode(&Sha256::digest(&exchange.body)),
            response_preview: preview(&exchange.body),
            error: exchange.error,
        });
    }
    deliveries.sort_by_key(|d| d.delivery_index);

    let timing = TimingSummary {
        max_group_dispatch_skew_us: group_dispatch
            .values()
            .map(|(first, last)| micros(last.saturating_duration_since(*first)))
            .max()
            .unwrap_or(0),
        max_dispatch_lateness_us: lateness_us,
        largest_group: group_sizes.values().copied().max().unwrap_or(0),
    };
    let (findings, warnings) = diff_responses(config, &deliveries);
    Ok(ChaosReport {
        mode: config.mode,
        target: config.target.to_string(),
        seed: config.seed,
        resigned: config.secret.is_some(),
        sources: sources.iter().map(|s| s.delivery_id.clone()).collect(),
        verbatim_sources: sources
            .iter()
            .filter(|s| config.secret.is_some() && s.provider.is_none())
            .map(|s| s.delivery_id.clone())
            .collect(),
        deliveries,
        timing,
        findings,
        warnings,
    })
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn status_histogram(items: &[&DeliveryResult]) -> String {
    let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
    for item in items {
        *counts.entry(item.status_code).or_default() += 1;
    }
    counts
        .iter()
        .map(|(status, n)| format!("{n}×{status}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether one copy was accepted with one answer and all the others with another. That is how a
/// handler that recognizes duplicates often looks (`{"received":true}`, then `{"duplicate":true}`),
/// while one that repeats its work gives every copy an answer of its own. Two copies cannot tell
/// these apart, so there must be at least three.
fn only_first_copy_differs(config: &ChaosRunConfig, answered: &[&DeliveryResult]) -> bool {
    let mut answers: BTreeMap<(u16, &str), usize> = BTreeMap::new();
    for delivery in answered {
        let body = if config.compare_bodies {
            delivery.response_sha256.as_str()
        } else {
            ""
        };
        *answers.entry((delivery.status_code, body)).or_default() += 1;
    }
    answers.len() == 2
        && answers.values().any(|copies| *copies == 1)
        && answered.len() >= 3
        && answered.iter().all(|d| (200..300).contains(&d.status_code))
}

/// Compares the responses of every delivery that replayed one source capture. Returns the findings
/// and, separately, the differences that are no evidence of repeated work.
pub fn diff_responses(
    config: &ChaosRunConfig,
    deliveries: &[DeliveryResult],
) -> (Vec<Finding>, Vec<Finding>) {
    let mut by_source: BTreeMap<&str, Vec<&DeliveryResult>> = BTreeMap::new();
    for delivery in deliveries {
        by_source
            .entry(delivery.source_delivery_id.as_str())
            .or_default()
            .push(delivery);
    }

    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    for (source, items) in by_source {
        let mut push = |kind: FindingKind, detail: String| {
            findings.push(Finding {
                kind,
                source_delivery_id: source.to_owned(),
                detail,
            });
        };
        let (failed, answered): (Vec<&DeliveryResult>, Vec<&DeliveryResult>) =
            items.iter().partition(|d| d.error.is_some());
        if let Some(first) = failed.first() {
            push(
                FindingKind::TransportError,
                format!(
                    "{} of {} deliveries got no response: {}",
                    failed.len(),
                    items.len(),
                    first.error.as_deref().unwrap_or_default()
                ),
            );
        }

        let server_errors: Vec<&&DeliveryResult> =
            answered.iter().filter(|d| d.status_code >= 500).collect();
        if let Some(first) = server_errors.first() {
            push(
                FindingKind::ServerError,
                format!(
                    "{} of {} deliveries returned 5xx ({}); first body: {}",
                    server_errors.len(),
                    items.len(),
                    status_histogram(&answered),
                    first.response_preview
                ),
            );
        }

        let expired_mode = matches!(config.mode, ChaosMode::ExpiredTimestampReplay { .. });
        if !expired_mode
            && !answered.is_empty()
            && answered.iter().all(|d| (400..500).contains(&d.status_code))
        {
            push(
                FindingKind::AllRejected,
                format!(
                    "every delivery was rejected ({}), so the handler logic never ran; check --secret matches the target's signing secret. First body: {}",
                    status_histogram(&answered),
                    answered[0].response_preview
                ),
            );
        }

        if expired_mode {
            let accepted = answered
                .iter()
                .filter(|d| (200..300).contains(&d.status_code))
                .count();
            if accepted > 0 {
                push(
                    FindingKind::AcceptedExpiredSignature,
                    format!(
                        "{accepted} delivery signed outside the replay window was accepted ({})",
                        status_histogram(&answered)
                    ),
                );
            }
        }

        if only_first_copy_differs(config, &answered) {
            let mut samples: Vec<String> = answered
                .iter()
                .map(|d| format!("{} {}", d.status_code, d.response_preview))
                .collect();
            samples.sort_unstable();
            samples.dedup();
            warnings.push(Finding {
                kind: if answered.iter().any(|d| d.status_code != answered[0].status_code) {
                    FindingKind::StatusDivergence
                } else {
                    FindingKind::BodyDivergence
                },
                source_delivery_id: source.to_owned(),
                detail: format!(
                    "one copy got another answer than the other {}, as when a handler reports duplicates: {}",
                    answered.len() - 1,
                    samples.join(" | ")
                ),
            });
        } else if answered.len() > 1 {
            let statuses: BTreeSet<u16> = answered.iter().map(|d| d.status_code).collect();
            if statuses.len() > 1 {
                push(
                    FindingKind::StatusDivergence,
                    format!(
                        "{} copies of one event got different statuses: {}",
                        answered.len(),
                        status_histogram(&answered)
                    ),
                );
            }
            let bodies: BTreeSet<&str> = answered
                .iter()
                .map(|d| d.response_sha256.as_str())
                .collect();
            if config.compare_bodies && bodies.len() > 1 {
                let mut samples = String::new();
                for body in answered
                    .iter()
                    .map(|d| d.response_preview.as_str())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(3)
                {
                    let _ = write!(samples, "\n      {body}");
                }
                push(
                    FindingKind::BodyDivergence,
                    format!(
                        "{} copies of one event produced {} distinct response bodies (new side effects per copy?):{samples}",
                        answered.len(),
                        bodies.len()
                    ),
                );
            }
        }
    }
    findings.sort_by(|a, b| (a.kind, &a.source_delivery_id).cmp(&(b.kind, &b.source_delivery_id)));
    (findings, warnings)
}

/// Human-readable report for the terminal.
pub fn render_report(report: &ChaosReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "webhook-testkit chaos run: {} deliveries of {} capture(s) -> {} (seed {}, {})",
        report.deliveries.len(),
        report.sources.len(),
        report.target,
        report.seed,
        if report.resigned {
            "re-signed with --secret"
        } else {
            "captured signatures"
        }
    );
    for source in &report.sources {
        let items: Vec<&DeliveryResult> = report
            .deliveries
            .iter()
            .filter(|d| &d.source_delivery_id == source)
            .collect();
        let slowest = items.iter().map(|d| d.duration_us).max().unwrap_or(0);
        let route = items
            .first()
            .map_or_default(|d| format!("{} {}", d.method, d.url));
        let _ = writeln!(
            out,
            "  {source}: {} (slowest {:.1} ms) {route}",
            status_histogram(&items),
            slowest as f64 / 1_000.0
        );
    }
    if !report.verbatim_sources.is_empty() {
        let _ = writeln!(
            out,
            "  note: unknown provider, sent with captured headers: {}",
            report.verbatim_sources.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "  dispatch: max group skew {} us across {} concurrent request(s), max lateness {} us",
        report.timing.max_group_dispatch_skew_us,
        report.timing.largest_group,
        report.timing.max_dispatch_lateness_us
    );
    for warning in &report.warnings {
        let _ = writeln!(
            out,
            "  warning: {}: {}",
            warning.source_delivery_id, warning.detail
        );
    }
    if report.findings.is_empty() {
        let _ = writeln!(out, "PASS: no idempotency findings");
    } else {
        let _ = writeln!(out, "FAIL: {} finding(s)", report.findings.len());
        for finding in &report.findings {
            let _ = writeln!(
                out,
                "  [{}] {}: {}",
                finding.kind.as_str(),
                finding.source_delivery_id,
                finding.detail
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use webhook_testkit_core::verify_webhook;

    use super::*;

    fn capture(id: &str, provider: Provider, headers: &[(&str, &str)]) -> CapturedDelivery {
        CapturedDelivery {
            delivery_id: id.to_owned(),
            provider: Some(provider),
            verified: true,
            received_at_ms: 1_000,
            method: "POST".to_owned(),
            path: Some("/webhooks/in".to_owned()),
            target_status: Some(200),
            target_duration_ms: Some(1),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            raw_body: b"{\"id\":\"evt_1\",  \"type\" : \"x\"}".to_vec(),
        }
    }

    fn config(mode: ChaosMode, secret: Option<&str>) -> ChaosRunConfig {
        ChaosRunConfig {
            target: "http://127.0.0.1:1/hooks".parse().expect("uri"),
            mode,
            seed: 7,
            secret: secret.map(str::to_owned),
            timeout: Duration::from_secs(1),
            compare_bodies: true,
        }
    }

    fn result(source: &str, status: u16, body: &str) -> DeliveryResult {
        DeliveryResult {
            delivery_index: 0,
            source_delivery_id: source.to_owned(),
            method: "POST".to_owned(),
            url: "http://x/".to_owned(),
            concurrent_group: 0,
            offset_ms: 0,
            dispatched_at_us: 0,
            status_code: status,
            duration_us: 1,
            response_sha256: hex_encode(&Sha256::digest(body.as_bytes())),
            response_preview: body.to_owned(),
            error: None,
        }
    }

    #[test]
    fn resigns_exact_bytes_with_fresh_or_rewound_timestamps() {
        let source = capture(
            "del_1",
            Provider::Stripe,
            &[
                ("Stripe-Signature", "t=1,v1=00"),
                ("Content-Type", "application/json"),
            ],
        );
        let now = 1_764_590_000;
        let (headers, body) = replay_request(&source, Some("whsec_dev"), now).expect("sign");
        assert_eq!(body, source.raw_body);
        assert_eq!(headers["content-type"], "application/json");
        assert!(!headers.contains_key("Stripe-Signature"));
        verify_webhook(
            Provider::Stripe,
            "whsec_dev",
            &headers,
            &source.raw_body,
            now,
            300,
        )
        .expect("fresh signature verifies over the captured bytes");

        // Without a secret the captured headers go out untouched.
        let (verbatim, _) = replay_request(&source, None, now).expect("verbatim");
        assert_eq!(verbatim["stripe-signature"], "t=1,v1=00");

        let mut sw = capture(
            "del_sw",
            Provider::StandardWebhooks,
            &[("webhook-id", "msg_keep"), ("webhook-timestamp", "1")],
        );
        sw.raw_body = b"{}".to_vec();
        let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let (headers, _) = replay_request(&sw, Some(secret), now - 900).expect("sign");
        assert_eq!(headers["webhook-id"], "msg_keep");
        assert_eq!(headers["webhook-timestamp"], (now - 900).to_string());
    }

    #[test]
    fn toss_payments_copies_differ_in_their_transmission_id_only() {
        const ID: &str = "tosspayments-webhook-transmission-id";
        const RETRIES: &str = "tosspayments-webhook-transmission-retried-count";
        let source = capture(
            "del_toss",
            Provider::TossPayments,
            &[(ID, "whtrans_captured"), (RETRIES, "0")],
        );
        let now = 1_764_590_000;
        let copy = || {
            let (mut headers, body) = replay_request(&source, Some("key"), now).expect("sign");
            verify_webhook(Provider::TossPayments, "key", &headers, &body, now, 300)
                .expect("valid");
            let id = headers.remove(ID).expect("an ID");
            assert!(id.starts_with("whtrans_") && id != "whtrans_captured");
            (id, headers)
        };
        let (first, second) = (copy(), copy());
        assert_ne!(first.0, second.0);
        assert_eq!(first.1, second.1);
        assert_eq!(first.1[RETRIES], "0");
    }

    #[test]
    fn replays_go_to_the_recorded_route_unless_the_target_names_one() {
        let origin: Uri = "http://127.0.0.1:3000".parse().expect("uri");
        assert_eq!(
            resolve_target(&origin, Some("/webhooks/stripe?tenant=a")).to_string(),
            "http://127.0.0.1:3000/webhooks/stripe?tenant=a"
        );
        assert_eq!(
            resolve_target(&origin, None).to_string(),
            "http://127.0.0.1:3000/"
        );
        let explicit: Uri = "http://127.0.0.1:3000/other".parse().expect("uri");
        assert_eq!(
            resolve_target(&explicit, Some("/webhooks/stripe")).to_string(),
            "http://127.0.0.1:3000/other"
        );

        let mut put = capture("del_put", Provider::Github, &[]);
        put.method = "PUT".to_owned();
        let storm = config(ChaosMode::DuplicateStorm { copies: 1 }, Some("s"));
        let mut at_origin = storm.clone();
        at_origin.target = origin;
        let prepared = prepare(&[put], &at_origin, 1_000).expect("prepare");
        assert_eq!(prepared[0].method, "PUT");
        assert_eq!(prepared[0].target.path(), "/webhooks/in");
    }

    #[test]
    fn redates_linear_bodies_and_keeps_unknown_providers_verbatim() {
        let mut linear = capture("del_lin", Provider::Linear, &[("linear-signature", "00")]);
        linear.raw_body = br#"{"type":"Issue","webhookTimestamp":1700000000000}"#.to_vec();
        let (headers, body) = replay_request(&linear, Some("lin"), 1_764_590_000).expect("sign");
        assert_eq!(
            body,
            br#"{"type":"Issue","webhookTimestamp":1764590000000}"#
        );
        verify_webhook(Provider::Linear, "lin", &headers, &body, 1_764_590_001, 60)
            .expect("re-dated replay verifies");

        let mut unknown = capture("del_custom", Provider::Github, &[("x-custom-sig", "abc")]);
        unknown.provider = None;
        let (headers, body) = replay_request(&unknown, Some("s"), 1).expect("verbatim");
        assert_eq!(headers["x-custom-sig"], "abc");
        assert_eq!(body, unknown.raw_body);
    }

    #[test]
    fn plans_every_copy_and_rejects_bad_inputs() {
        let sources = [
            capture("del_a", Provider::Github, &[]),
            capture("del_b", Provider::Github, &[]),
        ];
        let storm = config(ChaosMode::DuplicateStorm { copies: 4 }, Some("s"));
        let prepared = prepare(&sources, &storm, 1_000).expect("prepare");
        assert_eq!(prepared.len(), 8);
        assert!(prepared.iter().all(|p| p.body == sources[0].raw_body));

        assert!(matches!(
            prepare(&[], &storm, 1_000),
            Err(ChaosError::NoSources)
        ));
        assert!(matches!(
            prepare(&[sources[0].clone(), sources[0].clone()], &storm, 1_000),
            Err(ChaosError::DuplicateSource(_))
        ));
        let expired = config(ChaosMode::ExpiredTimestampReplay { rewind_sec: 900 }, None);
        assert!(matches!(
            prepare(&sources, &expired, 1_000),
            Err(ChaosError::SecretRequired)
        ));
        // GitHub signs no timestamp: an "expired" replay is indistinguishable from a fresh one.
        let expired = config(
            ChaosMode::ExpiredTimestampReplay { rewind_sec: 900 },
            Some("s"),
        );
        let err = prepare(&sources, &expired, 1_000).err().expect("rejected");
        assert!(
            err.to_string()
                .contains("github signatures carry no timestamp"),
            "{err}"
        );
        let stripe = [capture("del_s", Provider::Stripe, &[])];
        assert!(prepare(&stripe, &expired, 1_000).is_ok());
    }

    fn findings_of(config: &ChaosRunConfig, deliveries: &[DeliveryResult]) -> Vec<Finding> {
        diff_responses(config, deliveries).0
    }

    #[test]
    fn a_handler_that_reports_duplicates_is_only_warned_about() {
        let storm = config(ChaosMode::DuplicateStorm { copies: 4 }, Some("s"));
        let copies = |answers: &[(u16, &str)]| -> Vec<DeliveryResult> {
            answers
                .iter()
                .map(|(status, body)| result("del", *status, body))
                .collect()
        };
        let kinds = |config: &ChaosRunConfig, answers: &[(u16, &str)]| {
            let (findings, warnings) = diff_responses(config, &copies(answers));
            let kinds = |list: Vec<Finding>| list.into_iter().map(|f| f.kind).collect::<Vec<_>>();
            (kinds(findings), kinds(warnings))
        };
        let (body, status) = (FindingKind::BodyDivergence, FindingKind::StatusDivergence);

        let reports = [(200, "dup"), (200, "dup"), (200, "new"), (200, "dup")];
        assert_eq!(kinds(&storm, &reports), (vec![], vec![body]));
        let accepted = [(202, ""), (204, ""), (204, "")];
        assert_eq!(kinds(&storm, &accepted), (vec![], vec![status]));

        // New work per copy, or too few copies to tell.
        for repeats in [
            &[(200, "1"), (200, "2"), (200, "3")][..],
            &[(200, "1"), (200, "1"), (200, "2"), (200, "2")],
            &[(200, "1"), (200, "2")],
        ] {
            assert_eq!(kinds(&storm, repeats), (vec![body], vec![]));
        }
        // Stripe keeps retrying a duplicate that is answered with anything but a 2xx.
        let refuses = [(200, ""), (409, ""), (409, "")];
        assert_eq!(kinds(&storm, &refuses), (vec![status], vec![]));

        let mut status_only = storm.clone();
        status_only.compare_bodies = false;
        assert_eq!(kinds(&status_only, &reports), (vec![], vec![]));
    }

    #[test]
    fn diffing_flags_server_errors_divergence_and_expired_acceptance() {
        let storm = config(ChaosMode::DuplicateStorm { copies: 3 }, Some("s"));
        let stable = [
            result("del_ok", 200, r#"{"order":1}"#),
            result("del_ok", 200, r#"{"order":1}"#),
        ];
        assert_eq!(findings_of(&storm, &stable), Vec::<Finding>::new());

        let racy = [
            result("del_racy", 200, r#"{"order":1}"#),
            result("del_racy", 500, "UNIQUE constraint failed"),
        ];
        let kinds: Vec<FindingKind> = findings_of(&storm, &racy)
            .into_iter()
            .map(|f| f.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                FindingKind::ServerError,
                FindingKind::StatusDivergence,
                FindingKind::BodyDivergence
            ]
        );

        let naive = [
            result("del_naive", 200, r#"{"order":1}"#),
            result("del_naive", 200, r#"{"order":2}"#),
        ];
        let findings = findings_of(&storm, &naive);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, FindingKind::BodyDivergence);
        let mut status_only = storm.clone();
        status_only.compare_bodies = false;
        assert_eq!(findings_of(&status_only, &naive), Vec::<Finding>::new());

        let mut unreachable = result("del_down", 502, "");
        unreachable.error = Some("target unreachable: connection refused".to_owned());
        assert_eq!(
            findings_of(&storm, &[unreachable])[0].kind,
            FindingKind::TransportError
        );
        let rejected = [
            result("del_badsig", 400, "bad signature"),
            result("del_badsig", 400, "bad signature"),
        ];
        assert_eq!(
            findings_of(&storm, &rejected)[0].kind,
            FindingKind::AllRejected
        );

        let expired = config(
            ChaosMode::ExpiredTimestampReplay { rewind_sec: 900 },
            Some("s"),
        );
        assert_eq!(
            findings_of(&expired, &[result("del_old", 200, "ok")])[0].kind,
            FindingKind::AcceptedExpiredSignature
        );
        assert_eq!(
            findings_of(&expired, &[result("del_old", 400, "expired")]),
            Vec::<Finding>::new()
        );
    }
}
