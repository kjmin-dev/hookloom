//! `webhook-testkit simulate <provider> <scenario>`: signs a provider event chain from
//! [`webhook_testkit_core::simulate`] with a local dev secret and delivers it, in order, to a handler.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Uri;
use serde::Serialize;
use webhook_testkit_core::simulate::{self, Fixture, SCENARIOS, SimulatedEvent, StripePrice};
use webhook_testkit_core::{
    CaptureStore, CapturedDelivery, Provider, TestkitError, new_delivery_id,
};

use crate::outbound::{self, HttpClient};

/// Exit code when any delivery of the chain did not get a 2xx (same meaning as `chaos run`).
pub const EXIT_REJECTED: u8 = 3;

#[derive(Debug, Clone, Serialize)]
pub struct SignedDelivery {
    pub index: usize,
    pub name: String,
    pub timestamp_sec: i64,
    pub headers: std::collections::BTreeMap<String, String>,
    /// Exact body bytes as UTF-8 text (every template is JSON).
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SentDelivery {
    pub index: usize,
    pub name: String,
    pub url: String,
    pub status_code: u16,
    pub duration_us: u64,
    pub response_preview: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulateReport {
    pub provider: Provider,
    pub scenario: String,
    pub seed: u64,
    pub target: String,
    pub deliveries: Vec<SentDelivery>,
}

impl SimulateReport {
    pub fn passed(&self) -> bool {
        self.deliveries
            .iter()
            .all(|d| d.error.is_none() && (200..300).contains(&d.status_code))
    }
}

/// Reads a `--fixture` file. It is named after the file, as a scenario is by its name.
pub fn read_fixture(
    path: &Path,
    provider: Provider,
) -> Result<Fixture, Box<dyn std::error::Error>> {
    let json = std::fs::read(path)
        .map_err(|err| format!("cannot read fixture {}: {err}", path.display()))?;
    let name = path
        .file_stem()
        .map_or_else(|| "fixture".into(), std::ffi::OsStr::to_string_lossy);
    Ok(Fixture::parse(provider, &name, &json)?)
}

/// Reads a `--price` file.
pub fn read_price(path: &Path) -> Result<StripePrice, Box<dyn std::error::Error>> {
    let json = std::fs::read(path)
        .map_err(|err| format!("cannot read price {}: {err}", path.display()))?;
    Ok(StripePrice::parse(&path.display().to_string(), &json)?)
}

/// The captured events of one provider, for `webhook-testkit export`. `provider` is only needed
/// when the captures do not tell: when there are several, or when a sender without headers of its
/// own (PortOne, or Polar before it is recognized) was captured as `standard_webhooks`.
pub fn export_events(
    captures: &[CapturedDelivery],
    provider: Option<Provider>,
) -> Result<(Provider, Vec<serde_json::Value>), String> {
    let mut found: Vec<Provider> = captures.iter().filter_map(|c| c.provider).collect();
    found.sort_unstable();
    found.dedup();
    let provider = match (provider, &found[..]) {
        (Some(provider), _) => provider,
        (None, [only]) => *only,
        (None, []) => return Err("none of the selected captures has a known provider".to_owned()),
        (None, several) => {
            let names: Vec<&str> = several.iter().map(|p| p.as_str()).collect();
            return Err(format!(
                "the selected captures are from {}; choose one with --provider",
                names.join(", ")
            ));
        }
    };
    let is_wanted = |captured: Option<Provider>| {
        captured == Some(provider)
            || (captured == Some(Provider::StandardWebhooks) && provider.is_standard_webhooks())
    };
    let events = captures
        .iter()
        .filter(|capture| is_wanted(capture.provider))
        .map(|capture| {
            simulate::export(provider, capture)
                .ok_or_else(|| format!("capture {} is not JSON", capture.delivery_id))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if events.is_empty() {
        return Err(format!(
            "none of the selected captures is from {}",
            provider.as_str()
        ));
    }
    Ok((provider, events))
}

/// Whether an endpoint that is registered for `patterns` gets the event. A trailing `*` matches a
/// prefix, and no pattern at all means every event.
pub fn is_registered(patterns: &[String], event_name: &str) -> bool {
    patterns.is_empty()
        || patterns.iter().any(|pattern| {
            pattern
                .strip_suffix('*')
                .map_or(pattern == event_name, |prefix| {
                    event_name.starts_with(prefix)
                })
        })
}

/// Refuses a pattern that matches none of the events, which is a typo.
pub fn check_registered(patterns: &[String], event_names: &[&str]) -> Result<(), String> {
    let unknown = patterns.iter().find(|pattern| {
        !event_names
            .iter()
            .any(|name| is_registered(std::slice::from_ref(pattern), name))
    });
    let Some(unknown) = unknown else {
        return Ok(());
    };
    let mut known = event_names.to_vec();
    known.sort_unstable();
    known.dedup();
    Err(format!(
        "--events {unknown} matches no event; this run has {}",
        known.join(", ")
    ))
}

/// Signs every event of the chain over its exact body.
pub fn sign_chain(
    provider: Provider,
    secret: &str,
    events: &[SimulatedEvent],
) -> Result<Vec<SignedDelivery>, TestkitError> {
    events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            Ok(SignedDelivery {
                index,
                name: event.name.clone(),
                timestamp_sec: event.timestamp_sec,
                headers: event.signed_headers(provider, secret)?,
                body: String::from_utf8_lossy(&event.body).into_owned(),
            })
        })
        .collect()
}

/// How a chain is sent.
pub struct Delivery<'a> {
    pub client: &'a HttpClient,
    pub target: &'a Uri,
    pub provider: Provider,
    pub secret: &'a str,
    /// Sign each event for the moment it is sent, as the provider does, and not for its own date.
    pub sign_when_sent: bool,
    pub delay: Duration,
    pub timeout: Duration,
    /// Records each delivery as a verified capture, so that `chaos run` can replay it.
    pub store: Option<&'a Arc<Mutex<CaptureStore>>>,
}

/// Delivers the events in order, waiting for each response (and the delay) before the next.
pub async fn deliver_chain(
    how: &Delivery<'_>,
    events: &[SimulatedEvent],
) -> Result<Vec<SentDelivery>, TestkitError> {
    let Delivery {
        client,
        target,
        provider,
        secret,
        sign_when_sent,
        delay,
        timeout,
        store,
    } = *how;
    let mut sent = Vec::with_capacity(events.len());
    for (i, event) in events.iter().enumerate() {
        if i > 0 && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let received_at_ms = unix_now_ms();
        let (headers, body) = if sign_when_sent {
            event.signed_at(provider, secret, received_at_ms / 1_000)?
        } else {
            (event.signed_headers(provider, secret)?, event.body.clone())
        };
        let exchange =
            outbound::send(client, target, "POST", &headers, body.clone(), timeout).await;
        if let Some(store) = store {
            let record = CapturedDelivery {
                delivery_id: new_delivery_id(received_at_ms),
                provider: Some(provider),
                verified: true,
                received_at_ms,
                method: "POST".to_owned(),
                path: target.path_and_query().map(ToString::to_string),
                target_status: Some(exchange.status_code),
                target_duration_ms: Some(exchange.duration_ms),
                headers,
                raw_body: body,
            };
            let result = store
                .lock()
                .map_err(|_| "capture store lock poisoned".to_owned())
                .and_then(|mut guard| guard.record(&record).map_err(|err| err.to_string()));
            if let Err(err) = result {
                eprintln!("webhook-testkit: failed to record capture: {err}");
            }
        }
        let preview =
            String::from_utf8_lossy(&exchange.body[..exchange.body.len().min(160)]).into_owned();
        sent.push(SentDelivery {
            index: i,
            name: event.name.clone(),
            url: target.to_string(),
            status_code: exchange.status_code,
            duration_us: exchange.duration_us,
            response_preview: preview,
            error: exchange.error,
        });
    }
    Ok(sent)
}

/// `webhook-testkit simulate --list`.
pub fn render_catalog() -> String {
    let mut out = String::new();
    for info in SCENARIOS {
        let _ = writeln!(
            out,
            "{:<18} {:<26} {}",
            info.provider.as_str(),
            info.name,
            info.description
        );
    }
    out
}

pub fn render_report(report: &SimulateReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "webhook-testkit simulate {} {} (seed {}) -> {}",
        report.provider.as_str(),
        report.scenario,
        report.seed,
        report.target
    );
    for d in &report.deliveries {
        let outcome = d.error.as_ref().map_or_else(
            || {
                format!(
                    "{} in {:.1} ms",
                    d.status_code,
                    d.duration_us as f64 / 1_000.0
                )
            },
            |err| format!("{} ({err})", d.status_code),
        );
        let _ = writeln!(out, "  {:>2}. {:<32} {outcome}", d.index + 1, d.name);
    }
    let failed = report
        .deliveries
        .iter()
        .filter(|d| d.error.is_some() || !(200..300).contains(&d.status_code))
        .count();
    if failed == 0 {
        let _ = writeln!(
            out,
            "PASS: all {} deliveries accepted",
            report.deliveries.len()
        );
    } else {
        let _ = writeln!(
            out,
            "FAIL: {failed} of {} deliveries were not accepted with a 2xx",
            report.deliveries.len()
        );
    }
    out
}

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}
