//! `webhook-testkit simulate <provider> <scenario>`: signs a provider event chain from
//! [`webhook_testkit_core::simulate`] with a local dev secret and delivers it, in order, to a handler.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Uri;
use serde::Serialize;
use webhook_testkit_core::simulate::{Fixture, SCENARIOS, SimulatedEvent};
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
    if provider != Provider::Stripe {
        return Err(
            "--fixture reads Stripe events; the other providers have scenarios only".into(),
        );
    }
    let json = std::fs::read(path)
        .map_err(|err| format!("cannot read fixture {}: {err}", path.display()))?;
    let name = path
        .file_stem()
        .map_or_else(|| "fixture".into(), std::ffi::OsStr::to_string_lossy);
    Ok(Fixture::parse(&name, &json)?)
}

/// The bodies of captured Stripe events, for `webhook-testkit export`.
pub fn export_events(captures: &[CapturedDelivery]) -> Result<Vec<serde_json::Value>, String> {
    let events = captures
        .iter()
        .filter(|capture| capture.provider == Some(Provider::Stripe))
        .map(|capture| {
            serde_json::from_slice(&capture.raw_body)
                .map_err(|err| format!("capture {} is not JSON: {err}", capture.delivery_id))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if events.is_empty() {
        return Err("none of the selected captures is a Stripe event".to_owned());
    }
    Ok(events)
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

/// Delivers the signed chain in order, waiting for each response (and `delay`) before the next.
/// With `store`, each delivery is recorded as a verified capture so `chaos run` can replay it.
pub async fn deliver_chain(
    client: &HttpClient,
    target: &Uri,
    provider: Provider,
    chain: &[SignedDelivery],
    delay: Duration,
    timeout: Duration,
    store: Option<&Arc<Mutex<CaptureStore>>>,
) -> Vec<SentDelivery> {
    let mut sent = Vec::with_capacity(chain.len());
    for (i, delivery) in chain.iter().enumerate() {
        if i > 0 && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let received_at_ms = unix_now_ms();
        let exchange = outbound::send(
            client,
            target,
            "POST",
            &delivery.headers,
            delivery.body.as_bytes().to_vec(),
            timeout,
        )
        .await;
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
                headers: delivery.headers.clone(),
                raw_body: delivery.body.as_bytes().to_vec(),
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
            index: delivery.index,
            name: delivery.name.clone(),
            url: target.to_string(),
            status_code: exchange.status_code,
            duration_us: exchange.duration_us,
            response_preview: preview,
            error: exchange.error,
        });
    }
    sent
}

/// `webhook-testkit simulate --list`.
pub fn render_catalog() -> String {
    let mut out = String::new();
    for info in SCENARIOS {
        let _ = writeln!(
            out,
            "{:<18} {:<24} {}",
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
