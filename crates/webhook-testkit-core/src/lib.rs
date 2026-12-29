//! Webhook signatures, simulated provider events, a capture store and delivery schedules: the
//! library behind the `webhook-testkit` command-line tool.
//!
//! Signatures are computed and checked over the raw body bytes, never over re-serialized JSON.
//!
//! ```
//! use webhook_testkit_core::{Provider, sign_webhook, verify_webhook};
//!
//! let body = br#"{ "id": "evt_1" }"#;
//! let now = 1_800_000_000;
//! let headers = sign_webhook(Provider::Stripe, "whsec_dev", body, now, "evt_1")?;
//!
//! verify_webhook(Provider::Stripe, "whsec_dev", &headers, body, now, 300)?;
//! assert!(verify_webhook(Provider::Stripe, "whsec_dev", &headers, b"{}", now, 300).is_err());
//! # Ok::<(), webhook_testkit_core::TestkitError>(())
//! ```

// `json!` recurses once per token, and a Stripe object has some seventy fields.
#![recursion_limit = "512"]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod simulate;

const SHA256_BLOCK_SIZE: usize = 64;

#[derive(Debug, Error)]
pub enum TestkitError {
    #[error("missing signature header `{0}`")]
    MissingHeader(&'static str),
    #[error("malformed signature header: {0}")]
    MalformedHeader(&'static str),
    #[error("invalid base64 secret or digest: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error(
        "signature timestamp {timestamp_sec} outside tolerance window (now={now_sec}, tolerance={tolerance_sec}s)"
    )]
    TimestampExpired {
        timestamp_sec: i64,
        now_sec: i64,
        tolerance_sec: i64,
    },
    #[error("HMAC digest mismatch")]
    SignatureMismatch,
    #[error("malformed payload: {0}")]
    MalformedBody(&'static str),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Stripe,
    Paddle,
    Github,
    StandardWebhooks,
    /// Clerk delivers through Svix: Standard Webhooks signing with `svix-*` headers.
    Clerk,
    Linear,
    Shopify,
    #[serde(rename = "elevenlabs")]
    ElevenLabs,
}

/// Where a provider's signed timestamp lives, which decides how a replay can be re-dated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedTimestamp {
    /// In a signature header (Stripe, Paddle, Standard Webhooks, Clerk, ElevenLabs).
    Header,
    /// In the signed body (Linear `webhookTimestamp`, milliseconds).
    Body,
    /// Not signed at all (GitHub, Shopify): replays are only caught by delivery-ID dedupe.
    None,
}

impl Provider {
    pub const ALL: [Self; 8] = [
        Self::Stripe,
        Self::Paddle,
        Self::Github,
        Self::StandardWebhooks,
        Self::Clerk,
        Self::Linear,
        Self::Shopify,
        Self::ElevenLabs,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::Paddle => "paddle",
            Self::Github => "github",
            Self::StandardWebhooks => "standard_webhooks",
            Self::Clerk => "clerk",
            Self::Linear => "linear",
            Self::Shopify => "shopify",
            Self::ElevenLabs => "elevenlabs",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "stripe" => Some(Self::Stripe),
            "paddle" => Some(Self::Paddle),
            "github" => Some(Self::Github),
            "standard_webhooks" => Some(Self::StandardWebhooks),
            "clerk" | "svix" => Some(Self::Clerk),
            "linear" => Some(Self::Linear),
            "shopify" => Some(Self::Shopify),
            "elevenlabs" | "eleven_labs" => Some(Self::ElevenLabs),
            _ => None,
        }
    }

    pub const fn signed_timestamp(self) -> SignedTimestamp {
        match self {
            Self::Stripe
            | Self::Paddle
            | Self::StandardWebhooks
            | Self::Clerk
            | Self::ElevenLabs => SignedTimestamp::Header,
            Self::Linear => SignedTimestamp::Body,
            Self::Github | Self::Shopify => SignedTimestamp::None,
        }
    }

    /// Headers that carry this provider's signature (and signed timestamp), replaced on re-signing.
    pub const fn signature_headers(self) -> &'static [&'static str] {
        match self {
            Self::Stripe => &["stripe-signature"],
            Self::Paddle => &["paddle-signature"],
            Self::Github => &["x-hub-signature-256", "x-hub-signature"],
            Self::StandardWebhooks => &["webhook-signature", "webhook-timestamp"],
            Self::Clerk => &["svix-signature", "svix-timestamp"],
            Self::Linear => &["linear-signature", "linear-timestamp"],
            Self::Shopify => &["x-shopify-hmac-sha256"],
            Self::ElevenLabs => &["elevenlabs-signature"],
        }
    }

    /// Header with the ID a target dedupes deliveries on. `None` for Stripe, Paddle and `ElevenLabs`,
    /// whose event identity is inside the signed body.
    pub const fn delivery_id_header(self) -> Option<&'static str> {
        match self {
            Self::Github => Some("x-github-delivery"),
            Self::StandardWebhooks => Some("webhook-id"),
            Self::Clerk => Some("svix-id"),
            Self::Linear => Some("linear-delivery"),
            Self::Shopify => Some("x-shopify-webhook-id"),
            Self::Stripe | Self::Paddle | Self::ElevenLabs => None,
        }
    }

    /// Infers the signing scheme from the signature header a delivery carries (case-insensitive).
    pub fn detect(headers: &BTreeMap<String, String>) -> Option<Self> {
        let has = |name: &str| headers.keys().any(|k| k.eq_ignore_ascii_case(name));
        [
            ("stripe-signature", Self::Stripe),
            ("paddle-signature", Self::Paddle),
            ("x-hub-signature-256", Self::Github),
            ("svix-signature", Self::Clerk),
            ("webhook-signature", Self::StandardWebhooks),
            ("linear-signature", Self::Linear),
            ("x-shopify-hmac-sha256", Self::Shopify),
            ("elevenlabs-signature", Self::ElevenLabs),
        ]
        .into_iter()
        .find_map(|(header, provider)| has(header).then_some(provider))
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 over raw payload bytes.
pub fn hmac_sha256(secret: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0_u8; SHA256_BLOCK_SIZE];
    if secret.len() > SHA256_BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36_u8; SHA256_BLOCK_SIZE];
    let mut opad = [0x5c_u8; SHA256_BLOCK_SIZE];
    for i in 0..SHA256_BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let final_digest = outer.finalize();

    let mut out = [0_u8; 32];
    out.copy_from_slice(&final_digest);
    out
}

/// Constant-time byte comparison preventing timing side-channels on HMAC verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let pair_str = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(pair_str, 16).ok()?);
    }
    Some(out)
}

/// The HMAC key for a Standard Webhooks / Svix secret: the base64 text after an optional `whsec_`.
fn svix_key(secret: &str) -> Result<Vec<u8>, TestkitError> {
    Ok(BASE64.decode(secret.strip_prefix("whsec_").unwrap_or(secret))?)
}

/// Header prefix a Standard Webhooks style provider signs with: `svix-*` for Clerk (Svix's
/// default), `webhook-*` for the Standard Webhooks spec.
const fn svix_prefix(provider: Provider) -> &'static str {
    if matches!(provider, Provider::Clerk) {
        "svix"
    } else {
        "webhook"
    }
}

/// Signs raw webhook bytes according to `provider`'s canonical header scheme.
///
/// Linear signs only the body and carries its timestamp inside it (`webhookTimestamp`); the
/// `linear-timestamp` header set here mirrors `timestamp_sec` but is not signed. Use
/// [`prepare_replay`] to re-date a Linear body.
pub fn sign_webhook(
    provider: Provider,
    secret: &str,
    raw_body: &[u8],
    timestamp_sec: i64,
    msg_id: &str,
) -> Result<BTreeMap<String, String>, TestkitError> {
    let mut headers = BTreeMap::new();
    let prefixed = |prefix: String| {
        let mut signed = prefix.into_bytes();
        signed.extend_from_slice(raw_body);
        signed
    };
    match provider {
        Provider::Stripe => {
            let mac = hmac_sha256(secret.as_bytes(), &prefixed(format!("{timestamp_sec}.")));
            headers.insert(
                "stripe-signature".to_owned(),
                format!("t={timestamp_sec},v1={}", hex_encode(&mac)),
            );
        }
        Provider::Paddle => {
            let mac = hmac_sha256(secret.as_bytes(), &prefixed(format!("{timestamp_sec}:")));
            headers.insert(
                "paddle-signature".to_owned(),
                format!("ts={timestamp_sec};h1={}", hex_encode(&mac)),
            );
        }
        Provider::Github => {
            let mac = hex_encode(&hmac_sha256(secret.as_bytes(), raw_body));
            headers.insert("x-hub-signature-256".to_owned(), format!("sha256={mac}"));
        }
        Provider::StandardWebhooks | Provider::Clerk => {
            let key = svix_key(secret)?;
            let mac = hmac_sha256(&key, &prefixed(format!("{msg_id}.{timestamp_sec}.")));
            let prefix = svix_prefix(provider);
            headers.insert(format!("{prefix}-id"), msg_id.to_owned());
            headers.insert(format!("{prefix}-timestamp"), timestamp_sec.to_string());
            headers.insert(
                format!("{prefix}-signature"),
                format!("v1,{}", BASE64.encode(mac)),
            );
        }
        Provider::Linear => {
            let mac = hex_encode(&hmac_sha256(secret.as_bytes(), raw_body));
            headers.insert("linear-signature".to_owned(), mac);
            headers.insert(
                "linear-timestamp".to_owned(),
                (timestamp_sec * 1_000).to_string(),
            );
        }
        Provider::Shopify => {
            let mac = BASE64.encode(hmac_sha256(secret.as_bytes(), raw_body));
            headers.insert("x-shopify-hmac-sha256".to_owned(), mac);
        }
        Provider::ElevenLabs => {
            let mac = hmac_sha256(secret.as_bytes(), &prefixed(format!("{timestamp_sec}.")));
            headers.insert(
                "elevenlabs-signature".to_owned(),
                format!("t={timestamp_sec},v0={}", hex_encode(&mac)),
            );
        }
    }
    Ok(headers)
}

const LINEAR_TIMESTAMP_KEY: &[u8] = b"\"webhookTimestamp\"";

/// Rewrites only the digits of a Linear body's top-level `"webhookTimestamp": <ms>` value, leaving
/// every other byte as captured. Fails if the body has no such numeric field.
pub fn restamp_linear_body(raw_body: &[u8], timestamp_ms: i64) -> Result<Vec<u8>, TestkitError> {
    let missing = TestkitError::MalformedBody("no numeric \"webhookTimestamp\" field");
    let key_at = raw_body
        .windows(LINEAR_TIMESTAMP_KEY.len())
        .position(|w| w == LINEAR_TIMESTAMP_KEY)
        .ok_or(TestkitError::MalformedBody(
            "no numeric \"webhookTimestamp\" field",
        ))?;
    let mut i = key_at + LINEAR_TIMESTAMP_KEY.len();
    let skip_ws = |mut i: usize| {
        while raw_body.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    i = skip_ws(i);
    if raw_body.get(i) != Some(&b':') {
        return Err(missing);
    }
    let start = skip_ws(i + 1);
    let mut end = start;
    while raw_body.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    if end == start {
        return Err(missing);
    }
    let mut out = Vec::with_capacity(raw_body.len() + 4);
    out.extend_from_slice(&raw_body[..start]);
    out.extend_from_slice(timestamp_ms.to_string().as_bytes());
    out.extend_from_slice(&raw_body[end..]);
    Ok(out)
}

/// Signs a replay of `raw_body` dated `timestamp_sec`. Returns the headers and the body to send:
/// the captured bytes unchanged, except for providers that sign a timestamp inside the body
/// (Linear), where only that timestamp's digits are rewritten.
pub fn prepare_replay(
    provider: Provider,
    secret: &str,
    raw_body: &[u8],
    timestamp_sec: i64,
    msg_id: &str,
) -> Result<(BTreeMap<String, String>, Vec<u8>), TestkitError> {
    let body = match provider.signed_timestamp() {
        SignedTimestamp::Body => restamp_linear_body(raw_body, timestamp_sec * 1_000)?,
        SignedTimestamp::Header | SignedTimestamp::None => raw_body.to_vec(),
    };
    let headers = sign_webhook(provider, secret, &body, timestamp_sec, msg_id)?;
    Ok((headers, body))
}

/// Verifies raw webhook bytes (never re-serialized JSON) against provider headers and replay tolerance.
///
/// GitHub and Shopify sign no timestamp, so `tolerance_sec` does not apply to them. Linear's
/// signed `webhookTimestamp` is read from the body only after the HMAC over the raw bytes matches.
pub fn verify_webhook(
    provider: Provider,
    secret: &str,
    headers: &BTreeMap<String, String>,
    raw_body: &[u8],
    now_sec: i64,
    tolerance_sec: i64,
) -> Result<(), TestkitError> {
    let find = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let get_hdr = |name: &'static str| find(name).ok_or(TestkitError::MissingHeader(name));
    let check_mac = |expected: &[u8], provided: &[u8]| {
        if constant_time_eq(expected, provided) {
            Ok(())
        } else {
            Err(TestkitError::SignatureMismatch)
        }
    };
    let prefixed = |prefix: &str| {
        let mut signed = prefix.as_bytes().to_vec();
        signed.extend_from_slice(raw_body);
        signed
    };

    match provider {
        Provider::Stripe => {
            let sig_hdr = get_hdr("stripe-signature")?;
            let mut ts: Option<(&str, i64)> = None;
            // Stripe sends one `v1=` per active secret while a secret is being rolled.
            let mut v1_hexes: Vec<&str> = Vec::new();
            for part in sig_hdr.split(',') {
                if let Some(t) = part.trim().strip_prefix("t=") {
                    ts = t.parse::<i64>().ok().map(|n| (t, n));
                } else if let Some(v1) = part.trim().strip_prefix("v1=") {
                    v1_hexes.push(v1);
                }
            }
            let (ts_raw, timestamp_sec) = ts.ok_or(TestkitError::MalformedHeader("missing t="))?;
            if v1_hexes.is_empty() {
                return Err(TestkitError::MalformedHeader("missing v1="));
            }
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;
            let expected = hmac_sha256(secret.as_bytes(), &prefixed(&format!("{ts_raw}.")));
            if v1_hexes
                .iter()
                .filter_map(|hex| hex_decode(hex))
                .any(|candidate| constant_time_eq(&expected, &candidate))
            {
                Ok(())
            } else {
                Err(TestkitError::SignatureMismatch)
            }
        }
        Provider::Paddle => {
            let sig_hdr = get_hdr("paddle-signature")?;
            let mut ts: Option<(&str, i64)> = None;
            let mut h1_hex: Option<&str> = None;
            for part in sig_hdr.split(';') {
                if let Some(t) = part.trim().strip_prefix("ts=") {
                    ts = t.parse::<i64>().ok().map(|n| (t, n));
                } else if let Some(h1) = part.trim().strip_prefix("h1=") {
                    h1_hex.get_or_insert(h1);
                }
            }
            let (ts_raw, timestamp_sec) = ts.ok_or(TestkitError::MalformedHeader("missing ts="))?;
            let provided = hex_decode(h1_hex.ok_or(TestkitError::MalformedHeader("missing h1="))?)
                .ok_or(TestkitError::MalformedHeader("invalid h1 hex"))?;
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;
            check_mac(
                &hmac_sha256(secret.as_bytes(), &prefixed(&format!("{ts_raw}:"))),
                &provided,
            )
        }
        Provider::Github => {
            let hex_part = get_hdr("x-hub-signature-256")?
                .strip_prefix("sha256=")
                .ok_or(TestkitError::MalformedHeader("missing sha256= prefix"))?;
            let provided =
                hex_decode(hex_part).ok_or(TestkitError::MalformedHeader("invalid sha256 hex"))?;
            check_mac(&hmac_sha256(secret.as_bytes(), raw_body), &provided)
        }
        Provider::StandardWebhooks | Provider::Clerk => {
            // Svix sends `svix-*` headers by default and `webhook-*` when white-labeled; the
            // Standard Webhooks spec uses `webhook-*`. Accept either, preferring the provider's own.
            let (first, second) = if matches!(provider, Provider::Clerk) {
                ("svix", "webhook")
            } else {
                ("webhook", "svix")
            };
            let pick = |suffix: &str, missing: &'static str| {
                find(&format!("{first}-{suffix}"))
                    .or_else(|| find(&format!("{second}-{suffix}")))
                    .ok_or(TestkitError::MissingHeader(missing))
            };
            let msg_id = pick("id", "webhook-id")?;
            let ts_str = pick("timestamp", "webhook-timestamp")?;
            let sig_hdr = pick("signature", "webhook-signature")?;
            let timestamp_sec = ts_str
                .parse::<i64>()
                .map_err(|_| TestkitError::MalformedHeader("invalid webhook-timestamp"))?;
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;

            let expected = hmac_sha256(
                &svix_key(secret)?,
                &prefixed(&format!("{msg_id}.{ts_str}.")),
            );
            let matched = sig_hdr
                .split_whitespace()
                .filter_map(|token| token.strip_prefix("v1,"))
                .filter_map(|b64| BASE64.decode(b64).ok())
                .any(|candidate| constant_time_eq(&expected, &candidate));
            if matched {
                Ok(())
            } else {
                Err(TestkitError::SignatureMismatch)
            }
        }
        Provider::Linear => {
            let provided = hex_decode(get_hdr("linear-signature")?.trim()).ok_or(
                TestkitError::MalformedHeader("invalid linear-signature hex"),
            )?;
            check_mac(&hmac_sha256(secret.as_bytes(), raw_body), &provided)?;
            // Authentic bytes only from here on: read the signed timestamp out of the body.
            let body: serde_json::Value = serde_json::from_slice(raw_body)
                .map_err(|_| TestkitError::MalformedBody("Linear body is not JSON"))?;
            let timestamp_ms = body
                .get("webhookTimestamp")
                .and_then(serde_json::Value::as_i64)
                .ok_or(TestkitError::MalformedBody(
                    "missing numeric webhookTimestamp",
                ))?;
            if (now_sec.saturating_mul(1_000) - timestamp_ms).abs()
                > tolerance_sec.saturating_mul(1_000)
            {
                return Err(TestkitError::TimestampExpired {
                    timestamp_sec: timestamp_ms.div_euclid(1_000),
                    now_sec,
                    tolerance_sec,
                });
            }
            Ok(())
        }
        Provider::Shopify => {
            let provided = BASE64.decode(get_hdr("x-shopify-hmac-sha256")?.trim())?;
            check_mac(&hmac_sha256(secret.as_bytes(), raw_body), &provided)
        }
        Provider::ElevenLabs => {
            let sig_hdr = get_hdr("elevenlabs-signature")?;
            let mut ts: Option<(&str, i64)> = None;
            let mut v0_hex: Option<&str> = None;
            for part in sig_hdr.split(',') {
                if let Some(t) = part.trim().strip_prefix("t=") {
                    ts = t.parse::<i64>().ok().map(|n| (t, n));
                } else if let Some(v0) = part.trim().strip_prefix("v0=") {
                    v0_hex.get_or_insert(v0);
                }
            }
            let (ts_raw, timestamp_sec) = ts.ok_or(TestkitError::MalformedHeader("missing t="))?;
            let provided = hex_decode(v0_hex.ok_or(TestkitError::MalformedHeader("missing v0="))?)
                .ok_or(TestkitError::MalformedHeader("invalid v0 hex"))?;
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;
            check_mac(
                &hmac_sha256(secret.as_bytes(), &prefixed(&format!("{ts_raw}."))),
                &provided,
            )
        }
    }
}

fn check_timestamp(
    timestamp_sec: i64,
    now_sec: i64,
    tolerance_sec: i64,
) -> Result<(), TestkitError> {
    if (now_sec - timestamp_sec).abs() > tolerance_sec {
        return Err(TestkitError::TimestampExpired {
            timestamp_sec,
            now_sec,
            tolerance_sec,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChaosMode {
    DuplicateStorm { copies: u32 },
    OutOfOrderBurst,
    ExpiredTimestampReplay { rewind_sec: u64 },
    LatencyJitter { max_delay_ms: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledDelivery {
    pub delivery_index: u32,
    pub source_event_id: String,
    pub offset_ms: u32,
    pub timestamp_override_sec: Option<i64>,
    pub concurrent_group: u32,
}

/// Generates deterministic seeded chaos replay schedules for testing webhook idempotency & ordering defenses.
pub fn build_chaos_schedule(
    event_ids: &[String],
    mode: ChaosMode,
    base_timestamp_sec: i64,
    seed: u64,
) -> Vec<ScheduledDelivery> {
    let mut out = Vec::new();
    match mode {
        ChaosMode::DuplicateStorm { copies } => {
            for (group, ev_id) in event_ids.iter().enumerate() {
                for _ in 0..copies.max(1) {
                    out.push(ScheduledDelivery {
                        delivery_index: out.len() as u32,
                        source_event_id: ev_id.clone(),
                        offset_ms: 0,
                        timestamp_override_sec: None,
                        concurrent_group: group as u32,
                    });
                }
            }
        }
        ChaosMode::OutOfOrderBurst => {
            let mut indices: Vec<usize> = (0..event_ids.len()).collect();
            let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
            for i in (1..indices.len()).rev() {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let j = (state as usize) % (i + 1);
                indices.swap(i, j);
            }
            for (pos, idx) in indices.into_iter().enumerate() {
                out.push(ScheduledDelivery {
                    delivery_index: pos as u32,
                    source_event_id: event_ids[idx].clone(),
                    offset_ms: (pos as u32) * 15,
                    timestamp_override_sec: None,
                    concurrent_group: pos as u32,
                });
            }
        }
        ChaosMode::ExpiredTimestampReplay { rewind_sec } => {
            for (pos, ev_id) in event_ids.iter().enumerate() {
                out.push(ScheduledDelivery {
                    delivery_index: pos as u32,
                    source_event_id: ev_id.clone(),
                    offset_ms: 0,
                    timestamp_override_sec: Some(base_timestamp_sec - (rewind_sec as i64)),
                    concurrent_group: pos as u32,
                });
            }
        }
        ChaosMode::LatencyJitter { max_delay_ms } => {
            let mut state = seed | 1;
            for (pos, ev_id) in event_ids.iter().enumerate() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let delay = if max_delay_ms == 0 {
                    0
                } else {
                    (state as u32) % (max_delay_ms + 1)
                };
                out.push(ScheduledDelivery {
                    delivery_index: pos as u32,
                    source_event_id: ev_id.clone(),
                    offset_ms: delay,
                    timestamp_override_sec: None,
                    concurrent_group: pos as u32,
                });
            }
        }
    }
    out
}

/// Shared WebSocket wire envelope between `webhook-testkit` CLI and `apps/relay-worker` Durable Object.
///
/// Wire format: an internally tagged JSON object with snake_case `type` and field names, pinned for
/// both languages by `fixtures/tunnel/*.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TunnelEnvelope {
    BindEndpoint {
        endpoint_id: String,
        client_version: String,
    },
    WebhookIngress {
        delivery_id: String,
        endpoint_id: String,
        method: String,
        headers: BTreeMap<String, String>,
        body_base64: String,
        received_at_ms: i64,
    },
    ForwardAck {
        delivery_id: String,
        status_code: u16,
        duration_ms: u32,
    },
    Ping {
        ts_ms: i64,
    },
    Pong {
        ts_ms: i64,
    },
}

impl TunnelEnvelope {
    /// Decodes a `webhook_ingress` `body_base64` field back into the exact bytes the relay received.
    pub fn decode_body(body_base64: &str) -> Result<Vec<u8>, TestkitError> {
        Ok(BASE64.decode(body_base64)?)
    }

    /// Encodes exact raw bytes for a `body_base64` field.
    pub fn encode_body(raw_body: &[u8]) -> String {
        BASE64.encode(raw_body)
    }
}

static DELIVERY_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns a capture key that is unique across processes sharing one vault:
/// `del_<unix_ms>_<pid>_<seq>`. Two deliveries in the same millisecond, or with the same body
/// length, never collide (a collision would silently replace an earlier capture).
pub fn new_delivery_id(now_ms: i64) -> String {
    let seq = DELIVERY_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("del_{now_ms}_{}_{seq}", std::process::id())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedDelivery {
    pub delivery_id: String,
    /// `None` when no known signature header was present; the delivery is still kept.
    pub provider: Option<Provider>,
    pub verified: bool,
    pub received_at_ms: i64,
    /// HTTP method the target received (`POST` for captures recorded before it was stored).
    pub method: String,
    /// Path and query the target received, e.g. `/webhooks/stripe?x=1`; `None` for captures
    /// recorded before it was stored.
    pub path: Option<String>,
    pub target_status: Option<u16>,
    pub target_duration_ms: Option<u32>,
    pub headers: BTreeMap<String, String>,
    pub raw_body: Vec<u8>,
}

pub struct CaptureStore {
    conn: Connection,
}

impl CaptureStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TestkitError> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, TestkitError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), TestkitError> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;

             CREATE TABLE IF NOT EXISTS captures (
                 delivery_id TEXT PRIMARY KEY,
                 provider TEXT NOT NULL,
                 verified INTEGER NOT NULL,
                 received_at_ms INTEGER NOT NULL,
                 target_status INTEGER,
                 target_duration_ms INTEGER,
                 headers_json TEXT NOT NULL,
                 raw_body BLOB NOT NULL,
                 method TEXT,
                 path TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_captures_time ON captures(received_at_ms DESC);",
        )?;
        // Vaults created before `method`/`path` existed gain the columns in place.
        let columns: Vec<String> = self
            .conn
            .prepare("SELECT name FROM pragma_table_info('captures')")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<_, _>>()?;
        for column in ["method", "path"] {
            if !columns.iter().any(|c| c == column) {
                self.conn
                    .execute_batch(&format!("ALTER TABLE captures ADD COLUMN {column} TEXT"))?;
            }
        }
        Ok(())
    }

    pub fn record(&mut self, item: &CapturedDelivery) -> Result<(), TestkitError> {
        let headers_json = serde_json::to_string(&item.headers)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO captures (
                delivery_id, provider, verified, received_at_ms,
                target_status, target_duration_ms, headers_json, raw_body, method, path
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.delivery_id,
                item.provider.map_or(UNKNOWN_PROVIDER, Provider::as_str),
                i32::from(item.verified),
                item.received_at_ms,
                item.target_status,
                item.target_duration_ms,
                headers_json,
                item.raw_body,
                item.method,
                item.path,
            ],
        )?;
        Ok(())
    }

    /// Most recent captures first.
    pub fn list_recent(&self, limit: u32) -> Result<Vec<CapturedDelivery>, TestkitError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CAPTURE_COLUMNS} FROM captures
             ORDER BY received_at_ms DESC, rowid DESC
             LIMIT ?1"
        ))?;
        let rows = stmt.query_map(params![limit], read_capture_row)?;
        rows.map(|row| row?.into_delivery()).collect()
    }

    /// Looks up one capture by its delivery ID.
    pub fn get(&self, delivery_id: &str) -> Result<Option<CapturedDelivery>, TestkitError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CAPTURE_COLUMNS} FROM captures WHERE delivery_id = ?1"
        ))?;
        let mut rows = stmt.query_map(params![delivery_id], read_capture_row)?;
        rows.next().map(|row| row?.into_delivery()).transpose()
    }
}

/// Stored in the `provider` column when no signature scheme was recognized.
pub const UNKNOWN_PROVIDER: &str = "unknown";

const CAPTURE_COLUMNS: &str = "delivery_id, provider, verified, received_at_ms, \
     target_status, target_duration_ms, headers_json, raw_body, method, path";

struct CaptureRow {
    delivery_id: String,
    provider: String,
    verified: bool,
    received_at_ms: i64,
    target_status: Option<u16>,
    target_duration_ms: Option<u32>,
    headers_json: String,
    raw_body: Vec<u8>,
    method: Option<String>,
    path: Option<String>,
}

fn read_capture_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CaptureRow> {
    Ok(CaptureRow {
        delivery_id: r.get(0)?,
        provider: r.get(1)?,
        verified: r.get::<_, i32>(2)? != 0,
        received_at_ms: r.get(3)?,
        target_status: r.get(4)?,
        target_duration_ms: r.get(5)?,
        headers_json: r.get(6)?,
        raw_body: r.get(7)?,
        method: r.get(8)?,
        path: r.get(9)?,
    })
}

impl CaptureRow {
    fn into_delivery(self) -> Result<CapturedDelivery, TestkitError> {
        Ok(CapturedDelivery {
            delivery_id: self.delivery_id,
            provider: Provider::parse(&self.provider),
            verified: self.verified,
            received_at_ms: self.received_at_ms,
            method: self.method.unwrap_or_else(|| "POST".to_owned()),
            path: self.path,
            target_status: self.target_status,
            target_duration_ms: self.target_duration_ms,
            headers: serde_json::from_str(&self.headers_json)?,
            raw_body: self.raw_body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_for(provider: Provider) -> &'static str {
        match provider {
            Provider::StandardWebhooks | Provider::Clerk => {
                "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
            }
            _ => "dev_secret_for_tests",
        }
    }

    #[test]
    fn signs_and_verifies_every_provider_and_rejects_tampering_or_replay() {
        let now = 1_764_590_000;
        for provider in Provider::ALL {
            let secret = secret_for(provider);
            let raw_body = format!(
                "{{\"id\":\"evt_1\",\"type\":\"invoice.paid\",\"webhookTimestamp\":{}}}",
                now * 1_000
            )
            .into_bytes();
            let headers =
                sign_webhook(provider, secret, &raw_body, now, "msg_01jdx").expect("sign");
            verify_webhook(provider, secret, &headers, &raw_body, now + 30, 300)
                .unwrap_or_else(|err| panic!("{provider:?}: valid signature failed: {err}"));
            assert_eq!(Provider::detect(&headers), Some(provider), "{provider:?}");

            // Any 1-byte whitespace change in raw_body must fail verification.
            let mut tampered = raw_body.clone();
            tampered.insert(6, b' ');
            assert!(
                matches!(
                    verify_webhook(provider, secret, &headers, &tampered, now + 30, 300),
                    Err(TestkitError::SignatureMismatch)
                ),
                "{provider:?}"
            );
            assert!(matches!(
                verify_webhook(
                    provider,
                    "wrong_secret_value",
                    &headers,
                    &raw_body,
                    now,
                    300
                ),
                Err(TestkitError::SignatureMismatch | TestkitError::Base64(_))
            ));

            let replayed = verify_webhook(provider, secret, &headers, &raw_body, now + 900, 300);
            match provider.signed_timestamp() {
                SignedTimestamp::Header | SignedTimestamp::Body => assert!(
                    matches!(replayed, Err(TestkitError::TimestampExpired { .. })),
                    "{provider:?}: {replayed:?}"
                ),
                SignedTimestamp::None => assert!(replayed.is_ok(), "{provider:?}"),
            }
        }
    }

    #[test]
    fn matches_independent_reference_vectors() {
        // Standard Webhooks spec example, verified as Clerk/Svix (`svix-*` headers) and as
        // white-labeled `webhook-*` headers.
        let svix_body = br#"{"test": 2432232314}"#;
        let svix_secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let clerk = sign_webhook(
            Provider::Clerk,
            svix_secret,
            svix_body,
            1_614_265_330,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
        )
        .expect("sign");
        assert_eq!(
            clerk["svix-signature"],
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
        let white_labeled: BTreeMap<String, String> = clerk
            .iter()
            .map(|(k, v)| (k.replace("svix-", "webhook-"), v.clone()))
            .collect();
        verify_webhook(
            Provider::Clerk,
            svix_secret,
            &white_labeled,
            svix_body,
            1_614_265_330,
            300,
        )
        .expect("white-labeled headers");

        // Vectors computed with `openssl dgst -sha256 -hmac`, not with this crate.
        let linear_body =
            br#"{"action":"create","type":"Issue","data":{"id":"iss_1"},"webhookTimestamp":1764590000123}"#;
        let linear = sign_webhook(
            Provider::Linear,
            "lin_wh_secret",
            linear_body,
            1_764_590_000,
            "",
        )
        .expect("sign");
        assert_eq!(
            linear["linear-signature"],
            "4c73d4e8361e5569b07dbe489d81aa1aaa9c7b73fd4c43f1bf017268659861fc"
        );
        verify_webhook(
            Provider::Linear,
            "lin_wh_secret",
            &linear,
            linear_body,
            1_764_590_030,
            60,
        )
        .expect("linear within 60 s");
        assert!(matches!(
            verify_webhook(
                Provider::Linear,
                "lin_wh_secret",
                &linear,
                linear_body,
                1_764_590_090,
                60
            ),
            Err(TestkitError::TimestampExpired { .. })
        ));

        let shopify_body = br#"{"id":820982911946154508,"email":"jon@example.com"}"#;
        let shopify = sign_webhook(
            Provider::Shopify,
            "shpss_client_secret",
            shopify_body,
            0,
            "",
        )
        .expect("sign");
        assert_eq!(
            shopify["x-shopify-hmac-sha256"],
            "3Cosb8okfhBlqlleDl4AlVGBX6jm2CbpYYnQtRyr2Os="
        );

        let eleven_body =
            br#"{"type":"post_call_transcription","event_timestamp":1764590000,"data":{}}"#;
        let eleven = sign_webhook(
            Provider::ElevenLabs,
            "wsec_eleven",
            eleven_body,
            1_764_590_000,
            "",
        )
        .expect("sign");
        assert_eq!(
            eleven["elevenlabs-signature"],
            "t=1764590000,v0=3d4e7b35e07385a40e2cfcc0e73dd60f105b93e5dcd61cb95ecce5b5a1824db0"
        );
    }

    #[test]
    fn stripe_accepts_any_v1_while_a_secret_is_rolled() {
        let body = br#"{"id":"evt_roll"}"#;
        let new = sign_webhook(Provider::Stripe, "whsec_new", body, 1_000, "").expect("sign");
        let new_v1 = new["stripe-signature"].split(",v1=").nth(1).expect("v1");
        let rolled = BTreeMap::from([(
            "stripe-signature".to_owned(),
            format!("t=1000,v1={},v1={new_v1}", "00".repeat(32)),
        )]);
        verify_webhook(Provider::Stripe, "whsec_new", &rolled, body, 1_000, 300)
            .expect("second v1");
    }

    #[test]
    fn replays_rewrite_only_linears_signed_body_timestamp() {
        let captured = b"{\"type\":\"Issue\",  \"webhookTimestamp\" :  1700000000000 ,\"x\":1}\n";
        let (headers, body) =
            prepare_replay(Provider::Linear, "lin", captured, 1_764_590_000, "").expect("replay");
        assert_eq!(
            body,
            b"{\"type\":\"Issue\",  \"webhookTimestamp\" :  1764590000000 ,\"x\":1}\n"
        );
        assert_eq!(headers["linear-timestamp"], "1764590000000");
        verify_webhook(Provider::Linear, "lin", &headers, &body, 1_764_590_010, 60).expect("valid");
        assert!(matches!(
            restamp_linear_body(br#"{"webhookTimestamp":"soon"}"#, 1),
            Err(TestkitError::MalformedBody(_))
        ));
        assert!(restamp_linear_body(b"{}", 1).is_err());

        // Header-timestamped and untimestamped providers keep the captured bytes exactly.
        for provider in [Provider::Stripe, Provider::Github, Provider::Shopify] {
            let (_, body) = prepare_replay(provider, "s", captured, 1, "m").expect("replay");
            assert_eq!(body, captured);
        }
    }

    #[test]
    fn chaos_planner_is_seed_deterministic_and_store_preserves_exact_bytes() {
        let ids = vec!["evt_1".to_owned(), "evt_2".to_owned(), "evt_3".to_owned()];
        let s1 = build_chaos_schedule(&ids, ChaosMode::OutOfOrderBurst, 1_000, 42);
        let s2 = build_chaos_schedule(&ids, ChaosMode::OutOfOrderBurst, 1_000, 42);
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 3);

        let mut store = CaptureStore::open_in_memory().expect("open");
        let exact_bytes = b"{\n  \"unformatted\" : true \n}".to_vec();
        store
            .record(&CapturedDelivery {
                delivery_id: "del_1".to_owned(),
                provider: Some(Provider::Stripe),
                verified: true,
                received_at_ms: 1_764_590_000_000,
                method: "POST".to_owned(),
                path: Some("/webhooks/stripe".to_owned()),
                target_status: Some(200),
                target_duration_ms: Some(14),
                headers: BTreeMap::new(),
                raw_body: exact_bytes.clone(),
            })
            .expect("record");

        let rows = store.list_recent(10).expect("list");
        assert_eq!(rows[0].raw_body, exact_bytes);
    }

    #[test]
    fn tunnel_envelopes_match_the_shared_wire_fixtures() {
        for raw in [
            include_str!("../../../fixtures/tunnel/webhook_ingress.json"),
            include_str!("../../../fixtures/tunnel/forward_ack.json"),
            include_str!("../../../fixtures/tunnel/bind_endpoint.json"),
            include_str!("../../../fixtures/tunnel/ping.json"),
        ] {
            let fixture: serde_json::Value = serde_json::from_str(raw).expect("fixture json");
            let envelope: TunnelEnvelope = serde_json::from_str(raw).expect("envelope");
            assert_eq!(serde_json::to_value(&envelope).expect("serialize"), fixture);
        }

        let ingress: TunnelEnvelope = serde_json::from_str(include_str!(
            "../../../fixtures/tunnel/webhook_ingress.json"
        ))
        .expect("ingress");
        let TunnelEnvelope::WebhookIngress { body_base64, .. } = ingress else {
            panic!("expected webhook_ingress");
        };
        assert_eq!(
            TunnelEnvelope::decode_body(&body_base64).expect("decode"),
            "{\"id\":\"evt_1\",  \"amount\" : 49000,\"currency\":\"\u{20a9}\"}\n".as_bytes()
        );
    }

    #[test]
    fn delivery_ids_never_collide_within_a_millisecond_and_captures_are_not_replaced() {
        let ids: std::collections::BTreeSet<String> = (0..10_000)
            .map(|_| new_delivery_id(1_764_590_000_123))
            .collect();
        assert_eq!(ids.len(), 10_000);

        // Same second, same body length: previously both mapped to one key and the first was lost.
        let mut store = CaptureStore::open_in_memory().expect("store");
        for body in [b"{\"id\":\"evt_a\"}", b"{\"id\":\"evt_b\"}"] {
            store
                .record(&CapturedDelivery {
                    delivery_id: new_delivery_id(1_764_590_000_123),
                    provider: Some(Provider::Stripe),
                    verified: true,
                    received_at_ms: 1_764_590_000_123,
                    method: "POST".to_owned(),
                    path: None,
                    target_status: Some(200),
                    target_duration_ms: Some(1),
                    headers: BTreeMap::new(),
                    raw_body: body.to_vec(),
                })
                .expect("record");
        }
        let listed = store.list_recent(10).expect("list");
        assert_eq!(listed.len(), 2);
        // Ties on `received_at_ms` list the later insert first.
        assert_eq!(listed[0].raw_body, b"{\"id\":\"evt_b\"}");
        let first = store
            .get(&listed[1].delivery_id)
            .expect("get")
            .expect("found");
        assert_eq!(first.raw_body, b"{\"id\":\"evt_a\"}");
        assert!(store.get("del_missing").expect("get").is_none());
    }

    #[test]
    fn migrates_old_vaults_and_keeps_unknown_provider_captures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("old.db");
        // Schema and rows as written before `method`/`path` and unknown providers existed.
        let old = Connection::open(&path).expect("old db");
        old.execute_batch(
            "CREATE TABLE captures (
                 delivery_id TEXT PRIMARY KEY, provider TEXT NOT NULL, verified INTEGER NOT NULL,
                 received_at_ms INTEGER NOT NULL, target_status INTEGER, target_duration_ms INTEGER,
                 headers_json TEXT NOT NULL, raw_body BLOB NOT NULL);
             INSERT INTO captures VALUES ('del_old', 'stripe', 1, 5, 200, 3, '{}', X'7B7D');",
        )
        .expect("old rows");
        drop(old);

        let mut store = CaptureStore::open(&path).expect("migrated");
        let legacy = store.get("del_old").expect("get").expect("row");
        assert_eq!(legacy.provider, Some(Provider::Stripe));
        assert_eq!((legacy.method.as_str(), legacy.path), ("POST", None));
        assert_eq!(legacy.raw_body, b"{}");

        let unknown = CapturedDelivery {
            delivery_id: "del_unknown".to_owned(),
            provider: None,
            verified: false,
            received_at_ms: 6,
            method: "PUT".to_owned(),
            path: Some("/hooks/custom?tenant=a".to_owned()),
            target_status: Some(204),
            target_duration_ms: Some(1),
            headers: BTreeMap::from([("x-custom-signature".to_owned(), "abc".to_owned())]),
            raw_body: b"a=1&b=2".to_vec(),
        };
        store.record(&unknown).expect("record unknown");
        assert_eq!(store.get("del_unknown").expect("get"), Some(unknown));
        // Reopening an already migrated vault is a no-op.
        drop(store);
        assert_eq!(
            CaptureStore::open(&path)
                .expect("reopen")
                .list_recent(5)
                .expect("list")
                .len(),
            2
        );
    }

    #[test]
    fn detects_provider_from_signature_headers() {
        let with = |name: &str| BTreeMap::from([(name.to_owned(), "x".to_owned())]);
        for (header, provider) in [
            ("Stripe-Signature", Provider::Stripe),
            ("paddle-signature", Provider::Paddle),
            ("X-Hub-Signature-256", Provider::Github),
            ("webhook-signature", Provider::StandardWebhooks),
            ("svix-signature", Provider::Clerk),
            ("Linear-Signature", Provider::Linear),
            ("X-Shopify-Hmac-Sha256", Provider::Shopify),
            ("ElevenLabs-Signature", Provider::ElevenLabs),
        ] {
            assert_eq!(Provider::detect(&with(header)), Some(provider), "{header}");
        }
        assert_eq!(Provider::detect(&with("content-type")), None);
        for provider in Provider::ALL {
            assert_eq!(Provider::parse(provider.as_str()), Some(provider));
            assert_eq!(
                serde_json::to_value(provider).expect("json"),
                provider.as_str()
            );
        }
        assert_eq!(Provider::parse("svix"), Some(Provider::Clerk));
        assert_eq!(
            Provider::parse("Standard-Webhooks"),
            Some(Provider::StandardWebhooks)
        );
    }
}
