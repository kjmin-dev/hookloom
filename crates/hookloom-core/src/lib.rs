use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const SHA256_BLOCK_SIZE: usize = 64;

#[derive(Debug, Error)]
pub enum HookloomError {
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
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Stripe,
    Paddle,
    Github,
    StandardWebhooks,
}

impl Provider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::Paddle => "paddle",
            Self::Github => "github",
            Self::StandardWebhooks => "standard_webhooks",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "stripe" => Some(Self::Stripe),
            "paddle" => Some(Self::Paddle),
            "github" => Some(Self::Github),
            "standard_webhooks" | "svix" => Some(Self::StandardWebhooks),
            _ => None,
        }
    }

    /// Infers the signing scheme from the signature header a delivery carries (case-insensitive).
    pub fn detect(headers: &BTreeMap<String, String>) -> Option<Self> {
        let has = |name: &str| headers.keys().any(|k| k.eq_ignore_ascii_case(name));
        if has("stripe-signature") {
            Some(Self::Stripe)
        } else if has("paddle-signature") {
            Some(Self::Paddle)
        } else if has("x-hub-signature-256") {
            Some(Self::Github)
        } else if has("webhook-signature") {
            Some(Self::StandardWebhooks)
        } else {
            None
        }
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

/// Signs raw webhook bytes according to `provider`'s canonical header scheme.
pub fn sign_webhook(
    provider: Provider,
    secret: &str,
    raw_body: &[u8],
    timestamp_sec: i64,
    msg_id: &str,
) -> Result<BTreeMap<String, String>, HookloomError> {
    let mut headers = BTreeMap::new();
    match provider {
        Provider::Stripe => {
            let mut signed = format!("{timestamp_sec}.").into_bytes();
            signed.extend_from_slice(raw_body);
            let mac = hex_encode(&hmac_sha256(secret.as_bytes(), &signed));
            headers.insert(
                "stripe-signature".to_owned(),
                format!("t={timestamp_sec},v1={mac}"),
            );
        }
        Provider::Paddle => {
            let mut signed = format!("{timestamp_sec}:").into_bytes();
            signed.extend_from_slice(raw_body);
            let mac = hex_encode(&hmac_sha256(secret.as_bytes(), &signed));
            headers.insert(
                "paddle-signature".to_owned(),
                format!("ts={timestamp_sec};h1={mac}"),
            );
        }
        Provider::Github => {
            let mac = hex_encode(&hmac_sha256(secret.as_bytes(), raw_body));
            headers.insert("x-hub-signature-256".to_owned(), format!("sha256={mac}"));
        }
        Provider::StandardWebhooks => {
            let raw_secret = secret.strip_prefix("whsec_").unwrap_or(secret);
            let key = BASE64.decode(raw_secret)?;
            let mut signed = format!("{msg_id}.{timestamp_sec}.").into_bytes();
            signed.extend_from_slice(raw_body);
            let mac_b64 = BASE64.encode(hmac_sha256(&key, &signed));
            headers.insert("webhook-id".to_owned(), msg_id.to_owned());
            headers.insert("webhook-timestamp".to_owned(), timestamp_sec.to_string());
            headers.insert("webhook-signature".to_owned(), format!("v1,{mac_b64}"));
        }
    }
    Ok(headers)
}

/// Verifies raw webhook bytes (never re-serialized JSON) against provider headers and replay tolerance.
pub fn verify_webhook(
    provider: Provider,
    secret: &str,
    headers: &BTreeMap<String, String>,
    raw_body: &[u8],
    now_sec: i64,
    tolerance_sec: i64,
) -> Result<(), HookloomError> {
    let get_hdr = |name: &'static str| -> Result<&str, HookloomError> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .ok_or(HookloomError::MissingHeader(name))
    };

    match provider {
        Provider::Stripe => {
            let sig_hdr = get_hdr("stripe-signature")?;
            let mut ts: Option<i64> = None;
            let mut v1_hex: Option<&str> = None;
            for part in sig_hdr.split(',') {
                if let Some(t) = part.trim().strip_prefix("t=") {
                    ts = t.parse::<i64>().ok();
                } else if let Some(v1) = part.trim().strip_prefix("v1=") {
                    v1_hex = Some(v1);
                }
            }
            let timestamp_sec = ts.ok_or(HookloomError::MalformedHeader("missing t="))?;
            let provided = hex_decode(v1_hex.ok_or(HookloomError::MalformedHeader("missing v1="))?)
                .ok_or(HookloomError::MalformedHeader("invalid v1 hex"))?;
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;

            let mut signed = format!("{timestamp_sec}.").into_bytes();
            signed.extend_from_slice(raw_body);
            let expected = hmac_sha256(secret.as_bytes(), &signed);
            if !constant_time_eq(&expected, &provided) {
                return Err(HookloomError::SignatureMismatch);
            }
            Ok(())
        }
        Provider::Paddle => {
            let sig_hdr = get_hdr("paddle-signature")?;
            let mut ts: Option<i64> = None;
            let mut h1_hex: Option<&str> = None;
            for part in sig_hdr.split(';') {
                if let Some(t) = part.trim().strip_prefix("ts=") {
                    ts = t.parse::<i64>().ok();
                } else if let Some(h1) = part.trim().strip_prefix("h1=") {
                    h1_hex = Some(h1);
                }
            }
            let timestamp_sec = ts.ok_or(HookloomError::MalformedHeader("missing ts="))?;
            let provided = hex_decode(h1_hex.ok_or(HookloomError::MalformedHeader("missing h1="))?)
                .ok_or(HookloomError::MalformedHeader("invalid h1 hex"))?;
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;

            let mut signed = format!("{timestamp_sec}:").into_bytes();
            signed.extend_from_slice(raw_body);
            let expected = hmac_sha256(secret.as_bytes(), &signed);
            if !constant_time_eq(&expected, &provided) {
                return Err(HookloomError::SignatureMismatch);
            }
            Ok(())
        }
        Provider::Github => {
            let sig_hdr = get_hdr("x-hub-signature-256")?;
            let hex_part = sig_hdr
                .strip_prefix("sha256=")
                .ok_or(HookloomError::MalformedHeader("missing sha256= prefix"))?;
            let provided =
                hex_decode(hex_part).ok_or(HookloomError::MalformedHeader("invalid sha256 hex"))?;
            let expected = hmac_sha256(secret.as_bytes(), raw_body);
            if !constant_time_eq(&expected, &provided) {
                return Err(HookloomError::SignatureMismatch);
            }
            Ok(())
        }
        Provider::StandardWebhooks => {
            let msg_id = get_hdr("webhook-id")?;
            let ts_str = get_hdr("webhook-timestamp")?;
            let sig_hdr = get_hdr("webhook-signature")?;
            let timestamp_sec = ts_str
                .parse::<i64>()
                .map_err(|_| HookloomError::MalformedHeader("invalid webhook-timestamp"))?;
            check_timestamp(timestamp_sec, now_sec, tolerance_sec)?;

            let raw_secret = secret.strip_prefix("whsec_").unwrap_or(secret);
            let key = BASE64.decode(raw_secret)?;
            let mut signed = format!("{msg_id}.{timestamp_sec}.").into_bytes();
            signed.extend_from_slice(raw_body);
            let expected = hmac_sha256(&key, &signed);

            let matched = sig_hdr
                .split_whitespace()
                .filter_map(|token| token.strip_prefix("v1,"))
                .filter_map(|b64| BASE64.decode(b64).ok())
                .any(|candidate| constant_time_eq(&expected, &candidate));
            if !matched {
                return Err(HookloomError::SignatureMismatch);
            }
            Ok(())
        }
    }
}

fn check_timestamp(
    timestamp_sec: i64,
    now_sec: i64,
    tolerance_sec: i64,
) -> Result<(), HookloomError> {
    if (now_sec - timestamp_sec).abs() > tolerance_sec {
        return Err(HookloomError::TimestampExpired {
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

/// Shared WebSocket wire envelope between `hookloom` CLI and `apps/relay-worker` Durable Object.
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
    pub fn decode_body(body_base64: &str) -> Result<Vec<u8>, HookloomError> {
        Ok(BASE64.decode(body_base64)?)
    }

    /// Encodes exact raw bytes for a `body_base64` field.
    pub fn encode_body(raw_body: &[u8]) -> String {
        BASE64.encode(raw_body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedDelivery {
    pub delivery_id: String,
    pub provider: Provider,
    pub verified: bool,
    pub received_at_ms: i64,
    pub target_status: Option<u16>,
    pub target_duration_ms: Option<u32>,
    pub headers: BTreeMap<String, String>,
    pub raw_body: Vec<u8>,
}

pub struct CaptureStore {
    conn: Connection,
}

impl CaptureStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HookloomError> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, HookloomError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), HookloomError> {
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
                 raw_body BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_captures_time ON captures(received_at_ms DESC);",
        )?;
        Ok(())
    }

    pub fn record(&mut self, item: &CapturedDelivery) -> Result<(), HookloomError> {
        let headers_json = serde_json::to_string(&item.headers)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO captures (
                delivery_id, provider, verified, received_at_ms,
                target_status, target_duration_ms, headers_json, raw_body
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                item.delivery_id,
                item.provider.as_str(),
                i32::from(item.verified),
                item.received_at_ms,
                item.target_status,
                item.target_duration_ms,
                headers_json,
                item.raw_body,
            ],
        )?;
        Ok(())
    }

    pub fn list_recent(&self, limit: u32) -> Result<Vec<CapturedDelivery>, HookloomError> {
        let mut stmt = self.conn.prepare(
            "SELECT delivery_id, provider, verified, received_at_ms,
                    target_status, target_duration_ms, headers_json, raw_body
             FROM captures
             ORDER BY received_at_ms DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            let provider_str: String = r.get(1)?;
            let headers_str: String = r.get(6)?;
            Ok((
                r.get::<_, String>(0)?,
                provider_str,
                r.get::<_, i32>(2)? != 0,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<u16>>(4)?,
                r.get::<_, Option<u32>>(5)?,
                headers_str,
                r.get::<_, Vec<u8>>(7)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id, p_str, verified, ts, status, dur, hdr_json, raw_body) = row?;
            out.push(CapturedDelivery {
                delivery_id: id,
                provider: Provider::parse(&p_str).unwrap_or(Provider::Github),
                verified,
                received_at_ms: ts,
                target_status: status,
                target_duration_ms: dur,
                headers: serde_json::from_str(&hdr_json)?,
                raw_body,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_all_four_providers_and_rejects_tampering_or_replay() {
        let raw_body = br#"{"id":"evt_1","type":"invoice.paid"}"#;
        let now = 1_764_590_000;

        for (provider, secret) in [
            (Provider::Stripe, "whsec_test_stripe"),
            (Provider::Paddle, "pdl_ntfset_test"),
            (Provider::Github, "gh_hook_secret"),
            (
                Provider::StandardWebhooks,
                "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
            ),
        ] {
            let headers = sign_webhook(provider, secret, raw_body, now, "msg_01jdx").expect("sign");
            verify_webhook(provider, secret, &headers, raw_body, now + 30, 300)
                .expect("valid signature passes");

            // Any 1-byte whitespace change in raw_body must fail verification.
            let tampered = br#"{"id": "evt_1","type":"invoice.paid"}"#;
            assert!(matches!(
                verify_webhook(provider, secret, &headers, tampered, now + 30, 300),
                Err(HookloomError::SignatureMismatch)
            ));

            if provider != Provider::Github {
                assert!(matches!(
                    verify_webhook(provider, secret, &headers, raw_body, now + 900, 300),
                    Err(HookloomError::TimestampExpired { .. })
                ));
            }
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
                provider: Provider::Stripe,
                verified: true,
                received_at_ms: 1_764_590_000_000,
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
    fn detects_provider_from_signature_headers() {
        let with = |name: &str| BTreeMap::from([(name.to_owned(), "x".to_owned())]);
        assert_eq!(
            Provider::detect(&with("Stripe-Signature")),
            Some(Provider::Stripe)
        );
        assert_eq!(
            Provider::detect(&with("paddle-signature")),
            Some(Provider::Paddle)
        );
        assert_eq!(
            Provider::detect(&with("X-Hub-Signature-256")),
            Some(Provider::Github)
        );
        assert_eq!(
            Provider::detect(&with("webhook-signature")),
            Some(Provider::StandardWebhooks)
        );
        assert_eq!(Provider::detect(&with("content-type")), None);
    }
}
