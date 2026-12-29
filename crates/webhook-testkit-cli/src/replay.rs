//! `POST /api/replay`: sends one captured delivery, optionally with an edited body, to a local
//! handler for the console's re-sign editor.
//!
//! The browser only names a capture and says how to sign it. The signing secret stays in the CLI
//! process unless the user types a different one for a single request.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use http::{StatusCode, Uri};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webhook_testkit_core::{
    CapturedDelivery, Provider, TestkitError, TunnelEnvelope, hex_encode, new_delivery_id,
    verify_webhook,
};

use crate::chaos::{ChaosError, replay_request, resolve_target};
use crate::outbound::{self, HttpClient};

const REPLAY_TIMEOUT: Duration = Duration::from_secs(25);
const TOLERANCE_SEC: i64 = 300;
/// Response bytes returned to the console; the target may answer with a whole HTML error page.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureMode {
    /// Sign the outgoing bytes with the dev secret at the current time.
    Resign,
    /// Send the captured headers unchanged, so an edited body carries an invalid signature.
    Preserve,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayRequest {
    pub delivery_id: String,
    /// Defaults to the `--forward` URL. An origin keeps the captured path.
    #[serde(default)]
    pub target: Option<String>,
    pub signature: SignatureMode,
    /// Edited body bytes. Omitted when the captured bytes are replayed as they are.
    #[serde(default)]
    pub body_base64: Option<String>,
    /// Replace the provider's delivery-ID header, so a handler that dedupes on it runs again.
    #[serde(default)]
    pub new_delivery_id: bool,
    /// Signing secret for this request only, instead of the CLI's `--secret`.
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid,
    Invalid,
    /// No secret or no known provider to check with.
    Unchecked,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayResult {
    pub delivery_id: String,
    pub method: String,
    pub url: String,
    pub signature: SignatureMode,
    /// What a correct handler concludes about the request that was sent.
    pub signature_status: SignatureStatus,
    pub signature_error: Option<String>,
    pub sent_headers: BTreeMap<String, String>,
    pub sent_body_base64: String,
    pub sent_body_sha256: String,
    /// Whether the sent bytes differ from the captured ones.
    pub body_changed: bool,
    pub status_code: u16,
    pub duration_ms: u32,
    pub response_body_base64: String,
    pub response_bytes: usize,
    pub response_truncated: bool,
    /// Set when the target could not be reached or timed out.
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error(
        "no target: pass `target`, or run `webhook-testkit listen` or `connect` with `--forward <url>`"
    )]
    NoTarget,
    #[error("{0}")]
    InvalidTarget(String),
    #[error(
        "`{0}` is not a loopback address or the --forward origin; replays only go to local handlers"
    )]
    TargetNotLocal(String),
    #[error("`body_base64` is not valid base64: {0}")]
    InvalidBody(TestkitError),
    #[error("no signing secret: restart the CLI with --secret, or enter one for this replay")]
    SecretRequired,
    #[error("the provider of this capture is unknown, so it cannot be re-signed")]
    UnknownProvider,
    #[error("`new_delivery_id` changes the headers, so it needs `signature: \"resign\"`")]
    NewIdNeedsResign,
    #[error(transparent)]
    Sign(#[from] ChaosError),
}

impl ReplayError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoTarget => "no_target",
            Self::InvalidTarget(_) => "invalid_target",
            Self::TargetNotLocal(_) => "target_not_local",
            Self::InvalidBody(_) => "invalid_body",
            Self::SecretRequired => "secret_required",
            Self::UnknownProvider => "unknown_provider",
            Self::NewIdNeedsResign => "new_id_needs_resign",
            Self::Sign(_) => "sign_failed",
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::NoTarget
            | Self::InvalidTarget(_)
            | Self::InvalidBody(_)
            | Self::NewIdNeedsResign => StatusCode::BAD_REQUEST,
            Self::TargetNotLocal(_) => StatusCode::FORBIDDEN,
            Self::SecretRequired | Self::UnknownProvider | Self::Sign(_) => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
        }
    }
}

/// `localhost`, `*.localhost` (RFC 6761) or a loopback IP literal.
fn is_loopback_target(target: &Uri) -> bool {
    let Some(host) = target.host() else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.to_canonical().is_loopback();
    }
    let host = host.to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Resolves where a replay goes. Only loopback targets and the origin the user already chose with
/// `--forward` are allowed, so the API cannot be used to reach other hosts.
fn replay_target(
    requested: Option<&str>,
    default_target: Option<&Uri>,
    captured_path: Option<&str>,
) -> Result<Uri, ReplayError> {
    let requested = requested.map(str::trim).filter(|t| !t.is_empty());
    let target = match (requested, default_target) {
        (Some(raw), _) => outbound::parse_target_url(raw)
            .map_err(|err| ReplayError::InvalidTarget(err.to_string()))?,
        (None, Some(default)) => default.clone(),
        (None, None) => return Err(ReplayError::NoTarget),
    };
    let is_default_origin = default_target
        .is_some_and(|d| d.scheme() == target.scheme() && d.authority() == target.authority());
    if !is_default_origin && !is_loopback_target(&target) {
        return Err(ReplayError::TargetNotLocal(target.to_string()));
    }
    Ok(resolve_target(&target, captured_path))
}

/// A delivery ID in the provider's own shape: `msg_…` for Svix-style IDs, otherwise a UUID, as
/// Polar uses.
fn fresh_delivery_id(provider: Provider, now_ms: i64) -> String {
    let digest = Sha256::digest(new_delivery_id(now_ms).as_bytes());
    let hex = hex_encode(&digest);
    if provider.is_standard_webhooks() && provider != Provider::Polar {
        return format!("msg_{}", &hex[..27]);
    }
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

fn set_delivery_id(headers: &mut BTreeMap<String, String>, provider: Provider, now_ms: i64) {
    let Some(default_name) = provider.delivery_id_header() else {
        return;
    };
    // Svix sends `webhook-id` when white-labeled; drop both spellings so only one ID remains.
    let is_id_header = |name: &str| {
        name.eq_ignore_ascii_case(default_name)
            || (provider.is_standard_webhooks()
                && (name.eq_ignore_ascii_case("svix-id")
                    || name.eq_ignore_ascii_case("webhook-id")))
    };
    headers.retain(|name, _| !is_id_header(name));
    headers.insert(default_name.to_owned(), fresh_delivery_id(provider, now_ms));
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreparedReplay {
    target: Uri,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    signature_status: SignatureStatus,
    signature_error: Option<String>,
}

fn prepare(
    capture: &CapturedDelivery,
    request: &ReplayRequest,
    default_target: Option<&Uri>,
    default_secret: Option<&str>,
    now_ms: i64,
) -> Result<PreparedReplay, ReplayError> {
    let now_sec = now_ms / 1_000;
    let target = replay_target(
        request.target.as_deref(),
        default_target,
        capture.path.as_deref(),
    )?;
    let secret = request
        .secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(default_secret);

    let mut source = capture.clone();
    if let Some(edited) = &request.body_base64 {
        source.raw_body = TunnelEnvelope::decode_body(edited).map_err(ReplayError::InvalidBody)?;
    }
    let signing_secret = match request.signature {
        SignatureMode::Preserve if request.new_delivery_id => {
            return Err(ReplayError::NewIdNeedsResign);
        }
        SignatureMode::Preserve => None,
        SignatureMode::Resign => {
            let provider = source.provider.ok_or(ReplayError::UnknownProvider)?;
            if request.new_delivery_id {
                set_delivery_id(&mut source.headers, provider, now_ms);
            }
            Some(secret.ok_or(ReplayError::SecretRequired)?)
        }
    };
    let (mut headers, body) = replay_request(&source, signing_secret, now_sec)?;
    // The console shows the response, so do not invite a compressed one on the sender's behalf.
    headers.remove("accept-encoding");

    let (signature_status, signature_error) = match (source.provider, secret) {
        (Some(provider), Some(secret)) => {
            match verify_webhook(provider, secret, &headers, &body, now_sec, TOLERANCE_SEC) {
                Ok(()) => (SignatureStatus::Valid, None),
                Err(err) => (SignatureStatus::Invalid, Some(err.to_string())),
            }
        }
        _ => (SignatureStatus::Unchecked, None),
    };
    Ok(PreparedReplay {
        target,
        headers,
        body,
        signature_status,
        signature_error,
    })
}

/// Sends the replay and reports exactly what went out and what came back. Nothing is written to
/// the capture vault, which holds only deliveries that were really received.
pub async fn replay(
    client: &HttpClient,
    capture: &CapturedDelivery,
    request: &ReplayRequest,
    default_target: Option<&Uri>,
    default_secret: Option<&str>,
    now_ms: i64,
) -> Result<ReplayResult, ReplayError> {
    let prepared = prepare(capture, request, default_target, default_secret, now_ms)?;
    let exchange = outbound::send(
        client,
        &prepared.target,
        &capture.method,
        &prepared.headers,
        prepared.body.clone(),
        REPLAY_TIMEOUT,
    )
    .await;
    let shown = &exchange.body[..exchange.body.len().min(MAX_RESPONSE_BYTES)];
    Ok(ReplayResult {
        delivery_id: capture.delivery_id.clone(),
        method: capture.method.clone(),
        url: prepared.target.to_string(),
        signature: request.signature,
        signature_status: prepared.signature_status,
        signature_error: prepared.signature_error,
        sent_body_base64: TunnelEnvelope::encode_body(&prepared.body),
        sent_body_sha256: hex_encode(&Sha256::digest(&prepared.body)),
        body_changed: prepared.body != capture.raw_body,
        sent_headers: prepared.headers,
        status_code: exchange.status_code,
        duration_ms: exchange.duration_ms,
        response_body_base64: TunnelEnvelope::encode_body(shown),
        response_bytes: exchange.body.len(),
        response_truncated: shown.len() < exchange.body.len(),
        error: exchange.error,
    })
}

#[cfg(test)]
mod tests {
    use webhook_testkit_core::sign_webhook;

    use super::*;

    const NOW_MS: i64 = 1_764_590_000_000;
    const SVIX_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    fn secret_for(provider: Provider) -> &'static str {
        match provider {
            Provider::StandardWebhooks | Provider::Clerk | Provider::PortOne => SVIX_SECRET,
            _ => "dev_secret",
        }
    }

    /// A delivery captured a minute ago, so its original signature is still inside the window.
    fn capture(provider: Provider) -> CapturedDelivery {
        let sent_ms = NOW_MS - 60_000;
        let raw_body =
            format!("{{\"id\":\"evt_1\",  \"amount\": 100,\"webhookTimestamp\":{sent_ms}}}")
                .into_bytes();
        let mut headers = sign_webhook(
            provider,
            secret_for(provider),
            &raw_body,
            sent_ms / 1_000,
            "msg_captured",
        )
        .expect("sign");
        headers.insert("accept-encoding".to_owned(), "gzip".to_owned());
        if let Some(name) = provider.delivery_id_header() {
            headers.insert(name.to_owned(), "msg_captured".to_owned());
        }
        CapturedDelivery {
            delivery_id: "del_1".to_owned(),
            provider: Some(provider),
            verified: true,
            received_at_ms: sent_ms,
            method: "POST".to_owned(),
            path: Some("/webhooks/in?tenant=a".to_owned()),
            target_status: Some(200),
            target_duration_ms: Some(1),
            headers,
            raw_body,
        }
    }

    fn request(signature: SignatureMode, body: Option<&[u8]>) -> ReplayRequest {
        ReplayRequest {
            delivery_id: "del_1".to_owned(),
            target: Some("http://localhost:3000".to_owned()),
            signature,
            body_base64: body.map(TunnelEnvelope::encode_body),
            new_delivery_id: false,
            secret: None,
        }
    }

    fn edited(capture: &CapturedDelivery) -> Vec<u8> {
        String::from_utf8(capture.raw_body.clone())
            .expect("utf-8")
            .replace("100", "999")
            .into_bytes()
    }

    #[test]
    fn an_edited_body_is_validly_resigned_or_keeps_an_invalid_signature() {
        for provider in Provider::ALL {
            let capture = capture(provider);
            let secret = secret_for(provider);
            let body = edited(&capture);

            let resigned = prepare(
                &capture,
                &request(SignatureMode::Resign, Some(&body)),
                None,
                Some(secret),
                NOW_MS,
            )
            .expect("resign");
            assert_eq!(
                resigned.signature_status,
                SignatureStatus::Valid,
                "{provider:?}"
            );
            verify_webhook(
                provider,
                secret,
                &resigned.headers,
                &resigned.body,
                NOW_MS / 1_000,
                5,
            )
            .unwrap_or_else(|err| panic!("{provider:?}: not fresh: {err}"));
            if provider != Provider::Linear {
                assert_eq!(resigned.body, body, "{provider:?}: edited bytes are exact");
            }

            let preserved = prepare(
                &capture,
                &request(SignatureMode::Preserve, Some(&body)),
                None,
                Some(secret),
                NOW_MS,
            )
            .expect("preserve");
            assert_eq!(preserved.body, body, "{provider:?}");
            assert_eq!(
                preserved.signature_status,
                SignatureStatus::Invalid,
                "{provider:?}"
            );
            assert_eq!(
                preserved.signature_error.as_deref(),
                Some("HMAC digest mismatch")
            );
            for name in provider.signature_headers() {
                assert_eq!(
                    preserved.headers.get(*name),
                    capture.headers.get(*name),
                    "{provider:?}"
                );
            }
        }
    }

    #[test]
    fn unedited_replays_send_the_captured_bytes_to_the_captured_route() {
        let capture = capture(Provider::Stripe);
        let sent = prepare(
            &capture,
            &request(SignatureMode::Preserve, None),
            None,
            Some("dev_secret"),
            NOW_MS,
        )
        .expect("prepare");
        assert_eq!(sent.body, capture.raw_body);
        assert_eq!(sent.signature_status, SignatureStatus::Valid);
        assert_eq!(
            sent.target.to_string(),
            "http://localhost:3000/webhooks/in?tenant=a"
        );
        assert!(!sent.headers.contains_key("accept-encoding"));
    }

    #[test]
    fn a_new_delivery_id_replaces_only_the_providers_id_header() {
        for provider in Provider::ALL {
            let mut capture = capture(provider);
            if provider == Provider::Clerk {
                // White-labeled Svix capture: the old ID must not survive under the other name.
                capture
                    .headers
                    .insert("Webhook-Id".to_owned(), "msg_captured".to_owned());
            }
            let mut req = request(SignatureMode::Resign, None);
            req.new_delivery_id = true;
            let sent =
                prepare(&capture, &req, None, Some(secret_for(provider)), NOW_MS).expect("prepare");
            assert_eq!(
                sent.signature_status,
                SignatureStatus::Valid,
                "{provider:?}"
            );
            assert!(
                sent.headers.values().all(|v| v != "msg_captured"),
                "{provider:?}: {:?}",
                sent.headers
            );
            if let Some(name) = provider.delivery_id_header() {
                let again = prepare(&capture, &req, None, Some(secret_for(provider)), NOW_MS)
                    .expect("prepare");
                assert_ne!(sent.headers[name], again.headers[name], "{provider:?}");
            }
            // Without the flag the captured ID stays, so duplicates remain recognizable.
            req.new_delivery_id = false;
            let kept =
                prepare(&capture, &req, None, Some(secret_for(provider)), NOW_MS).expect("prepare");
            if let Some(name) = provider.delivery_id_header() {
                assert_eq!(kept.headers[name], "msg_captured", "{provider:?}");
            }
        }
        let uuid = fresh_delivery_id(Provider::Github, NOW_MS);
        let groups: Vec<usize> = uuid.split('-').map(str::len).collect();
        assert_eq!(groups, [8, 4, 4, 4, 12], "{uuid}");
    }

    #[test]
    fn replays_only_reach_loopback_or_the_configured_forward_origin() {
        let forward: Uri = "https://app.test:8443/webhooks/stripe"
            .parse()
            .expect("uri");
        for ok in [
            "http://localhost:3000",
            "http://LOCALHOST:3000/x",
            "http://api.localhost:3000",
            "http://127.0.0.1:1",
            "http://127.9.9.9",
            "http://[::1]:3000",
            "https://app.test:8443/other",
        ] {
            assert!(
                replay_target(Some(ok), Some(&forward), None).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "http://example.com",
            "http://10.0.0.2:3000",
            "http://169.254.169.254/latest",
            "http://localhost.evil.example",
            "http://localhost@evil.example/",
            "http://127.0.0.1.evil.example",
            "http://0.0.0.0:3000",
            "https://app.test",
            "http://app.test:8443",
        ] {
            assert!(
                matches!(
                    replay_target(Some(bad), Some(&forward), None),
                    Err(ReplayError::TargetNotLocal(_))
                ),
                "{bad}"
            );
        }
        assert_eq!(
            replay_target(None, Some(&forward), Some("/captured")).expect("default"),
            forward
        );
        assert!(matches!(
            replay_target(Some(" "), None, None),
            Err(ReplayError::NoTarget)
        ));
        assert!(matches!(
            replay_target(Some("localhost:3000"), None, None),
            Err(ReplayError::InvalidTarget(_))
        ));
    }

    #[test]
    fn secrets_come_from_the_request_then_the_cli_and_errors_are_specific() {
        let capture = capture(Provider::Stripe);
        let mut req = request(SignatureMode::Resign, None);
        let run = |capture: &CapturedDelivery, req: &ReplayRequest, secret: Option<&str>| {
            prepare(capture, req, None, secret, NOW_MS)
        };
        assert_eq!(
            run(&capture, &req, None).expect_err("no secret").code(),
            "secret_required"
        );
        req.secret = Some("typed".to_owned());
        let sent = run(&capture, &req, Some("cli")).expect("typed secret");
        verify_webhook(
            Provider::Stripe,
            "typed",
            &sent.headers,
            &sent.body,
            NOW_MS / 1_000,
            5,
        )
        .expect("signed with the typed secret");

        // A secret that is not base64 cannot sign Svix-style deliveries.
        let clerk = self::capture(Provider::Clerk);
        req.secret = Some("whsec_local_dev".to_owned());
        assert_eq!(
            run(&clerk, &req, None).expect_err("bad secret").code(),
            "sign_failed"
        );

        let mut unknown = capture.clone();
        unknown.provider = None;
        assert_eq!(
            run(&unknown, &req, None).expect_err("unknown").code(),
            "unknown_provider"
        );
        let preserved = run(
            &unknown,
            &request(SignatureMode::Preserve, None),
            Some("cli"),
        )
        .expect("verbatim");
        assert_eq!(preserved.signature_status, SignatureStatus::Unchecked);

        let mut bad = request(SignatureMode::Preserve, None);
        bad.new_delivery_id = true;
        assert_eq!(
            run(&capture, &bad, None).expect_err("new id").code(),
            "new_id_needs_resign"
        );
        bad.new_delivery_id = false;
        bad.body_base64 = Some("%%%".to_owned());
        assert_eq!(
            run(&capture, &bad, None).expect_err("base64").code(),
            "invalid_body"
        );
    }
}
