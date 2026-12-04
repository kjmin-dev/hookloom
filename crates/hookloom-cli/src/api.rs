//! Read-only capture API consumed by `@hookloom/console` (`GET /api/captures`).

use std::sync::{Arc, Mutex};

use hookloom_core::{CaptureStore, CapturedDelivery, Provider, TunnelEnvelope};
use http::{Request, StatusCode};
use serde_json::{Value, json};

pub const CAPTURES_PATH: &str = "/api/captures";
const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 500;

/// Accepts only loopback `Host` headers so a page on another origin cannot read captured payloads
/// through DNS rebinding. The console reaches this API through its same-origin dev proxy.
pub fn is_loopback_host(host: Option<&str>) -> bool {
    let Some(host) = host else { return false };
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(inner, _)| inner)
    } else {
        host.rsplit_once(':').map_or(host, |(name, _)| name)
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

fn parse_limit(query: Option<&str>) -> u32 {
    query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .find_map(|pair| pair.strip_prefix("limit="))
        .and_then(|raw| raw.parse::<u32>().ok())
        .map_or(DEFAULT_LIMIT, |n| n.clamp(1, MAX_LIMIT))
}

pub fn capture_json(item: &CapturedDelivery) -> Value {
    json!({
        "delivery_id": item.delivery_id,
        "provider": item.provider.map(Provider::as_str),
        "verified": item.verified,
        "received_at_ms": item.received_at_ms,
        "method": item.method,
        "path": item.path,
        "target_status": item.target_status,
        "target_duration_ms": item.target_duration_ms,
        "headers": item.headers,
        "raw_body_base64": TunnelEnvelope::encode_body(&item.raw_body),
    })
}

/// Serves `GET /api/captures?limit=N`, newest first, with raw bodies as base64.
pub fn captures_response<B>(
    req: &Request<B>,
    store: &Arc<Mutex<CaptureStore>>,
) -> (StatusCode, Value) {
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok());
    if !is_loopback_host(host) {
        return (StatusCode::FORBIDDEN, json!({ "error": "loopback_only" }));
    }

    let limit = parse_limit(req.uri().query());
    let Ok(guard) = store.lock() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "store_unavailable" }),
        );
    };
    match guard.list_recent(limit) {
        Ok(items) => (
            StatusCode::OK,
            json!({ "captures": items.iter().map(capture_json).collect::<Vec<_>>() }),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": err.to_string() }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn only_loopback_hosts_may_read_captures() {
        for host in [
            "localhost",
            "localhost:5173",
            "127.0.0.1:4242",
            "[::1]:4242",
            "[::1]",
        ] {
            assert!(is_loopback_host(Some(host)), "{host}");
        }
        for host in ["evil.example", "127.0.0.1.evil.example:80", "10.0.0.2:4242"] {
            assert!(!is_loopback_host(Some(host)), "{host}");
        }
        assert!(!is_loopback_host(None));
    }

    #[test]
    fn lists_captures_with_exact_base64_bodies_and_clamped_limit() {
        let mut store = CaptureStore::open_in_memory().expect("store");
        for i in 0..3 {
            store
                .record(&CapturedDelivery {
                    delivery_id: format!("del_{i}"),
                    provider: (i != 1).then_some(Provider::Github),
                    verified: i == 0,
                    received_at_ms: 1_000 + i,
                    method: "POST".to_owned(),
                    path: Some(format!("/hooks/{i}")),
                    target_status: Some(200),
                    target_duration_ms: Some(5),
                    headers: BTreeMap::from([("x-github-event".to_owned(), "push".to_owned())]),
                    raw_body: b"{ \"spaced\" : 1 }".to_vec(),
                })
                .expect("record");
        }
        let store = Arc::new(Mutex::new(store));

        let req = Request::get("/api/captures?limit=2")
            .header("host", "127.0.0.1:4242")
            .body(())
            .expect("req");
        let (status, body) = captures_response(&req, &store);
        assert_eq!(status, StatusCode::OK);
        let captures = body["captures"].as_array().expect("array");
        assert_eq!(captures.len(), 2);
        assert_eq!(captures[0]["delivery_id"], "del_2");
        assert_eq!(captures[0]["provider"], "github");
        assert_eq!(captures[0]["method"], "POST");
        assert_eq!(captures[0]["path"], "/hooks/2");
        assert_eq!(captures[1]["provider"], Value::Null);
        assert_eq!(
            captures[0]["raw_body_base64"],
            TunnelEnvelope::encode_body(b"{ \"spaced\" : 1 }")
        );

        let forbidden = Request::get("/api/captures")
            .header("host", "evil.example")
            .body(())
            .expect("req");
        assert_eq!(
            captures_response(&forbidden, &store).0,
            StatusCode::FORBIDDEN
        );

        assert_eq!(parse_limit(Some("limit=0")), 1);
        assert_eq!(parse_limit(Some("x=1&limit=9999")), MAX_LIMIT);
        assert_eq!(parse_limit(None), DEFAULT_LIMIT);
    }
}
