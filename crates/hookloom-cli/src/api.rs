//! Local API consumed by `@hookloom/console`: `GET /api/captures` lists the vault, and
//! `POST /api/replay` re-signs and replays one capture (`GET /api/replay` returns its defaults).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use hookloom_core::{CaptureStore, CapturedDelivery, Provider, TunnelEnvelope};
use http::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderName, ORIGIN};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use hyper::body::{Body, Bytes};
use serde_json::{Value, json};

use crate::outbound::LazyClient;
use crate::replay::{self, ReplayRequest};

pub const CAPTURES_PATH: &str = "/api/captures";
pub const REPLAY_PATH: &str = "/api/replay";
const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 500;
/// Room for a 16 MiB body (the relay's limit) after base64 inflation, plus the other fields.
const MAX_REPLAY_REQUEST_BYTES: usize = 24 << 20;

/// What the API needs from the `listen` or `connect` process that serves it.
pub struct ApiState {
    pub store: Arc<Mutex<CaptureStore>>,
    pub client: LazyClient,
    /// Dev signing secret. It is used to sign, and never returned to the browser.
    pub secret: Option<String>,
    /// `connect --forward`; `listen` has no target of its own.
    pub default_target: Option<Uri>,
}

/// Whether the wiretap must treat this request as an API call instead of capturing it.
pub fn is_api_route(method: &Method, path: &str) -> bool {
    match path {
        CAPTURES_PATH => method == Method::GET,
        REPLAY_PATH => method == Method::GET || method == Method::POST,
        _ => false,
    }
}

type Refusal = (StatusCode, &'static str);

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

/// Refuses everyone but this machine. `Host` alone is not enough: a remote client can send any
/// value when the wiretap listens on a public address, and a public tunnel in front of it connects
/// from loopback, which its forwarding headers give away.
fn authorize_local(headers: &HeaderMap, peer: SocketAddr) -> Result<(), Refusal> {
    const FORWARDING: [HeaderName; 3] = [
        http::header::FORWARDED,
        HeaderName::from_static("x-forwarded-for"),
        HeaderName::from_static("cf-connecting-ip"),
    ];
    let host = headers.get(HOST).and_then(|v| v.to_str().ok());
    if peer.ip().to_canonical().is_loopback()
        && is_loopback_host(host)
        && !FORWARDING.iter().any(|name| headers.contains_key(name))
    {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "loopback_only"))
    }
}

/// Refuses writes from other web pages. Browsers always send `Origin` on a cross-origin POST, and
/// requiring JSON makes them send a CORS preflight first, which this API never answers.
fn authorize_write(headers: &HeaderMap) -> Result<(), Refusal> {
    let text = |name: HeaderName| headers.get(name).map(|v| v.to_str().unwrap_or_default());
    if let Some(origin) = text(ORIGIN) {
        let authority = origin
            .split_once("://")
            .map_or(origin, |(_, authority)| authority);
        if text(HOST) != Some(authority) {
            return Err((StatusCode::FORBIDDEN, "cross_origin"));
        }
    }
    let is_json = text(CONTENT_TYPE).is_some_and(|value| {
        let essence = value.split(';').next().unwrap_or_default();
        essence.trim().eq_ignore_ascii_case("application/json")
    });
    if is_json {
        Ok(())
    } else {
        Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "json_required"))
    }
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

fn error(status: StatusCode, code: &str, message: impl Into<String>) -> (StatusCode, Value) {
    (status, json!({ "error": code, "message": message.into() }))
}

/// Serves one API request that [`is_api_route`] accepted.
pub async fn respond<B>(
    req: Request<B>,
    peer: SocketAddr,
    state: &ApiState,
    now_ms: i64,
) -> (StatusCode, Value)
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if let Err((status, code)) = authorize_local(req.headers(), peer) {
        return error(status, code, "this API answers only this machine");
    }
    if req.uri().path() == CAPTURES_PATH {
        return captures_response(req.uri().query(), &state.store);
    }
    if req.method() == Method::GET {
        return (
            StatusCode::OK,
            json!({
                "default_target": state.default_target.as_ref().map(ToString::to_string),
                "has_secret": state.secret.is_some(),
            }),
        );
    }
    if let Err((status, code)) = authorize_write(req.headers()) {
        return error(
            status,
            code,
            "replays need a same-origin application/json request",
        );
    }
    let body = match Limited::new(req.into_body(), MAX_REPLAY_REQUEST_BYTES)
        .collect()
        .await
    {
        Ok(body) => body.to_bytes(),
        Err(err) if err.is::<LengthLimitError>() => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!("the request exceeds {MAX_REPLAY_REQUEST_BYTES} bytes"),
            );
        }
        Err(err) => return error(StatusCode::BAD_REQUEST, "bad_body", err.to_string()),
    };
    let request: ReplayRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(err) => return error(StatusCode::BAD_REQUEST, "invalid_request", err.to_string()),
    };
    replay_response(&request, state, now_ms).await
}

async fn replay_response(
    request: &ReplayRequest,
    state: &ApiState,
    now_ms: i64,
) -> (StatusCode, Value) {
    let found = state
        .store
        .lock()
        .map_err(|_| "capture store lock poisoned".to_owned())
        .and_then(|store| {
            store
                .get(&request.delivery_id)
                .map_err(|err| err.to_string())
        });
    let capture = match found {
        Ok(Some(capture)) => capture,
        Ok(None) => {
            return error(
                StatusCode::NOT_FOUND,
                "unknown_delivery",
                format!("no capture `{}` in the vault", request.delivery_id),
            );
        }
        Err(message) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable",
                message,
            );
        }
    };
    let client = match state.client.get().await {
        Ok(client) => client,
        Err(err) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "client_unavailable",
                err.to_string(),
            );
        }
    };
    let result = replay::replay(
        client,
        &capture,
        request,
        state.default_target.as_ref(),
        state.secret.as_deref(),
        now_ms,
    )
    .await;
    match result {
        Ok(result) => match serde_json::to_value(&result) {
            Ok(value) => (StatusCode::OK, value),
            Err(err) => error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "encode_failed",
                err.to_string(),
            ),
        },
        Err(err) => error(err.status(), err.code(), err.to_string()),
    }
}

/// `GET /api/captures?limit=N`, newest first, with raw bodies as base64.
fn captures_response(query: Option<&str>, store: &Mutex<CaptureStore>) -> (StatusCode, Value) {
    let Ok(guard) = store.lock() else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_unavailable",
            "capture store lock poisoned",
        );
    };
    match guard.list_recent(parse_limit(query)) {
        Ok(items) => (
            StatusCode::OK,
            json!({ "captures": items.iter().map(capture_json).collect::<Vec<_>>() }),
        ),
        Err(err) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_unavailable",
            err.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use http_body_util::Full;

    use super::*;

    const LOCAL: &str = "127.0.0.1:50000";

    fn state() -> ApiState {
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
        ApiState {
            store: Arc::new(Mutex::new(store)),
            client: LazyClient::new(None),
            secret: Some("top_secret".to_owned()),
            default_target: Some("http://localhost:3000/webhooks".parse().expect("uri")),
        }
    }

    async fn call(
        state: &ApiState,
        peer: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Bytes>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req.body(Full::new(body.into())).expect("request");
        respond(req, peer.parse().expect("peer"), state, 1_764_590_000_000).await
    }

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
    fn the_wiretap_keeps_capturing_everything_that_is_not_an_api_call() {
        assert!(is_api_route(&Method::GET, CAPTURES_PATH));
        assert!(is_api_route(&Method::GET, REPLAY_PATH));
        assert!(is_api_route(&Method::POST, REPLAY_PATH));
        assert!(!is_api_route(&Method::POST, CAPTURES_PATH));
        assert!(!is_api_route(&Method::POST, "/webhooks/stripe"));
        assert!(!is_api_route(&Method::POST, "/api/replay/x"));
    }

    #[tokio::test]
    async fn lists_captures_with_exact_base64_bodies_and_clamped_limit() {
        let state = state();
        let host = [("host", "127.0.0.1:4242")];
        let (status, body) = call(
            &state,
            LOCAL,
            Method::GET,
            "/api/captures?limit=2",
            &host,
            "",
        )
        .await;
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

        assert_eq!(parse_limit(Some("limit=0")), 1);
        assert_eq!(parse_limit(Some("x=1&limit=9999")), MAX_LIMIT);
        assert_eq!(parse_limit(None), DEFAULT_LIMIT);
    }

    #[tokio::test]
    async fn refuses_remote_peers_even_with_a_spoofed_host() {
        let state = state();
        let local_host = ("host", "localhost:4242");
        for (peer, headers) in [
            ("192.168.0.9:50000", vec![local_host]),
            ("[2001:db8::1]:50000", vec![local_host]),
            (LOCAL, vec![("host", "evil.example")]),
            (LOCAL, vec![]),
            // A public tunnel that rewrites `Host` still announces the real client.
            (LOCAL, vec![local_host, ("x-forwarded-for", "203.0.113.9")]),
            (LOCAL, vec![local_host, ("forwarded", "for=203.0.113.9")]),
            (LOCAL, vec![local_host, ("cf-connecting-ip", "203.0.113.9")]),
        ] {
            for (method, path) in [
                (Method::GET, CAPTURES_PATH),
                (Method::GET, REPLAY_PATH),
                (Method::POST, REPLAY_PATH),
            ] {
                let (status, body) = call(&state, peer, method, path, &headers, "{}").await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{peer} {headers:?}");
                assert_eq!(body["error"], "loopback_only");
            }
        }
        for peer in [LOCAL, "[::1]:50000", "[::ffff:127.0.0.1]:50000"] {
            let (status, _) =
                call(&state, peer, Method::GET, CAPTURES_PATH, &[local_host], "").await;
            assert_eq!(status, StatusCode::OK, "{peer}");
        }
    }

    #[tokio::test]
    async fn refuses_replays_from_other_web_pages() {
        let state = state();
        let host = ("host", "localhost:5173");
        let json = ("content-type", "application/json; charset=utf-8");
        let unknown = r#"{"delivery_id":"nope","signature":"resign"}"#;
        let post = |headers: Vec<(&'static str, &'static str)>| {
            let state = &state;
            async move { call(state, LOCAL, Method::POST, REPLAY_PATH, &headers, unknown).await }
        };
        for origin in [
            "https://evil.example",
            "http://localhost:9999",
            "null",
            "http://localhost:5173.evil.example",
        ] {
            let (status, body) = post(vec![host, json, ("origin", origin)]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{origin}");
            assert_eq!(body["error"], "cross_origin");
        }
        // `text/plain` is what a page can send without a CORS preflight.
        for headers in [vec![host], vec![host, ("content-type", "text/plain")]] {
            assert_eq!(post(headers).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        for headers in [
            vec![host, json, ("origin", "http://localhost:5173")],
            vec![host, json],
        ] {
            let (status, body) = post(headers).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert_eq!(body["error"], "unknown_delivery");
        }
    }

    #[tokio::test]
    async fn describes_replay_defaults_without_leaking_the_secret() {
        let state = state();
        let host = ("host", "localhost:4242");
        let (status, body) = call(&state, LOCAL, Method::GET, REPLAY_PATH, &[host], "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({ "default_target": "http://localhost:3000/webhooks", "has_secret": true })
        );
    }

    #[tokio::test]
    async fn reports_malformed_and_oversized_replay_requests() {
        let state = state();
        let headers = [
            ("host", "localhost:4242"),
            ("content-type", "application/json"),
        ];
        let post = |body: Vec<u8>| {
            let (state, headers) = (&state, &headers);
            async move { call(state, LOCAL, Method::POST, REPLAY_PATH, headers, body).await }
        };
        for bad in [
            "not json",
            r#"{"delivery_id":"del_0"}"#,
            r#"{"delivery_id":"del_0","signature":"forge"}"#,
            r#"{"delivery_id":"del_0","signature":"resign","extra":1}"#,
        ] {
            let (status, body) = post(bad.as_bytes().to_vec()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(body["error"], "invalid_request");
        }
        let (status, body) =
            post(br#"{"delivery_id":"del_1","signature":"resign"}"#.to_vec()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"], "unknown_provider");
        let (status, body) = post(
            br#"{"delivery_id":"del_0","signature":"resign","target":"http://10.0.0.2/"}"#.to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "target_not_local");
        let (status, _) = post(vec![b' '; MAX_REPLAY_REQUEST_BYTES + 1]).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
