//! `webhook-testkit listen`: records every delivery with its exact bytes and, with `--forward`, passes it
//! on to the local app and gives the sender the app's answer.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use serde_json::json;
use webhook_testkit_core::{CapturedDelivery, Provider, new_delivery_id, verify_webhook};

use crate::chaos::resolve_target;
use crate::outbound::{self, Exchange};
use crate::tunnel::{Verification, log_delivery};
use crate::{api, json_reply, unix_now_ms};

const TOLERANCE_SEC: i64 = 300;
const DELIVERY_ID: HeaderName = HeaderName::from_static("x-webhook-testkit-delivery-id");

pub struct Wiretap {
    pub api: api::ApiState,
    /// Signature scheme to verify; detected from the headers when `None`.
    pub provider: Option<Provider>,
    pub forward: Option<Forward>,
}

pub struct Forward {
    pub target: Uri,
    pub timeout: Duration,
}

/// Whether forwarding to `target` would come straight back to the wiretap itself.
pub fn is_own_address(target: &Uri, listen: SocketAddr) -> bool {
    let default_port = if target.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    let host = target.host().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let reaches = host.eq_ignore_ascii_case("localhost")
        || host.parse().is_ok_and(|ip: std::net::IpAddr| {
            ip == listen.ip() || (listen.ip().is_unspecified() && ip.is_loopback())
        });
    target.port_u16().unwrap_or(default_port) == listen.port() && reaches
}

impl Wiretap {
    pub async fn handle(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        if req.method() == Method::GET && req.uri().path() == "/healthz" {
            return Ok(json_reply(StatusCode::OK, &json!({"ok": true})));
        }
        if api::is_api_route(req.method(), req.uri().path()) {
            let (status, body) = api::respond(req, peer, &self.api, unix_now_ms()).await;
            return Ok(json_reply(status, &body));
        }
        Ok(self.deliver(req).await)
    }

    async fn deliver(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let started = Instant::now();
        let received_at_ms = unix_now_ms();
        let method = req.method().as_str().to_owned();
        let mut path = req.uri().path_and_query().map(ToString::to_string);
        let mut headers = BTreeMap::new();
        for (k, v) in req.headers() {
            if let Ok(val) = v.to_str() {
                headers.insert(k.as_str().to_owned(), val.to_owned());
            }
        }
        let raw_body = match req.into_body().collect().await {
            Ok(c) => c.to_bytes().to_vec(),
            Err(_) => {
                return json_reply(StatusCode::BAD_REQUEST, &json!({"error": "bad_body"}));
            }
        };

        let provider = self.provider.or_else(|| Provider::detect(&headers));
        let verification = match (provider, self.api.secret.as_deref()) {
            (Some(provider), Some(secret)) => {
                let now_sec = received_at_ms / 1_000;
                match verify_webhook(
                    provider,
                    secret,
                    &headers,
                    &raw_body,
                    now_sec,
                    TOLERANCE_SEC,
                ) {
                    Ok(()) => Verification::Verified,
                    Err(_) => Verification::Invalid,
                }
            }
            _ => Verification::Unchecked,
        };
        let verified = verification == Verification::Verified;
        let delivery_id = new_delivery_id(received_at_ms);

        let (mut response, duration_ms) = if let Some(forward) = &self.forward {
            // An origin alone keeps the path the sender used, as in `chaos run`.
            let target = resolve_target(&forward.target, path.as_deref());
            path = target.path_and_query().map(ToString::to_string);
            let exchange = match self.api.client.get().await {
                Ok(client) => {
                    outbound::send(
                        client,
                        &target,
                        &method,
                        &headers,
                        raw_body.clone(),
                        forward.timeout,
                    )
                    .await
                }
                Err(err) => Exchange::failed(StatusCode::BAD_GATEWAY, err.to_string()),
            };
            log_delivery(
                &method,
                &delivery_id,
                provider,
                verification,
                &(&exchange).into(),
            );
            (answer_of(&exchange, &delivery_id), exchange.duration_ms)
        } else {
            let status = if verified {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            };
            let body = json!({
                "deliveryId": delivery_id,
                "provider": provider.map(Provider::as_str),
                "verified": verified,
            });
            let duration = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
            (json_reply(status, &body), duration)
        };
        if let Ok(id) = HeaderValue::from_str(&delivery_id) {
            response.headers_mut().insert(DELIVERY_ID, id);
        }

        let delivery = CapturedDelivery {
            delivery_id,
            provider,
            verified,
            received_at_ms,
            method,
            path,
            target_status: Some(response.status().as_u16()),
            target_duration_ms: Some(duration_ms),
            headers,
            raw_body,
        };
        if self.forward.is_some() {
            // Answer first: the sender should wait for the app, not for a WAL checkpoint.
            tokio::task::spawn_blocking(move || self.record(&delivery));
        } else {
            self.record(&delivery);
        }
        response
    }

    fn record(&self, delivery: &CapturedDelivery) {
        let recorded = self
            .api
            .store
            .lock()
            .map_err(|_| "capture store lock poisoned".to_owned())
            .and_then(|mut guard| guard.record(delivery).map_err(|err| err.to_string()));
        if let Err(err) = recorded {
            eprintln!(
                "webhook-testkit: failed to record capture {}: {err}",
                delivery.delivery_id
            );
        }
    }
}

/// The app's status and body, or the gateway error that kept it from answering.
fn answer_of(exchange: &Exchange, delivery_id: &str) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(exchange.status_code).unwrap_or(StatusCode::BAD_GATEWAY);
    if let Some(error) = &exchange.error {
        return json_reply(
            status,
            &json!({ "error": error, "deliveryId": delivery_id }),
        );
    }
    let mut response = Response::new(Full::new(exchange.body.clone()));
    *response.status_mut() = status;
    if let Some(content_type) = &exchange.content_type {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, content_type.clone());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_a_forward_target_that_is_the_wiretap() {
        let own = |target: &str, listen: &str| {
            is_own_address(
                &target.parse().expect(target),
                listen.parse().expect(listen),
            )
        };
        for (target, listen) in [
            ("http://localhost:4242/hooks", "127.0.0.1:4242"),
            ("http://127.0.0.1:4242", "127.0.0.1:4242"),
            ("http://127.0.0.1:4242", "0.0.0.0:4242"),
            ("http://[::1]:4242", "[::1]:4242"),
            ("http://localhost", "127.0.0.1:80"),
        ] {
            assert!(own(target, listen), "{target} from {listen}");
        }
        for (target, listen) in [
            ("http://localhost:3000", "127.0.0.1:4242"),
            ("http://app.internal:4242", "127.0.0.1:4242"),
            ("http://192.168.0.7:4242", "127.0.0.1:4242"),
        ] {
            assert!(!own(target, listen), "{target} from {listen}");
        }
    }
}
