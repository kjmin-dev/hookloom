//! The parts of the Toss Payments and PortOne APIs that a webhook handler needs: both companies
//! tell it to look a payment up before it believes the amount and the status in an event.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Bytes;
use serde_json::{Value, json};
use webhook_testkit_core::simulate::ApiObject;

use crate::json_reply;
use crate::provider_api::{Backend, Call, Refusal, percent_decode};

fn unsupported(api: &str) -> Refusal {
    Refusal {
        status: StatusCode::BAD_REQUEST,
        code: "WEBHOOK_TESTKIT_UNSUPPORTED",
        message: format!("webhook-testkit's {api} API does not implement this request"),
    }
}

/// `GET /v1/payments/{paymentKey}` and `GET /v1/payments/orders/{orderId}`.
#[derive(Default)]
pub struct TossPayments {
    /// Payment objects by `paymentKey`.
    payments: BTreeMap<String, Value>,
}

impl TossPayments {
    fn put(&mut self, payment: &Value) {
        if let Some(key) = payment["paymentKey"].as_str() {
            self.payments.insert(key.to_owned(), payment.clone());
        }
    }
}

impl Backend for TossPayments {
    fn add_chain(&mut self, objects: Vec<ApiObject>, events: &[&[u8]]) {
        for object in objects {
            self.put(&object.value);
        }
        for event in events {
            if let Ok(event) = serde_json::from_slice::<Value>(event) {
                self.put(&event["data"]);
            }
        }
    }

    fn respond(&mut self, call: &Call<'_>) -> Result<Value, Refusal> {
        // The secret key is the user name of HTTP Basic authentication, with an empty password.
        let authorized = call
            .authorization
            .and_then(|value| value.strip_prefix("Basic "))
            .and_then(|encoded| BASE64.decode(encoded.trim()).ok())
            .is_some_and(|user| user.len() > 1 && user.ends_with(b":"));
        if !authorized {
            return Err(Refusal {
                status: StatusCode::UNAUTHORIZED,
                code: "UNAUTHORIZED_KEY",
                message: "인증되지 않은 시크릿 키 혹은 클라이언트 키 입니다. (expected `Authorization: Basic base64({SECRET_KEY}:)`, with the colon)"
                    .to_owned(),
            });
        }
        let path = call
            .path
            .strip_prefix("/v1/payments/")
            .filter(|_| call.method == Method::GET)
            .ok_or_else(|| unsupported("Toss Payments"))?;
        let found = match path.split_once('/') {
            None => self.payments.get(&percent_decode(path)),
            Some(("orders", order)) if !order.contains('/') => {
                let order = percent_decode(order);
                self.payments
                    .values()
                    .find(|payment| payment["orderId"] == order)
            }
            Some(_) => return Err(unsupported("Toss Payments")),
        };
        found.cloned().ok_or_else(|| Refusal {
            status: StatusCode::NOT_FOUND,
            code: "NOT_FOUND_PAYMENT",
            message: "존재하지 않는 결제 정보 입니다.".to_owned(),
        })
    }

    fn error(&self, refusal: &Refusal) -> Response<Full<Bytes>> {
        let code = if refusal.status.is_server_error() {
            "FAILED_INTERNAL_SYSTEM_PROCESSING"
        } else {
            refusal.code
        };
        json_reply(
            refusal.status,
            &json!({ "code": code, "message": refusal.message }),
        )
    }
}

/// `GET /payments/{paymentId}` and `GET /billing-keys/{billingKey}`.
#[derive(Default)]
pub struct PortOne {
    payments: BTreeMap<String, Value>,
    billing_keys: BTreeMap<String, Value>,
}

impl Backend for PortOne {
    /// The events have nothing but IDs, so they add nothing to the objects.
    fn add_chain(&mut self, objects: Vec<ApiObject>, _events: &[&[u8]]) {
        for object in objects.into_iter().map(|object| object.value) {
            if let Some(key) = object["billingKey"].as_str() {
                self.billing_keys.insert(key.to_owned(), object);
            } else if let Some(id) = object["id"].as_str() {
                self.payments.insert(id.to_owned(), object);
            }
        }
    }

    fn respond(&mut self, call: &Call<'_>) -> Result<Value, Refusal> {
        let authorized = call.authorization.is_some_and(|value| {
            ["PortOne ", "Bearer "].iter().any(|scheme| {
                value
                    .strip_prefix(scheme)
                    .is_some_and(|secret| !secret.trim().is_empty())
            })
        });
        if !authorized {
            return Err(Refusal {
                status: StatusCode::UNAUTHORIZED,
                code: "UNAUTHORIZED",
                message: "expected `Authorization: PortOne {API_SECRET}`".to_owned(),
            });
        }
        let segments: Vec<&str> = call.path.trim_matches('/').split('/').collect();
        let (objects, id, code) = match (call.method, &segments[..]) {
            (&Method::GET, ["payments", id]) => (&self.payments, id, "PAYMENT_NOT_FOUND"),
            (&Method::GET, ["billing-keys", key]) => {
                (&self.billing_keys, key, "BILLING_KEY_NOT_FOUND")
            }
            _ => return Err(unsupported("PortOne")),
        };
        let id = percent_decode(id);
        objects.get(&id).cloned().ok_or_else(|| Refusal {
            status: StatusCode::NOT_FOUND,
            code,
            message: format!("webhook-testkit does not know `{id}`"),
        })
    }

    fn error(&self, refusal: &Refusal) -> Response<Full<Bytes>> {
        json_reply(
            refusal.status,
            &json!({ "type": refusal.code, "message": refusal.message }),
        )
    }
}

#[cfg(test)]
mod tests {
    use webhook_testkit_core::Provider;
    use webhook_testkit_core::simulate::{ScenarioOptions, api_objects, build_scenario};

    use super::*;
    use crate::provider_api::State;

    /// The API with one chain, and the events of that chain.
    fn api(provider: Provider, scenario: &str) -> (State, Vec<Value>) {
        let options = ScenarioOptions {
            seed: 3,
            end_sec: 1_764_590_000,
            overrides: vec![
                "PAYMENT_STATUS_CHANGED:data.metadata.cart=7"
                    .parse()
                    .expect("override"),
            ],
            ..ScenarioOptions::default()
        };
        let events = build_scenario(provider, scenario, &options).expect("events");
        let mut backend: Box<dyn Backend> = match provider {
            Provider::TossPayments => Box::<TossPayments>::default(),
            _ => Box::<PortOne>::default(),
        };
        let bodies: Vec<&[u8]> = events.iter().map(|event| event.body.as_slice()).collect();
        backend.add_chain(
            api_objects(provider, scenario, &options).expect("objects"),
            &bodies,
        );
        let events = bodies
            .iter()
            .map(|body| serde_json::from_slice(body).expect("json"))
            .collect();
        (State::new(backend), events)
    }

    fn call(
        state: &mut State,
        request: &str,
        authorization: Option<&str>,
    ) -> Result<Value, String> {
        let (method, target) = request.split_once(' ').expect("METHOD /path");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        state
            .respond(&Call {
                method: &method.parse().expect("method"),
                path,
                query,
                body: b"",
                authorization,
            })
            .map_err(|refusal| format!("{} {}", refusal.status.as_u16(), refusal.code))
    }

    #[test]
    fn toss_payments_are_found_by_either_id_as_the_last_event_left_them() {
        let auth = format!("Basic {}", BASE64.encode("test_sk_x:"));
        let auth = Some(auth.as_str());
        let (mut api, events) = api(Provider::TossPayments, "virtual-account");
        let payment = &events[0]["data"];
        assert_eq!(payment["status"], "WAITING_FOR_DEPOSIT");
        let (key, order) = (
            payment["paymentKey"].as_str().expect("key"),
            payment["orderId"].as_str().expect("order"),
        );
        let found = call(&mut api, &format!("GET /v1/payments/{key}"), auth).expect("by key");
        assert_eq!(found["status"], "DONE");
        assert_eq!(found["metadata"], json!({ "cart": 7 }));
        // What a handler compares a `DEPOSIT_CALLBACK` with.
        assert_eq!(found["secret"], events[3]["secret"]);
        assert_eq!(found["orderId"], events[3]["orderId"]);
        let by_order = format!("GET /v1/payments/orders/{order}");
        assert_eq!(call(&mut api, &by_order, auth).as_ref(), Ok(&found));

        let no_colon = format!("Basic {}", BASE64.encode("test_sk_x"));
        for (request, auth, expected) in [
            ("GET /v1/payments/nope", auth, "404 NOT_FOUND_PAYMENT"),
            (&by_order, None, "401 UNAUTHORIZED_KEY"),
            (&by_order, Some(no_colon.as_str()), "401 UNAUTHORIZED_KEY"),
            (
                "POST /v1/payments/confirm",
                auth,
                "400 WEBHOOK_TESTKIT_UNSUPPORTED",
            ),
            (
                "GET /v1/settlements",
                auth,
                "400 WEBHOOK_TESTKIT_UNSUPPORTED",
            ),
        ] {
            assert_eq!(
                call(&mut api, request, auth).expect_err(request),
                expected,
                "{request}"
            );
        }
        assert_eq!((api.usage.requests, api.usage.refused.len()), (7, 4));
    }

    #[test]
    fn portone_payments_and_billing_keys_are_found() {
        let auth = Some("PortOne secret");
        let (mut api, events) = api(Provider::PortOne, "payment-cancellation");
        let id = events[0]["data"]["paymentId"].as_str().expect("id");
        let request = format!("GET /payments/{id}?storeId=store-1");
        let found = call(&mut api, &request, auth).expect("payment");
        assert_eq!(found["status"], "CANCELLED");
        assert_eq!(found["amount"]["cancelled"], found["amount"]["total"]);
        for (event, cancellation) in events[2..].iter().zip(
            found["cancellations"]
                .as_array()
                .expect("both cancellations"),
        ) {
            assert_eq!(event["data"]["cancellationId"], cancellation["id"]);
        }
        for (request, auth, expected) in [
            (request.as_str(), Some("PortOne "), "401 UNAUTHORIZED"),
            ("GET /payments/nope", auth, "404 PAYMENT_NOT_FOUND"),
            ("GET /billing-keys/nope", auth, "404 BILLING_KEY_NOT_FOUND"),
            (
                "POST /payments/x/cancel",
                auth,
                "400 WEBHOOK_TESTKIT_UNSUPPORTED",
            ),
        ] {
            assert_eq!(call(&mut api, request, auth).expect_err(request), expected);
        }

        let (mut api, events) = self::api(Provider::PortOne, "billing-key");
        let key = events[0]["data"]["billingKey"].as_str().expect("key");
        let found = call(&mut api, &format!("GET /billing-keys/{key}"), auth).expect("key");
        assert_eq!(found["status"], "DELETED");
    }
}
