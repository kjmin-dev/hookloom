//! A stand-in for `api.stripe.com` that knows the objects of simulated chains, for handlers that
//! fetch the current object instead of trusting the event, as Stripe recommends.
//!
//! It covers what webhook handlers do: retrieve, list, expand, update and cancel. Anything else is
//! refused and reported, never answered with made-up data.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::header::AUTHORIZATION;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use webhook_testkit_core::simulate::ApiObject;

use crate::json_reply;

/// Collections that exist even when no chain has an object of that type.
const TYPES: [&str; 14] = [
    "charge",
    "checkout.session",
    "customer",
    "dispute",
    "event",
    "invoice",
    "invoice_payment",
    "payment_intent",
    "payment_method",
    "price",
    "product",
    "refund",
    "subscription",
    "subscription_item",
];

/// The API while it runs. It stops when this is dropped.
pub struct StripeApi {
    address: SocketAddr,
    state: Arc<Mutex<Store>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for StripeApi {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// What the handler asked for, for the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub requests: u64,
    /// Requests that did not get what Stripe would have returned, and how often.
    pub refused: BTreeMap<String, u64>,
}

impl Usage {
    /// The refused requests, one per line of a report.
    pub fn notes(&self) -> impl Iterator<Item = String> {
        self.refused
            .iter()
            .map(|(request, times)| format!("{request} ({times}×)"))
    }
}

impl StripeApi {
    pub async fn start(listen: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let address = listener.local_addr()?;
        let state = Arc::new(Mutex::new(Store::default()));
        let shared = Arc::clone(&state);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let state = Arc::clone(&shared);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| answer(Arc::clone(&state), req));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Ok(Self {
            address,
            state,
            server,
        })
    }

    /// What an SDK takes as its API base.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.address)
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a chain: the objects behind it, then what its events say about them. The API is always
    /// ahead of the deliveries: it returns every object as the last event left it.
    pub fn add_chain<'a>(
        &self,
        objects: Vec<ApiObject>,
        event_bodies: impl IntoIterator<Item = &'a [u8]>,
    ) {
        let mut store = self.store();
        for object in objects {
            store.put(object.value, object.expandable);
        }
        for body in event_bodies {
            if let Ok(event) = serde_json::from_slice::<Value>(body) {
                store.update(event["data"]["object"].clone());
                store.update(event);
            }
        }
    }

    /// Adds an event without letting it change its object: a repeated one tells nothing new.
    pub fn add_event(&self, body: &[u8]) {
        if let Ok(event) = serde_json::from_slice(body) {
            self.store().update(event);
        }
    }

    /// While there is an outage, every request gets a 500.
    pub fn set_outage(&self, outage: bool) {
        self.store().outage = outage;
    }

    pub fn usage(&self) -> Usage {
        self.store().usage.clone()
    }
}

async fn answer(
    state: Arc<Mutex<Store>>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map_or_default(http_body_util::Collected::to_bytes);
    let mut params = parse_form(parts.uri.query().unwrap_or_default());
    params.extend(parse_form(&String::from_utf8_lossy(&body)));
    let result = {
        let mut store = state.lock().unwrap_or_else(PoisonError::into_inner);
        if parts.headers.contains_key(AUTHORIZATION) {
            store.respond(&parts.method, parts.uri.path(), &params)
        } else {
            Err(Refusal {
                status: StatusCode::UNAUTHORIZED,
                code: "api_key_missing",
                message: "You did not provide an API key.".to_owned(),
            })
        }
    };
    Ok(match result {
        Ok(value) => json_reply(StatusCode::OK, &value),
        Err(refusal) => refusal.into_response(),
    })
}

struct Refusal {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl Refusal {
    fn unsupported(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "webhook_testkit_unsupported",
            message: message.into(),
        }
    }

    fn missing(kind: &str, id: &str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "resource_missing",
            message: format!("No such {kind}: '{id}'"),
        }
    }

    fn into_response(self) -> Response<Full<Bytes>> {
        let kind = if self.status.is_server_error() {
            "api_error"
        } else {
            "invalid_request_error"
        };
        let body = json!({ "error": { "code": self.code, "message": self.message, "type": kind } });
        let mut response = json_reply(self.status, &body);
        // The SDKs obey this header. Their own retries would only slow the checks down.
        response.headers_mut().insert(
            "stripe-should-retry",
            http::HeaderValue::from_static("false"),
        );
        response
    }
}

#[derive(Default)]
struct Store {
    objects: BTreeMap<String, ApiObject>,
    usage: Usage,
    outage: bool,
}

type Params = [(String, String)];

impl Store {
    fn put(&mut self, value: Value, expandable: Map<String, Value>) {
        if let Some(id) = value["id"].as_str().map(str::to_owned) {
            self.objects.insert(id, ApiObject { value, expandable });
        }
    }

    /// Replaces an object and keeps its expandable fields.
    fn update(&mut self, value: Value) {
        let expandable = value["id"]
            .as_str()
            .and_then(|id| self.objects.remove(id))
            .map_or_else(Map::new, |known| known.expandable);
        self.put(value, expandable);
    }

    fn respond(&mut self, method: &Method, path: &str, params: &Params) -> Result<Value, Refusal> {
        self.usage.requests += 1;
        if self.outage {
            return Err(Refusal {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "webhook_testkit_outage",
                message: "webhook-testkit simulates an outage of the Stripe API".to_owned(),
            });
        }
        let result = self.route(method, path, params);
        if let Err(refusal) = &result {
            let note = format!("{method} {path}: {}", refusal.message);
            *self.usage.refused.entry(note).or_default() += 1;
        }
        result
    }

    fn route(&mut self, method: &Method, path: &str, params: &Params) -> Result<Value, Refusal> {
        let unsupported =
            || Refusal::unsupported("webhook-testkit's Stripe API does not implement this request");
        let rest = path.strip_prefix("/v1/").ok_or_else(unsupported)?;
        let (kind, rest) = self.collection(rest).ok_or_else(unsupported)?;
        let mut segments = rest.split('/').filter(|s| !s.is_empty());
        let (id, nested, end) = (segments.next(), segments.next(), segments.next());
        let mut value = match (method, id, nested, end) {
            (&Method::GET, None, ..) => self.list(&kind, params)?,
            (&Method::GET, Some("search"), ..) => return Err(unsupported()),
            (&Method::GET, Some(id), None, _) => self.get(&kind, id)?.value.clone(),
            (&Method::GET, Some(id), Some(field), None) => {
                let object = self.get(&kind, id)?;
                object
                    .value
                    .get(field)
                    .or_else(|| object.expandable.get(field))
                    .filter(|list| list["object"] == "list")
                    .cloned()
                    .ok_or_else(unsupported)?
            }
            (&Method::POST, Some(id), None, _) => self.modify(&kind, id, params)?,
            (&Method::DELETE, Some(id), None, _) if kind == "subscription" => self.cancel(id)?,
            _ => return Err(unsupported()),
        };
        for (key, path) in params {
            if key.starts_with("expand[") {
                let steps: Vec<&str> = path.split('.').collect();
                self.expand(&mut value, &steps).map_err(|reason| {
                    Refusal::unsupported(format!("cannot expand {path}: {reason}"))
                })?;
            }
        }
        Ok(value)
    }

    /// Splits `checkout/sessions/cs_1` into the object type and the rest of the path.
    fn collection<'p>(&self, path: &'p str) -> Option<(String, &'p str)> {
        let known = self
            .objects
            .values()
            .filter_map(|o| o.value["object"].as_str());
        TYPES.into_iter().chain(known).find_map(|kind| {
            let rest = path.strip_prefix(&format!("{}s", kind.replace('.', "/")))?;
            (rest.is_empty() || rest.starts_with('/')).then(|| (kind.to_owned(), rest))
        })
    }

    fn get(&self, kind: &str, id: &str) -> Result<&ApiObject, Refusal> {
        self.objects
            .get(id)
            .filter(|object| object.value["object"] == kind)
            .ok_or_else(|| Refusal::missing(kind, id))
    }

    fn list(&self, kind: &str, params: &Params) -> Result<Value, Refusal> {
        let mut limit = 10;
        let mut after = None;
        let mut filters: Vec<(&str, &str)> = Vec::new();
        for (key, value) in params {
            match key.as_str() {
                "limit" => limit = value.parse().unwrap_or(limit).clamp(1, 100),
                "starting_after" => after = Some(value.as_str()),
                key if key.starts_with("expand[") => {}
                key => filters.push((key, value)),
            }
        }
        let status = filters.iter().any(|(key, _)| *key == "status");
        filters.retain(|filter| *filter != ("status", "all"));

        let mut found: Vec<&Value> = self
            .objects
            .values()
            .map(|object| &object.value)
            .filter(|value| value["object"] == kind)
            .collect();
        for (key, _) in &filters {
            if !found.is_empty() && !found.iter().any(|value| field(value, key).is_some()) {
                return Err(Refusal::unsupported(format!(
                    "webhook-testkit's Stripe API cannot filter by `{key}`"
                )));
            }
        }
        found.retain(|value| {
            filters
                .iter()
                .all(|(key, wanted)| field(value, key).is_some_and(|text| text == *wanted))
                // Stripe leaves out canceled subscriptions unless asked for them.
                && (status || kind != "subscription" || value["status"] != "canceled")
        });
        // Newest first.
        found.sort_by_key(|value| std::cmp::Reverse(value["created"].as_i64()));
        if let Some(after) = after {
            let at = found.iter().position(|value| value["id"] == after);
            found.drain(..at.map_or(found.len(), |at| at + 1));
        }
        let has_more = found.len() > limit;
        found.truncate(limit);
        Ok(json!({
            "object": "list",
            "data": found,
            "has_more": has_more,
            "url": format!("/v1/{}s", kind.replace('.', "/")),
        }))
    }

    /// Sets metadata and top-level fields the object already has.
    fn modify(&mut self, kind: &str, id: &str, params: &Params) -> Result<Value, Refusal> {
        let mut value = self.get(kind, id)?.value.clone();
        for (key, text) in params {
            if key.starts_with("expand[") {
                continue;
            }
            if let Some(name) = key
                .strip_prefix("metadata[")
                .and_then(|k| k.strip_suffix(']'))
            {
                if !value["metadata"].is_object() {
                    value["metadata"] = json!({});
                }
                if let Some(metadata) = value["metadata"].as_object_mut() {
                    if text.is_empty() {
                        metadata.remove(name);
                    } else {
                        metadata.insert(name.to_owned(), json!(text));
                    }
                }
                continue;
            }
            let new = match value.get(key) {
                Some(Value::Bool(_)) => text.parse().ok().map(Value::Bool),
                Some(Value::Number(_)) => text.parse::<i64>().ok().map(Value::from),
                Some(Value::String(_) | Value::Null) if text.is_empty() => Some(Value::Null),
                Some(Value::String(_)) => Some(json!(text)),
                Some(Value::Null) => Some(
                    text.parse::<i64>()
                        .map_or_else(|_| json!(text), Value::from),
                ),
                _ => None,
            };
            value[key.as_str()] = new.ok_or_else(|| {
                Refusal::unsupported(format!("webhook-testkit's Stripe API cannot set `{key}`"))
            })?;
        }
        self.update(value.clone());
        Ok(value)
    }

    fn cancel(&mut self, id: &str) -> Result<Value, Refusal> {
        let mut value = self.get("subscription", id)?.value.clone();
        if value["status"] != "canceled" {
            let now = json!(crate::unix_now_sec());
            value["status"] = json!("canceled");
            value["canceled_at"] = now.clone();
            value["ended_at"] = now;
            self.update(value.clone());
        }
        Ok(value)
    }

    /// Replaces the ID at `path` with the object, as `expand[]` does.
    fn expand(&self, value: &mut Value, path: &[&str]) -> Result<(), String> {
        let Some((key, rest)) = path.split_first() else {
            return Ok(());
        };
        if let Value::Array(items) = value {
            return items
                .iter_mut()
                .try_for_each(|item| self.expand(item, path));
        }
        if value.get(key).is_none() {
            let hidden = value["id"]
                .as_str()
                .and_then(|id| self.objects.get(id)?.expandable.get(*key));
            value[*key] = hidden
                .cloned()
                .ok_or_else(|| format!("there is no field `{key}`"))?;
        }
        let child = &mut value[*key];
        match child {
            Value::Null | Value::Object(_) | Value::Array(_) => {}
            Value::String(id) => {
                *child = self
                    .objects
                    .get(id)
                    .map(|object| object.value.clone())
                    .ok_or_else(|| format!("webhook-testkit does not know `{id}`"))?;
            }
            _ => return Err(format!("`{key}` is not an object")),
        }
        if child.is_null() {
            Ok(())
        } else {
            self.expand(child, rest)
        }
    }
}

/// A field that a list can be filtered by, as text. `payment[payment_intent]` is a nested one.
fn field(value: &Value, key: &str) -> Option<String> {
    let mut found = value;
    for step in key.split(['[', ']']).filter(|step| !step.is_empty()) {
        found = match found.get(step) {
            Some(next) => next,
            // Since 2025-03-31.basil an invoice names its subscription here.
            None if step == "subscription" && value["object"] == "invoice" => {
                value.pointer("/parent/subscription_details/subscription")?
            }
            None => return None,
        };
    }
    match found {
        Value::String(text) => Some(text.clone()),
        Value::Bool(_) | Value::Number(_) => Some(found.to_string()),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

/// Decodes `a=1&b%5Bc%5D=2`, the encoding of queries and of the SDKs' request bodies.
fn parse_form(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key), percent_decode(value))
        })
        .collect()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%')
            .then(|| text.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(byte) = escaped {
            out.push(byte);
            i += 3;
        } else {
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use webhook_testkit_core::Provider;
    use webhook_testkit_core::simulate::{ScenarioOptions, build_scenario, stripe_api_objects};

    use super::*;

    struct Fixture {
        store: Store,
        /// IDs by object type.
        ids: BTreeMap<String, String>,
    }

    impl Fixture {
        fn new(scenario: &str, api_version: &str) -> Self {
            let options = ScenarioOptions {
                seed: 3,
                end_sec: 1_764_590_000,
                stripe: webhook_testkit_core::simulate::StripeOptions {
                    api_version: api_version.parse().expect("version"),
                    pinned_ids: Vec::new(),
                },
                overrides: Vec::new(),
            };
            let mut store = Store::default();
            for object in stripe_api_objects(scenario, &options).expect("objects") {
                store.put(object.value, object.expandable);
            }
            for event in build_scenario(Provider::Stripe, scenario, &options).expect("events") {
                let event: Value = serde_json::from_slice(&event.body).expect("json");
                let before = store.objects.len();
                store.update(event["data"]["object"].clone());
                assert_eq!(
                    store.objects.len(),
                    before,
                    "the API knows every event's object"
                );
                store.update(event);
            }
            let ids = store
                .objects
                .iter()
                .filter_map(|(id, o)| Some((o.value["object"].as_str()?.to_owned(), id.clone())))
                .collect();
            Self { store, ids }
        }

        fn call(&mut self, request: &str) -> Result<Value, String> {
            let mut request = request.to_owned();
            for (kind, id) in &self.ids {
                request = request.replace(&format!("{{{kind}}}"), id);
            }
            let (method, target) = request.split_once(' ').expect("METHOD /path");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            self.store
                .respond(&method.parse().expect("method"), path, &parse_form(query))
                .map_err(|refusal| format!("{} {}", refusal.status.as_u16(), refusal.message))
        }

        fn ok(&mut self, request: &str) -> Value {
            self.call(request)
                .unwrap_or_else(|err| panic!("{request}: {err}"))
        }
    }

    const CURRENT: &str = "2026-12-16.endive";

    #[test]
    fn returns_objects_as_the_last_event_left_them() {
        let mut api = Fixture::new("subscription-lifecycle", CURRENT);
        let subscription = api.ok("GET /v1/subscriptions/{subscription}");
        assert_eq!(subscription["status"], "active");
        assert_eq!(api.ok("GET /v1/invoices/{invoice}")["status"], "paid");
        assert_eq!(api.ok("GET /v1/events/{event}")["object"], "event");
        assert_eq!(
            api.ok("GET /v1/subscription_items/{subscription_item}"),
            subscription["items"]["data"][0]
        );

        let mut api = Fixture::new("payment-failure", CURRENT);
        assert_eq!(
            api.ok("GET /v1/subscriptions/{subscription}")["status"],
            "canceled"
        );
        let intent = api.ok("GET /v1/payment_intents/{payment_intent}");
        assert_eq!(intent["status"], "requires_payment_method");
        assert_eq!(intent["last_payment_error"]["code"], "card_declined");
    }

    #[test]
    fn lists_filters_and_expands() {
        let mut api = Fixture::new("subscription-lifecycle", CURRENT);
        let subscription = api.ids["subscription"].clone();
        for list in [
            "GET /v1/subscriptions?customer={customer}&status=all",
            "GET /v1/invoices?subscription={subscription}&limit=1",
            "GET /v1/invoice_payments?invoice={invoice}&payment%5Btype%5D=payment_intent",
            "GET /v1/checkout/sessions?subscription={subscription}",
            "GET /v1/checkout/sessions/{checkout.session}/line_items",
            "GET /v1/invoices/{invoice}/lines",
        ] {
            let found = api.ok(list);
            assert_eq!(found["data"].as_array().map(Vec::len), Some(1), "{list}");
            assert_eq!(found["has_more"], false, "{list}");
        }
        assert_eq!(api.ok("GET /v1/refunds")["data"], json!([]));
        assert_eq!(api.ok("GET /v1/prices?active=false")["data"], json!([]));
        assert_eq!(api.ok("GET /v1/events?limit=3")["has_more"], true);

        let session = api.ok(
            "GET /v1/checkout/sessions/{checkout.session}?expand[]=line_items&expand[1]=subscription.latest_invoice.payments",
        );
        assert_eq!(session["line_items"]["data"][0]["quantity"], 1);
        assert_eq!(session["subscription"]["id"], json!(subscription));
        let payment = &session["subscription"]["latest_invoice"]["payments"]["data"][0];
        assert_eq!(payment["payment"]["type"], "payment_intent");
        let listed = api.ok("GET /v1/subscriptions?expand[]=data.customer");
        assert_eq!(listed["data"][0]["customer"]["name"], "Jenny Rosen");
        // A null stays null, as the invoice of a subscription without a schedule.
        assert!(
            api.ok("GET /v1/subscriptions/{subscription}?expand[]=schedule")["schedule"].is_null()
        );

        // Before basil the payment intent was on the invoice.
        let mut old = Fixture::new("subscription-lifecycle", "2025-02-24.acacia");
        let invoice = old.ok("GET /v1/invoices/{invoice}?expand[]=payment_intent.latest_charge");
        assert_eq!(invoice["payment_intent"]["latest_charge"]["paid"], true);
        old.ok("GET /v1/invoices?subscription={subscription}");
    }

    #[test]
    fn remembers_updates_and_cancellations() {
        let mut api = Fixture::new("subscription-lifecycle", CURRENT);
        api.ok("POST /v1/customers/{customer}?metadata%5BuserId%5D=u+1&name=Ada&phone=");
        api.ok("POST /v1/subscriptions/{subscription}?cancel_at_period_end=true&metadata[a]=1");
        api.ok("POST /v1/subscriptions/{subscription}?metadata[a]=&metadata[b]=2");
        let customer = api.ok("GET /v1/customers/{customer}");
        assert_eq!(customer["metadata"], json!({ "userId": "u 1" }));
        assert_eq!(
            (&customer["name"], &customer["phone"]),
            (&json!("Ada"), &Value::Null)
        );
        let subscription = api.ok("GET /v1/subscriptions/{subscription}");
        assert_eq!(subscription["cancel_at_period_end"], true);
        assert_eq!(subscription["metadata"], json!({ "b": "2" }));

        assert_eq!(
            api.ok("DELETE /v1/subscriptions/{subscription}")["status"],
            "canceled"
        );
        assert_eq!(api.ok("GET /v1/subscriptions")["data"], json!([]));
        let all = api.ok("GET /v1/subscriptions?status=all");
        assert_eq!(all["data"][0]["status"], "canceled");
    }

    #[test]
    fn refuses_what_it_cannot_answer_and_keeps_a_note() {
        let mut api = Fixture::new("subscription-lifecycle", CURRENT);
        for (request, expected) in [
            (
                "GET /v1/subscriptions/sub_x",
                "404 No such subscription: 'sub_x'",
            ),
            ("GET /v1/customers/{invoice}", "404 No such customer"),
            ("POST /v1/refunds?charge={charge}", "400 webhook-testkit"),
            (
                "GET /v1/subscriptions/search?query=x",
                "400 webhook-testkit",
            ),
            ("GET /v1/balance", "400 webhook-testkit"),
            ("GET /v2/core/accounts", "400 webhook-testkit"),
            ("DELETE /v1/customers/{customer}", "400 webhook-testkit"),
            (
                "GET /v1/invoices?created%5Bgte%5D=1",
                "400 webhook-testkit's Stripe API cannot filter",
            ),
            (
                "POST /v1/invoices/{invoice}?lines=x",
                "400 webhook-testkit's Stripe API cannot set",
            ),
            (
                "GET /v1/invoices/{invoice}?expand[]=nope",
                "400 cannot expand nope",
            ),
            (
                "GET /v1/invoices/{invoice}?expand[]=total",
                "400 cannot expand total",
            ),
        ] {
            let err = api.call(request).expect_err(request);
            assert!(err.starts_with(expected), "{request}: {err}");
        }
        assert_eq!(api.store.usage.requests, 11);
        assert_eq!(api.store.usage.refused.len(), 11);

        api.store.outage = true;
        let err = api.call("GET /v1/invoices/{invoice}").expect_err("outage");
        assert!(err.starts_with("500"), "{err}");
        assert_eq!(api.store.usage.refused.len(), 11, "an outage is no gap");
    }

    #[test]
    fn decodes_forms() {
        assert_eq!(
            parse_form("a=1&b%5Bc%5D=x+y%2Bz&d&e=%zz%"),
            [("a", "1"), ("b[c]", "x y+z"), ("d", ""), ("e", "%zz%")]
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
    }
}
