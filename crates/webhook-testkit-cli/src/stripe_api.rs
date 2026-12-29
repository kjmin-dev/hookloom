//! A stand-in for `api.stripe.com` that knows the objects of simulated chains, for handlers that
//! fetch the current object instead of trusting the event, as Stripe recommends.
//!
//! It covers what webhook handlers do: retrieve, list, expand, update, cancel a subscription, and
//! attach or detach a payment method. Anything else is refused and reported, never answered with
//! made-up data.

use std::collections::BTreeMap;

use http::{Method, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Bytes;
use serde_json::{Map, Value, json};
use webhook_testkit_core::simulate::ApiObject;

use crate::json_reply;
use crate::provider_api::{Backend, Call, Refusal, percent_decode};

/// Collections that exist even when no chain has an object of that type.
const TYPES: [&str; 16] = [
    "balance_transaction",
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
    "setup_intent",
    "subscription",
    "subscription_item",
];

fn unsupported(message: impl Into<String>) -> Refusal {
    Refusal {
        status: StatusCode::BAD_REQUEST,
        code: "webhook_testkit_unsupported",
        message: message.into(),
    }
}

fn missing(kind: &str, id: &str) -> Refusal {
    Refusal {
        status: StatusCode::NOT_FOUND,
        code: "resource_missing",
        message: format!("No such {kind}: '{id}'"),
    }
}

#[derive(Default)]
pub struct Store {
    objects: BTreeMap<String, ApiObject>,
}

impl Backend for Store {
    fn add_chain(&mut self, objects: Vec<ApiObject>, events: &[&[u8]]) {
        let mut changed_later = Vec::new();
        for object in objects {
            if let (Some(id), false) =
                (object.value["id"].as_str(), object.changed_later.is_empty())
            {
                changed_later.push((id.to_owned(), object.changed_later));
            }
            self.put(object.value, object.expandable);
        }
        let mut nested = BTreeMap::new();
        for body in events {
            if let Ok(event) = serde_json::from_slice::<Value>(body) {
                let object = &event["data"]["object"];
                self.known_inside(object, &mut nested);
                // An event about the object itself is newer than what an earlier one showed of it.
                if let Some(shown) = object["id"].as_str().and_then(|id| nested.get_mut(id)) {
                    shown.clone_from(object);
                }
                self.update(object.clone());
                self.update(event);
            }
        }
        for (id, fields) in changed_later {
            if let Some(Value::Object(map)) = self.objects.get_mut(&id).map(|o| &mut o.value) {
                map.extend(fields);
            }
        }
        // Not only what the events are about: a price is the same one inside a subscription, on
        // its own, and in a list of line items, even if `--set` changed it in the event.
        for object in nested.values() {
            self.update(object.clone());
        }
        for object in self.objects.values_mut() {
            if object.value["object"] != "event" {
                replace_nested(&mut object.value, &nested);
            }
            for list in object.expandable.values_mut() {
                replace_nested(list, &nested);
            }
        }
    }

    fn add_event(&mut self, event: &[u8]) {
        if let Ok(event) = serde_json::from_slice(event) {
            self.update(event);
        }
    }

    fn respond(&mut self, call: &Call<'_>) -> Result<Value, Refusal> {
        if call.authorization.is_none() {
            return Err(Refusal {
                status: StatusCode::UNAUTHORIZED,
                code: "api_key_missing",
                message: "You did not provide an API key.".to_owned(),
            });
        }
        let mut params = parse_form(call.query);
        params.extend(parse_form(&String::from_utf8_lossy(call.body)));
        self.route(call.method, call.path, &params)
    }

    fn error(&self, refusal: &Refusal) -> Response<Full<Bytes>> {
        let kind = if refusal.status.is_server_error() {
            "api_error"
        } else {
            "invalid_request_error"
        };
        let body = json!({
            "error": { "code": refusal.code, "message": refusal.message, "type": kind }
        });
        let mut response = json_reply(refusal.status, &body);
        // The SDKs obey this header. Their own retries would only slow the checks down.
        response.headers_mut().insert(
            "stripe-should-retry",
            http::HeaderValue::from_static("false"),
        );
        response
    }
}

type Params = [(String, String)];

impl Store {
    fn put(&mut self, value: Value, expandable: Map<String, Value>) {
        if let Some(id) = value["id"].as_str().map(str::to_owned) {
            let object = ApiObject {
                value,
                expandable,
                changed_later: Map::new(),
            };
            self.objects.insert(id, object);
        }
    }

    /// Collects the objects inside `value` that are also known on their own.
    fn known_inside(&self, value: &Value, found: &mut BTreeMap<String, Value>) {
        for child in children(value) {
            self.known_inside(child, found);
            if let Some(id) = child["id"].as_str()
                && self
                    .objects
                    .get(id)
                    .is_some_and(|known| known.value["object"] == child["object"])
            {
                found.insert(id.to_owned(), child.clone());
            }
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

    fn route(&mut self, method: &Method, path: &str, params: &Params) -> Result<Value, Refusal> {
        let not_implemented =
            || unsupported("webhook-testkit's Stripe API does not implement this request");
        let rest = path.strip_prefix("/v1/").ok_or_else(not_implemented)?;
        let (kind, rest) = self.collection(rest).ok_or_else(not_implemented)?;
        let mut segments = rest.split('/').filter(|s| !s.is_empty());
        let (id, nested, end) = (segments.next(), segments.next(), segments.next());
        let mut value = match (method, id, nested, end) {
            (&Method::GET, None, ..) => self.list(&kind, params)?,
            (&Method::GET, Some("search"), ..) => return Err(not_implemented()),
            (&Method::GET, Some(id), None, _) => self.get(&kind, id)?.value.clone(),
            (&Method::GET, Some(id), Some("payment_methods"), None) if kind == "customer" => {
                self.get(&kind, id)?;
                let mut params = params.to_vec();
                params.push(("customer".to_owned(), id.to_owned()));
                self.list("payment_method", &params)?
            }
            (&Method::GET, Some(id), Some(field), None) => {
                let object = self.get(&kind, id)?;
                object
                    .value
                    .get(field)
                    .or_else(|| object.expandable.get(field))
                    .filter(|list| list["object"] == "list")
                    .cloned()
                    .ok_or_else(not_implemented)?
            }
            (&Method::POST, Some(id), None, _) => self.modify(&kind, id, params)?,
            (&Method::POST, Some(id), Some(action @ ("attach" | "detach")), None)
                if kind == "payment_method" =>
            {
                self.attach(id, action == "attach", params)?
            }
            (&Method::DELETE, Some(id), None, _) if kind == "subscription" => self.cancel(id)?,
            _ => return Err(not_implemented()),
        };
        for (key, path) in params {
            if key.starts_with("expand[") {
                let steps: Vec<&str> = path.split('.').collect();
                self.expand(&mut value, &steps)
                    .map_err(|reason| unsupported(format!("cannot expand {path}: {reason}")))?;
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
            .ok_or_else(|| missing(kind, id))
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
                return Err(unsupported(format!(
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

    /// Gives a payment method to a customer, or takes it away.
    fn attach(&mut self, id: &str, attach: bool, params: &Params) -> Result<Value, Refusal> {
        let mut value = self.get("payment_method", id)?.value.clone();
        value["customer"] = if attach {
            let customer = params
                .iter()
                .find_map(|(key, id)| (key == "customer").then_some(id.as_str()))
                .unwrap_or_default();
            self.get("customer", customer)?;
            json!(customer)
        } else {
            Value::Null
        };
        self.update(value.clone());
        Ok(value)
    }

    /// Sets metadata and fields the object already has, also inside other fields, such as
    /// `invoice_settings[default_payment_method]`.
    fn modify(&mut self, kind: &str, id: &str, params: &Params) -> Result<Value, Refusal> {
        let mut value = self.get(kind, id)?.value.clone();
        for (key, text) in params {
            if key.starts_with("expand[") {
                continue;
            }
            let steps: Vec<&str> = key.split(['[', ']']).filter(|s| !s.is_empty()).collect();
            set(&mut value, &steps, text).ok_or_else(|| {
                unsupported(format!("webhook-testkit's Stripe API cannot set `{key}`"))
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

/// Sets the field at `steps` as a form does, where every value is text. `None` when there is no
/// such field; only metadata may get new ones, and loses those set to nothing.
fn set(value: &mut Value, steps: &[&str], text: &str) -> Option<()> {
    let (field, rest) = steps.split_first()?;
    if let ("metadata", [name]) = (*field, rest) {
        if !value["metadata"].is_object() {
            value["metadata"] = json!({});
        }
        let metadata = value["metadata"].as_object_mut()?;
        if text.is_empty() {
            metadata.remove(*name);
        } else {
            metadata.insert((*name).to_owned(), json!(text));
        }
        return Some(());
    }
    let present = value.as_object_mut()?.get_mut(*field)?;
    if !rest.is_empty() {
        return set(present, rest, text);
    }
    *present = match present {
        Value::Bool(_) => Value::Bool(text.parse().ok()?),
        Value::Number(_) => Value::from(text.parse::<i64>().ok()?),
        Value::String(_) | Value::Null if text.is_empty() => Value::Null,
        Value::String(_) => json!(text),
        Value::Null => text
            .parse::<i64>()
            .map_or_else(|_| json!(text), Value::from),
        Value::Array(_) | Value::Object(_) => return None,
    };
    Some(())
}

fn children(value: &Value) -> Box<dyn Iterator<Item = &Value> + '_> {
    match value {
        Value::Object(map) => Box::new(map.values()),
        Value::Array(items) => Box::new(items.iter()),
        _ => Box::new(std::iter::empty()),
    }
}

/// Replaces the objects inside `value` by those of the same ID and type.
fn replace_nested(value: &mut Value, by_id: &BTreeMap<String, Value>) {
    let replace = |child: &mut Value| {
        let known = child["id"].as_str().and_then(|id| by_id.get(id));
        if let Some(known) = known.filter(|known| known["object"] == child["object"]) {
            *child = known.clone();
        }
        replace_nested(child, by_id);
    };
    match value {
        Value::Object(map) => map.values_mut().for_each(replace),
        Value::Array(items) => items.iter_mut().for_each(replace),
        _ => {}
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
            // In a form, unlike in a path, a plus sign is a space.
            let decode = |text: &str| percent_decode(&text.replace('+', " "));
            (decode(key), decode(value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use webhook_testkit_core::Provider;
    use webhook_testkit_core::simulate::{ScenarioOptions, api_objects, build_scenario};

    use super::*;
    use crate::provider_api::State;

    struct Fixture {
        api: State,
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
                    ..Default::default()
                },
                ..ScenarioOptions::default()
            };
            let mut store = Store::default();
            let objects = api_objects(Provider::Stripe, scenario, &options).expect("objects");
            let events = build_scenario(Provider::Stripe, scenario, &options).expect("events");
            let known = objects.len() + events.len();
            let bodies: Vec<&[u8]> = events.iter().map(|event| event.body.as_slice()).collect();
            store.add_chain(objects, &bodies);
            assert_eq!(
                store.objects.len(),
                known,
                "the API knows every event's object"
            );
            let ids = store
                .objects
                .iter()
                .filter_map(|(id, o)| Some((o.value["object"].as_str()?.to_owned(), id.clone())))
                .collect();
            Self {
                api: State::new(Box::new(store)),
                ids,
            }
        }

        fn call(&mut self, request: &str) -> Result<Value, String> {
            let mut request = request.to_owned();
            for (kind, id) in &self.ids {
                request = request.replace(&format!("{{{kind}}}"), id);
            }
            let (method, target) = request.split_once(' ').expect("METHOD /path");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            self.api
                .respond(&Call {
                    method: &method.parse().expect("method"),
                    path,
                    query,
                    body: b"",
                    authorization: Some("Bearer sk_test_x"),
                })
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

    /// `--set` changes events only, so the API has to follow them.
    #[test]
    fn an_object_inside_an_event_is_the_same_on_its_own() {
        for version in [CURRENT, "2025-02-24.acacia"] {
            let options = ScenarioOptions {
                stripe: webhook_testkit_core::simulate::StripeOptions {
                    api_version: version.parse().expect("version"),
                    ..Default::default()
                },
                overrides: [
                    "customer.subscription.*:data.object.items.data.0.price.metadata.plan=pro",
                    "customer.subscription.created:data.object.items.data.0.price.unit_amount=1",
                    "customer.subscription.updated:data.object.items.data.0.price.unit_amount=9900",
                ]
                .map(|raw| raw.parse().expect(raw))
                .to_vec(),
                ..ScenarioOptions::default()
            };
            let scenario = "subscription-lifecycle";
            let events = build_scenario(Provider::Stripe, scenario, &options).expect("events");
            let bodies: Vec<&[u8]> = events.iter().map(|event| event.body.as_slice()).collect();
            let mut store = Store::default();
            store.add_chain(
                api_objects(Provider::Stripe, scenario, &options).expect("objects"),
                &bodies,
            );
            let id = |kind: &str| {
                let found = store
                    .objects
                    .iter()
                    .find(|(_, o)| o.value["object"] == kind);
                found.expect(kind).0.clone()
            };
            let get = |kind: &str| store.objects[&id(kind)].value.clone();
            let price = get("price");
            assert_eq!(price["metadata"], json!({ "plan": "pro" }), "{version}");
            assert_eq!(price["unit_amount"], 9_900, "as the last event left it");
            assert_eq!(get("subscription_item")["price"], price);
            assert_eq!(get("subscription")["items"]["data"][0]["price"], price);
            let session = &store.objects[&id("checkout.session")];
            assert_eq!(session.expandable["line_items"]["data"][0]["price"], price);
            // What was sent stays as it was sent.
            let sent: Value = serde_json::from_slice(&events[2].body).expect("json");
            let event = &store.objects[sent["id"].as_str().expect("id")].value;
            assert_eq!(*event, sent);
        }
    }

    /// Recorded events: a charge used to carry its refunds, which then had events of their own.
    #[test]
    fn the_last_event_that_shows_an_object_decides() {
        let refund = |status: &str| json!({ "id": "re_1", "object": "refund", "status": status });
        let charge =
            json!({ "id": "ch_1", "object": "charge", "refunds": { "data": [refund("pending")] } });
        let events = [refund("created"), charge, refund("succeeded")]
            .iter()
            .enumerate()
            .map(|(i, object)| {
                json!({ "id": format!("evt_{i}"), "object": "event", "data": { "object": object } })
                    .to_string()
            })
            .collect::<Vec<_>>();
        let bodies: Vec<&[u8]> = events.iter().map(String::as_bytes).collect();
        let mut store = Store::default();
        store.add_chain(Vec::new(), &bodies);
        assert_eq!(store.objects["re_1"].value["status"], "succeeded");
        let nested = &store.objects["ch_1"].value["refunds"]["data"][0];
        assert_eq!(nested["status"], "succeeded");
    }

    #[test]
    fn knows_payments_refunds_and_disputes() {
        let mut api = Fixture::new("refund", CURRENT);
        let charge = api.ok("GET /v1/charges/{charge}?expand[]=refunds&expand[]=payment_intent");
        assert_eq!(charge["refunded"], true);
        assert_eq!(charge["payment_intent"]["status"], "succeeded");
        assert_eq!(charge["refunds"]["data"].as_array().map(Vec::len), Some(2));
        for list in [
            "GET /v1/refunds?charge={charge}",
            "GET /v1/refunds?payment_intent={payment_intent}",
            "GET /v1/charges/{charge}/refunds",
        ] {
            assert_eq!(
                api.ok(list)["data"].as_array().map(Vec::len),
                Some(2),
                "{list}"
            );
        }
        let refund = api.ok("GET /v1/refunds/{refund}?expand[]=balance_transaction");
        let settled = &refund["balance_transaction"]["amount"];
        assert_eq!(
            settled.as_i64(),
            refund["amount"].as_i64().map(|amount| -amount)
        );

        // No event says that the charge is disputed, or that it was settled.
        let mut api = Fixture::new("dispute-lost", CURRENT);
        let dispute = api.ok("GET /v1/disputes/{dispute}?expand[]=charge.balance_transaction");
        assert_eq!(dispute["status"], "lost");
        assert_eq!(dispute["charge"]["disputed"], true);
        assert_eq!(dispute["charge"]["balance_transaction"]["type"], "charge");
    }

    #[test]
    fn a_saved_card_can_be_made_the_default() {
        let mut api = Fixture::new("card-setup", CURRENT);
        let intent = api.ok("GET /v1/setup_intents/{setup_intent}?expand[]=payment_method");
        assert_eq!(intent["payment_method"]["card"]["last4"], "4242");
        api.ok(
            "POST /v1/customers/{customer}?invoice_settings%5Bdefault_payment_method%5D={payment_method}",
        );
        let customer =
            api.ok("GET /v1/customers/{customer}?expand[]=invoice_settings.default_payment_method");
        let default = &customer["invoice_settings"]["default_payment_method"];
        assert_eq!(default["id"], json!(api.ids["payment_method"]));

        let cards = "GET /v1/customers/{customer}/payment_methods?type=card";
        assert_eq!(api.ok(cards)["data"].as_array().map(Vec::len), Some(1));
        let detached = api.ok("POST /v1/payment_methods/{payment_method}/detach");
        assert_eq!(detached["customer"], Value::Null);
        assert_eq!(api.ok(cards)["data"], json!([]));
        api.ok("POST /v1/payment_methods/{payment_method}/attach?customer={customer}");
        assert_eq!(api.ok(cards)["data"].as_array().map(Vec::len), Some(1));
        let unknown = "POST /v1/payment_methods/{payment_method}/attach?customer=cus_x";
        let err = api.call(unknown).expect_err("unknown customer");
        assert!(err.starts_with("404 No such customer: 'cus_x'"), "{err}");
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
                "POST /v1/customers/{customer}?invoice_settings%5Bnope%5D=x",
                "400 webhook-testkit's Stripe API cannot set `invoice_settings[nope]`",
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
        assert_eq!(api.api.usage.requests, 12);
        assert_eq!(api.api.usage.refused.len(), 12);

        api.api.outage = true;
        let err = api.call("GET /v1/invoices/{invoice}").expect_err("outage");
        assert!(err.starts_with("500"), "{err}");
        assert_eq!(api.api.usage.refused.len(), 12, "an outage is no gap");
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
