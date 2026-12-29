//! A chain of real events read from a file, for handlers whose events the built-in scenarios do
//! not cover.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{Ids, Override, SimulateError, SimulatedEvent, fnv1a, overrides, stripe};
use crate::{CapturedDelivery, Provider};

/// Where a provider's events have their IDs. The first list is about the event, the second about
/// what happened to: `with_fresh_ids` replaces both.
const fn id_pointers(provider: Provider) -> (&'static [&'static str], &'static [&'static str]) {
    match provider {
        Provider::Stripe => (&["/id"], &["/data/object/id"]),
        Provider::Paddle => (&["/event_id", "/notification_id"], &["/data/id"]),
        Provider::Polar | Provider::StandardWebhooks | Provider::Clerk | Provider::Linear => {
            (&[], &["/data/id"])
        }
        Provider::PortOne => (
            &[],
            &[
                "/data/paymentId",
                "/data/transactionId",
                "/data/cancellationId",
                "/data/billingKey",
            ],
        ),
        Provider::TossPayments => (
            &["/eventId"],
            &[
                "/data/paymentKey",
                "/data/orderId",
                "/data/lastTransactionKey",
                "/data/billingKey",
                "/orderId",
                "/transactionKey",
                "/entityBody/id",
            ],
        ),
        Provider::Github => (
            &[],
            &[
                "/pull_request/id",
                "/issue/id",
                "/comment/id",
                "/review/id",
                "/release/id",
                "/check_run/id",
                "/check_suite/id",
                "/workflow_run/id",
                "/workflow_job/id",
                "/deployment/id",
                "/head_commit/id",
            ],
        ),
        Provider::Shopify => (&[], &["/id"]),
        // Named after the topic, so `with_fresh_ids` takes them all.
        Provider::ShopifyEvents => (&[], &[]),
        Provider::ElevenLabs => (&[], &["/data/conversation_id"]),
    }
}

/// Headers with an ID of the event or of what caused it.
const ID_HEADERS: [&str; 7] = [
    "webhook-id",
    "svix-id",
    "x-github-delivery",
    "linear-delivery",
    "x-shopify-webhook-id",
    "x-shopify-event-id",
    "shopify-webhook-id",
];

/// Headers that say something about the event. Everything else a capture has describes how it got
/// here, and may hold credentials of a proxy.
fn describes_event(provider: Provider, name: &str) -> bool {
    const PREFIXES: [&str; 8] = [
        "linear-",
        "paddle-",
        "shopify-",
        "svix-",
        "tosspayments-",
        "webhook-",
        "x-github-",
        "x-shopify-",
    ];
    let known = matches!(name, "content-type" | "user-agent")
        || PREFIXES.iter().any(|prefix| name.starts_with(prefix));
    known && !provider.signature_headers().contains(&name)
}

/// The event's name as `simulate` prints it and `--set` matches it. `None` when this is not one of
/// the provider's events.
pub fn event_name(
    provider: Provider,
    headers: &BTreeMap<String, String>,
    body: &Value,
) -> Option<String> {
    let field = |name: &str| body[name].as_str().filter(|text| !text.is_empty());
    let with_action = |name: &str| {
        field("action").map_or_else(|| name.to_owned(), |action| format!("{name}.{action}"))
    };
    match provider {
        Provider::Paddle => field("event_type").map(str::to_owned),
        Provider::Github => headers.get("x-github-event").map(|name| with_action(name)),
        Provider::Linear => field("type").map(with_action),
        Provider::Shopify => headers.get("x-shopify-topic").cloned(),
        Provider::ShopifyEvents => field("topic").map(with_action),
        // The one event without a type.
        Provider::TossPayments => field("eventType").map(str::to_owned).or_else(|| {
            (field("secret").is_some() && field("status").is_some())
                .then(|| "DEPOSIT_CALLBACK".to_owned())
        }),
        _ => field("type").map(str::to_owned),
    }
}

/// What a captured delivery looks like in a fixture file, or `None` if it is not JSON. Stripe's
/// events say everything in the body, and `stripe events list` prints them the same way.
pub fn export(provider: Provider, capture: &CapturedDelivery) -> Option<Value> {
    let body: Value = serde_json::from_slice(&capture.raw_body).ok()?;
    if provider == Provider::Stripe {
        return Some(body);
    }
    let headers: Map<String, Value> = capture
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .filter(|(name, _)| describes_event(provider, name))
        .map(|(name, value)| (name, json!(value)))
        .collect();
    // As text if writing the JSON out again would not give the captured bytes.
    let exact = body.to_string().as_bytes() == capture.raw_body;
    let body = if exact {
        body
    } else {
        Value::String(String::from_utf8(capture.raw_body.clone()).ok()?)
    };
    Some(json!({ "headers": headers, "body": body }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Recorded {
    name: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    pub name: String,
    provider: Provider,
    /// In delivery order.
    events: Vec<Recorded>,
}

impl Fixture {
    /// Reads one event or an array of events in delivery order. An event is its body, or
    /// `{"headers": …, "body": …}` as [`export`] writes it, which GitHub and Shopify need because
    /// only a header names the event. Also reads what the providers' own tools print:
    ///
    /// - `stripe events list`
    /// - `paddle events list`, `paddle notifications list` and `paddle simulation-run-events list`
    /// - `polar webhooks list_webhook_deliveries` and `polar webhook trigger --dry-run`
    /// - `gh api repos/OWNER/REPO/hooks/HOOK/deliveries/DELIVERY`
    pub fn parse(provider: Provider, name: &str, json: &[u8]) -> Result<Self, SimulateError> {
        let invalid = |reason: String| SimulateError::InvalidFixture {
            name: name.to_owned(),
            reason,
        };
        let value: Value = serde_json::from_slice(json).map_err(|err| invalid(err.to_string()))?;
        let entries = listed(provider, value).map_err(&invalid)?;
        if entries.is_empty() {
            return Err(invalid("it has no events".to_owned()));
        }
        let events = entries
            .into_iter()
            .enumerate()
            .map(|(i, entry)| {
                recorded(provider, entry).ok_or_else(|| {
                    invalid(format!("event {} is not {}", i + 1, expected(provider)))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            name: name.to_owned(),
            provider,
            events,
        })
    }

    pub fn event_names(&self) -> impl Iterator<Item = &str> + Clone {
        self.events.iter().map(|event| event.name.as_str())
    }

    /// The events as recorded, to be signed one second apart with the last at `end_sec`.
    pub fn events(
        &self,
        end_sec: i64,
        overrides: &[Override],
    ) -> Result<Vec<SimulatedEvent>, SimulateError> {
        let count = self.events.len() as i64;
        self.events
            .iter()
            .enumerate()
            .map(|(i, event)| {
                let body = event.body.clone().into_bytes();
                let recorded_id = ["webhook-id", "svix-id"]
                    .iter()
                    .find_map(|name| event.headers.get(*name));
                let msg_id = recorded_id.cloned().unwrap_or_else(|| {
                    // The same for every delivery of this event, as the provider would do it.
                    Ids::new(fnv1a(&event.body) ^ i as u64).prefixed("msg_", 27)
                });
                Ok(SimulatedEvent {
                    body: overrides::apply(overrides, self.provider, &event.name, body)?,
                    name: event.name.clone(),
                    timestamp_sec: end_sec - (count - 1 - i as i64),
                    msg_id,
                    headers: event.headers.clone(),
                })
            })
            .collect()
    }

    /// The same chain about new objects: the ID of every event and of what it is about is replaced
    /// wherever it appears. IDs the chain only refers to, such as the price, stay as recorded.
    #[must_use]
    pub fn with_fresh_ids(&self, seed: u64) -> Self {
        let mut ids = Ids::new(seed);
        let (of_events, of_objects) = id_pointers(self.provider);
        let mut known: Vec<String> = Vec::new();
        for event in &self.events {
            let body: Value = serde_json::from_str(&event.body).unwrap_or_default();
            let in_body = of_events.iter().chain(of_objects).filter_map(|pointer| {
                match body.pointer(pointer)? {
                    Value::String(id) => Some(id.clone()),
                    // A short number would also match amounts and counts.
                    Value::Number(id) => Some(id.to_string()).filter(|id| id.len() >= 6),
                    _ => None,
                }
            });
            let variables = body["query_variables"]
                .as_object()
                .filter(|_| self.provider == Provider::ShopifyEvents)
                .into_iter()
                .flat_map(Map::values)
                .filter_map(|id| id.as_str().map(str::to_owned));
            let in_headers = ID_HEADERS
                .iter()
                .filter_map(|name| event.headers.get(*name).cloned());
            for id in in_body.chain(variables).chain(in_headers) {
                if !id.is_empty() && !known.contains(&id) {
                    known.push(id);
                }
            }
        }
        let mut fresh = self.clone();
        for old in &known {
            let new = ids.like(old);
            for event in &mut fresh.events {
                event.body = replace_id(&event.body, old, &new);
                for value in event.headers.values_mut() {
                    *value = replace_id(value, old, &new);
                }
            }
        }
        fresh
    }
}

/// What an entry of a fixture should have been, for error messages.
const fn expected(provider: Provider) -> &'static str {
    match provider {
        Provider::Stripe => "a Stripe event with `id`, `type` and `data.object`",
        Provider::Paddle => "a Paddle event with `event_id`, `event_type` and `data`",
        Provider::Github => {
            "a GitHub delivery with its headers; export it with `webhook-testkit export`, or fetch it with `gh api repos/OWNER/REPO/hooks/HOOK/deliveries/DELIVERY`"
        }
        Provider::Shopify => {
            "a Shopify delivery with its headers, as `webhook-testkit export` writes it"
        }
        _ => "an event of this provider",
    }
}

/// The entries of a file, oldest first.
fn listed(provider: Provider, value: Value) -> Result<Vec<Value>, String> {
    let mut map = match value {
        Value::Array(entries) => return Ok(entries),
        Value::Object(map) => map,
        other => return Ok(vec![other]),
    };
    let is_list = match provider {
        Provider::Stripe => map.get("object").is_some_and(|o| o == "list"),
        Provider::Paddle => {
            map.contains_key("meta") || map.get("data").is_some_and(Value::is_array)
        }
        Provider::Polar => map.contains_key("items") && map.contains_key("pagination"),
        _ => false,
    };
    if !is_list {
        return Ok(vec![Value::Object(map)]);
    }
    let entries = map.remove(if provider == Provider::Polar {
        "items"
    } else {
        "data"
    });
    match (provider, entries) {
        (Provider::Stripe, Some(Value::Array(mut events))) => {
            // Newest first.
            events.reverse();
            Ok(events)
        }
        (Provider::Polar, Some(Value::Array(deliveries))) => Ok(polar_events(deliveries)),
        (_, Some(Value::Array(mut events))) => {
            // Paddle IDs start with their time, so they sort in the order of the events, however
            // the list was ordered.
            let id = |event: &Value| {
                ["/event_id", "/payload/event_id", "/id"]
                    .iter()
                    .find_map(|pointer| event.pointer(pointer)?.as_str().map(str::to_owned))
            };
            events.sort_by_key(id);
            Ok(events)
        }
        // `paddle events get` and the like wrap one entry the same way.
        (Provider::Paddle, Some(event @ Value::Object(_))) => Ok(vec![event]),
        _ => Err("the list has no `data`".to_owned()),
    }
}

/// The events behind Polar's delivery log, which has one entry per attempt.
fn polar_events(mut deliveries: Vec<Value>) -> Vec<Value> {
    deliveries.sort_by_key(|delivery| {
        delivery["webhook_event"]["created_at"]
            .as_str()
            .map(str::to_owned)
    });
    let mut seen = Vec::new();
    deliveries.retain(|delivery| {
        let id = delivery["webhook_event"]["id"].clone();
        let new = id.is_null() || !seen.contains(&id);
        seen.push(id);
        new
    });
    deliveries
}

/// Reads one entry, whatever it is wrapped in.
fn recorded(provider: Provider, entry: Value) -> Option<Recorded> {
    let (headers, body) = unwrap(provider, entry)?;
    // A body given as text is sent byte for byte.
    let (body, value) = match body {
        Value::String(text) => {
            let value = serde_json::from_str(&text).ok()?;
            (Some(text), value)
        }
        value => (None, value),
    };
    let (event_ids, _) = id_pointers(provider);
    let complete = value.is_object()
        && match provider {
            Provider::Stripe => value["id"].is_string() && value["data"]["object"].is_object(),
            Provider::Paddle => {
                event_ids[..1].iter().all(|p| value.pointer(p).is_some())
                    && value["data"].is_object()
            }
            _ => true,
        };
    let name = event_name(provider, &headers, &value).filter(|_| complete)?;
    let (default_headers, rendered) = if provider == Provider::Stripe {
        stripe::request(&value)
    } else {
        let json = BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]);
        (json, value.to_string().into_bytes())
    };
    let mut all = default_headers;
    all.extend(headers);
    Some(Recorded {
        name,
        headers: all,
        body: body.unwrap_or_else(|| String::from_utf8_lossy(&rendered).into_owned()),
    })
}

/// The headers and the body in one entry.
fn unwrap(provider: Provider, mut entry: Value) -> Option<(BTreeMap<String, String>, Value)> {
    let wrapped = match provider {
        // A simulation run event: `payload` is only the event's `data`, the request has it all.
        Provider::Paddle if entry["request"]["body"].is_string() => {
            json!({ "headers": {}, "body": entry["request"]["body"].take() })
        }
        // A notification: `payload` is the event.
        Provider::Paddle if entry["payload"]["event_id"].is_string() => {
            json!({ "headers": {}, "body": entry["payload"].take() })
        }
        Provider::Polar if entry["webhook_event"].is_object() => {
            let mut event = entry["webhook_event"].take();
            json!({
                "headers": { "webhook-id": event["id"].take(),
                             "webhook-api-version": event["api_version"].take() },
                "body": event["payload"].take(),
            })
        }
        // `GET /repos/{owner}/{repo}/hooks/{hook_id}/deliveries/{delivery_id}`.
        Provider::Github if entry["request"]["payload"].is_object() => {
            let mut request = entry["request"].take();
            json!({ "headers": request["headers"].take(), "body": request["payload"].take() })
        }
        _ if entry["headers"].is_object() && !entry["body"].is_null() => entry,
        _ => json!({ "headers": {}, "body": entry }),
    };
    let headers = wrapped["headers"]
        .as_object()?
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .filter(|(name, _)| describes_event(provider, name))
        .filter_map(|(name, value)| Some((name, value.as_str()?.to_owned())))
        .collect();
    let mut wrapped = wrapped;
    Some((headers, wrapped["body"].take()))
}

/// Replaces `old` where it is a whole ID, not where a longer one (`evt_10` for `evt_1`) contains it.
fn replace_id(text: &str, old: &str, new: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(old) {
        let after = &rest[at + old.len()..];
        let before = rest[..at].chars().next_back().or(out.chars().next_back());
        let whole = !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && !after.starts_with(|c: char| c.is_ascii_alphanumeric());
        out.push_str(&rest[..at]);
        out.push_str(if whole { new } else { old });
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(id: &str, kind: &str, object: &Value) -> Value {
        json!({ "id": id, "object": "event", "type": kind, "data": { "object": object } })
    }

    fn renewal() -> Vec<Value> {
        let invoice = |status: &str| {
            json!({
                "id": "in_1", "customer": "cus_1", "status": status, "price": "price_1",
                "url": "https://invoice.stripe.com/i/in_1?s=ap", "previous": "in_10",
            })
        };
        vec![
            event("evt_1", "invoice.created", &invoice("draft")),
            event("evt_2", "invoice.paid", &invoice("paid")),
        ]
    }

    fn stripe_fixture() -> Fixture {
        Fixture::parse(
            Provider::Stripe,
            "renewal",
            json!(renewal()).to_string().as_bytes(),
        )
        .expect("fixture")
    }

    fn body(event: &SimulatedEvent) -> Value {
        serde_json::from_slice(&event.body).expect("json")
    }

    #[test]
    fn reads_an_event_a_chain_or_a_newest_first_list() {
        let events = renewal();
        let parse = |value: &Value| {
            Fixture::parse(Provider::Stripe, "renewal", value.to_string().as_bytes())
                .expect("fixture")
        };
        let names = |fixture: &Fixture| -> Vec<String> {
            fixture.event_names().map(str::to_owned).collect()
        };
        let chain = parse(&json!(events));
        assert_eq!(names(&chain), ["invoice.created", "invoice.paid"]);
        assert_eq!(names(&parse(&events[1])), ["invoice.paid"]);
        let listed = parse(&json!({ "object": "list", "data": [events[1], events[0]] }));
        assert_eq!(listed, chain);

        for (bad, reason) in [
            ("[]", "no events"),
            ("{", "EOF"),
            ("[{\"id\":\"evt_1\"}]", "event 1 is not a Stripe event"),
            ("{\"object\":\"list\"}", "no `data`"),
        ] {
            let err = Fixture::parse(Provider::Stripe, "x", bad.as_bytes())
                .expect_err(bad)
                .to_string();
            assert!(err.contains(reason), "{err}");
        }
    }

    #[test]
    fn sends_recorded_events_unchanged_unless_overridden() {
        let fixture = stripe_fixture();
        let sent = fixture.events(1_000, &[]).expect("events");
        assert_eq!(sent[1].timestamp_sec, 1_000);
        assert_eq!(sent[0].timestamp_sec, 999);
        let body: Value = serde_json::from_slice(&sent[0].body).expect("json");
        assert_eq!(body, renewal()[0]);

        let set = ["invoice.paid:data.object.customer=cus_mine"
            .parse()
            .expect("override")];
        let sent = fixture.events(1_000, &set).expect("events");
        let customer = |i: usize| {
            serde_json::from_slice::<Value>(&sent[i].body).expect("json")["data"]["object"]
                ["customer"]
                .clone()
        };
        assert_eq!(
            (customer(0), customer(1)),
            (json!("cus_1"), json!("cus_mine"))
        );
    }

    #[test]
    fn fresh_ids_keep_the_chain_consistent_and_leave_references_alone() {
        let fixture = stripe_fixture();
        let fresh = fixture.with_fresh_ids(1);
        assert_eq!(fresh, fixture.with_fresh_ids(1));
        assert_ne!(fresh, fixture.with_fresh_ids(2));

        let events: Vec<Value> = fresh
            .events
            .iter()
            .map(|event| serde_json::from_str(&event.body).expect("json"))
            .collect();
        let objects: Vec<&Value> = events.iter().map(|e| &e["data"]["object"]).collect();
        let invoice = objects[0]["id"].as_str().expect("id");
        assert!(invoice.starts_with("in_") && invoice != "in_1");
        assert_eq!(objects[1]["id"], invoice);
        assert_eq!(
            objects[0]["url"],
            format!("https://invoice.stripe.com/i/{invoice}?s=ap")
        );
        assert_ne!(events[0]["id"], events[1]["id"]);
        for (field, kept) in [
            ("customer", "cus_1"),
            ("price", "price_1"),
            ("previous", "in_10"),
        ] {
            assert_eq!(objects[0][field], kept);
        }
    }

    fn parse(provider: Provider, json: &Value) -> Result<Fixture, SimulateError> {
        Fixture::parse(provider, "recorded", json.to_string().as_bytes())
    }

    fn sent(provider: Provider, json: &Value) -> Vec<SimulatedEvent> {
        parse(provider, json)
            .and_then(|fixture| fixture.events(1_000, &[]))
            .expect("events")
    }

    fn names(events: &[SimulatedEvent]) -> Vec<&str> {
        events.iter().map(|event| event.name.as_str()).collect()
    }

    /// `paddle simulation-run-events list`, `notifications list` and `events list`, cut to the
    /// fields that matter, newest first as Paddle's documentation shows them.
    #[test]
    fn reads_what_the_paddle_cli_prints() {
        let event = |n: u8, kind: &str| {
            json!({ "event_id": format!("evt_01hv8wptq8987qeep44cyrewp{n}"), "event_type": kind,
                    "occurred_at": "2024-04-12T10:18:49Z", "data": { "id": "txn_1", "amount": "10" } })
        };
        // The exact text Paddle signed, with spaces that a re-serialization would drop.
        let raw = |n: u8, kind: &str| {
            event(n, kind)
                .to_string()
                .replace("\"data\":", "\"data\": ")
        };
        let run = |n: u8, kind: &str| {
            json!({ "id": format!("ntfsimevt_01j82zmtqgpfpphj5236f884t{n}"), "event_type": kind,
                    "payload": { "id": "txn_1", "amount": "10" },
                    "request": { "body": raw(n, kind), "headers": { "Paddle-Version": 1 } } })
        };
        let notification = |n: u8, kind: &str| {
            json!({ "id": format!("ntf_01hv97zsr34dfd2e6wd9cswxm{n}"), "type": kind,
                    "payload": event(n, kind) })
        };
        let (older, newer) = ("transaction.paid", "transaction.completed");
        for listed in [
            json!([run(2, newer), run(1, older)]),
            json!([notification(2, newer), notification(1, older)]),
            json!([event(2, newer), event(1, older)]),
        ] {
            let page = json!({ "data": listed, "meta": { "request_id": "r" } });
            let events = sent(Provider::Paddle, &page);
            assert_eq!(names(&events), [older, newer]);
            assert_eq!(body(&events[0]), event(1, older));
        }
        let events = sent(Provider::Paddle, &json!([run(1, older)]));
        assert_eq!(events[0].body, raw(1, older).into_bytes());
        let one = json!({ "data": notification(1, older), "meta": {} });
        assert_eq!(names(&sent(Provider::Paddle, &one)), [older]);

        let err = parse(
            Provider::Paddle,
            &json!([{ "id": "txn_1", "status": "paid" }]),
        )
        .expect_err("an entity is no event")
        .to_string();
        assert!(err.contains("a Paddle event with `event_id`"), "{err}");
    }

    #[test]
    fn reads_polars_delivery_log_once_per_event() {
        let attempt = |event: &str, created_at: &str, kind: &str| {
            json!({ "id": "d", "succeeded": false, "webhook_event": {
                "id": event, "created_at": created_at, "api_version": "2026-10", "type": kind,
                "payload": format!("{{\"type\": \"{kind}\", \"data\": {{}}}}"),
            } })
        };
        let log = json!({ "pagination": { "total_count": 3 }, "items": [
            attempt("b", "2026-12-29T10:00:01Z", "order.paid"),
            attempt("a", "2026-12-29T10:00:00Z", "order.created"),
            attempt("a", "2026-12-29T10:00:00Z", "order.created"),
        ] });
        let events = sent(Provider::Polar, &log);
        assert_eq!(names(&events), ["order.created", "order.paid"]);
        assert_eq!(events[0].msg_id, "a");
        assert_eq!(events[0].headers["webhook-api-version"], "2026-10");
        assert_eq!(events[0].body, br#"{"type": "order.created", "data": {}}"#);
    }

    #[test]
    fn events_named_by_a_header_need_it() {
        // `gh api repos/OWNER/REPO/hooks/HOOK/deliveries/DELIVERY`
        let delivery = json!({ "guid": "g", "event": "issues", "request": {
            "headers": { "X-GitHub-Event": "issues", "X-GitHub-Delivery": "0b989ba4-242f-11e5-81e1-c7b6966d2516",
                         "X-Hub-Signature-256": "sha256=00", "Accept": "*/*" },
            "payload": { "action": "opened", "issue": { "id": 73_464_126, "number": 2 } },
        } });
        let events = sent(Provider::Github, &delivery);
        assert_eq!(names(&events), ["issues.opened"]);
        let headers: Vec<&String> = events[0].headers.keys().collect();
        assert_eq!(
            headers,
            ["content-type", "x-github-delivery", "x-github-event"]
        );

        let err = parse(Provider::Github, &json!([{ "action": "opened" }]))
            .expect_err("no headers")
            .to_string();
        assert!(
            err.contains("event 1 is not a GitHub delivery with its headers"),
            "{err}"
        );
        assert!(parse(Provider::Shopify, &json!({ "id": 1 })).is_err());
    }

    #[test]
    fn fresh_ids_follow_each_providers_format() {
        let capture =
            |provider: Provider, headers: &[(&str, &str)], body: &Value| CapturedDelivery {
                delivery_id: "d".to_owned(),
                provider: Some(provider),
                verified: true,
                received_at_ms: 0,
                method: "POST".to_owned(),
                path: None,
                target_status: None,
                target_duration_ms: None,
                headers: headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                raw_body: body.to_string().into_bytes(),
            };
        let refresh = |provider: Provider, headers: &[(&str, &str)], body: &Value| {
            let exported = export(provider, &capture(provider, headers, body)).expect("json");
            let fresh = parse(provider, &exported)
                .expect("fixture")
                .with_fresh_ids(1);
            fresh.events(1_000, &[]).expect("events").remove(0)
        };

        let order = json!({ "id": 5_123_456_789_012_u64, "total_price": "58.00", "number": 7,
                            "admin_graphql_api_id": "gid://shopify/Order/5123456789012" });
        let event = refresh(
            Provider::Shopify,
            &[
                ("X-Shopify-Topic", "orders/paid"),
                (
                    "X-Shopify-Webhook-Id",
                    "545ebdd4-b7be-4d3d-b14e-54aa78e0e0f9",
                ),
                ("X-Shopify-Hmac-Sha256", "secret"),
                ("Cookie", "session"),
            ],
            &order,
        );
        let id = body(&event)["id"].as_u64().expect("still a number");
        assert_ne!(id, 5_123_456_789_012);
        assert_eq!(id.to_string().len(), 13);
        assert_eq!(
            body(&event)["admin_graphql_api_id"],
            format!("gid://shopify/Order/{id}")
        );
        assert_eq!(body(&event)["number"], 7);
        assert_ne!(
            event.headers["x-shopify-webhook-id"],
            "545ebdd4-b7be-4d3d-b14e-54aa78e0e0f9"
        );
        assert!(!event.headers.contains_key("x-shopify-hmac-sha256"));
        assert!(!event.headers.contains_key("cookie"));

        let raw = br#"{"action":"opened",  "ratio":1.50}"#;
        let mut spaced = capture(Provider::Github, &[("X-GitHub-Event", "issues")], &order);
        spaced.raw_body = raw.to_vec();
        let exported = export(Provider::Github, &spaced).expect("json");
        assert_eq!(sent(Provider::Github, &exported)[0].body, raw);

        let paid = json!({ "type": "Transaction.Paid", "data": {
            "paymentId": "order-2026", "transactionId": "55451513-9763-4a7a-bb43-78a4c65be843",
            "storeId": "store-1" } });
        let event = refresh(Provider::PortOne, &[("webhook-id", "msg_abc")], &paid);
        let data = &body(&event)["data"];
        assert_eq!(data["storeId"], "store-1");
        assert!(
            data["paymentId"]
                .as_str()
                .is_some_and(|id| id.starts_with("order-") && id != "order-2026")
        );
        assert_eq!(data["transactionId"].as_str().map(str::len), Some(36));
        assert!(event.msg_id.starts_with("msg_") && event.msg_id != "msg_abc");

        let deposit = json!({ "createdAt": "2022-01-01T00:00:00.000000", "secret": "ps_1", "status": "DONE",
                              "transactionKey": "9FF15E1A29D0E77C218F57262BFA4986", "orderId": "a4CWyWY5m89PNh7xJwhk1" });
        let event = refresh(Provider::TossPayments, &[], &deposit);
        assert_eq!(event.name, "DEPOSIT_CALLBACK");
        let fresh = body(&event);
        assert_eq!(fresh["secret"], "ps_1");
        assert_ne!(fresh["orderId"], deposit["orderId"]);
        assert_eq!(fresh["transactionKey"].as_str().map(str::len), Some(32));
    }
}
