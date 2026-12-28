//! A chain of real Stripe events read from a file, for handlers whose events the built-in
//! scenarios do not cover.

use serde_json::Value;

use super::{Ids, Override, SimulateError, SimulatedEvent, overrides, stripe};
use crate::Provider;

#[derive(Debug, Clone, PartialEq)]
pub struct Fixture {
    pub name: String,
    /// In delivery order.
    events: Vec<Value>,
}

impl Fixture {
    /// Reads one event, an array of events in delivery order, or the output of
    /// `stripe events list`, which is newest first.
    pub fn parse(name: &str, json: &[u8]) -> Result<Self, SimulateError> {
        let invalid = |reason: String| SimulateError::InvalidFixture {
            name: name.to_owned(),
            reason,
        };
        let value: Value = serde_json::from_slice(json).map_err(|err| invalid(err.to_string()))?;
        let events = match value {
            Value::Array(events) => events,
            Value::Object(mut map) if map.get("object").is_some_and(|o| o == "list") => {
                match map.remove("data") {
                    Some(Value::Array(mut events)) => {
                        events.reverse();
                        events
                    }
                    _ => return Err(invalid("the list has no `data`".to_owned())),
                }
            }
            event => vec![event],
        };
        if events.is_empty() {
            return Err(invalid("it has no events".to_owned()));
        }
        for (i, event) in events.iter().enumerate() {
            let has = |pointer: &str| event.pointer(pointer).is_some_and(Value::is_string);
            if !has("/id") || !has("/type") || !event["data"]["object"].is_object() {
                return Err(invalid(format!(
                    "event {} is not a Stripe event with `id`, `type` and `data.object`",
                    i + 1
                )));
            }
        }
        Ok(Self {
            name: name.to_owned(),
            events,
        })
    }

    pub fn event_names(&self) -> impl Iterator<Item = &str> + Clone {
        self.events
            .iter()
            .map(|event| event["type"].as_str().unwrap_or_default())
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
                let name = event["type"].as_str().unwrap_or_default().to_owned();
                let (headers, body) = stripe::request(event);
                Ok(SimulatedEvent {
                    body: overrides::apply(overrides, Provider::Stripe, &name, body)?,
                    name,
                    timestamp_sec: end_sec - (count - 1 - i as i64),
                    msg_id: String::new(),
                    headers,
                })
            })
            .collect()
    }

    /// The same chain about new objects: every event ID and every `data.object.id` is replaced
    /// wherever it appears. IDs the chain only refers to, such as the price, stay as recorded.
    #[must_use]
    pub fn with_fresh_ids(&self, seed: u64) -> Self {
        let mut ids = Ids::new(seed);
        let mut text = Value::Array(self.events.clone()).to_string();
        let mut replaced: Vec<&str> = Vec::new();
        for event in &self.events {
            for old in [&event["id"], &event["data"]["object"]["id"]] {
                let Some(old) = old.as_str().filter(|old| !replaced.contains(old)) else {
                    continue;
                };
                replaced.push(old);
                let prefix = old.rfind('_').map_or("", |at| &old[..=at]);
                text = replace_id(&text, old, &ids.prefixed(prefix, 24));
            }
        }
        Self {
            name: self.name.clone(),
            events: serde_json::from_str(&text).unwrap_or_else(|_| self.events.clone()),
        }
    }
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

    #[test]
    fn reads_an_event_a_chain_or_a_newest_first_list() {
        let events = renewal();
        let parse = |value: &Value| {
            Fixture::parse("renewal", value.to_string().as_bytes()).expect("fixture")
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
            let err = Fixture::parse("x", bad.as_bytes())
                .expect_err(bad)
                .to_string();
            assert!(err.contains(reason), "{err}");
        }
    }

    #[test]
    fn sends_recorded_events_unchanged_unless_overridden() {
        let fixture =
            Fixture::parse("renewal", json!(renewal()).to_string().as_bytes()).expect("fixture");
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
        let fixture =
            Fixture::parse("renewal", json!(renewal()).to_string().as_bytes()).expect("fixture");
        let fresh = fixture.with_fresh_ids(1);
        assert_eq!(fresh, fixture.with_fresh_ids(1));
        assert_ne!(fresh, fixture.with_fresh_ids(2));

        let objects: Vec<&Value> = fresh.events.iter().map(|e| &e["data"]["object"]).collect();
        let invoice = objects[0]["id"].as_str().expect("id");
        assert!(invoice.starts_with("in_") && invoice != "in_1");
        assert_eq!(objects[1]["id"], invoice);
        assert_eq!(
            objects[0]["url"],
            format!("https://invoice.stripe.com/i/{invoice}?s=ap")
        );
        assert_ne!(fresh.events[0]["id"], fresh.events[1]["id"]);
        for (field, kept) in [
            ("customer", "cus_1"),
            ("price", "price_1"),
            ("previous", "in_10"),
        ] {
            assert_eq!(objects[0][field], kept);
        }
    }
}
