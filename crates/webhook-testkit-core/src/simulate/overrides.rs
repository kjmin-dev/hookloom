//! `[EVENT:]PATH=VALUE`: puts the user's own data (a user ID in `metadata`, a real price) into
//! simulated events, so a handler finds what it looks up.

use std::str::FromStr;

use serde_json::{Map, Value};

use super::{SimulateError, provider_json};
use crate::Provider;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Override {
    raw: String,
    /// `None` for every event. A trailing `*` matches a prefix.
    event: Option<String>,
    path: Vec<String>,
    value: Value,
}

impl FromStr for Override {
    type Err = SimulateError;

    fn from_str(raw: &str) -> Result<Self, SimulateError> {
        let invalid = |reason: &str| SimulateError::InvalidOverride {
            raw: raw.to_owned(),
            reason: reason.to_owned(),
        };
        let (target, value) = raw
            .split_once('=')
            .ok_or_else(|| invalid("expected [EVENT:]PATH=VALUE"))?;
        let (event, path) = match target.split_once(':') {
            Some((event, path)) => (Some(event.trim()), path),
            None => (None, target),
        };
        if event.is_some_and(str::is_empty) {
            return Err(invalid("the event name before `:` is empty"));
        }
        let path = split_path(path.trim());
        if path.iter().any(String::is_empty) {
            return Err(invalid("the path has an empty segment"));
        }
        if path == ["id"] {
            return Err(invalid(
                "every event needs an ID of its own, or the handler skips it as a duplicate",
            ));
        }
        Ok(Self {
            raw: raw.to_owned(),
            event: event.map(str::to_owned),
            path,
            // `true`, `42`, `null`, `{"a":1}` and `"42"` are JSON; anything else is a string.
            value: serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.to_owned())),
        })
    }
}

/// Splits on dots; `\.` is a dot inside a key.
fn split_path(path: &str) -> Vec<String> {
    let mut segments = vec![String::new()];
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'.') => {
                chars.next();
                segments.last_mut().expect("never empty").push('.');
            }
            '.' => segments.push(String::new()),
            _ => segments.last_mut().expect("never empty").push(c),
        }
    }
    segments
}

impl Override {
    pub fn matches(&self, event_name: &str) -> bool {
        self.event.as_deref().is_none_or(|pattern| {
            pattern
                .strip_suffix('*')
                .map_or(pattern == event_name, |prefix| {
                    event_name.starts_with(prefix)
                })
        })
    }

    fn apply(&self, body: &mut Value) -> Result<(), SimulateError> {
        let invalid = |reason: String| SimulateError::InvalidOverride {
            raw: self.raw.clone(),
            reason,
        };
        let mut at = body;
        for (depth, segment) in self.path.iter().enumerate() {
            let parent = || self.path[..depth].join(".");
            if at.is_null() {
                *at = Value::Object(Map::new());
            }
            at = match at {
                Value::Object(map) => map.entry(segment.as_str()).or_insert(Value::Null),
                Value::Array(items) => {
                    let len = items.len();
                    segment
                        .parse::<usize>()
                        .ok()
                        .and_then(|index| items.get_mut(index))
                        .ok_or_else(|| {
                            invalid(format!(
                                "`{}` is a list of {len}, so `{segment}` is not in it",
                                parent()
                            ))
                        })?
                }
                _ => return Err(invalid(format!("`{}` is not an object", parent()))),
            };
        }
        *at = self.value.clone();
        Ok(())
    }
}

/// Fails when an override matches none of the events a run sends, which is a typo.
pub fn check_overrides<'a>(
    overrides: &[Override],
    event_names: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), SimulateError> {
    for item in overrides {
        if !event_names.clone().any(|name| item.matches(name)) {
            let mut sent: Vec<&str> = event_names.collect();
            sent.sort_unstable();
            sent.dedup();
            return Err(SimulateError::UnmatchedOverride {
                raw: item.raw.clone(),
                sent: sent.join(", "),
            });
        }
    }
    Ok(())
}

/// The body with every matching override applied; untouched bytes when none matches.
pub(super) fn apply(
    overrides: &[Override],
    provider: Provider,
    event_name: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, SimulateError> {
    let mut matching = overrides
        .iter()
        .filter(|item| item.matches(event_name))
        .peekable();
    if matching.peek().is_none() {
        return Ok(body);
    }
    let mut value: Value =
        serde_json::from_slice(&body).map_err(|err| SimulateError::InvalidOverride {
            raw: event_name.to_owned(),
            reason: err.to_string(),
        })?;
    for item in matching {
        item.apply(&mut value)?;
    }
    Ok(provider_json(provider, &value))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse(raw: &str) -> Override {
        raw.parse().expect(raw)
    }

    fn applied(raw: &str, mut body: Value) -> Result<Value, SimulateError> {
        parse(raw).apply(&mut body).map(|()| body)
    }

    #[test]
    fn values_are_json_or_else_text() {
        for (raw, expected) in [
            ("a=user_1", json!("user_1")),
            ("a=42", json!(42)),
            ("a=\"42\"", json!("42")),
            ("a=null", Value::Null),
            ("a={\"b\":[1]}", json!({ "b": [1] })),
            ("a=", json!("")),
            ("a=x=y:z", json!("x=y:z")),
        ] {
            assert_eq!(
                applied(raw, json!({})).expect(raw),
                json!({ "a": expected })
            );
        }
    }

    #[test]
    fn paths_reach_into_objects_lists_and_missing_keys() {
        let body = json!({ "data": { "object": { "metadata": {}, "details": null, "items": [{ "q": 1 }] } } });
        let set = |raw: &str| applied(raw, body.clone()).expect(raw)["data"]["object"].clone();
        assert_eq!(
            set("data.object.metadata.userId=u1")["metadata"],
            json!({ "userId": "u1" })
        );
        assert_eq!(
            set("data.object.details.a.b=1")["details"],
            json!({ "a": { "b": 1 } })
        );
        assert_eq!(set("data.object.items.0.q=2")["items"], json!([{ "q": 2 }]));
        assert_eq!(
            set(r"data.object.metadata.a\.b=1")["metadata"],
            json!({ "a.b": 1 })
        );

        for (raw, reason) in [
            ("data.object.items.1.q=2", "a list of 1"),
            ("data.object.items.first=2", "a list of 1"),
            (
                "data.object.items.0.q.r=2",
                "`data.object.items.0.q` is not an object",
            ),
        ] {
            let err = applied(raw, body.clone()).expect_err(raw).to_string();
            assert!(err.contains(reason), "{err}");
        }
    }

    #[test]
    fn an_event_name_or_prefix_limits_where_it_applies() {
        let exact = parse("invoice.paid:data.object.total=1");
        assert!(exact.matches("invoice.paid") && !exact.matches("invoice.payment_failed"));
        let prefix = parse("invoice.*:data.object.total=1");
        assert!(prefix.matches("invoice.paid") && !prefix.matches("customer.created"));
        assert!(parse("livemode=true").matches("anything"));

        let names = ["invoice.paid", "customer.created", "invoice.paid"];
        assert_eq!(check_overrides(&[exact, prefix], names.into_iter()), Ok(()));
        let err = check_overrides(&[parse("invoice.payed:a=1")], names.into_iter())
            .expect_err("typo")
            .to_string();
        assert!(
            err.ends_with("sends customer.created, invoice.paid"),
            "{err}"
        );
    }

    #[test]
    fn rejects_malformed_overrides() {
        for raw in [
            "",
            "a",
            ":a=1",
            "a..b=1",
            "=1",
            "id=evt_1",
            "invoice.paid:id=evt_1",
        ] {
            assert!(raw.parse::<Override>().is_err(), "{raw}");
        }
    }
}
