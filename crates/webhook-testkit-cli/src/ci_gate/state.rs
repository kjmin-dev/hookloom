//! `--state`: what the handler stored about one chain, in a form that can be compared between two
//! chains that differ only in their generated IDs.

use serde_json::Value;
use webhook_testkit_core::CapturedDelivery;

/// Shorter values (an issue number, a quantity) turn up in unrelated lines too.
const TELLING_LEN: usize = 8;

/// Where in a chain a generated value is, and what to call it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    event: usize,
    at: At,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum At {
    /// JSON pointer.
    Body(String),
    Header(String),
}

/// The generated values of a scenario: everything that differs between two chains built from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Slots(Vec<Slot>);

/// A value of one chain and the name that stands for it in every chain.
type Named<'a> = (String, &'a str);

impl Slots {
    pub fn find(chain: &[CapturedDelivery], other: &[CapturedDelivery]) -> Self {
        let mut found: Vec<(String, Slot)> = Vec::new();
        for (event, (a, b)) in chain.iter().zip(other).enumerate() {
            let mut add = |value: String, at: At| {
                if found.iter().all(|(known, _)| *known != value) {
                    let prefix = id_prefix(&value).to_owned();
                    let number = 1 + found
                        .iter()
                        .filter(|(known, _)| id_prefix(known) == prefix)
                        .count();
                    let name = format!("<{prefix}{number}>");
                    found.push((value, Slot { event, at, name }));
                }
            };
            differences(
                &body(a),
                &body(b),
                &mut String::new(),
                &mut |pointer, value| {
                    add(value, At::Body(pointer.to_owned()));
                },
            );
            let signature = a.provider.map_or(&[][..], |p| p.signature_headers());
            for (name, value) in &a.headers {
                if !signature.contains(&name.as_str()) && b.headers.get(name) != Some(value) {
                    add(value.clone(), At::Header(name.clone()));
                }
            }
        }
        Self(found.into_iter().map(|(_, slot)| slot).collect())
    }

    /// The values `chain` has in these places, longest first, so that an ID inside a URL is not
    /// replaced before the URL is.
    pub fn values(&self, chain: &[CapturedDelivery]) -> Vec<Named<'_>> {
        let mut values: Vec<Named<'_>> = self
            .0
            .iter()
            .filter_map(|slot| {
                let delivery = chain.get(slot.event)?;
                let value = match &slot.at {
                    At::Body(pointer) => scalar(body(delivery).pointer(pointer)?)?,
                    At::Header(name) => delivery.headers.get(name)?.clone(),
                };
                Some((value, slot.name.as_str()))
            })
            .collect();
        values.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));
        values
    }
}

fn body(delivery: &CapturedDelivery) -> Value {
    serde_json::from_slice(&delivery.raw_body).unwrap_or(Value::Null)
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// `sub_` for `sub_1Abc`; `value` for anything that is not such an ID.
fn id_prefix(value: &str) -> &str {
    match value.rfind('_') {
        Some(at)
            if value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            &value[..=at]
        }
        _ => "value",
    }
}

fn differences(a: &Value, b: &Value, at: &mut String, found: &mut impl FnMut(&str, String)) {
    let mut descend = |key: &str, a: &Value, b: &Value| {
        let len = at.len();
        at.push('/');
        at.push_str(&key.replace('~', "~0").replace('/', "~1"));
        differences(a, b, at, found);
        at.truncate(len);
    };
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in a {
                if let Some(other) = b.get(key) {
                    descend(key, value, other);
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for (i, (value, other)) in a.iter().zip(b).enumerate() {
                descend(&i.to_string(), value, other);
            }
        }
        _ if a != b => {
            if let Some(value) = scalar(a) {
                found(at, value);
            }
        }
        _ => {}
    }
}

/// The lines of `output` that mention a generated value of the chain, with those values named, in
/// sorted order. Everything else in the database is about something else.
///
/// `twins` are IDs of second events for the same change, each with the ID of the first. A line that
/// mentions a twin and nothing else of the chain only says that the event arrived, so it is left
/// out; in any other line the twin counts as the first event.
pub fn lines_about(output: &str, values: &[Named<'_>], twins: &[(String, String)]) -> Vec<String> {
    let mut lines: Vec<String> = output
        .lines()
        .filter_map(|line| {
            let line = line.trim_end();
            let mentions = values
                .iter()
                .any(|(value, _)| value.len() >= TELLING_LEN && contains_token(line, value));
            if !mentions {
                return None;
            }
            let mut line = line.to_owned();
            for (twin, first) in twins {
                line = replace_token(&line, twin, first);
            }
            for (value, name) in values {
                line = replace_token(&line, value, name);
            }
            Some(line)
        })
        .collect();
    lines.sort_unstable();
    lines
}

/// Lines only one side has, as `- expected` and `+ actual`; `None` when both have the same.
pub fn difference(expected: &[String], actual: &[String]) -> Option<String> {
    const SHOWN: usize = 6;
    let mut extra: Vec<&String> = actual.iter().collect();
    let mut diff = Vec::new();
    for line in expected {
        if let Some(at) = extra.iter().position(|other| *other == line) {
            extra.remove(at);
        } else {
            diff.push(format!("- {line}"));
        }
    }
    diff.extend(extra.into_iter().map(|line| format!("+ {line}")));
    if diff.is_empty() {
        return None;
    }
    let hidden = diff.len().saturating_sub(SHOWN);
    diff.truncate(SHOWN);
    if hidden > 0 {
        diff.push(format!("… and {hidden} more"));
    }
    Some(diff.join("\n"))
}

fn token_at(text: &str, token: &str, from: usize) -> Option<usize> {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = from;
    while let Some(at) = text[from..].find(token).map(|at| at + from) {
        let end = at + token.len();
        let inside_word = text[..at].chars().next_back().is_some_and(is_word)
            || text[end..].chars().next().is_some_and(is_word);
        if !inside_word {
            return Some(at);
        }
        from = end;
    }
    None
}

fn contains_token(text: &str, token: &str) -> bool {
    !token.is_empty() && token_at(text, token, 0).is_some()
}

fn replace_token(text: &str, token: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    while let Some(at) = (!token.is_empty())
        .then(|| token_at(text, token, from))
        .flatten()
    {
        out.push_str(&text[from..at]);
        out.push_str(replacement);
        from = at + token.len();
    }
    out.push_str(&text[from..]);
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use webhook_testkit_core::Provider;

    use super::*;

    fn delivery(id: &str, body: &Value) -> CapturedDelivery {
        CapturedDelivery {
            delivery_id: id.to_owned(),
            provider: Some(Provider::Github),
            verified: true,
            received_at_ms: 0,
            method: "POST".to_owned(),
            path: None,
            target_status: None,
            target_duration_ms: None,
            headers: [
                ("x-github-delivery", format!("delivery-of-{id}")),
                ("x-hub-signature-256", format!("sha256={id}")),
            ]
            .map(|(name, value)| (name.to_owned(), value))
            .into(),
            raw_body: body.to_string().into_bytes(),
        }
    }

    /// Two events about one subscription.
    fn chain(sub: &str, events: [&str; 2]) -> Vec<CapturedDelivery> {
        events
            .map(|id| {
                delivery(
                    id,
                    &json!({
                        "id": id, "price": "price_shared",
                        "object": { "id": sub, "url": format!("https://x.test/{sub}?a=1"), "n": 1 },
                    }),
                )
            })
            .to_vec()
    }

    #[test]
    fn two_chains_with_the_same_effect_leave_the_same_lines() {
        let a = chain("sub_AAAAAAAA", ["evt_AAAAAAA1", "evt_AAAAAAA2"]);
        let b = chain("sub_BBBBBBBB", ["evt_BBBBBBB1", "evt_BBBBBBB2"]);
        let slots = Slots::find(&a, &chain("sub_CCCCCCCC", ["evt_CCCCCCC1", "evt_CCCCCCC2"]));

        let output = "\
            sub_BBBBBBBB|active|price_shared\n\
            1|evt_AAAAAAA1\n\
            sub_AAAAAAAA|active|price_shared\n\
            see https://x.test/sub_BBBBBBBB?a=1\n\
            sub_BBBBBBBBB|other\n\
            price_shared|Pro\n\
            delivery-of-evt_BBBBBBB2\n";
        let about = |chain: &[CapturedDelivery]| lines_about(output, &slots.values(chain), &[]);
        assert_eq!(
            about(&a),
            ["1|<evt_1>", "<sub_1>|active|price_shared"],
            "only the lines about this chain"
        );
        assert_eq!(
            about(&b),
            ["<sub_1>|active|price_shared", "<value3>", "see <value1>",]
        );
    }

    #[test]
    fn a_twin_event_may_be_logged_but_not_acted_on() {
        let a = chain("sub_AAAAAAAA", ["evt_AAAAAAA1", "evt_AAAAAAA2"]);
        let slots = Slots::find(&a, &chain("sub_CCCCCCCC", ["evt_CCCCCCC1", "evt_CCCCCCC2"]));
        let twins = [("evt_TTTTTTT1".to_owned(), "evt_AAAAAAA1".to_owned())];
        let about = |output: &str| lines_about(output, &slots.values(&a), &twins);
        assert_eq!(
            about("seen evt_AAAAAAA1\nseen evt_TTTTTTT1"),
            ["seen <evt_1>"]
        );
        assert_eq!(
            about("credit sub_AAAAAAAA evt_AAAAAAA1\ncredit sub_AAAAAAAA evt_TTTTTTT1"),
            ["credit <sub_1> <evt_1>", "credit <sub_1> <evt_1>"]
        );
    }

    #[test]
    fn differences_count_repeated_lines() {
        let lines = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(difference(&lines("a b"), &lines("b a")), None);
        assert_eq!(
            difference(&lines("a"), &lines("a a")).as_deref(),
            Some("+ a")
        );
        assert_eq!(
            difference(&lines("a b"), &lines("a c")).as_deref(),
            Some("- b\n+ c")
        );
        let long = difference(&lines("1 2 3 4 5 6 7 8"), &[]).expect("differs");
        assert!(long.ends_with("- 6\n… and 2 more"), "{long}");
    }
}
