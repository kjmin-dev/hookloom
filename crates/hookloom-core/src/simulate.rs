//! Offline provider event chains for `hookloom simulate`: realistic, internally consistent
//! payloads (shared customer / subscription / order IDs, increasing timestamps) that are signed
//! with a local dev secret and delivered in order.
//!
//! Output is deterministic for a given `(provider, scenario, seed, end_sec)`.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{HookloomError, Provider, sign_webhook};

/// One scenario a provider supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioInfo {
    pub provider: Provider,
    pub name: &'static str,
    pub description: &'static str,
}

pub const SCENARIOS: &[ScenarioInfo] = &[
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "subscription-lifecycle",
        description: "customer -> checkout -> subscription -> invoice created/finalized/paid -> subscription active",
    },
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "payment-failure",
        description: "renewal invoice fails twice, subscription goes past_due, then is canceled",
    },
    ScenarioInfo {
        provider: Provider::Paddle,
        name: "subscription-lifecycle",
        description: "customer -> transaction created/paid/completed -> subscription created/activated",
    },
    ScenarioInfo {
        provider: Provider::Github,
        name: "pull-request-lifecycle",
        description: "pull_request opened -> synchronize -> review approved -> closed (merged) -> push to main",
    },
    ScenarioInfo {
        provider: Provider::StandardWebhooks,
        name: "subscription-lifecycle",
        description: "subscription.created -> invoice.paid -> subscription.renewed (Standard Webhooks envelope)",
    },
    ScenarioInfo {
        provider: Provider::Clerk,
        name: "user-lifecycle",
        description: "user.created -> session.created -> user.updated -> session.ended -> user.deleted",
    },
    ScenarioInfo {
        provider: Provider::Linear,
        name: "issue-lifecycle",
        description: "Issue create -> update (In Progress) -> Comment create -> Issue update (Done)",
    },
    ScenarioInfo {
        provider: Provider::Shopify,
        name: "order-lifecycle",
        description: "orders/create -> orders/paid -> fulfillments/create -> orders/fulfilled",
    },
    ScenarioInfo {
        provider: Provider::ElevenLabs,
        name: "post-call",
        description: "post_call_transcription -> post_call_audio for one agent conversation",
    },
    ScenarioInfo {
        provider: Provider::ElevenLabs,
        name: "call-failure",
        description: "call_initiation_failure for an outbound call that was not answered",
    },
];

/// Scenarios available for `provider`.
pub fn scenarios_for(provider: Provider) -> impl Iterator<Item = &'static ScenarioInfo> {
    SCENARIOS.iter().filter(move |s| s.provider == provider)
}

/// One unsigned delivery of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedEvent {
    /// The provider's event name (`type`, GitHub `X-GitHub-Event.action`, Shopify topic, ...).
    pub name: String,
    /// When the provider would have sent it; also the signature timestamp.
    pub timestamp_sec: i64,
    /// Message ID used by Standard Webhooks / Svix signing; unique per delivery.
    pub msg_id: String,
    /// Provider metadata headers (event, delivery ID, user agent, ...), without the signature.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl SimulatedEvent {
    /// The metadata headers plus the provider signature over the exact body.
    pub fn signed_headers(
        &self,
        provider: Provider,
        secret: &str,
    ) -> Result<BTreeMap<String, String>, HookloomError> {
        let mut headers = self.headers.clone();
        headers.extend(sign_webhook(
            provider,
            secret,
            &self.body,
            self.timestamp_sec,
            &self.msg_id,
        )?);
        Ok(headers)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SimulateError {
    #[error("unknown scenario `{scenario}` for {provider}; available: {available}")]
    UnknownScenario {
        provider: &'static str,
        scenario: String,
        available: String,
    },
}

/// Builds the chain. Events are dated one second apart, the last at `end_sec`, so a chain sent
/// right away never carries a future timestamp.
pub fn build_scenario(
    provider: Provider,
    scenario: &str,
    seed: u64,
    end_sec: i64,
) -> Result<Vec<SimulatedEvent>, SimulateError> {
    let mut ids = Ids::new(seed ^ fnv1a(provider.as_str()) ^ fnv1a(scenario).rotate_left(17));
    let specs = match (provider, scenario) {
        (Provider::Stripe, "subscription-lifecycle") => stripe_subscription(&mut ids),
        (Provider::Stripe, "payment-failure") => stripe_payment_failure(&mut ids),
        (Provider::Paddle, "subscription-lifecycle") => paddle_subscription(&mut ids),
        (Provider::Github, "pull-request-lifecycle") => github_pull_request(&mut ids),
        (Provider::StandardWebhooks, "subscription-lifecycle") => standard_subscription(&mut ids),
        (Provider::Clerk, "user-lifecycle") => clerk_user(&mut ids),
        (Provider::Linear, "issue-lifecycle") => linear_issue(&mut ids),
        (Provider::Shopify, "order-lifecycle") => shopify_order(&mut ids),
        (Provider::ElevenLabs, "post-call") => elevenlabs_post_call(&mut ids),
        (Provider::ElevenLabs, "call-failure") => elevenlabs_call_failure(&mut ids),
        _ => {
            return Err(SimulateError::UnknownScenario {
                provider: provider.as_str(),
                scenario: scenario.to_owned(),
                available: scenarios_for(provider)
                    .map(|s| s.name)
                    .collect::<Vec<_>>()
                    .join(", "),
            });
        }
    };

    let count = specs.len() as i64;
    Ok(specs
        .into_iter()
        .enumerate()
        .map(|(i, spec)| {
            let ts = end_sec - (count - 1 - i as i64);
            let msg_id = ids.prefixed("msg_", 27);
            let (headers, body) = (spec.render)(&mut ids, ts);
            SimulatedEvent {
                name: spec.name,
                timestamp_sec: ts,
                msg_id,
                headers,
                body,
            }
        })
        .collect())
}

type Render = Box<dyn FnOnce(&mut Ids, i64) -> (BTreeMap<String, String>, Vec<u8>)>;

struct Spec {
    name: String,
    render: Render,
}

fn spec(
    name: impl Into<String>,
    render: impl FnOnce(&mut Ids, i64) -> (BTreeMap<String, String>, Vec<u8>) + 'static,
) -> Spec {
    Spec {
        name: name.into(),
        render: Box::new(render),
    }
}

fn headers(pairs: &[(&str, String)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

fn compact(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn iso8601(ts: i64) -> String {
    // Civil-from-days (Howard Hinnant), UTC.
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

fn iso8601_ms(ts: i64) -> String {
    iso8601(ts).replace('Z', ".000Z")
}

// ---------------------------------------------------------------- Stripe

const STRIPE_API_VERSION: &str = "2025-10-29.clover";

fn stripe_envelope(
    ids: &mut Ids,
    ts: i64,
    kind: &str,
    object: Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    let mut data = json!({ "object": null });
    data["object"] = object;
    stripe_event(ids, ts, kind, data)
}

fn stripe_event(
    ids: &mut Ids,
    ts: i64,
    kind: &str,
    data: Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    let mut event = json!({
        "id": ids.prefixed("evt_", 24),
        "object": "event",
        "api_version": STRIPE_API_VERSION,
        "created": ts,
        "data": null,
        "livemode": false,
        "pending_webhooks": 1,
        "request": { "id": null, "idempotency_key": null },
        "type": kind,
    });
    event["data"] = data;
    // Stripe delivers pretty-printed JSON; the signature covers these exact bytes.
    let body = serde_json::to_vec_pretty(&event).unwrap_or_default();
    (
        headers(&[
            ("content-type", "application/json; charset=utf-8".to_owned()),
            (
                "user-agent",
                "Stripe/1.0 (+https://stripe.com/docs/webhooks)".to_owned(),
            ),
        ]),
        body,
    )
}

struct StripeIds {
    customer: String,
    subscription: String,
    price: String,
    product: String,
    invoice: String,
    payment_intent: String,
    checkout: String,
}

impl StripeIds {
    fn new(ids: &mut Ids) -> Self {
        Self {
            customer: ids.prefixed("cus_", 14),
            subscription: ids.prefixed("sub_", 24),
            price: ids.prefixed("price_", 24),
            product: ids.prefixed("prod_", 14),
            invoice: ids.prefixed("in_", 24),
            payment_intent: ids.prefixed("pi_", 24),
            checkout: ids.prefixed("cs_test_", 58),
        }
    }
}

fn stripe_subscription_object(s: &StripeIds, ts: i64, status: &str) -> Value {
    json!({
        "id": s.subscription,
        "object": "subscription",
        "cancel_at_period_end": false,
        "created": ts,
        "currency": "usd",
        "customer": s.customer,
        "items": {
            "object": "list",
            "data": [{
                "id": format!("si_{}", &s.subscription[4..18]),
                "object": "subscription_item",
                "current_period_end": ts + 30 * 86_400,
                "current_period_start": ts,
                "price": {
                    "id": s.price,
                    "object": "price",
                    "currency": "usd",
                    "product": s.product,
                    "recurring": { "interval": "month", "interval_count": 1 },
                    "unit_amount": 4_900,
                },
                "quantity": 1,
            }],
        },
        "latest_invoice": s.invoice,
        "livemode": false,
        "status": status,
    })
}

fn stripe_invoice_object(
    s: &StripeIds,
    ts: i64,
    status: &str,
    attempt_count: u32,
    paid: bool,
) -> Value {
    json!({
        "id": s.invoice,
        "object": "invoice",
        "amount_due": 4_900,
        "amount_paid": if paid { 4_900 } else { 0 },
        "amount_remaining": if paid { 0 } else { 4_900 },
        "attempt_count": attempt_count,
        "billing_reason": "subscription_cycle",
        "created": ts,
        "currency": "usd",
        "customer": s.customer,
        "parent": {
            "type": "subscription_details",
            "subscription_details": { "subscription": s.subscription },
        },
        "payments": {
            "object": "list",
            "data": [{ "payment": { "type": "payment_intent", "payment_intent": s.payment_intent } }],
        },
        "status": status,
    })
}

fn stripe_subscription(ids: &mut Ids) -> Vec<Spec> {
    let s = std::rc::Rc::new(StripeIds::new(ids));
    let email = format!("jenny.rosen+{}@example.com", ids.digits(4));
    let mut out = Vec::new();
    {
        let s = s.clone();
        out.push(spec("customer.created", move |ids, ts| {
            let customer = json!({
                "id": s.customer, "object": "customer", "created": ts, "email": email,
                "livemode": false, "metadata": {}, "name": "Jenny Rosen",
            });
            stripe_envelope(ids, ts, "customer.created", customer)
        }));
    }
    {
        let s = s.clone();
        out.push(spec("checkout.session.completed", move |ids, ts| {
            let session = json!({
                "id": s.checkout, "object": "checkout.session", "amount_total": 4_900,
                "created": ts, "currency": "usd", "customer": s.customer, "livemode": false,
                "mode": "subscription", "payment_status": "paid", "status": "complete",
                "subscription": s.subscription,
            });
            stripe_envelope(ids, ts, "checkout.session.completed", session)
        }));
    }
    {
        let s = s.clone();
        out.push(spec("customer.subscription.created", move |ids, ts| {
            let sub = stripe_subscription_object(&s, ts, "incomplete");
            stripe_envelope(ids, ts, "customer.subscription.created", sub)
        }));
    }
    for (kind, status, paid) in [
        ("invoice.created", "draft", false),
        ("invoice.finalized", "open", false),
        ("invoice.paid", "paid", true),
    ] {
        let s = s.clone();
        out.push(spec(kind, move |ids, ts| {
            let mut invoice = stripe_invoice_object(&s, ts, status, u32::from(paid), paid);
            invoice["billing_reason"] = json!("subscription_create");
            stripe_envelope(ids, ts, kind, invoice)
        }));
    }
    out.push(spec("customer.subscription.updated", move |ids, ts| {
        let data = json!({
            "object": stripe_subscription_object(&s, ts, "active"),
            "previous_attributes": { "status": "incomplete" },
        });
        stripe_event(ids, ts, "customer.subscription.updated", data)
    }));
    out
}

fn stripe_payment_failure(ids: &mut Ids) -> Vec<Spec> {
    let s = std::rc::Rc::new(StripeIds::new(ids));
    let mut out = Vec::new();
    {
        let s = s.clone();
        out.push(spec("invoice.created", move |ids, ts| {
            stripe_envelope(
                ids,
                ts,
                "invoice.created",
                stripe_invoice_object(&s, ts, "draft", 0, false),
            )
        }));
    }
    for attempt in 1..=2_u32 {
        let failed = s.clone();
        out.push(spec("invoice.payment_failed", move |ids, ts| {
            let mut invoice = stripe_invoice_object(&failed, ts, "open", attempt, false);
            invoice["next_payment_attempt"] = if attempt < 2 {
                json!(ts + 3 * 86_400)
            } else {
                Value::Null
            };
            stripe_envelope(ids, ts, "invoice.payment_failed", invoice)
        }));
        if attempt == 1 {
            let s = s.clone();
            out.push(spec("customer.subscription.updated", move |ids, ts| {
                let sub = stripe_subscription_object(&s, ts, "past_due");
                stripe_envelope(ids, ts, "customer.subscription.updated", sub)
            }));
        }
    }
    out.push(spec("customer.subscription.deleted", move |ids, ts| {
        let mut sub = stripe_subscription_object(&s, ts, "canceled");
        sub["canceled_at"] = json!(ts);
        sub["cancellation_details"] = json!({ "reason": "payment_failed" });
        stripe_envelope(ids, ts, "customer.subscription.deleted", sub)
    }));
    out
}

// ---------------------------------------------------------------- Paddle

fn paddle_envelope(
    ids: &mut Ids,
    ts: i64,
    kind: &str,
    data: Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    let mut event = json!({
        "event_id": ids.paddle_id("evt_"),
        "event_type": kind,
        "occurred_at": iso8601(ts).replace('Z', ".000000Z"),
        "notification_id": ids.paddle_id("ntf_"),
        "data": null,
    });
    event["data"] = data;
    (
        headers(&[("content-type", "application/json".to_owned())]),
        compact(&event),
    )
}

fn paddle_subscription(ids: &mut Ids) -> Vec<Spec> {
    let customer = ids.paddle_id("ctm_");
    let transaction = ids.paddle_id("txn_");
    let subscription = ids.paddle_id("sub_");
    let price = ids.paddle_id("pri_");
    let product = ids.paddle_id("pro_");
    let item = json!({
        "price": { "id": price, "product_id": product, "unit_price": { "amount": "2900", "currency_code": "USD" },
                   "billing_cycle": { "interval": "month", "frequency": 1 } },
        "quantity": 1,
    });
    let mut out = Vec::new();
    {
        let customer = customer.clone();
        out.push(spec("customer.created", move |ids, ts| {
            let data = json!({
                "id": customer, "name": "Sam Miller", "email": "sam@example.com", "status": "active",
                "locale": "en", "created_at": iso8601(ts), "updated_at": iso8601(ts),
            });
            paddle_envelope(ids, ts, "customer.created", data)
        }));
    }
    for (kind, status) in [
        ("transaction.created", "draft"),
        ("transaction.paid", "paid"),
        ("transaction.completed", "completed"),
    ] {
        let (customer, transaction, subscription, item) = (
            customer.clone(),
            transaction.clone(),
            subscription.clone(),
            item.clone(),
        );
        out.push(spec(kind, move |ids, ts| {
            let data = json!({
                "id": transaction, "status": status, "customer_id": customer, "origin": "web",
                "subscription_id": if status == "completed" { json!(subscription) } else { Value::Null },
                "currency_code": "USD", "collection_mode": "automatic", "items": [item],
                "details": { "totals": { "subtotal": "2900", "tax": "0", "total": "2900", "currency_code": "USD" } },
                "created_at": iso8601(ts), "updated_at": iso8601(ts),
            });
            paddle_envelope(ids, ts, kind, data)
        }));
    }
    for (kind, status) in [
        ("subscription.created", "active"),
        ("subscription.activated", "active"),
    ] {
        let (customer, transaction, subscription, item) = (
            customer.clone(),
            transaction.clone(),
            subscription.clone(),
            item.clone(),
        );
        out.push(spec(kind, move |ids, ts| {
            let data = json!({
                "id": subscription, "status": status, "customer_id": customer,
                "transaction_id": transaction, "currency_code": "USD", "items": [item],
                "billing_cycle": { "interval": "month", "frequency": 1 },
                "current_billing_period": { "starts_at": iso8601(ts), "ends_at": iso8601(ts + 30 * 86_400) },
                "next_billed_at": iso8601(ts + 30 * 86_400),
                "created_at": iso8601(ts), "updated_at": iso8601(ts),
            });
            paddle_envelope(ids, ts, kind, data)
        }));
    }
    out
}

// ---------------------------------------------------------------- GitHub

fn github_headers(
    ids: &mut Ids,
    event: &str,
    hook_id: u64,
    repo_id: u64,
) -> BTreeMap<String, String> {
    headers(&[
        ("content-type", "application/json".to_owned()),
        ("user-agent", "GitHub-Hookshot/7c3a1e5".to_owned()),
        ("x-github-delivery", ids.uuid()),
        ("x-github-event", event.to_owned()),
        ("x-github-hook-id", hook_id.to_string()),
        ("x-github-hook-installation-target-id", repo_id.to_string()),
        (
            "x-github-hook-installation-target-type",
            "repository".to_owned(),
        ),
    ])
}

fn github_pull_request(ids: &mut Ids) -> Vec<Spec> {
    let hook_id = 500_000_000 + ids.next() % 100_000_000;
    let repo_id = 800_000_000 + ids.next() % 100_000_000;
    let pr_id = 2_000_000_000 + ids.next() % 900_000_000;
    let number = 1 + ids.next() % 400;
    let base_sha = ids.hex(40);
    let shas = [ids.hex(40), ids.hex(40)];
    let merge_sha = ids.hex(40);
    let repo = json!({
        "id": repo_id, "name": "webhook-app", "full_name": "acme/webhook-app", "private": true,
        "default_branch": "main", "owner": { "login": "acme", "id": 9_919_191, "type": "Organization" },
    });
    let sender = json!({ "login": "octocat", "id": 583_231, "type": "User" });
    let (pr_base, pr_merge) = (base_sha.clone(), merge_sha.clone());
    let pr = move |head: &str, state: &str, merged: bool, ts: i64| {
        json!({
            "id": pr_id, "number": number, "state": state, "title": "Handle duplicate invoice.paid deliveries",
            "user": { "login": "octocat", "id": 583_231 },
            "head": { "ref": "fix/idempotent-webhooks", "sha": head },
            "base": { "ref": "main", "sha": pr_base },
            "merged": merged,
            "merge_commit_sha": if merged { json!(pr_merge) } else { Value::Null },
            "created_at": iso8601(ts), "updated_at": iso8601(ts),
        })
    };
    let pr = std::rc::Rc::new(pr);
    let mut out = Vec::new();
    {
        let (pr, repo, sender, head) = (pr.clone(), repo.clone(), sender.clone(), shas[0].clone());
        out.push(spec("pull_request.opened", move |ids, ts| {
            let body = json!({ "action": "opened", "number": number, "pull_request": pr(&head, "open", false, ts),
                               "repository": repo, "sender": sender });
            (github_headers(ids, "pull_request", hook_id, repo_id), compact(&body))
        }));
    }
    {
        let (pr, repo, sender) = (pr.clone(), repo.clone(), sender.clone());
        let (before, after) = (shas[0].clone(), shas[1].clone());
        out.push(spec("pull_request.synchronize", move |ids, ts| {
            let body = json!({ "action": "synchronize", "number": number, "before": before, "after": after,
                               "pull_request": pr(&after, "open", false, ts), "repository": repo, "sender": sender });
            (github_headers(ids, "pull_request", hook_id, repo_id), compact(&body))
        }));
    }
    {
        let (pr, repo, head) = (pr.clone(), repo.clone(), shas[1].clone());
        out.push(spec("pull_request_review.submitted", move |ids, ts| {
            let body = json!({
                "action": "submitted",
                "review": { "id": 2_400_000_000_u64 + ids.next() % 1_000_000, "state": "approved",
                            "commit_id": head, "user": { "login": "hubot", "id": 1_234 }, "submitted_at": iso8601(ts) },
                "pull_request": pr(&head, "open", false, ts), "repository": repo,
                "sender": { "login": "hubot", "id": 1_234, "type": "User" },
            });
            (github_headers(ids, "pull_request_review", hook_id, repo_id), compact(&body))
        }));
    }
    {
        let (pr, repo, sender, head) = (pr.clone(), repo.clone(), sender.clone(), shas[1].clone());
        out.push(spec("pull_request.closed", move |ids, ts| {
            let body = json!({ "action": "closed", "number": number, "pull_request": pr(&head, "closed", true, ts),
                               "repository": repo, "sender": sender });
            (github_headers(ids, "pull_request", hook_id, repo_id), compact(&body))
        }));
    }
    out.push(spec("push", move |ids, ts| {
        let body = json!({
            "ref": "refs/heads/main", "before": base_sha, "after": merge_sha,
            "created": false, "deleted": false, "forced": false,
            "head_commit": { "id": merge_sha, "message": format!("Merge pull request #{number} from acme/fix/idempotent-webhooks"),
                             "timestamp": iso8601(ts), "author": { "name": "octocat", "email": "octocat@example.com" } },
            "pusher": { "name": "octocat", "email": "octocat@example.com" },
            "repository": repo, "sender": sender,
        });
        (github_headers(ids, "push", hook_id, repo_id), compact(&body))
    }));
    out
}

// ---------------------------------------------------------------- Standard Webhooks

fn standard_subscription(ids: &mut Ids) -> Vec<Spec> {
    let subscription = ids.prefixed("sub_", 20);
    let customer = ids.prefixed("cust_", 20);
    ["subscription.created", "invoice.paid", "subscription.renewed"]
        .into_iter()
        .map(|kind| {
            let (subscription, customer) = (subscription.clone(), customer.clone());
            spec(kind, move |ids, ts| {
                let data = if kind == "invoice.paid" {
                    json!({ "id": ids.prefixed("inv_", 20), "subscription_id": subscription, "customer_id": customer,
                            "amount": 2_900, "currency": "usd", "status": "paid" })
                } else {
                    json!({ "id": subscription, "customer_id": customer, "plan": "pro", "status": "active",
                            "current_period_end": iso8601(ts + 30 * 86_400) })
                };
                let body = json!({ "type": kind, "timestamp": iso8601(ts), "data": data });
                (headers(&[("content-type", "application/json".to_owned())]), compact(&body))
            })
        })
        .collect()
}

// ---------------------------------------------------------------- Clerk

fn clerk_envelope(
    kind: &str,
    ts: i64,
    instance: &str,
    data: Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    let mut body = json!({
        "data": null,
        "event_attributes": { "http_request": { "client_ip": "203.0.113.7", "user_agent": "Mozilla/5.0" } },
        "instance_id": instance,
        "object": "event",
        "timestamp": ts * 1_000,
        "type": kind,
    });
    body["data"] = data;
    (
        headers(&[
            ("content-type", "application/json".to_owned()),
            (
                "user-agent",
                "Svix-Webhooks/1.76.1 (sender-7Fq1v; +https://www.svix.com/http-sender/)"
                    .to_owned(),
            ),
        ]),
        compact(&body),
    )
}

fn clerk_user(ids: &mut Ids) -> Vec<Spec> {
    let user = ids.prefixed("user_", 27);
    let session = ids.prefixed("sess_", 27);
    let client = ids.prefixed("client_", 27);
    let email_id = ids.prefixed("idn_", 27);
    let instance = ids.prefixed("ins_", 27);
    let user_object = {
        let (user, email_id) = (user.clone(), email_id.clone());
        move |ts: i64, first: &str| {
            json!({
                "id": user, "object": "user", "first_name": first, "last_name": "Lovelace",
                "email_addresses": [{ "id": email_id, "object": "email_address", "email_address": "ada@example.com",
                                      "verification": { "status": "verified", "strategy": "email_code" } }],
                "primary_email_address_id": email_id, "external_id": null, "public_metadata": {},
                "created_at": ts * 1_000, "updated_at": ts * 1_000, "last_sign_in_at": null,
            })
        }
    };
    let user_object = std::rc::Rc::new(user_object);
    let session_object = {
        let (session, client, user) = (session.clone(), client.clone(), user.clone());
        move |ts: i64, status: &str| {
            json!({ "id": session, "object": "session", "client_id": client, "user_id": user, "status": status,
                    "last_active_at": ts * 1_000, "expire_at": (ts + 7 * 86_400) * 1_000,
                    "abandon_at": (ts + 30 * 86_400) * 1_000, "created_at": ts * 1_000, "updated_at": ts * 1_000 })
        }
    };
    let session_object = std::rc::Rc::new(session_object);
    let mut out = Vec::new();
    {
        let (u, instance) = (user_object.clone(), instance.clone());
        out.push(spec("user.created", move |_, ts| {
            clerk_envelope("user.created", ts, &instance, u(ts, "Ada"))
        }));
    }
    {
        let (s, instance) = (session_object.clone(), instance.clone());
        out.push(spec("session.created", move |_, ts| {
            clerk_envelope("session.created", ts, &instance, s(ts, "active"))
        }));
    }
    {
        let (u, instance) = (user_object, instance.clone());
        out.push(spec("user.updated", move |_, ts| {
            clerk_envelope("user.updated", ts, &instance, u(ts, "Augusta Ada"))
        }));
    }
    {
        let (s, instance) = (session_object, instance.clone());
        out.push(spec("session.ended", move |_, ts| {
            clerk_envelope("session.ended", ts, &instance, s(ts, "ended"))
        }));
    }
    out.push(spec("user.deleted", move |_, ts| {
        clerk_envelope(
            "user.deleted",
            ts,
            &instance,
            json!({ "id": user, "object": "user", "deleted": true }),
        )
    }));
    out
}

// ---------------------------------------------------------------- Linear

fn linear_delivery(
    ids: &mut Ids,
    entity: &str,
    body: &Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    (
        headers(&[
            ("content-type", "application/json; charset=utf-8".to_owned()),
            ("linear-delivery", ids.uuid()),
            ("linear-event", entity.to_owned()),
            ("user-agent", "Linear-Webhook".to_owned()),
        ]),
        compact(body),
    )
}

fn linear_issue(ids: &mut Ids) -> Vec<Spec> {
    let issue = ids.uuid();
    let org = ids.uuid();
    let webhook = ids.uuid();
    let team = ids.uuid();
    let actor = ids.uuid();
    let [todo, in_progress, done] = [ids.uuid(), ids.uuid(), ids.uuid()];
    let number = 100 + ids.next() % 900;
    let identifier = format!("ENG-{number}");
    let issue_data = {
        let (issue, team, identifier) = (issue.clone(), team.clone(), identifier.clone());
        move |ts: i64, state_id: &str, state: &str| {
            json!({
                "id": issue, "identifier": identifier, "number": number,
                "title": "Webhook handler double-charges on retried invoice.paid",
                "priority": 2, "teamId": team, "stateId": state_id,
                "state": { "id": state_id, "name": state, "type": if state == "Done" { "completed" } else { "started" } },
                "createdAt": iso8601_ms(ts), "updatedAt": iso8601_ms(ts),
                "completedAt": if state == "Done" { json!(iso8601_ms(ts)) } else { Value::Null },
            })
        }
    };
    let issue_data = std::rc::Rc::new(issue_data);
    let envelope = {
        let (org, webhook, actor, identifier) = (
            org.clone(),
            webhook.clone(),
            actor.clone(),
            identifier.clone(),
        );
        move |action: &str, kind: &str, ts: i64, data: Value, updated_from: Option<Value>| {
            let mut body = json!({
                "action": action,
                "type": kind,
                "actor": { "id": actor, "type": "user", "name": "Grace Hopper" },
                "createdAt": iso8601_ms(ts),
                "data": data,
                "url": format!("https://linear.app/acme/issue/{identifier}"),
            });
            if let Some(from) = updated_from {
                body["updatedFrom"] = from;
            }
            body["organizationId"] = json!(org);
            body["webhookId"] = json!(webhook);
            body["webhookTimestamp"] = json!(ts * 1_000);
            body
        }
    };
    let envelope = std::rc::Rc::new(envelope);
    let mut out = Vec::new();
    {
        let (d, e, todo) = (issue_data.clone(), envelope.clone(), todo.clone());
        out.push(spec("Issue.create", move |ids, ts| {
            let body = e("create", "Issue", ts, d(ts, &todo, "Todo"), None);
            linear_delivery(ids, "Issue", &body)
        }));
    }
    {
        let (d, e, todo, in_progress) = (
            issue_data.clone(),
            envelope.clone(),
            todo.clone(),
            in_progress.clone(),
        );
        out.push(spec("Issue.update", move |ids, ts| {
            let from = json!({ "stateId": todo, "updatedAt": iso8601_ms(ts - 1) });
            let body = e(
                "update",
                "Issue",
                ts,
                d(ts, &in_progress, "In Progress"),
                Some(from),
            );
            linear_delivery(ids, "Issue", &body)
        }));
    }
    {
        let (e, issue) = (envelope.clone(), issue.clone());
        out.push(spec("Comment.create", move |ids, ts| {
            let data = json!({ "id": ids.uuid(), "body": "Repro: replay the same event 8x with `hookloom chaos run`.",
                               "issueId": issue, "userId": actor, "createdAt": iso8601_ms(ts), "updatedAt": iso8601_ms(ts) });
            let body = e("create", "Comment", ts, data, None);
            linear_delivery(ids, "Comment", &body)
        }));
    }
    out.push(spec("Issue.update", move |ids, ts| {
        let from =
            json!({ "stateId": in_progress, "completedAt": null, "updatedAt": iso8601_ms(ts - 1) });
        let body = envelope(
            "update",
            "Issue",
            ts,
            issue_data(ts, &done, "Done"),
            Some(from),
        );
        linear_delivery(ids, "Issue", &body)
    }));
    out
}

// ---------------------------------------------------------------- Shopify

const SHOPIFY_API_VERSION: &str = "2025-10";

fn shopify_delivery(
    ids: &mut Ids,
    topic: &str,
    ts: i64,
    event_id: &str,
    body: &Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    (
        headers(&[
            ("content-type", "application/json".to_owned()),
            ("x-shopify-api-version", SHOPIFY_API_VERSION.to_owned()),
            ("x-shopify-event-id", event_id.to_owned()),
            ("x-shopify-shop-domain", "acme-dev.myshopify.com".to_owned()),
            ("x-shopify-topic", topic.to_owned()),
            (
                "x-shopify-triggered-at",
                iso8601(ts).replace('Z', ".000000Z"),
            ),
            ("x-shopify-webhook-id", ids.uuid()),
        ]),
        compact(body),
    )
}

fn shopify_order(ids: &mut Ids) -> Vec<Spec> {
    let order_id = 5_000_000_000_000 + ids.next() % 900_000_000_000;
    let line_item = 13_000_000_000_000 + ids.next() % 900_000_000_000;
    let customer = 7_000_000_000_000 + ids.next() % 900_000_000_000;
    let fulfillment = 4_000_000_000_000 + ids.next() % 900_000_000_000;
    let number = 1_000 + ids.next() % 9_000;
    let order = move |ts: i64, financial: &str, fulfillment_status: Option<&str>| {
        json!({
            "id": order_id,
            "admin_graphql_api_id": format!("gid://shopify/Order/{order_id}"),
            "name": format!("#{number}"),
            "order_number": number,
            "email": "kim@example.com",
            "created_at": iso8601(ts).replace('Z', "-00:00"),
            "updated_at": iso8601(ts).replace('Z', "-00:00"),
            "currency": "USD",
            "current_total_price": "58.00",
            "financial_status": financial,
            "fulfillment_status": fulfillment_status,
            "customer": { "id": customer, "email": "kim@example.com", "first_name": "Kim" },
            "line_items": [{ "id": line_item, "title": "Webhook Mug", "quantity": 2, "price": "29.00", "sku": "MUG-01" }],
        })
    };
    let order = std::rc::Rc::new(order);
    let mut out = Vec::new();
    for (topic, financial, fulfilled) in [
        ("orders/create", "pending", None),
        ("orders/paid", "paid", None),
    ] {
        let order = order.clone();
        out.push(spec(topic, move |ids, ts| {
            let event_id = ids.uuid();
            shopify_delivery(ids, topic, ts, &event_id, &order(ts, financial, fulfilled))
        }));
    }
    // One merchant action (fulfilling the order) emits both deliveries: they share an event ID.
    let shared_event = ids.uuid();
    {
        let shared_event = shared_event.clone();
        out.push(spec("fulfillments/create", move |ids, ts| {
            let body = json!({
                "id": fulfillment, "order_id": order_id, "status": "success",
                "created_at": iso8601(ts).replace('Z', "-00:00"),
                "tracking_company": "UPS", "tracking_number": "1Z999AA10123456784",
                "line_items": [{ "id": line_item, "quantity": 2 }],
            });
            shopify_delivery(ids, "fulfillments/create", ts, &shared_event, &body)
        }));
    }
    out.push(spec("orders/fulfilled", move |ids, ts| {
        shopify_delivery(
            ids,
            "orders/fulfilled",
            ts,
            &shared_event,
            &order(ts, "paid", Some("fulfilled")),
        )
    }));
    out
}

// ---------------------------------------------------------------- ElevenLabs

fn elevenlabs_delivery(kind: &str, ts: i64, data: Value) -> (BTreeMap<String, String>, Vec<u8>) {
    let mut body = json!({ "type": kind, "event_timestamp": ts, "data": null });
    body["data"] = data;
    (
        headers(&[("content-type", "application/json".to_owned())]),
        compact(&body),
    )
}

fn elevenlabs_post_call(ids: &mut Ids) -> Vec<Spec> {
    let agent = format!("agent_{}", ids.base62(28).to_lowercase());
    let conversation = format!("conv_{}", ids.base62(28).to_lowercase());
    let mut out = Vec::new();
    {
        let (agent, conversation) = (agent.clone(), conversation.clone());
        out.push(spec("post_call_transcription", move |_, ts| {
            let data = json!({
                "agent_id": agent,
                "conversation_id": conversation,
                "status": "done",
                "transcript": [
                    { "role": "agent", "message": "Hi, this is Acme billing. How can I help?", "time_in_call_secs": 0 },
                    { "role": "user", "message": "I was charged twice for my renewal.", "time_in_call_secs": 4 },
                    { "role": "agent", "message": "I see a duplicate charge; I've refunded it.", "time_in_call_secs": 11 },
                ],
                "metadata": { "start_time_unix_secs": ts - 42, "call_duration_secs": 42, "cost": 336,
                              "termination_reason": "end_call tool was called." },
                "analysis": { "call_successful": "success", "transcript_summary": "Customer reported a duplicate renewal charge; agent issued a refund." },
                "conversation_initiation_client_data": { "dynamic_variables": { "customer_tier": "pro" } },
            });
            elevenlabs_delivery("post_call_transcription", ts, data)
        }));
    }
    out.push(spec("post_call_audio", move |_, ts| {
        // A few bytes of an MP3 frame header stand in for the full base64 recording.
        let data = json!({ "agent_id": agent, "conversation_id": conversation, "full_audio": "SUQzBAAAAAAAI1RTU0UAAAAPAAADTGF2ZjYwLjMuMTAw" });
        elevenlabs_delivery("post_call_audio", ts, data)
    }));
    out
}

fn elevenlabs_call_failure(ids: &mut Ids) -> Vec<Spec> {
    let agent = format!("agent_{}", ids.base62(28).to_lowercase());
    let conversation = format!("conv_{}", ids.base62(28).to_lowercase());
    vec![spec("call_initiation_failure", move |_, ts| {
        let data = json!({
            "agent_id": agent, "conversation_id": conversation, "failure_reason": "no-answer",
            "metadata": { "type": "twilio", "body": { "CallStatus": "no-answer", "To": "+15555550123" } },
        });
        elevenlabs_delivery("call_initiation_failure", ts, data)
    })]
}

// ---------------------------------------------------------------- deterministic IDs

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, b| {
        (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// SplitMix64: small, seedable, and stable across platforms and releases.
struct Ids(u64);

impl Ids {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| char::from(alphabet[(self.next() % alphabet.len() as u64) as usize]))
            .collect()
    }

    fn base62(&mut self, len: usize) -> String {
        self.pick(
            b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            len,
        )
    }

    fn prefixed(&mut self, prefix: &str, len: usize) -> String {
        format!("{prefix}{}", self.base62(len))
    }

    fn digits(&mut self, len: usize) -> String {
        self.pick(b"0123456789", len)
    }

    fn hex(&mut self, len: usize) -> String {
        self.pick(b"0123456789abcdef", len)
    }

    /// Paddle IDs: prefix plus 26 lowercase ULID-style characters.
    fn paddle_id(&mut self, prefix: &str) -> String {
        format!(
            "{prefix}01{}",
            self.pick(b"0123456789abcdefghjkmnpqrstvwxyz", 24)
        )
    }

    /// RFC 4122 version 4 layout.
    fn uuid(&mut self) -> String {
        let h = self.hex(32);
        let variant = ["8", "9", "a", "b"][(self.next() % 4) as usize];
        format!(
            "{}-{}-4{}-{variant}{}-{}",
            &h[0..8],
            &h[8..12],
            &h[13..16],
            &h[17..20],
            &h[20..32]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_webhook;

    const END: i64 = 1_764_590_000;

    #[test]
    fn every_scenario_is_signed_consistent_and_deterministic() {
        for info in SCENARIOS {
            let provider = info.provider;
            let secret = match provider {
                Provider::StandardWebhooks | Provider::Clerk => {
                    "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
                }
                _ => "dev_secret",
            };
            let events = build_scenario(provider, info.name, 7, END).expect(info.name);
            assert_ne!(events.len(), 0);
            assert_eq!(
                build_scenario(provider, info.name, 7, END).expect("again"),
                events
            );
            assert_ne!(
                build_scenario(provider, info.name, 8, END).expect("other seed"),
                events
            );
            assert_eq!(events.last().expect("last").timestamp_sec, END);

            let mut previous = i64::MIN;
            let mut msg_ids = std::collections::BTreeSet::new();
            for event in &events {
                assert!(event.timestamp_sec > previous, "{}: increasing", info.name);
                previous = event.timestamp_sec;
                assert!(msg_ids.insert(event.msg_id.clone()), "unique msg id");
                let body: Value = serde_json::from_slice(&event.body).expect("json body");
                assert!(body.is_object());
                let headers = event.signed_headers(provider, secret).expect("sign");
                assert_eq!(Provider::detect(&headers), Some(provider));
                verify_webhook(
                    provider,
                    secret,
                    &headers,
                    &event.body,
                    event.timestamp_sec + 5,
                    60,
                )
                .unwrap_or_else(|err| panic!("{}/{}: {err}", provider.as_str(), event.name));
            }
        }
    }

    #[test]
    fn chains_share_ids_and_look_like_the_provider() {
        let events =
            build_scenario(Provider::Stripe, "subscription-lifecycle", 1, END).expect("stripe");
        let names: Vec<&str> = events.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "customer.created",
                "checkout.session.completed",
                "customer.subscription.created",
                "invoice.created",
                "invoice.finalized",
                "invoice.paid",
                "customer.subscription.updated",
            ]
        );
        let bodies: Vec<Value> = events
            .iter()
            .map(|e| serde_json::from_slice(&e.body).expect("json"))
            .collect();
        let customer = bodies[0]["data"]["object"]["id"]
            .as_str()
            .expect("customer id");
        assert!(customer.starts_with("cus_"));
        assert!(
            bodies[1..]
                .iter()
                .all(|b| b["data"]["object"]["customer"] == customer)
        );
        assert_eq!(bodies[6]["data"]["object"]["status"], "active");
        assert_eq!(
            bodies[6]["data"]["previous_attributes"]["status"],
            "incomplete"
        );
        // Stripe sends pretty-printed JSON with its own key order.
        let text = String::from_utf8(events[0].body.clone()).expect("utf8");
        assert!(text.starts_with("{\n  \"id\": \"evt_"), "{text}");

        let linear = build_scenario(Provider::Linear, "issue-lifecycle", 1, END).expect("linear");
        let body: Value = serde_json::from_slice(&linear[0].body).expect("json");
        assert_eq!(body["webhookTimestamp"], linear[0].timestamp_sec * 1_000);
        assert_eq!(linear[0].headers["linear-event"], "Issue");

        let shopify =
            build_scenario(Provider::Shopify, "order-lifecycle", 1, END).expect("shopify");
        assert_eq!(shopify[0].headers["x-shopify-topic"], "orders/create");
        assert_eq!(
            shopify[2].headers["x-shopify-event-id"], shopify[3].headers["x-shopify-event-id"],
            "one merchant action, one event ID"
        );
        assert_ne!(
            shopify[2].headers["x-shopify-webhook-id"],
            shopify[3].headers["x-shopify-webhook-id"]
        );

        let github =
            build_scenario(Provider::Github, "pull-request-lifecycle", 1, END).expect("github");
        assert_eq!(github[0].headers["x-github-event"], "pull_request");
        assert_eq!(github[4].headers["x-github-event"], "push");
    }

    #[test]
    fn rejects_unknown_scenarios_with_the_available_list() {
        let err = build_scenario(Provider::Stripe, "nope", 1, END).expect_err("unknown");
        assert_eq!(
            err.to_string(),
            "unknown scenario `nope` for stripe; available: subscription-lifecycle, payment-failure"
        );
        for provider in Provider::ALL {
            assert!(
                scenarios_for(provider).next().is_some(),
                "{provider:?} has a scenario"
            );
        }
    }

    #[test]
    fn formats_utc_timestamps() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_764_590_000), "2025-12-01T11:53:20Z");
        assert_eq!(iso8601(951_825_600), "2000-02-29T12:00:00Z");
    }
}
