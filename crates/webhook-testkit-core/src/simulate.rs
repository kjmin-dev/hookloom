//! Offline provider event chains for `webhook-testkit simulate`: realistic, internally consistent
//! payloads (shared customer / subscription / order IDs, increasing timestamps) that are signed
//! with a local dev secret and delivered in order.
//!
//! Output is deterministic for a given provider, scenario and [`ScenarioOptions`].

mod fixture;
mod github;
mod overrides;
mod paddle;
mod polar;
mod portone;
mod shopify;
mod stripe;
mod toss;

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

pub use fixture::{Fixture, event_name, export};
pub use overrides::{Override, check_overrides};
pub use stripe::{
    ApiVersion, Billing, Interval, ObjectKind, PinnedId, PriceType, StripeOptions, StripePrice,
    StripeProduct, check_prices,
};

use crate::time::{iso8601, iso8601_ms};
use crate::{Provider, TestkitError, prepare_replay, sign_webhook};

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
        provider: Provider::Stripe,
        name: "one-time-payment",
        description: "payment in Checkout: payment intent created -> charge succeeded -> checkout completed -> charge settled",
    },
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "payment-retry",
        description: "payment with a saved card, such as an automatic top-up: declined, then succeeds with a second charge",
    },
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "card-setup",
        description: "card saved in Checkout without a payment: setup intent -> payment method attached -> checkout completed",
    },
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "refund",
        description: "payment -> a third refunded -> the rest refunded -> bank reference",
    },
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "dispute-lost",
        description: "payment -> dispute created -> funds withdrawn -> evidence submitted -> lost",
    },
    ScenarioInfo {
        provider: Provider::Stripe,
        name: "dispute-won",
        description: "payment -> dispute created -> funds withdrawn -> evidence submitted -> won -> funds reinstated",
    },
    ScenarioInfo {
        provider: Provider::Paddle,
        name: "subscription-lifecycle",
        description: "checkout: transaction created/ready/paid/completed, customer, address, subscription created/activated",
    },
    ScenarioInfo {
        provider: Provider::Paddle,
        name: "subscription-renewal",
        description: "subscription updated -> transaction created/billed/paid/completed",
    },
    ScenarioInfo {
        provider: Provider::Paddle,
        name: "payment-failure",
        description: "renewal fails: transaction past_due -> subscription past_due -> canceled",
    },
    ScenarioInfo {
        provider: Provider::Paddle,
        name: "subscription-pause-resume",
        description: "subscription paused -> resumed -> transaction billed/paid/completed",
    },
    ScenarioInfo {
        provider: Provider::Paddle,
        name: "subscription-cancellation",
        description: "subscription updated -> canceled",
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
        provider: Provider::ShopifyEvents,
        name: "product-changes",
        description: "Product create -> update (price) -> update (title) -> delete",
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
    ScenarioInfo {
        provider: Provider::Polar,
        name: "subscription-lifecycle",
        description: "checkout -> customer -> subscription created/active -> order created/paid -> customer.state_changed",
    },
    ScenarioInfo {
        provider: Provider::Polar,
        name: "subscription-renewal",
        description: "subscription cycled -> order created/paid",
    },
    ScenarioInfo {
        provider: Provider::Polar,
        name: "payment-failure",
        description: "renewal fails: subscription past_due -> canceled -> revoked",
    },
    ScenarioInfo {
        provider: Provider::Polar,
        name: "subscription-cancellation",
        description: "subscription canceled at the end of the period -> revoked",
    },
    ScenarioInfo {
        provider: Provider::Polar,
        name: "order-refund",
        description: "one-time order created/paid -> refund.created -> order.refunded",
    },
    ScenarioInfo {
        provider: Provider::PortOne,
        name: "card-payment",
        description: "Transaction Ready -> Paid",
    },
    ScenarioInfo {
        provider: Provider::PortOne,
        name: "payment-cancellation",
        description: "Transaction Ready -> Paid -> PartialCancelled -> Cancelled",
    },
    ScenarioInfo {
        provider: Provider::PortOne,
        name: "virtual-account",
        description: "Transaction Ready -> VirtualAccountIssued -> Paid",
    },
    ScenarioInfo {
        provider: Provider::PortOne,
        name: "payment-failure",
        description: "Transaction Ready -> Failed",
    },
    ScenarioInfo {
        provider: Provider::PortOne,
        name: "billing-key",
        description: "BillingKey Issued -> Deleted",
    },
    ScenarioInfo {
        provider: Provider::TossPayments,
        name: "card-payment",
        description: "PAYMENT_STATUS_CHANGED: DONE",
    },
    ScenarioInfo {
        provider: Provider::TossPayments,
        name: "payment-cancellation",
        description: "PAYMENT_STATUS_CHANGED: DONE -> PARTIAL_CANCELED -> CANCELED",
    },
    ScenarioInfo {
        provider: Provider::TossPayments,
        name: "virtual-account",
        description: "WAITING_FOR_DEPOSIT -> DONE, each as PAYMENT_STATUS_CHANGED and DEPOSIT_CALLBACK",
    },
    ScenarioInfo {
        provider: Provider::TossPayments,
        name: "payment-failure",
        description: "PAYMENT_STATUS_CHANGED: ABORTED",
    },
    ScenarioInfo {
        provider: Provider::TossPayments,
        name: "payout",
        description: "seller.changed -> payout.changed (COMPLETED)",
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
    ) -> Result<BTreeMap<String, String>, TestkitError> {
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

    /// The headers and body of this event when it is sent at `now_sec`, rather than when it was
    /// dated. Some verifiers allow little time in between: Paddle's SDKs five seconds.
    pub fn signed_at(
        &self,
        provider: Provider,
        secret: &str,
        now_sec: i64,
    ) -> Result<(BTreeMap<String, String>, Vec<u8>), TestkitError> {
        let (signed, body) = prepare_replay(provider, secret, &self.body, now_sec, &self.msg_id)?;
        let mut headers = self.headers.clone();
        headers.extend(signed);
        Ok((headers, body))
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
    #[error("invalid Stripe API version `{0}`; expected one like 2024-06-20 or 2026-12-16.endive")]
    InvalidApiVersion(String),
    #[error("invalid ID `{raw}`; expected NAME=ID, where NAME is one of {known}")]
    InvalidPinnedId { raw: String, known: String },
    #[error("invalid price {name}: {reason}")]
    InvalidPrice { name: String, reason: String },
    #[error(
        "scenario `{scenario}` needs a {kind} price, and none of the given ones is; add one, or leave the scenario out"
    )]
    MissingPrice {
        scenario: String,
        kind: &'static str,
    },
    #[error("the {kind} price {price} would not be used: {reason}")]
    UnusedPrice {
        price: String,
        kind: &'static str,
        reason: &'static str,
    },
    #[error("invalid override `{raw}`: {reason}")]
    InvalidOverride { raw: String, reason: String },
    #[error("override `{raw}` matches no event; this run sends {sent}")]
    UnmatchedOverride { raw: String, sent: String },
    #[error("invalid fixture {name}: {reason}")]
    InvalidFixture { name: String, reason: String },
}

/// What a chain is generated from, besides its provider and scenario.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScenarioOptions {
    /// Seed for the generated IDs.
    pub seed: u64,
    /// Unix time of the last event.
    pub end_sec: i64,
    /// Used by Stripe chains only.
    pub stripe: StripeOptions,
    /// Used by Toss Payments and PortOne chains only.
    pub order: OrderOptions,
    /// Applied to every event they match before it is signed.
    pub overrides: Vec<Override>,
}

/// The order that a chain of a payment gateway is about. Unlike a Stripe customer or price, it is
/// the merchant's own, and a handler looks it up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrderOptions {
    /// Toss Payments' `orderId` or PortOne's `paymentId`, both chosen by the merchant.
    pub id: Option<String>,
    /// What the order costs, in won.
    pub amount: Option<i64>,
}

/// An object as a provider's API returns it, and the fields it has only when they are expanded.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiObject {
    pub value: Value,
    pub expandable: Map<String, Value>,
    /// Fields that changed after the last event about the object, as a charge is `disputed` after
    /// its bank opened a dispute. An API shows them, whatever the events said.
    pub changed_later: Map<String, Value>,
}

impl ApiObject {
    fn new(value: Value, expandable: Value) -> Self {
        Self {
            value,
            expandable: match expandable {
                Value::Object(map) => map,
                _ => Map::new(),
            },
            changed_later: Map::new(),
        }
    }

    fn plain(value: Value) -> Self {
        Self::new(value, Value::Null)
    }
}

/// Builds the chain. Events are dated one second apart, the last at `end_sec`, so a chain sent
/// right away never carries a future timestamp.
pub fn build_scenario(
    provider: Provider,
    scenario: &str,
    options: &ScenarioOptions,
) -> Result<Vec<SimulatedEvent>, SimulateError> {
    let ScenarioOptions {
        seed,
        end_sec,
        stripe: stripe_options,
        order,
        overrides,
    } = options;
    let mut ids = Ids::for_scenario(provider, scenario, *seed);
    let specs = match (provider, scenario) {
        (Provider::Stripe, _) => {
            stripe::chain(&mut ids, scenario, stripe_options, *end_sec)?
                .ok_or_else(|| unknown_scenario(provider, scenario))?
                .0
        }
        (Provider::Paddle, "subscription-lifecycle") => {
            paddle::subscription_lifecycle(&mut ids, *end_sec)
        }
        (Provider::Paddle, "subscription-renewal") => {
            paddle::subscription_renewal(&mut ids, *end_sec)
        }
        (Provider::Paddle, "payment-failure") => paddle::payment_failure(&mut ids, *end_sec),
        (Provider::Paddle, "subscription-pause-resume") => {
            paddle::subscription_pause_resume(&mut ids, *end_sec)
        }
        (Provider::Paddle, "subscription-cancellation") => {
            paddle::subscription_cancellation(&mut ids, *end_sec)
        }
        (Provider::Polar, "subscription-lifecycle") => {
            polar::subscription_lifecycle(&mut ids, *end_sec)
        }
        (Provider::Polar, "subscription-renewal") => {
            polar::subscription_renewal(&mut ids, *end_sec)
        }
        (Provider::Polar, "payment-failure") => polar::payment_failure(&mut ids, *end_sec),
        (Provider::Polar, "subscription-cancellation") => {
            polar::subscription_cancellation(&mut ids, *end_sec)
        }
        (Provider::Polar, "order-refund") => polar::order_refund(&mut ids, *end_sec),
        (Provider::Github, "pull-request-lifecycle") => {
            github::pull_request_lifecycle(&mut ids, *end_sec)
        }
        (Provider::StandardWebhooks, "subscription-lifecycle") => standard_subscription(&mut ids),
        (Provider::Clerk, "user-lifecycle") => clerk_user(&mut ids),
        (Provider::Linear, "issue-lifecycle") => linear_issue(&mut ids),
        (Provider::Shopify, "order-lifecycle") => shopify::order_lifecycle(&mut ids, *end_sec),
        (Provider::ShopifyEvents, "product-changes") => shopify::product_events(&mut ids),
        (Provider::ElevenLabs, "post-call") => elevenlabs_post_call(&mut ids),
        (Provider::ElevenLabs, "call-failure") => elevenlabs_call_failure(&mut ids),
        (Provider::TossPayments, _) => {
            toss::chain(&mut ids, scenario, order, *end_sec)
                .ok_or_else(|| unknown_scenario(provider, scenario))?
                .0
        }
        (Provider::PortOne, _) => {
            portone::chain(&mut ids, scenario, order, *end_sec)
                .ok_or_else(|| unknown_scenario(provider, scenario))?
                .0
        }
        _ => return Err(unknown_scenario(provider, scenario)),
    };

    let count = specs.len() as i64;
    specs
        .into_iter()
        .enumerate()
        .map(|(i, spec)| {
            let ts = end_sec - (count - 1 - i as i64);
            let msg_id = ids.prefixed("msg_", 27);
            let (headers, body) = (spec.render)(&mut ids, ts);
            Ok(SimulatedEvent {
                body: overrides::apply(overrides, provider, &spec.name, body)?,
                name: spec.name,
                timestamp_sec: ts,
                msg_id,
                headers,
            })
        })
        .collect()
}

/// Whether [`api_objects`] knows what the provider's API returns, because its documentation or its
/// samples tell handlers to ask.
pub const fn has_api(provider: Provider) -> bool {
    matches!(
        provider,
        Provider::Stripe | Provider::TossPayments | Provider::PortOne
    )
}

/// What the provider's API returns about the chain [`build_scenario`] makes from the same
/// arguments, once all its events have happened. Empty for providers without [`has_api`].
/// Overrides are not applied: an object that an event carries is the event's to describe.
pub fn api_objects(
    provider: Provider,
    scenario: &str,
    options: &ScenarioOptions,
) -> Result<Vec<ApiObject>, SimulateError> {
    let mut ids = Ids::for_scenario(provider, scenario, options.seed);
    let end_sec = options.end_sec;
    match provider {
        Provider::Stripe => {
            stripe::chain(&mut ids, scenario, &options.stripe, end_sec)?.map(|(_, objects)| objects)
        }
        Provider::TossPayments => {
            toss::chain(&mut ids, scenario, &options.order, end_sec).map(|(_, objects)| objects)
        }
        Provider::PortOne => {
            portone::chain(&mut ids, scenario, &options.order, end_sec).map(|(_, objects)| objects)
        }
        _ => Some(Vec::new()),
    }
    .ok_or_else(|| unknown_scenario(provider, scenario))
}

fn unknown_scenario(provider: Provider, scenario: &str) -> SimulateError {
    SimulateError::UnknownScenario {
        provider: provider.as_str(),
        scenario: scenario.to_owned(),
        available: scenarios_for(provider)
            .map(|s| s.name)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// `body` as `provider` formats it: Stripe pretty-prints, the others send compact JSON.
fn provider_json(provider: Provider, body: &Value) -> Vec<u8> {
    if provider == Provider::Stripe {
        serde_json::to_vec_pretty(body).unwrap_or_default()
    } else {
        compact(body)
    }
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
            let data = json!({ "id": ids.uuid(), "body": "Repro: replay the same event 8x with `webhook-testkit chaos run`.",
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

    fn for_scenario(provider: Provider, scenario: &str, seed: u64) -> Self {
        Self::new(seed ^ fnv1a(provider.as_str()) ^ fnv1a(scenario).rotate_left(17))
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

    /// A new ID of the same form as `old`, for one that a provider or a merchant made up.
    fn like(&mut self, old: &str) -> String {
        let is_uuid = |text: &str| {
            text.len() == 36
                && text.bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    _ => b.is_ascii_hexdigit(),
                })
        };
        if let Some(at) = old.len().checked_sub(36)
            && old.get(at..).is_some_and(is_uuid)
        {
            return format!("{}{}", &old[..at], self.uuid());
        }
        let at = old.rfind(['_', '-', '/']).map_or(0, |at| at + 1);
        let (prefix, rest) = old.split_at(at);
        let all = |test: fn(&u8) -> bool| !rest.is_empty() && rest.as_bytes().iter().all(test);
        let new = if all(u8::is_ascii_digit) && rest.len() >= 6 {
            let first = 1 + self.next() % 9;
            format!("{first}{}", self.digits(rest.len() - 1))
        } else if rest.len() == 26 && rest.starts_with("01") {
            return self.paddle_id(prefix);
        } else if rest.len() >= 32 && all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            self.hex(rest.len())
        } else if rest.len() >= 32 && all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')) {
            self.pick(b"0123456789ABCDEF", rest.len())
        } else if all(|b| !b.is_ascii_uppercase()) {
            self.pick(b"0123456789abcdefghjkmnpqrstvwxyz", rest.len().max(24))
        } else {
            self.base62(rest.len().max(24))
        };
        format!("{prefix}{new}")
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

    fn options(seed: u64) -> ScenarioOptions {
        ScenarioOptions {
            seed,
            end_sec: END,
            ..ScenarioOptions::default()
        }
    }

    #[test]
    fn every_scenario_is_signed_consistent_and_deterministic() {
        for info in SCENARIOS {
            let provider = info.provider;
            let secret = match provider {
                Provider::StandardWebhooks | Provider::Clerk | Provider::PortOne => {
                    "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
                }
                _ => "dev_secret",
            };
            let events = build_scenario(provider, info.name, &options(7)).expect(info.name);
            assert_ne!(events.len(), 0);
            assert_eq!(
                build_scenario(provider, info.name, &options(7)).expect("again"),
                events
            );
            assert_ne!(
                build_scenario(provider, info.name, &options(8)).expect("other seed"),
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
                let detected = match provider {
                    Provider::PortOne => Provider::StandardWebhooks,
                    other => other,
                };
                assert_eq!(Provider::detect(&headers), Some(detected));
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
        let events = build_scenario(Provider::Stripe, "subscription-lifecycle", &options(1))
            .expect("stripe");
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

        let linear =
            build_scenario(Provider::Linear, "issue-lifecycle", &options(1)).expect("linear");
        let body: Value = serde_json::from_slice(&linear[0].body).expect("json");
        assert_eq!(body["webhookTimestamp"], linear[0].timestamp_sec * 1_000);
        assert_eq!(linear[0].headers["linear-event"], "Issue");

        let shopify =
            build_scenario(Provider::Shopify, "order-lifecycle", &options(1)).expect("shopify");
        assert_eq!(shopify[0].headers["x-shopify-topic"], "orders/create");
        assert_eq!(
            shopify[2].headers["x-shopify-event-id"], shopify[3].headers["x-shopify-event-id"],
            "one merchant action, one event ID"
        );
        assert_ne!(
            shopify[2].headers["x-shopify-webhook-id"],
            shopify[3].headers["x-shopify-webhook-id"]
        );

        let github = build_scenario(Provider::Github, "pull-request-lifecycle", &options(1))
            .expect("github");
        assert_eq!(github[0].headers["x-github-event"], "pull_request");
        assert_eq!(github[4].headers["x-github-event"], "push");
    }

    #[test]
    fn rejects_unknown_scenarios_with_the_available_list() {
        let err = build_scenario(Provider::Stripe, "nope", &options(1)).expect_err("unknown");
        assert_eq!(
            err.to_string(),
            "unknown scenario `nope` for stripe; available: subscription-lifecycle, payment-failure, one-time-payment, payment-retry, card-setup, refund, dispute-lost, dispute-won"
        );
        for provider in Provider::ALL {
            assert!(
                scenarios_for(provider).next().is_some(),
                "{provider:?} has a scenario"
            );
        }
    }
}
