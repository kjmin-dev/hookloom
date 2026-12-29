//! Polar event chains in the order Polar documents and its server sends them. Every object has all
//! the required fields of the schemas for API version `2026-10`.

use serde_json::{Value, json};

use super::{Ids, Spec, compact, headers, spec};
use crate::time::local;

const API_VERSION: &str = "2026-10";
const DAY: i64 = 86_400;
const PERIOD: i64 = 30 * DAY;
const AMOUNT: i64 = 2_900;

fn time(ts: i64) -> String {
    format!("{}.000000Z", local(ts))
}

fn event(name: &'static str, data: Value) -> Spec {
    spec(name, move |_, ts| {
        let body = json!({
            "type": name, "timestamp": time(ts), "api_version": API_VERSION, "data": data,
        });
        (
            headers(&[
                ("content-type", "application/json".to_owned()),
                ("user-agent", "polar.sh webhooks".to_owned()),
                ("webhook-api-version", API_VERSION.to_owned()),
            ]),
            compact(&body),
        )
    })
}

/// The objects one chain is about. `start` is the time of its first event.
struct Chain {
    start: i64,
    /// When the customer signed up: before the chain, unless it is about that.
    subscribed_at: i64,
    organization: String,
    customer: String,
    product: String,
    price: String,
    checkout: String,
    checkout_secret: String,
    subscription: String,
    order: String,
    order_item: String,
    refund: String,
    invoice_number: String,
}

/// What changes about a subscription in the course of a chain.
#[derive(Clone, Copy)]
struct SubscriptionState {
    status: &'static str,
    period_start: i64,
    modified_at: Option<i64>,
    canceled_at: Option<i64>,
    ended_at: Option<i64>,
    past_due_at: Option<i64>,
}

impl SubscriptionState {
    const fn active(period_start: i64, modified_at: Option<i64>) -> Self {
        Self {
            status: "active",
            period_start,
            modified_at,
            canceled_at: None,
            ended_at: None,
            past_due_at: None,
        }
    }
}

impl Chain {
    fn new(ids: &mut Ids, start: i64, subscribed_at: i64) -> Self {
        Self {
            start,
            subscribed_at,
            organization: ids.uuid(),
            customer: ids.uuid(),
            product: ids.uuid(),
            price: ids.uuid(),
            checkout: ids.uuid(),
            checkout_secret: ids.prefixed("polar_c_", 43),
            subscription: ids.uuid(),
            order: ids.uuid(),
            order_item: ids.uuid(),
            refund: ids.uuid(),
            invoice_number: format!("ACME-{}-0001", ids.pick(b"ABCDEFGHJKLMNPQRSTUVWXYZ", 8)),
        }
    }

    fn customer(&self) -> Value {
        json!({
            "id": self.customer, "created_at": time(self.subscribed_at), "modified_at": null,
            "metadata": {}, "external_id": null, "email": "ada@example.com", "email_verified": true,
            "type": "individual", "name": "Ada Lovelace", "billing_name": null,
            "billing_address": Self::address(), "tax_id": null, "locale": "en",
            "organization_id": self.organization, "default_payment_method_id": null,
            "deleted_at": null, "first_user_event_at": null, "avatar_url": null,
        })
    }

    fn address() -> Value {
        json!({ "line1": "12 St James's Square", "line2": null, "postal_code": "SW1Y 4JH",
                "city": "London", "state": null, "country": "GB" })
    }

    fn prices(&self) -> Value {
        json!([{
            "created_at": time(self.subscribed_at - 90 * DAY), "modified_at": null, "id": self.price,
            "source": "catalog", "amount_type": "fixed", "price_currency": "usd",
            "tax_behavior": null, "is_archived": false, "product_id": self.product,
            "price_amount": AMOUNT,
        }])
    }

    /// The product as an order carries it. Subscriptions and checkouts add what it is sold with.
    fn product(&self) -> Value {
        json!({
            "metadata": {}, "id": self.product, "created_at": time(self.subscribed_at - 90 * DAY),
            "modified_at": null, "trial_interval": null, "trial_interval_count": null,
            "name": "Pro Plan", "description": "Everything you need to ship.",
            "visibility": "public", "recurring_interval": "month", "recurring_interval_count": 1,
            "meter_interval": null, "meter_interval_count": null, "is_recurring": true,
            "is_archived": false, "organization_id": self.organization,
        })
    }

    fn sold_product(&self) -> Value {
        let mut product = self.product();
        product["is_deletable"] = json!(false);
        for (field, value) in [
            ("prices", self.prices()),
            ("benefits", json!([])),
            ("medias", json!([])),
            ("attached_custom_fields", json!([])),
        ] {
            product[field] = value;
        }
        product
    }

    fn checkout(&self, status: &str) -> Value {
        let done = status == "succeeded";
        let mut product = self.sold_product();
        for field in ["is_deletable", "attached_custom_fields", "metadata"] {
            product
                .as_object_mut()
                .expect("an object")
                .shift_remove(field);
        }
        json!({
            "id": self.checkout, "created_at": time(self.start),
            "modified_at": done.then(|| time(self.start + 1)), "custom_field_data": {},
            "payment_processor": "stripe", "status": status, "client_secret": self.checkout_secret,
            "url": format!("https://polar.sh/checkout/{}", self.checkout_secret),
            "expires_at": time(self.start + 3_600),
            "success_url": format!("https://polar.sh/checkout/{}/confirmation", self.checkout_secret),
            "return_url": null, "embed_origin": null, "amount": AMOUNT, "seats": null,
            "min_seats": null, "max_seats": null, "units": null, "min_units": null,
            "max_units": null, "discount_amount": 0, "net_amount": AMOUNT, "tax_amount": 0,
            "tax_behavior": "exclusive", "total_amount": AMOUNT, "currency": "usd",
            "allow_trial": null, "active_trial_interval": null, "active_trial_interval_count": null,
            "trial_end": null, "organization_id": self.organization, "product_id": self.product,
            "product_price_id": self.price, "discount_id": null, "allow_discount_codes": true,
            "require_billing_address": false, "is_discount_applicable": true,
            "is_free_product_price": false, "is_payment_required": true,
            "is_payment_setup_required": true, "is_payment_form_required": true,
            "customer_id": done.then_some(&self.customer), "is_business_customer": false,
            "customer_name": done.then_some("Ada Lovelace"),
            "customer_email": done.then_some("ada@example.com"), "customer_ip_address": null,
            "customer_billing_name": null,
            "customer_billing_address": if done { Self::address() } else { Value::Null },
            "customer_tax_id": null, "locale": "en",
            "payment_method_type": done.then_some("card"), "payment_processor_metadata": {},
            "billing_address_fields": { "country": "required", "state": "disabled",
                "city": "disabled", "postal_code": "disabled", "line1": "disabled",
                "line2": "disabled" },
            "trial_interval": null, "trial_interval_count": null, "metadata": {},
            "external_customer_id": null, "products": [product], "product": product,
            "product_price": self.prices()[0], "prices": { &self.product: self.prices() },
            "discount": null, "subscription_id": null, "attached_custom_fields": [],
            "customer_metadata": {},
        })
    }

    /// The subscription as an order carries it.
    fn subscription_fields(&self, state: SubscriptionState) -> Value {
        let at = |ts: Option<i64>| ts.map(time);
        let period_end = state.period_start + PERIOD;
        json!({
            "metadata": {}, "created_at": time(self.subscribed_at),
            "modified_at": at(state.modified_at), "id": self.subscription, "amount": AMOUNT,
            "currency": "usd", "recurring_interval": "month", "recurring_interval_count": 1,
            "status": state.status, "current_period_start": time(state.period_start),
            "current_period_end": time(period_end), "current_meter_period_start": null,
            "current_meter_period_end": null, "trial_start": null, "trial_end": null,
            "cancel_at_period_end": state.canceled_at.is_some() && state.ended_at.is_none(),
            "canceled_at": at(state.canceled_at), "started_at": time(self.subscribed_at),
            "ends_at": state.canceled_at.map(|_| time(state.ended_at.unwrap_or(period_end))),
            "ended_at": at(state.ended_at), "past_due_at": at(state.past_due_at),
            "pause_at_period_end": false, "paused_at": null, "resumes_at": null,
            "customer_id": self.customer, "product_id": self.product, "discount_id": null,
            "checkout_id": self.checkout, "seats": null, "units": null,
            "customer_cancellation_reason": null, "customer_cancellation_comment": null,
        })
    }

    fn subscription(&self, state: SubscriptionState) -> Value {
        let mut value = self.subscription_fields(state);
        for (field, related) in [
            ("custom_field_data", json!({})),
            ("customer", self.customer()),
            ("product", self.sold_product()),
            ("discount", Value::Null),
            ("prices", self.prices()),
            ("meters", json!([])),
            ("pending_update", Value::Null),
        ] {
            value[field] = related;
        }
        value
    }

    /// `billed` is when the order was created, `now` when it last changed.
    fn order(&self, status: &str, reason: &str, billed: i64, now: i64) -> Value {
        let paid = status != "pending";
        let refunded = status == "refunded";
        let recurring = reason != "purchase";
        let period = SubscriptionState::active(billed, None);
        let mut product = self.product();
        if !recurring {
            product["recurring_interval"] = Value::Null;
            product["recurring_interval_count"] = Value::Null;
            product["is_recurring"] = json!(false);
        }
        json!({
            "id": self.order, "created_at": time(billed),
            "modified_at": (now > billed).then(|| time(now)), "status": status, "paid": paid,
            "subtotal_amount": AMOUNT, "discount_amount": 0, "net_amount": AMOUNT, "tax_amount": 0,
            "total_amount": AMOUNT, "applied_balance_amount": 0,
            "due_amount": if paid { 0 } else { AMOUNT },
            "refunded_amount": if refunded { AMOUNT } else { 0 }, "refunded_tax_amount": 0,
            "currency": "usd", "billing_reason": reason, "billing_name": "Ada Lovelace",
            "billing_address": Self::address(), "invoice_number": self.invoice_number,
            "is_invoice_generated": false, "receipt_number": null, "seats": null, "units": null,
            "customer_id": self.customer, "product_id": self.product, "discount_id": null,
            "subscription_id": recurring.then_some(&self.subscription),
            "checkout_id": self.checkout, "next_payment_attempt_at": null, "metadata": {},
            "custom_field_data": {},
            "platform_fee_amount": if paid { 185 } else { 0 },
            "platform_fee_currency": paid.then_some("usd"),
            "customer": self.customer(), "product": product, "discount": null,
            "subscription": if recurring { self.subscription_fields(period) } else { Value::Null },
            "items": [{
                "created_at": time(billed), "modified_at": null, "id": self.order_item,
                "label": "Pro Plan", "amount": AMOUNT, "tax_amount": 0, "proration": false,
                "product_price_id": self.price,
                "start_timestamp": recurring.then(|| time(billed)),
                "end_timestamp": recurring.then(|| time(billed + PERIOD)),
            }],
            "description": "Pro Plan",
            "refundable_amount": if paid && !refunded { AMOUNT } else { 0 },
            "refundable_tax_amount": 0,
        })
    }

    /// `customer.state_changed`: what the customer has access to now.
    fn state(&self, subscription: SubscriptionState) -> Value {
        let mut active = self.subscription_fields(subscription);
        let fields = active.as_object_mut().expect("an object");
        for hidden in [
            "recurring_interval_count",
            "current_meter_period_start",
            "current_meter_period_end",
            "ended_at",
            "past_due_at",
            "pause_at_period_end",
            "paused_at",
            "resumes_at",
            "customer_id",
            "checkout_id",
            "customer_cancellation_reason",
            "customer_cancellation_comment",
        ] {
            fields.shift_remove(hidden);
        }
        active["custom_field_data"] = json!({});
        active["meters"] = json!([]);
        let mut state = self.customer();
        state["active_subscriptions"] = json!([active]);
        state["granted_benefits"] = json!([]);
        state["active_meters"] = json!([]);
        state
    }

    /// An order that is created and then paid, with its events one second apart from `first` on.
    fn paid_order(&self, reason: &str, first: i64) -> Vec<Spec> {
        let billed = self.start + first;
        let paid = || self.order("paid", reason, billed, billed + 1);
        vec![
            event(
                "order.created",
                self.order("pending", reason, billed, billed),
            ),
            event("order.updated", paid()),
            event("order.paid", paid()),
        ]
    }
}

/// checkout → customer → subscription → order → the customer's new state.
pub(super) fn subscription_lifecycle(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 9;
    let chain = Chain::new(ids, start, start + 2);
    let active = |modified| SubscriptionState::active(start + 2, modified);
    let changed = active(Some(start + 4));
    let mut events = vec![
        event("checkout.created", chain.checkout("open")),
        event("checkout.updated", chain.checkout("succeeded")),
        event("customer.created", chain.customer()),
        event("subscription.created", chain.subscription(active(None))),
        event("subscription.updated", chain.subscription(changed)),
        event("subscription.active", chain.subscription(changed)),
    ];
    events.extend(chain.paid_order("subscription_create", 6));
    events.push(event("customer.state_changed", chain.state(changed)));
    events
}

/// A new period starts, and its order is paid shortly after.
pub(super) fn subscription_renewal(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 4;
    let chain = Chain::new(ids, start, start - PERIOD);
    let cycled = || chain.subscription(SubscriptionState::active(start, Some(start)));
    let mut events = vec![
        event("subscription.cycled", cycled()),
        event("subscription.updated", cycled()),
    ];
    events.extend(chain.paid_order("subscription_cycle", 2));
    events
}

/// The payment of a renewal fails until Polar gives up and revokes the subscription.
pub(super) fn payment_failure(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 7;
    let chain = Chain::new(ids, start, start - PERIOD);
    let cycled = SubscriptionState::active(start, Some(start));
    let past_due = SubscriptionState {
        status: "past_due",
        modified_at: Some(start + 3),
        past_due_at: Some(start + 3),
        ..cycled
    };
    let revoked = SubscriptionState {
        status: "canceled",
        modified_at: Some(start + 5),
        canceled_at: Some(start + 5),
        ended_at: Some(start + 5),
        ..past_due
    };
    let billed = start + 2;
    vec![
        event("subscription.cycled", chain.subscription(cycled)),
        event("subscription.updated", chain.subscription(cycled)),
        event(
            "order.created",
            chain.order("pending", "subscription_cycle", billed, billed),
        ),
        event("subscription.updated", chain.subscription(past_due)),
        event("subscription.past_due", chain.subscription(past_due)),
        event("subscription.updated", chain.subscription(revoked)),
        event("subscription.canceled", chain.subscription(revoked)),
        event("subscription.revoked", chain.subscription(revoked)),
    ]
}

/// Canceled at the end of the period: the customer keeps access until `subscription.revoked`.
pub(super) fn subscription_cancellation(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 3;
    let period_start = start + 2 - PERIOD;
    let chain = Chain::new(ids, start, period_start);
    let canceled = SubscriptionState {
        canceled_at: Some(start),
        ..SubscriptionState::active(period_start, Some(start))
    };
    let revoked = SubscriptionState {
        status: "canceled",
        modified_at: Some(start + 2),
        ended_at: Some(start + 2),
        ..canceled
    };
    vec![
        event("subscription.updated", chain.subscription(canceled)),
        event("subscription.canceled", chain.subscription(canceled)),
        event("subscription.updated", chain.subscription(revoked)),
        event("subscription.revoked", chain.subscription(revoked)),
    ]
}

/// A one-time purchase that is refunded in full.
pub(super) fn order_refund(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 5;
    let chain = Chain::new(ids, start, start);
    let refunded = || chain.order("refunded", "purchase", start, start + 3);
    let refund = json!({
        "created_at": time(start + 3), "modified_at": null, "id": chain.refund, "metadata": {},
        "status": "succeeded", "reason": "customer_request", "amount": AMOUNT, "tax_amount": 0,
        "currency": "usd", "organization_id": chain.organization, "order_id": chain.order,
        "subscription_id": null, "customer_id": chain.customer, "revoke_benefits": true,
        "dispute": null,
    });
    let mut events = chain.paid_order("purchase", 0);
    events.extend([
        event("refund.created", refund),
        event("order.updated", refunded()),
        event("order.refunded", refunded()),
    ]);
    events
}
