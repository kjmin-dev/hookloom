//! Paddle Billing event chains: the events, their order and the status in each, as Paddle's own
//! webhook simulator documents them. Every object has all the fields of Paddle's `OpenAPI` schema.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Ids, Spec, compact, headers, spec};
use crate::time::local;

const DAY: i64 = 86_400;
const PERIOD: i64 = 30 * DAY;

// 29.00 USD with 8.875 % sales tax. Paddle takes 5 % and 50 cents of the total.
const SUBTOTAL: &str = "2900";
const TAX: &str = "257";
const TOTAL: &str = "3157";
const FEE: &str = "208";
const EARNINGS: &str = "2692";
const TAX_RATE: &str = "0.08875";

fn time(ts: i64) -> String {
    format!("{}.000000Z", local(ts))
}

fn period(from: i64) -> Value {
    json!({ "ends_at": time(from + PERIOD), "starts_at": time(from) })
}

/// The objects one chain is about. `start` is the time of its first event.
struct Chain {
    start: i64,
    /// When the customer subscribed: before the chain, unless it is about signing up.
    subscribed_at: i64,
    customer: String,
    address: String,
    product: String,
    price: String,
    transaction: String,
    line_item: String,
    subscription: String,
    invoice: String,
    invoice_number: String,
    payment_method: String,
    payment_attempt: String,
    stored_payment_method: String,
}

/// What changes about a transaction while it is being paid.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Opened at checkout; nobody has said who is paying.
    Draft,
    /// The customer entered their details.
    Ready,
    /// A renewal, issued without a checkout.
    Billed,
    PastDue,
    Paid,
    /// Paid, and Paddle filled in the subscription, the invoice and its fee.
    Processed,
    Completed,
}

impl Stage {
    const fn status(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Ready => "ready",
            Self::Billed => "billed",
            Self::PastDue => "past_due",
            Self::Paid | Self::Processed => "paid",
            Self::Completed => "completed",
        }
    }

    const fn is_paid(self) -> bool {
        matches!(self, Self::Paid | Self::Processed | Self::Completed)
    }

    const fn is_processed(self) -> bool {
        matches!(self, Self::Processed | Self::Completed)
    }
}

impl Chain {
    fn new(ids: &mut Ids, start: i64, subscribed_at: i64) -> Self {
        Self {
            start,
            subscribed_at,
            customer: ids.paddle_id("ctm_"),
            address: ids.paddle_id("add_"),
            product: ids.paddle_id("pro_"),
            price: ids.paddle_id("pri_"),
            transaction: ids.paddle_id("txn_"),
            line_item: ids.paddle_id("txnitm_"),
            subscription: ids.paddle_id("sub_"),
            invoice: ids.paddle_id("inv_"),
            invoice_number: format!(
                "{}-{}",
                100 + ids.next() % 900,
                10_000 + ids.next() % 90_000
            ),
            payment_method: ids.paddle_id("paymtd_"),
            payment_attempt: ids.uuid(),
            stored_payment_method: ids.uuid(),
        }
    }

    fn price(&self) -> Value {
        let created = time(self.subscribed_at - 90 * DAY);
        json!({
            "id": self.price, "name": "Pro (monthly)", "type": "standard", "status": "active",
            "quantity": { "maximum": 100, "minimum": 1 }, "tax_mode": "account_setting",
            "created_at": created, "product_id": self.product,
            "unit_price": { "amount": SUBTOTAL, "currency_code": "USD" },
            "updated_at": created, "custom_data": null, "description": "Monthly", "import_meta": null,
            "trial_period": null, "billing_cycle": { "interval": "month", "frequency": 1 },
            "unit_price_overrides": [],
        })
    }

    fn product(&self) -> Value {
        let created = time(self.subscribed_at - 90 * DAY);
        json!({
            "id": self.product, "name": "Acme Pro", "type": "standard", "status": "active",
            "image_url": null, "created_at": created, "updated_at": created, "custom_data": null,
            "description": "Everything in Acme, for one team.", "import_meta": null,
            "tax_category": "standard",
        })
    }

    fn customer(&self) -> Value {
        let created = time(self.subscribed_at);
        json!({
            "id": self.customer, "name": "Sam Miller", "email": "sam@example.com", "locale": "en",
            "status": "active", "created_at": created, "updated_at": created, "custom_data": null,
            "import_meta": null, "marketing_consent": false,
        })
    }

    fn address(&self) -> Value {
        let created = time(self.subscribed_at);
        json!({
            "id": self.address, "city": "New York", "region": "NY", "status": "active",
            "created_at": created, "first_line": "350 Fifth Avenue", "updated_at": created,
            "custom_data": null, "customer_id": self.customer, "description": null,
            "import_meta": null, "postal_code": "10118", "second_line": null, "country_code": "US",
        })
    }

    /// The transaction as the event at `step` has it. `billed` is the step at which it was billed.
    fn transaction(&self, origin: &str, stage: Stage, step: i64, billed: i64) -> Value {
        let renewal = origin == "subscription_recurring";
        let known = renewal || stage != Stage::Draft;
        let linked = renewal || stage.is_processed();
        let at = |step: i64| time(self.start + step);
        let billing_period = if renewal {
            period(self.start)
        } else {
            period(self.start + billed)
        };
        let failed = json!({
            "amount": TOTAL, "status": "error", "created_at": at(step), "error_code": "declined",
            "captured_at": null,
        });
        let captured = json!({
            "amount": TOTAL, "status": "captured", "created_at": at(billed), "error_code": null,
            "captured_at": at(billed),
        });
        let payments: Vec<Value> = match stage {
            Stage::Draft | Stage::Ready | Stage::Billed => Vec::new(),
            Stage::PastDue => vec![failed],
            _ => vec![captured],
        }
        .into_iter()
        .map(|mut payment| {
            payment["method_details"] = json!({
                "card": { "type": "visa", "last4": "4242", "expiry_year": 2030, "expiry_month": 12,
                          "cardholder_name": "Sam Miller" },
                "type": "card", "paypal": null, "south_korea_local_card": null,
                "underlying_details": null,
            });
            payment["payment_method_id"] = json!(self.payment_method);
            payment["payment_attempt_id"] = json!(self.payment_attempt);
            payment["stored_payment_method_id"] = json!(self.stored_payment_method);
            payment
        })
        .collect();
        let processed = |value: &str| stage.is_processed().then(|| value.to_owned());
        let totals = json!({
            "fee": processed(FEE), "tax": TAX, "total": TOTAL, "credit": "0",
            "balance": if stage.is_paid() { "0" } else { TOTAL }, "discount": "0",
            "earnings": processed(EARNINGS), "subtotal": SUBTOTAL, "grand_total": TOTAL,
            "currency_code": "USD", "grand_total_tax": TAX, "credit_to_balance": "0",
        });
        // The payout is in the currency of the transaction.
        let payout = stage.is_processed().then(|| {
            let mut payout = totals.clone();
            payout["exchange_rate"] = json!("1");
            payout["fee_rate"] = json!("0.05");
            payout
        });
        let adjusted_payout = stage.is_processed().then(|| {
            json!({
                "fee": FEE, "tax": TAX, "total": TOTAL, "earnings": EARNINGS, "subtotal": SUBTOTAL,
                "retained_fee": "0", "currency_code": "USD", "exchange_rate": "1",
                "chargeback_fee": { "amount": "0", "original": null },
            })
        });
        let line_totals =
            json!({ "tax": TAX, "total": TOTAL, "discount": "0", "subtotal": SUBTOTAL });
        json!({
            "id": self.transaction,
            "items": [{ "price": self.price(), "quantity": 1, "proration": null }],
            "origin": origin,
            "status": stage.status(),
            "details": {
                "totals": totals,
                "line_items": [{
                    "id": self.line_item, "totals": line_totals, "product": self.product(),
                    "price_id": self.price, "quantity": 1, "tax_rate": TAX_RATE,
                    "unit_totals": line_totals, "proration": null,
                }],
                "payout_totals": payout,
                "tax_rates_used": [{ "totals": line_totals, "tax_rate": TAX_RATE }],
                "adjusted_totals": {
                    "fee": processed(FEE).unwrap_or_else(|| "0".to_owned()), "tax": TAX, "total": TOTAL,
                    "earnings": processed(EARNINGS).unwrap_or_else(|| "0".to_owned()),
                    "subtotal": SUBTOTAL, "grand_total": TOTAL, "retained_fee": "0",
                    "currency_code": "USD", "grand_total_tax": TAX,
                },
                "adjusted_payout_totals": adjusted_payout,
            },
            "checkout": { "url": format!("https://acme.example/pay?_ptxn={}", self.transaction) },
            "payments": payments,
            "billed_at": if stage.is_paid() || renewal { json!(at(billed)) } else { Value::Null },
            "address_id": known.then_some(&self.address),
            "created_at": at(i64::from(renewal)),
            "invoice_id": stage.is_processed().then_some(&self.invoice),
            "revised_at": null,
            "updated_at": at(step),
            "business_id": null,
            "custom_data": null,
            "customer_id": known.then_some(&self.customer),
            "discount_id": null,
            "currency_code": "USD",
            "billing_period": if linked { billing_period } else { Value::Null },
            "invoice_number": stage.is_processed().then_some(&self.invoice_number),
            "billing_details": null,
            "collection_mode": "automatic",
            "subscription_id": linked.then_some(&self.subscription),
        })
    }

    /// The subscription as the event at `step` has it. `billed_at` is when it was last charged.
    fn subscription(&self, status: &str, step: i64, billed_at: i64) -> Value {
        let now = time(self.start + step);
        let bills = matches!(status, "active" | "past_due");
        let next = bills.then(|| time(billed_at + PERIOD));
        let created = time(self.subscribed_at);
        json!({
            "id": self.subscription,
            "items": [{
                "price": self.price(), "status": if bills { "active" } else { "inactive" },
                "product": self.product(), "quantity": 1, "recurring": true, "created_at": created,
                "updated_at": now, "trial_dates": null, "next_billed_at": next,
                "previously_billed_at": time(billed_at),
            }],
            "status": status,
            "discount": null,
            "paused_at": (status == "paused").then_some(&now),
            "address_id": self.address,
            "created_at": created,
            "started_at": created,
            "updated_at": now,
            "business_id": null,
            "canceled_at": (status == "canceled").then_some(&now),
            "custom_data": null,
            "customer_id": self.customer,
            "import_meta": null,
            "billing_cycle": { "interval": "month", "frequency": 1 },
            "currency_code": "USD",
            "next_billed_at": next,
            "billing_details": null,
            "collection_mode": "automatic",
            "first_billed_at": created,
            "scheduled_change": null,
            "consent_requirements": [],
            "current_billing_period": if bills { period(billed_at) } else { Value::Null },
        })
    }

    /// A charge without a checkout, after `subscription.updated`: billed, then paid.
    fn renewal(&self, first: i64) -> Vec<Spec> {
        let step = |stage: Stage, step: i64| {
            self.transaction("subscription_recurring", stage, step, first)
        };
        vec![
            event("transaction.created", step(Stage::Billed, first)),
            event("transaction.billed", step(Stage::Billed, first)),
            event("transaction.updated", step(Stage::Paid, first + 2)),
            event("transaction.paid", step(Stage::Paid, first + 2)),
            event("transaction.updated", step(Stage::Completed, first + 4)),
            event("transaction.completed", step(Stage::Completed, first + 4)),
        ]
    }
}

fn event(name: &'static str, data: Value) -> Spec {
    spec(name, move |ids, ts| delivery(ids, ts, name, &data))
}

fn delivery(
    ids: &mut Ids,
    ts: i64,
    kind: &str,
    data: &Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    let event = json!({
        "event_id": ids.paddle_id("evt_"),
        "event_type": kind,
        "occurred_at": time(ts),
        "notification_id": ids.paddle_id("ntf_"),
        "data": data,
    });
    (
        headers(&[
            ("content-type", "application/json".to_owned()),
            ("paddle-version", "1".to_owned()),
        ]),
        compact(&event),
    )
}

/// `subscription_creation` of Paddle's simulator: a new customer pays at checkout.
pub(super) fn subscription_lifecycle(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 11;
    let paid = start + 5;
    let chain = Chain::new(ids, start, start + 1);
    let transaction = |stage: Stage, step: i64| chain.transaction("web", stage, step, 5);
    let subscription = |step: i64| {
        let mut value = chain.subscription("active", step, paid);
        for field in ["created_at", "started_at", "first_billed_at"] {
            value[field] = json!(time(paid));
        }
        value["items"][0]["created_at"] = json!(time(paid));
        value
    };
    let mut created = subscription(7);
    // Only this event says which checkout the subscription came from.
    created["transaction_id"] = json!(chain.transaction);
    vec![
        event("transaction.created", transaction(Stage::Draft, 0)),
        event("customer.created", chain.customer()),
        event("address.created", chain.address()),
        event("transaction.updated", transaction(Stage::Ready, 3)),
        event("transaction.ready", transaction(Stage::Ready, 3)),
        event("transaction.updated", transaction(Stage::Paid, 5)),
        event("transaction.paid", transaction(Stage::Paid, 5)),
        event("subscription.created", created),
        event("subscription.activated", subscription(7)),
        event("transaction.updated", transaction(Stage::Processed, 9)),
        event("transaction.updated", transaction(Stage::Completed, 10)),
        event("transaction.completed", transaction(Stage::Completed, 10)),
    ]
}

/// `subscription_renewal`: the next month is billed and paid.
pub(super) fn subscription_renewal(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 6;
    let chain = Chain::new(ids, start, start - PERIOD);
    let mut events = vec![event(
        "subscription.updated",
        chain.subscription("active", 0, start),
    )];
    events.extend(chain.renewal(1));
    events
}

/// `subscription_renewal` with a failed payment, until Paddle gives up and cancels.
pub(super) fn payment_failure(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 9;
    let chain = Chain::new(ids, start, start - PERIOD);
    let transaction =
        |stage: Stage, step: i64| chain.transaction("subscription_recurring", stage, step, 1);
    let subscription = |status: &str, step: i64| chain.subscription(status, step, start);
    vec![
        event("subscription.updated", subscription("active", 0)),
        event("transaction.created", transaction(Stage::Billed, 1)),
        event("transaction.billed", transaction(Stage::Billed, 1)),
        event("transaction.updated", transaction(Stage::PastDue, 3)),
        event("transaction.payment_failed", transaction(Stage::PastDue, 3)),
        event("transaction.past_due", transaction(Stage::PastDue, 3)),
        event("subscription.updated", subscription("past_due", 6)),
        event("subscription.past_due", subscription("past_due", 6)),
        event("subscription.updated", subscription("canceled", 8)),
        event("subscription.canceled", subscription("canceled", 8)),
    ]
}

/// `subscription_pause`, then `subscription_resume`, which starts and charges a new period.
pub(super) fn subscription_pause_resume(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 9;
    let chain = Chain::new(ids, start, start - 10 * DAY);
    let paused = || chain.subscription("paused", 0, chain.subscribed_at);
    let resumed = || chain.subscription("active", 2, start + 2);
    let mut events = vec![
        event("subscription.updated", paused()),
        event("subscription.paused", paused()),
        event("subscription.updated", resumed()),
        event("subscription.resumed", resumed()),
    ];
    events.extend(chain.renewal(4));
    events
}

/// `subscription_cancellation`: canceled at once.
pub(super) fn subscription_cancellation(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 1;
    let chain = Chain::new(ids, start, start - 10 * DAY);
    let canceled = || chain.subscription("canceled", 0, chain.subscribed_at);
    vec![
        event("subscription.updated", canceled()),
        event("subscription.canceled", canceled()),
    ]
}
