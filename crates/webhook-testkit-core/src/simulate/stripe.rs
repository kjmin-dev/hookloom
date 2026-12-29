//! Stripe event chains. Every object carries the fields the official SDKs declare for the
//! requested API version, because a handler reads whatever its own code needs, not what a short
//! sample happens to contain.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde_json::{Map, Value, json};

mod payment;
mod price;

pub use price::{Billing, Interval, PriceType, StripePrice, StripeProduct};

use super::{ApiObject, Ids, SimulateError, Spec, headers, spec};

/// The API version events are rendered in unless `--api-version` names another one. Current SDKs
/// for Go and .NET refuse an event whose release train differs from their own.
const DEFAULT_API_VERSION: &str = "2026-12-16.endive";

// First version of each release train, and the versions between them that added fields. Compared
// with the types of the official Node SDK for eight versions from 2024-06-20 to 2026-12-16.
const ACACIA: (u16, u8, u8) = (2024, 9, 30);
const BASIL: (u16, u8, u8) = (2025, 3, 31);
const CLOVER: (u16, u8, u8) = (2025, 9, 30);
const DAHLIA: (u16, u8, u8) = (2026, 3, 25);
const ENDIVE: (u16, u8, u8) = (2026, 9, 30);

const DAY: i64 = 86_400;
/// How long before its first use a price was created.
const PRICE_AGE: i64 = 30 * DAY;

/// The type of price that a scenario is about. `None` for a scenario without one.
fn price_type(scenario: &str) -> Option<PriceType> {
    match scenario {
        "subscription-lifecycle" | "payment-failure" => Some(PriceType::Recurring),
        "one-time-payment" | "payment-retry" | "refund" | "dispute-lost" | "dispute-won" => {
            Some(PriceType::OneTime)
        }
        _ => None,
    }
}

/// Fails when a price is not used by any of the scenarios, because it is of the other type or
/// because an earlier one of its type is used.
pub fn check_prices(prices: &[StripePrice], scenarios: &[&str]) -> Result<(), SimulateError> {
    let known = |name: &&str| {
        super::scenarios_for(crate::Provider::Stripe).any(|scenario| scenario.name == *name)
    };
    if !scenarios.iter().all(known) {
        // `build_scenario` has the better message.
        return Ok(());
    }
    for (i, price) in prices.iter().enumerate() {
        let kind = price.price_type();
        let reason = if prices[..i].iter().any(|other| other.price_type() == kind) {
            "a run uses one price of each type"
        } else if scenarios.iter().any(|name| price_type(name) == Some(kind)) {
            continue;
        } else {
            "none of the scenarios in this run is about such a price"
        };
        return Err(SimulateError::UnusedPrice {
            price: price.id.clone().unwrap_or_default(),
            kind: kind.as_str(),
            reason,
        });
    }
    Ok(())
}

/// The events of a chain and the objects behind it.
type Parts = (Vec<Spec>, Vec<ApiObject>);

/// The events of a chain, and what the Stripe API returns about it once they have all happened,
/// including the objects that no event carries. `None` for an unknown scenario.
pub(super) fn chain(
    ids: &mut Ids,
    scenario: &str,
    options: &StripeOptions,
    end_sec: i64,
) -> Result<Option<Parts>, SimulateError> {
    let price = price_type(scenario)
        .map(|kind| options.price(scenario, kind))
        .transpose()?;
    let parts = match (scenario, price) {
        ("subscription-lifecycle", Some(price)) => {
            Some(subscription_lifecycle(ids, options, price, end_sec))
        }
        ("payment-failure", Some(price)) => Some(payment_failure(ids, options, price, end_sec)),
        (_, price) => payment::chain(ids, scenario, options, price, end_sec),
    };
    Ok(parts.map(|(events, mut objects)| {
        for object in &mut objects {
            object.value = in_stripe_order(object.value.take());
        }
        (events, objects)
    }))
}

/// customer → checkout → subscription → invoice created / finalized / paid → subscription active.
fn subscription_lifecycle(
    ids: &mut Ids,
    options: &StripeOptions,
    price: StripePrice,
    end_sec: i64,
) -> Parts {
    let start = end_sec - 6;
    let chain = Chain::new(ids, options, price, start, start);
    let draft = InvoiceState {
        status: "draft",
        ..InvoiceState::default()
    };
    let open = InvoiceState {
        status: "open",
        finalized_at: chain.paid_invoice().finalized_at,
        ..InvoiceState::default()
    };
    let events = vec![
        chain.event("customer.created", &chain.customer()),
        chain.event("checkout.session.completed", &chain.checkout_session()),
        chain.event(
            "customer.subscription.created",
            &chain.subscription("incomplete"),
        ),
        chain.event("invoice.created", &chain.invoice(&draft)),
        chain.event("invoice.finalized", &chain.invoice(&open)),
        chain.event("invoice.paid", &chain.invoice(&chain.paid_invoice())),
        chain.update(
            "customer.subscription.updated",
            &chain.subscription("active"),
            json!({ "status": "incomplete" }),
        ),
    ];
    let mut objects = chain.api_objects(
        true,
        chain.subscription("active"),
        chain.invoice(&chain.paid_invoice()),
    );
    let items = list(
        &format!("/v1/checkout/sessions/{}/line_items", chain.checkout),
        &[chain.checkout_line_item()],
    );
    objects.push(ApiObject::new(
        chain.checkout_session(),
        json!({ "line_items": items }),
    ));
    (events, objects)
}

/// A renewal invoice fails twice; the subscription goes past due, then is canceled.
fn payment_failure(
    ids: &mut Ids,
    options: &StripeOptions,
    price: StripePrice,
    end_sec: i64,
) -> Parts {
    let start = end_sec - 4;
    let subscribed_at = start - price.period();
    let chain = Chain::new(ids, options, price, start, subscribed_at);
    let draft = InvoiceState {
        status: "draft",
        ..InvoiceState::default()
    };
    let retry_at = Some(chain.start + 3 * DAY);
    let events = vec![
        chain.event("invoice.created", &chain.invoice(&draft)),
        chain.event(
            "invoice.payment_failed",
            &chain.invoice(&chain.failed_invoice(1, retry_at)),
        ),
        chain.update(
            "customer.subscription.updated",
            &chain.subscription("past_due"),
            json!({ "status": "active" }),
        ),
        chain.event(
            "invoice.payment_failed",
            &chain.invoice(&chain.failed_invoice(2, None)),
        ),
        chain.event(
            "customer.subscription.deleted",
            &chain.canceled_subscription(end_sec),
        ),
    ];
    let objects = chain.api_objects(
        false,
        chain.canceled_subscription(end_sec),
        chain.invoice(&chain.failed_invoice(2, None)),
    );
    (events, objects)
}

/// The request Stripe sends for `event`: pretty-printed JSON, whose exact bytes are signed.
pub(super) fn request(event: &Value) -> (BTreeMap<String, String>, Vec<u8>) {
    (
        headers(&[
            ("content-type", "application/json; charset=utf-8".to_owned()),
            (
                "user-agent",
                "Stripe/1.0 (+https://stripe.com/docs/webhooks)".to_owned(),
            ),
        ]),
        serde_json::to_vec_pretty(event).unwrap_or_default(),
    )
}

/// A Stripe API version such as `2024-06-20` or `2026-12-16.endive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiVersion {
    raw: String,
    date: (u16, u8, u8),
}

impl ApiVersion {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    const fn since(&self, year: u16, month: u8, day: u8) -> bool {
        let (y, m, d) = self.date;
        y > year || (y == year && (m > month || (m == month && d >= day)))
    }

    /// `2025-03-31.basil` moved the billing period to subscription items, and an invoice's
    /// subscription, payment and line prices to `parent`, `payments` and `pricing`.
    const fn is_basil(&self) -> bool {
        let (year, month, day) = BASIL;
        self.since(year, month, day)
    }
}

impl FromStr for ApiVersion {
    type Err = SimulateError;

    fn from_str(raw: &str) -> Result<Self, SimulateError> {
        let invalid = || SimulateError::InvalidApiVersion(raw.to_owned());
        let (date, train) = raw
            .split_once('.')
            .map_or((raw, None), |(date, train)| (date, Some(train)));
        if train.is_some_and(|t| t.is_empty() || !t.bytes().all(|b| b.is_ascii_alphanumeric())) {
            return Err(invalid());
        }
        let digits = |text: &str, len: usize| {
            (text.len() == len && text.bytes().all(|b| b.is_ascii_digit())).then_some(())
        };
        let mut parts = date.split('-');
        let (Some(y), Some(m), Some(d), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid());
        };
        digits(y, 4)
            .and(digits(m, 2))
            .and(digits(d, 2))
            .ok_or_else(invalid)?;
        let date = (
            y.parse().map_err(|_| invalid())?,
            m.parse().map_err(|_| invalid())?,
            d.parse().map_err(|_| invalid())?,
        );
        if !(1..=12).contains(&date.1) || !(1..=31).contains(&date.2) {
            return Err(invalid());
        }
        Ok(Self {
            raw: raw.to_owned(),
            date,
        })
    }
}

impl Default for ApiVersion {
    fn default() -> Self {
        Self {
            raw: DEFAULT_API_VERSION.to_owned(),
            date: (2026, 12, 16),
        }
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// An object of the chain whose ID can be pinned to one the handler already knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Customer,
    Price,
    Product,
    Subscription,
    Invoice,
    CheckoutSession,
}

impl ObjectKind {
    const ALL: [(&'static str, Self); 6] = [
        ("customer", Self::Customer),
        ("price", Self::Price),
        ("product", Self::Product),
        ("subscription", Self::Subscription),
        ("invoice", Self::Invoice),
        ("checkout_session", Self::CheckoutSession),
    ];

    pub fn as_str(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, kind)| *kind == self)
            .map_or("", |(name, _)| name)
    }

    /// Whether the object exists before the chain starts, as a price in the merchant's catalog
    /// does. The others come into being with the chain, so repeated chains need new ones.
    pub const fn predates_chain(self) -> bool {
        matches!(self, Self::Customer | Self::Price | Self::Product)
    }
}

/// `price=price_1Abc`: use this ID instead of a generated one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedId {
    pub kind: ObjectKind,
    pub id: String,
}

impl FromStr for PinnedId {
    type Err = SimulateError;

    fn from_str(raw: &str) -> Result<Self, SimulateError> {
        raw.split_once('=')
            .filter(|(_, id)| !id.trim().is_empty())
            .and_then(|(name, id)| {
                let (_, kind) = ObjectKind::ALL.iter().find(|(known, _)| *known == name)?;
                Some(Self {
                    kind: *kind,
                    id: id.trim().to_owned(),
                })
            })
            .ok_or_else(|| SimulateError::InvalidPinnedId {
                raw: raw.to_owned(),
                known: ObjectKind::ALL.map(|(name, _)| name).join(", "),
            })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StripeOptions {
    pub api_version: ApiVersion,
    pub pinned_ids: Vec<PinnedId>,
    /// What the chains are paid for. A scenario takes the first price of the type it needs, and
    /// fails when there are prices but none of that type. Without any, it makes one up.
    pub prices: Vec<StripePrice>,
}

impl StripeOptions {
    fn price(&self, scenario: &str, kind: PriceType) -> Result<StripePrice, SimulateError> {
        if self.prices.is_empty() {
            return Ok(StripePrice::example(kind));
        }
        self.prices
            .iter()
            .find(|price| price.price_type() == kind)
            .cloned()
            .ok_or_else(|| SimulateError::MissingPrice {
                scenario: scenario.to_owned(),
                kind: kind.as_str(),
            })
    }
}

/// The objects one chain is about, and the moment it starts.
struct Chain<'a> {
    version: &'a ApiVersion,
    start: i64,
    /// When the subscription began; before the chain for a renewal.
    subscribed_at: i64,
    terms: StripePrice,
    customer: String,
    email: String,
    price: String,
    product: String,
    subscription: String,
    subscription_item: String,
    invoice: String,
    line_item: String,
    invoice_number: String,
    payment_intent: String,
    charge: String,
    checkout: String,
    checkout_item: String,
    payment_method: String,
    invoice_payment: String,
}

impl<'a> Chain<'a> {
    fn new(
        ids: &mut Ids,
        options: &'a StripeOptions,
        terms: StripePrice,
        start: i64,
        subscribed_at: i64,
    ) -> Self {
        // Always drawn, so that pinning one ID leaves the others as they were.
        let mut id = |kind: Option<ObjectKind>, prefix: &str, len: usize| {
            let generated = ids.prefixed(prefix, len);
            let own = match kind {
                Some(ObjectKind::Price) => terms.id.clone(),
                Some(ObjectKind::Product) => terms.product.id.clone(),
                _ => None,
            };
            let generated = own.unwrap_or(generated);
            options
                .pinned_ids
                .iter()
                .rev()
                .find(|pinned| Some(pinned.kind) == kind)
                .map_or(generated, |pinned| pinned.id.clone())
        };
        Self {
            version: &options.api_version,
            start,
            subscribed_at,
            customer: id(Some(ObjectKind::Customer), "cus_", 14),
            subscription: id(Some(ObjectKind::Subscription), "sub_", 24),
            price: id(Some(ObjectKind::Price), "price_", 24),
            product: id(Some(ObjectKind::Product), "prod_", 14),
            invoice: id(Some(ObjectKind::Invoice), "in_", 24),
            payment_intent: id(None, "pi_", 24),
            checkout: id(Some(ObjectKind::CheckoutSession), "cs_test_", 58),
            subscription_item: id(None, "si_", 14),
            line_item: id(None, "il_", 24),
            charge: id(None, "ch_", 24),
            checkout_item: id(None, "li_", 24),
            payment_method: id(None, "pm_", 24),
            invoice_payment: id(None, "inpay_", 24),
            email: format!("jenny.rosen+{}@example.com", ids.digits(4)),
            invoice_number: format!(
                "{}-0001",
                ids.pick(b"ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", 8)
            ),
            terms,
        }
    }

    /// What every subscription chain has, whether its invoice was paid or not.
    fn api_objects(&self, paid: bool, subscription: Value, invoice: Value) -> Vec<ApiObject> {
        let payment = self.invoice_payment(paid);
        let payments = list(
            &format!("/v1/invoice_payments?invoice={}", self.invoice),
            std::slice::from_ref(&payment),
        );
        vec![
            ApiObject::plain(self.customer()),
            ApiObject::plain(self.product()),
            ApiObject::plain(self.price()),
            ApiObject::plain(self.payment_method()),
            ApiObject::plain(self.charge(paid)),
            ApiObject::plain(self.payment_intent(paid)),
            ApiObject::plain(payment),
            ApiObject::new(invoice, json!({ "payments": payments })),
            ApiObject::plain(subscription["items"]["data"][0].clone()),
            ApiObject::plain(subscription),
        ]
    }

    fn event(&self, kind: &'static str, object: &Value) -> Spec {
        self.envelope(kind, json!({ "object": object }))
    }

    fn update(&self, kind: &'static str, object: &Value, previous: Value) -> Spec {
        let mut data = json!({ "object": object });
        data["previous_attributes"] = previous;
        self.envelope(kind, data)
    }

    fn envelope(&self, kind: &'static str, data: Value) -> Spec {
        let version = self.version.to_string();
        spec(kind, move |ids, ts| {
            request(&in_stripe_order(json!({
                "id": ids.prefixed("evt_", 24),
                "object": "event",
                "api_version": version,
                "created": ts,
                "data": data,
                "livemode": false,
                "pending_webhooks": 1,
                "request": { "id": null, "idempotency_key": null },
                "type": kind,
            })))
        })
    }

    fn customer(&self) -> Value {
        json!({
            "id": self.customer,
            "object": "customer",
            "address": null,
            "balance": 0,
            "created": self.start,
            "currency": null,
            "default_source": null,
            "delinquent": false,
            "description": null,
            "discount": null,
            "email": self.email,
            "invoice_prefix": &self.invoice_number[..8],
            "invoice_settings": {
                "custom_fields": null,
                "default_payment_method": null,
                "footer": null,
                "rendering_options": null,
            },
            "livemode": false,
            "metadata": {},
            "name": "Jenny Rosen",
            "next_invoice_sequence": 1,
            "phone": null,
            "preferred_locales": [],
            "shipping": null,
            "tax_exempt": "none",
            "test_clock": null,
        })
    }

    fn price(&self) -> Value {
        let terms = &self.terms;
        let recurring = terms.billing.map(|billing| {
            let mut recurring = json!({
                "interval": billing.interval.as_str(),
                "interval_count": billing.count,
                "meter": null,
                "trial_period_days": null,
                "usage_type": "licensed",
            });
            if !self.version.is_basil() {
                recurring["aggregate_usage"] = Value::Null;
            }
            recurring
        });
        json!({
            "id": self.price,
            "object": "price",
            "active": terms.active,
            "billing_scheme": "per_unit",
            "created": self.subscribed_at - PRICE_AGE,
            "currency": terms.currency,
            "custom_unit_amount": null,
            "livemode": false,
            "lookup_key": terms.lookup_key,
            "metadata": terms.metadata,
            "nickname": terms.nickname,
            "product": self.product,
            "recurring": recurring,
            "tax_behavior": terms.tax_behavior,
            "tiers_mode": null,
            "transform_quantity": null,
            "type": terms.price_type().as_str(),
            "unit_amount": terms.unit_amount,
            "unit_amount_decimal": terms.unit_amount.to_string(),
        })
    }

    /// The legacy view of the price that subscription items still carry.
    fn plan(&self) -> Value {
        let terms = &self.terms;
        let billing = terms.billing;
        let mut plan = json!({
            "id": self.price,
            "object": "plan",
            "active": terms.active,
            "amount": terms.unit_amount,
            "amount_decimal": terms.unit_amount.to_string(),
            "billing_scheme": "per_unit",
            "created": self.subscribed_at - PRICE_AGE,
            "currency": terms.currency,
            "interval": billing.map(|billing| billing.interval.as_str()),
            "interval_count": billing.map(|billing| billing.count),
            "livemode": false,
            "metadata": terms.metadata,
            "meter": null,
            "nickname": terms.nickname,
            "product": self.product,
            "tiers_mode": null,
            "transform_usage": null,
            "trial_period_days": null,
            "usage_type": "licensed",
        });
        if !self.version.is_basil() {
            plan["aggregate_usage"] = Value::Null;
        }
        plan
    }

    /// The billing period the chain's invoice is for.
    fn period(&self) -> (i64, i64) {
        let start = if self.subscribed_at < self.start {
            self.subscribed_at + self.terms.period()
        } else {
            self.subscribed_at
        };
        (start, start + self.terms.period())
    }

    fn subscription(&self, status: &str) -> Value {
        let (period_start, period_end) = self.period();
        let mut item = json!({
            "id": self.subscription_item,
            "object": "subscription_item",
            "billing_thresholds": null,
            "created": self.subscribed_at,
            "discounts": [],
            "metadata": {},
            "plan": self.plan(),
            "price": self.price(),
            "quantity": 1,
            "subscription": self.subscription,
            "tax_rates": [],
        });
        if self.version.is_basil() {
            item["current_period_end"] = json!(period_end);
            item["current_period_start"] = json!(period_start);
        }
        self.add_since((2026, 9, 30), &mut item, json!({ "current_trial": null }));
        let mut subscription = json!({
            "id": self.subscription,
            "object": "subscription",
            "application": null,
            "application_fee_percent": null,
            "automatic_tax": { "enabled": false, "liability": null },
            "billing_cycle_anchor": self.subscribed_at,
            "billing_cycle_anchor_config": null,
            "billing_thresholds": null,
            "cancel_at": null,
            "cancel_at_period_end": false,
            "canceled_at": null,
            "cancellation_details": { "comment": null, "feedback": null, "reason": null },
            "collection_method": "charge_automatically",
            "created": self.subscribed_at,
            "currency": self.terms.currency,
            "customer": self.customer,
            "days_until_due": null,
            "default_payment_method": null,
            "default_source": null,
            "default_tax_rates": [],
            "description": null,
            "discounts": [],
            "ended_at": null,
            "invoice_settings": { "account_tax_ids": null, "issuer": { "type": "self" } },
            "items": list(&format!("/v1/subscription_items?subscription={}", self.subscription), &[item]),
            "latest_invoice": self.invoice,
            "livemode": false,
            "metadata": {},
            "next_pending_invoice_item_invoice": null,
            "on_behalf_of": null,
            "pause_collection": null,
            "payment_settings": {
                "payment_method_options": null,
                "payment_method_types": null,
                "save_default_payment_method": "off",
            },
            "pending_invoice_item_interval": null,
            "pending_setup_intent": null,
            "pending_update": null,
            "schedule": null,
            "start_date": self.subscribed_at,
            "status": status,
            "test_clock": null,
            "transfer_data": null,
            "trial_end": null,
            "trial_settings": { "end_behavior": { "missing_payment_method": "create_invoice" } },
            "trial_start": null,
        });
        if self.version.is_basil() {
            subscription["billing_mode"] = json!({ "type": "classic" });
        } else {
            subscription["current_period_end"] = json!(period_end);
            subscription["current_period_start"] = json!(period_start);
            subscription["discount"] = Value::Null;
        }
        for (since, fields) in [
            (
                ACACIA,
                json!({ "automatic_tax": { "disabled_reason": null } }),
            ),
            (CLOVER, json!({ "billing_mode": { "flexible": null } })),
            ((2026, 2, 25), json!({ "customer_account": null })),
            (
                (2026, 8, 26),
                json!({
                    "billing_schedules": [],
                    "cancellation_details": { "feedback_option": null },
                    "invoice_settings": {
                        "custom_fields": null, "description": null, "footer": null,
                    },
                    "managed_payments": null,
                }),
            ),
            (
                ENDIVE,
                json!({ "trial_settings": { "end_behavior": { "billing_cycle_anchor": null } } }),
            ),
        ] {
            self.add_since(since, &mut subscription, fields);
        }
        subscription
    }

    fn line_item(&self) -> Value {
        let (period_start, period_end) = self.period();
        let mut line = json!({
            "id": self.line_item,
            "object": "line_item",
            "amount": self.terms.unit_amount,
            "currency": self.terms.currency,
            "description": self.terms.line_description(),
            "discount_amounts": [],
            "discountable": true,
            "discounts": [],
            "invoice": self.invoice,
            "livemode": false,
            "metadata": {},
            "period": { "end": period_end, "start": period_start },
            "quantity": 1,
            "subscription": self.subscription,
        });
        if self.version.is_basil() {
            line["parent"] = json!({
                "invoice_item_details": null,
                "subscription_item_details": {
                    "invoice_item": null,
                    "proration": false,
                    "proration_details": { "credited_items": null },
                    "subscription": self.subscription,
                    "subscription_item": self.subscription_item,
                },
                "type": "subscription_item_details",
            });
            line["pricing"] = json!({
                "price_details": { "price": self.price, "product": self.product },
                "type": "price_details",
                "unit_amount_decimal": self.terms.unit_amount.to_string(),
            });
            line["taxes"] = json!([]);
        } else {
            line["amount_excluding_tax"] = json!(self.terms.unit_amount);
            line["plan"] = self.plan();
            line["price"] = self.price();
            line["proration"] = json!(false);
            line["proration_details"] = json!({ "credited_items": null });
            line["subscription_item"] = json!(self.subscription_item);
            line["tax_amounts"] = json!([]);
            line["tax_rates"] = json!([]);
            line["type"] = json!("subscription");
            line["unit_amount_excluding_tax"] = json!(self.terms.unit_amount.to_string());
        }
        for (since, fields) in [
            (ACACIA, json!({ "pretax_credit_amounts": [] })),
            ((2026, 2, 25), json!({ "subtotal": self.terms.unit_amount })),
            (DAHLIA, json!({ "quantity_decimal": "1" })),
        ] {
            self.add_since(since, &mut line, fields);
        }
        line
    }

    fn invoice(&self, state: &InvoiceState) -> Value {
        let InvoiceState {
            status,
            attempt_count,
            next_payment_attempt,
            finalized_at,
            paid_at,
        } = *state;
        let paid = paid_at.is_some();
        // A renewal invoice bills in advance: its own period is the one that just ended.
        let (period_start, period_end) = if self.is_renewal() {
            (self.subscribed_at, self.subscribed_at + self.terms.period())
        } else {
            (self.subscribed_at, self.subscribed_at)
        };
        let hosted = finalized_at.map(|_| {
            format!(
                "https://invoice.stripe.com/i/acct_test/{}?s=ap",
                self.invoice
            )
        });
        let mut invoice = json!({
            "id": self.invoice,
            "object": "invoice",
            "account_country": "US",
            "account_name": "Webhook Testkit Test",
            "account_tax_ids": null,
            "amount_due": self.terms.unit_amount,
            "amount_paid": if paid { self.terms.unit_amount } else { 0 },
            "amount_remaining": if paid { 0 } else { self.terms.unit_amount },
            "amount_shipping": 0,
            "application": null,
            "attempt_count": attempt_count,
            "attempted": attempt_count > 0,
            "auto_advance": !paid,
            "automatic_tax": { "enabled": false, "liability": null, "status": null },
            "automatically_finalizes_at": null,
            "billing_reason":
                if self.is_renewal() { "subscription_cycle" } else { "subscription_create" },
            "collection_method": "charge_automatically",
            "created": self.start,
            "currency": self.terms.currency,
            "custom_fields": null,
            "customer": self.customer,
            "customer_address": null,
            "customer_email": self.email,
            "customer_name": "Jenny Rosen",
            "customer_phone": null,
            "customer_shipping": null,
            "customer_tax_exempt": "none",
            "customer_tax_ids": [],
            "default_payment_method": null,
            "default_source": null,
            "default_tax_rates": [],
            "description": null,
            "discounts": [],
            "due_date": null,
            "effective_at": finalized_at,
            "ending_balance": finalized_at.map(|_| 0),
            "footer": null,
            "from_invoice": null,
        });
        let rest = json!({
            "hosted_invoice_url": hosted,
            "invoice_pdf": finalized_at.map(|_| {
                format!("https://pay.stripe.com/invoice/acct_test/{}/pdf?s=ap", self.invoice)
            }),
            "issuer": { "type": "self" },
            "last_finalization_error": null,
            "latest_revision": null,
            "lines": list(&format!("/v1/invoices/{}/lines", self.invoice), &[self.line_item()]),
            "livemode": false,
            "metadata": {},
            "next_payment_attempt": next_payment_attempt,
            "number": finalized_at.map(|_| self.invoice_number.as_str()),
            "on_behalf_of": null,
            "payment_settings": {
                "default_mandate": null,
                "payment_method_options": null,
                "payment_method_types": null,
            },
            "period_end": period_end,
            "period_start": period_start,
            "post_payment_credit_notes_amount": 0,
            "pre_payment_credit_notes_amount": 0,
            "receipt_number": null,
            "rendering": null,
            "shipping_cost": null,
            "shipping_details": null,
            "starting_balance": 0,
            "statement_descriptor": null,
            "status": status,
            "status_transitions": {
                "finalized_at": finalized_at,
                "marked_uncollectible_at": null,
                "paid_at": paid_at,
                "voided_at": null,
            },
            "subtotal": self.terms.unit_amount,
            "subtotal_excluding_tax": self.terms.unit_amount,
            "test_clock": null,
            "total": self.terms.unit_amount,
            "total_discount_amounts": [],
            "total_excluding_tax": self.terms.unit_amount,
            "webhooks_delivered_at": finalized_at.map(|_| self.start),
        });
        merge(&mut invoice, rest);
        let by_version = if self.version.is_basil() {
            json!({
                "amount_overpaid": 0,
                "parent": {
                    "quote_details": null,
                    "subscription_details": { "metadata": {}, "subscription": self.subscription },
                    "type": "subscription_details",
                },
                "total_taxes": [],
            })
        } else {
            json!({
                "application_fee_amount": null,
                "charge": (attempt_count > 0).then_some(&self.charge),
                "discount": null,
                "paid": paid,
                "paid_out_of_band": false,
                "payment_intent": finalized_at.map(|_| &self.payment_intent),
                "quote": null,
                "subscription": self.subscription,
                "subscription_details": { "metadata": {} },
                "tax": null,
                "total_tax_amounts": [],
                "transfer_data": null,
            })
        };
        merge(&mut invoice, by_version);
        for (since, fields) in [
            (
                ACACIA,
                json!({
                    "automatic_tax": { "disabled_reason": null },
                    "total_pretax_credit_amounts": [],
                }),
            ),
            (BASIL, json!({ "automatic_tax": { "provider": null } })),
            ((2026, 2, 25), json!({ "customer_account": null })),
        ] {
            self.add_since(since, &mut invoice, fields);
        }
        invoice
    }

    fn checkout_session(&self) -> Value {
        let mut session = json!({
            "id": self.checkout,
            "object": "checkout.session",
            "after_expiration": null,
            "allow_promotion_codes": null,
            "amount_subtotal": self.terms.unit_amount,
            "amount_total": self.terms.unit_amount,
            "automatic_tax": { "enabled": false, "liability": null, "status": null },
            "billing_address_collection": null,
            "cancel_url": "https://example.com/cancel",
            "client_reference_id": null,
            "client_secret": null,
            "consent": null,
            "consent_collection": null,
            "created": self.start - 60,
            "currency": self.terms.currency,
            "custom_fields": [],
            "custom_text": {
                "after_submit": null,
                "shipping_address": null,
                "submit": null,
                "terms_of_service_acceptance": null,
            },
            "customer": self.customer,
            "customer_creation": "always",
            "customer_details": {
                "address": {
                    "city": null, "country": "US", "line1": null, "line2": null,
                    "postal_code": "94107", "state": null,
                },
                "email": self.email,
                "name": "Jenny Rosen",
                "phone": null,
                "tax_exempt": "none",
                "tax_ids": [],
            },
            "currency_conversion": null,
            "customer_email": null,
            "expires_at": self.start - 60 + DAY,
            "invoice": self.invoice,
            "invoice_creation": null,
            "livemode": false,
            "locale": null,
            "metadata": {},
            "mode": "subscription",
            "payment_intent": null,
            "payment_link": null,
            "payment_method_collection": "always",
            "payment_method_configuration_details": null,
            "payment_method_options": { "card": { "request_three_d_secure": "automatic" } },
            "payment_method_types": ["card"],
            "payment_status": "paid",
            "phone_number_collection": { "enabled": false },
            "recovered_from": null,
            "saved_payment_method_options": null,
            "setup_intent": null,
            "shipping_address_collection": null,
            "shipping_cost": null,
            "shipping_options": [],
            "status": "complete",
            "submit_type": null,
            "subscription": self.subscription,
            "success_url": "https://example.com/success",
            "total_details": { "amount_discount": 0, "amount_shipping": 0, "amount_tax": 0 },
            "ui_mode": "hosted",
            "url": null,
        });
        if !self.version.is_basil() {
            session["shipping_details"] = Value::Null;
        }
        for (since, fields) in [
            (ACACIA, json!({ "adaptive_pricing": null, "discounts": [] })),
            (
                BASIL,
                json!({
                    "automatic_tax": { "provider": null },
                    "collected_information": { "shipping_details": null },
                    "origin_context": null,
                    "permissions": null,
                    "wallet_options": null,
                }),
            ),
            (
                CLOVER,
                json!({
                    "collected_information": { "business_name": null, "individual_name": null },
                    "customer_details": { "business_name": null, "individual_name": null },
                }),
            ),
            ((2026, 2, 25), json!({ "customer_account": null })),
            (
                DAHLIA,
                json!({ "integration_identifier": null, "ui_mode": "hosted_page" }),
            ),
            ((2026, 8, 26), json!({ "managed_payments": null })),
            (ENDIVE, json!({ "allowed_payment_method_types": null })),
        ] {
            self.add_since(since, &mut session, fields);
        }
        session
    }

    /// Adds fields that API versions from `since` on have.
    fn add_since(&self, (year, month, day): (u16, u8, u8), object: &mut Value, fields: Value) {
        if self.version.since(year, month, day) {
            merge(object, fields);
        }
    }

    fn paid_invoice(&self) -> InvoiceState {
        InvoiceState {
            status: "paid",
            attempt_count: 1,
            finalized_at: Some(self.start + 4),
            paid_at: Some(self.start + 5),
            ..InvoiceState::default()
        }
    }

    fn failed_invoice(
        &self,
        attempt_count: u32,
        next_payment_attempt: Option<i64>,
    ) -> InvoiceState {
        InvoiceState {
            status: "open",
            attempt_count,
            next_payment_attempt,
            finalized_at: Some(self.start + 1),
            paid_at: None,
        }
    }

    fn canceled_subscription(&self, at: i64) -> Value {
        let mut subscription = self.subscription("canceled");
        subscription["canceled_at"] = json!(at);
        subscription["ended_at"] = json!(at);
        subscription["cancellation_details"]["reason"] = json!("payment_failed");
        subscription
    }

    fn product(&self) -> Value {
        let product = &self.terms.product;
        let created = self.subscribed_at - PRICE_AGE;
        let mut object = json!({
            "id": self.product,
            "object": "product",
            "active": true,
            "created": created,
            "default_price": self.price,
            "description": product.description,
            "images": [],
            "livemode": false,
            "marketing_features": [],
            "metadata": product.metadata,
            "name": product.name,
            "package_dimensions": null,
            "shippable": null,
            "statement_descriptor": null,
            "tax_code": null,
            "type": "service",
            "unit_label": null,
            "updated": created,
            "url": null,
        });
        self.add_since(ENDIVE, &mut object, json!({ "tax_details": null }));
        object
    }

    fn billing_details(&self) -> Value {
        let mut details = json!({
            "address": {
                "city": null, "country": "US", "line1": null, "line2": null,
                "postal_code": "94107", "state": null,
            },
            "email": self.email,
            "name": "Jenny Rosen",
            "phone": null,
        });
        self.add_since((2025, 4, 30), &mut details, json!({ "tax_id": null }));
        details
    }

    fn payment_method(&self) -> Value {
        let mut method = json!({
            "id": self.payment_method,
            "object": "payment_method",
            "allow_redisplay": "limited",
            "billing_details": self.billing_details(),
            "card": {
                "brand": "visa",
                "checks": {
                    "address_line1_check": null,
                    "address_postal_code_check": "pass",
                    "cvc_check": "pass",
                },
                "country": "US",
                "display_brand": "visa",
                "exp_month": 12,
                "exp_year": 2034,
                "fingerprint": "Xt5EWLLDS7FJjR1c",
                "funding": "credit",
                "generated_from": null,
                "last4": "4242",
                "networks": { "available": ["visa"], "preferred": null },
                "three_d_secure_usage": { "supported": true },
                "wallet": null,
            },
            "created": self.subscribed_at,
            "customer": self.customer,
            "livemode": false,
            "metadata": {},
            "type": "card",
        });
        for (since, fields) in [
            (
                (2025, 1, 27),
                json!({ "card": { "regulated_status": "unregulated" } }),
            ),
            ((2026, 2, 25), json!({ "customer_account": null })),
        ] {
            self.add_since(since, &mut method, fields);
        }
        method
    }

    fn payment_intent(&self, paid: bool) -> Value {
        let mut intent = json!({
            "id": self.payment_intent,
            "object": "payment_intent",
            "amount": self.terms.unit_amount,
            "amount_capturable": 0,
            "amount_received": if paid { self.terms.unit_amount } else { 0 },
            "application": null,
            "application_fee_amount": null,
            "automatic_payment_methods": null,
            "canceled_at": null,
            "cancellation_reason": null,
            "capture_method": "automatic",
            "client_secret": format!("{}_secret_test", self.payment_intent),
            "confirmation_method": "automatic",
            "created": self.start,
            "currency": self.terms.currency,
            "customer": self.customer,
            "description":
                if self.is_renewal() { "Subscription update" } else { "Subscription creation" },
            "last_payment_error": null,
            "latest_charge": self.charge,
            "livemode": false,
            "metadata": {},
            "next_action": null,
            "on_behalf_of": null,
            "payment_method": paid.then_some(&self.payment_method),
            "payment_method_configuration_details": null,
            "payment_method_options": {
                "card": {
                    "installments": null, "mandate_options": null, "network": null,
                    "request_three_d_secure": "automatic",
                },
            },
            "payment_method_types": ["card"],
            "processing": null,
            "receipt_email": null,
            "review": null,
            "setup_future_usage": "off_session",
            "shipping": null,
            "source": null,
            "statement_descriptor": null,
            "statement_descriptor_suffix": null,
            "status": if paid { "succeeded" } else { "requires_payment_method" },
            "transfer_data": null,
            "transfer_group": null,
        });
        if !paid {
            intent["last_payment_error"] = json!({
                "charge": self.charge,
                "code": "card_declined",
                "decline_code": "insufficient_funds",
                "doc_url": "https://stripe.com/docs/error-codes/card-declined",
                "message": "Your card has insufficient funds.",
                "type": "card_error",
            });
        }
        if !self.version.is_basil() {
            intent["invoice"] = json!(self.invoice);
        }
        for (since, fields) in [
            (
                (2025, 8, 27),
                json!({ "excluded_payment_method_types": null }),
            ),
            ((2026, 2, 25), json!({ "customer_account": null })),
            (
                (2026, 8, 26),
                json!({ "allowed_payment_method_types": null, "managed_payments": null }),
            ),
            (ENDIVE, json!({ "payment_record": null })),
        ] {
            self.add_since(since, &mut intent, fields);
        }
        intent
    }

    fn charge(&self, paid: bool) -> Value {
        let mut outcome = if paid {
            json!({
                "network_status": "approved_by_network",
                "reason": null,
                "risk_level": "normal",
                "seller_message": "Payment complete.",
                "type": "authorized",
            })
        } else {
            json!({
                "network_status": "declined_by_network",
                "reason": "insufficient_funds",
                "risk_level": "normal",
                "seller_message": "The bank returned the decline code `insufficient_funds`.",
                "type": "issuer_declined",
            })
        };
        for (since, fields) in [
            (
                (2024, 12, 18),
                json!({ "network_advice_code": null, "network_decline_code": null }),
            ),
            ((2025, 1, 27), json!({ "advice_code": null })),
        ] {
            self.add_since(since, &mut outcome, fields);
        }
        let mut charge = json!({
            "id": self.charge,
            "object": "charge",
            "amount": self.terms.unit_amount,
            "amount_captured": if paid { self.terms.unit_amount } else { 0 },
            "amount_refunded": 0,
            "application": null,
            "application_fee": null,
            "application_fee_amount": null,
            "balance_transaction": null,
            "billing_details": self.billing_details(),
            "calculated_statement_descriptor": "WEBHOOK TESTKIT TEST",
            "captured": paid,
            "created": self.start,
            "currency": self.terms.currency,
            "customer": self.customer,
            "description": null,
            "disputed": false,
            "failure_balance_transaction": null,
            "failure_code": (!paid).then_some("card_declined"),
            "failure_message": (!paid).then_some("Your card has insufficient funds."),
            "fraud_details": {},
            "livemode": false,
            "metadata": {},
            "on_behalf_of": null,
            "outcome": outcome,
            "paid": paid,
            "payment_intent": self.payment_intent,
            "payment_method": self.payment_method,
            "payment_method_details": { "type": "card" },
            "receipt_email": null,
            "receipt_number": null,
            "receipt_url": null,
            "refunded": false,
            "review": null,
            "shipping": null,
            "source": null,
            "source_transfer": null,
            "statement_descriptor": null,
            "statement_descriptor_suffix": null,
            "status": if paid { "succeeded" } else { "failed" },
            "transfer_data": null,
            "transfer_group": null,
        });
        if !self.version.is_basil() {
            charge["invoice"] = json!(self.invoice);
        }
        charge
    }

    /// How an invoice refers to its payment since `2025-03-31.basil`.
    fn invoice_payment(&self, paid: bool) -> Value {
        json!({
            "id": self.invoice_payment,
            "object": "invoice_payment",
            "amount_paid": paid.then_some(self.terms.unit_amount),
            "amount_requested": self.terms.unit_amount,
            "created": self.start,
            "currency": self.terms.currency,
            "invoice": self.invoice,
            "is_default": true,
            "livemode": false,
            "payment": { "payment_intent": self.payment_intent, "type": "payment_intent" },
            "status": if paid { "paid" } else { "open" },
            "status_transitions": {
                "canceled_at": null, "paid_at": paid.then_some(self.start + 5),
            },
        })
    }

    fn checkout_line_item(&self) -> Value {
        let mut item = json!({
            "id": self.checkout_item,
            "object": "item",
            "amount_discount": 0,
            "amount_subtotal": self.terms.unit_amount,
            "amount_tax": 0,
            "amount_total": self.terms.unit_amount,
            "currency": self.terms.currency,
            "description": self.terms.product.name,
            "price": self.price(),
            "quantity": 1,
        });
        self.add_since(
            (2026, 2, 25),
            &mut item,
            json!({ "adjustable_quantity": null, "metadata": {} }),
        );
        item
    }

    const fn is_renewal(&self) -> bool {
        self.subscribed_at < self.start
    }
}

#[derive(Default)]
struct InvoiceState {
    status: &'static str,
    attempt_count: u32,
    next_payment_attempt: Option<i64>,
    finalized_at: Option<i64>,
    paid_at: Option<i64>,
}

fn list(url: &str, items: &[Value]) -> Value {
    json!({
        "object": "list",
        "data": items,
        "has_more": false,
        "total_count": items.len(),
        "url": url,
    })
}

/// Adds `extra` to `target`, descending into objects both have.
fn merge(target: &mut Value, extra: Value) {
    match (target, extra) {
        (Value::Object(target), Value::Object(extra)) => {
            for (key, value) in extra {
                match target.get_mut(&key) {
                    Some(present) => merge(present, value),
                    None => {
                        target.insert(key, value);
                    }
                }
            }
        }
        (target, extra) => *target = extra,
    }
}

/// Stripe's key order: `id`, `object`, then alphabetical, at every level.
fn in_stripe_order(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|(a, _), (b, _)| {
                let rank = |key: &str| match key {
                    "id" => 0,
                    "object" => 1,
                    _ => 2,
                };
                (rank(a), a).cmp(&(rank(b), b))
            });
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, in_stripe_order(value)))
                    .collect::<Map<_, _>>(),
            )
        }
        Value::Array(items) => Value::Array(items.into_iter().map(in_stripe_order).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(options: &StripeOptions, scenario: &str) -> Vec<Value> {
        let options = super::super::ScenarioOptions {
            seed: 7,
            end_sec: 1_764_590_000,
            stripe: options.clone(),
            ..Default::default()
        };
        super::super::build_scenario(crate::Provider::Stripe, scenario, &options)
            .expect(scenario)
            .iter()
            .map(|event| serde_json::from_slice(&event.body).expect("json"))
            .collect()
    }

    fn at(version: &str) -> StripeOptions {
        StripeOptions {
            api_version: version.parse().expect(version),
            ..StripeOptions::default()
        }
    }

    #[test]
    fn parses_api_versions_with_and_without_a_release_train() {
        for ok in ["2024-06-20", "2025-03-31.basil", "2026-08-26.preview"] {
            assert_eq!(ok.parse::<ApiVersion>().expect(ok).as_str(), ok);
        }
        for bad in [
            "",
            "latest",
            "2024-6-20",
            "2024-13-01",
            "2024-06-32",
            "2024-06-20.",
            "20240620",
            "2024-06-20-01",
        ] {
            assert!(bad.parse::<ApiVersion>().is_err(), "{bad}");
        }
        assert_eq!(
            ApiVersion::default(),
            DEFAULT_API_VERSION.parse().expect("default")
        );
    }

    #[test]
    fn fields_are_where_the_api_version_puts_them() {
        let old = events(&at("2024-06-20"), "subscription-lifecycle");
        let new = events(&at("2025-03-31.basil"), "subscription-lifecycle");
        assert_eq!(old[0]["api_version"], "2024-06-20");
        assert_eq!(new[0]["api_version"], "2025-03-31.basil");

        let (sub_old, sub_new) = (&old[2]["data"]["object"], &new[2]["data"]["object"]);
        assert!(sub_old["current_period_end"].is_i64());
        assert_eq!(sub_new.get("current_period_end"), None);
        let item = &sub_new["items"]["data"][0];
        assert_eq!(item["current_period_end"], sub_old["current_period_end"]);

        let (paid_old, paid_new) = (&old[5]["data"]["object"], &new[5]["data"]["object"]);
        assert_eq!(paid_old["subscription"], sub_old["id"]);
        assert_eq!(paid_old["paid"], true);
        assert!(paid_old["payment_intent"].is_string());
        for gone in ["subscription", "paid", "payment_intent", "charge"] {
            assert_eq!(paid_new.get(gone), None, "{gone}");
        }
        assert_eq!(
            paid_new["parent"]["subscription_details"]["subscription"],
            sub_new["id"]
        );
        let (line_old, line_new) = (&paid_old["lines"]["data"][0], &paid_new["lines"]["data"][0]);
        assert_eq!(
            line_new["pricing"]["price_details"]["price"],
            line_old["price"]["id"]
        );

        let ui_mode = |version| {
            events(&at(version), "subscription-lifecycle")[1]["data"]["object"]["ui_mode"].clone()
        };
        assert_eq!(ui_mode("2026-02-25.clover"), "hosted");
        assert_eq!(ui_mode("2026-03-25.dahlia"), "hosted_page");
    }

    #[test]
    fn a_chain_tells_one_story() {
        let options = StripeOptions::default();
        for scenario in super::super::scenarios_for(crate::Provider::Stripe) {
            let mut created = BTreeMap::new();
            for event in events(&options, scenario.name) {
                let object = &event["data"]["object"];
                let first = created
                    .entry(object["id"].to_string())
                    .or_insert_with(|| object["created"].clone());
                assert_eq!(*first, object["created"], "an object is created once");
                assert!(object["created"].as_i64() <= event["created"].as_i64());
                assert!(object["metadata"].is_object(), "{}", event["type"]);
            }
        }
        let failed = events(&options, "payment-failure");
        assert_eq!(failed[2]["data"]["previous_attributes"]["status"], "active");
        assert_eq!(
            failed[0]["data"]["object"]["billing_reason"],
            "subscription_cycle"
        );
        let canceled = &failed[4]["data"]["object"];
        assert_eq!(canceled["cancellation_details"]["reason"], "payment_failed");
        assert_eq!(canceled["ended_at"], failed[4]["created"]);
    }

    /// Every value in `value` under one of the `keys`, at any depth.
    fn under(value: &Value, keys: &[&str], found: &mut Vec<Value>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    if keys.contains(&key.as_str()) {
                        found.push(value.clone());
                    }
                    under(value, keys, found);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| under(item, keys, found)),
            _ => {}
        }
    }

    #[test]
    fn a_price_decides_every_amount_and_currency_in_events_and_api_objects() {
        let mut price = StripePrice::recurring("krw", 118_800, Interval::Year)
            .with_id("price_mine")
            .with_product("prod_mine", "Pro 연간")
            .with_metadata("plan", "pro");
        price
            .product
            .metadata
            .insert("seats".to_owned(), json!("5"));
        for version in ["2024-06-20", DEFAULT_API_VERSION] {
            for scenario in ["subscription-lifecycle", "payment-failure"] {
                let mut options = at(version);
                options.prices = vec![price.clone()];
                let scenario_options = super::super::ScenarioOptions {
                    end_sec: 1_764_590_000,
                    stripe: options.clone(),
                    ..Default::default()
                };
                let mut all = events(&options, scenario);
                let objects =
                    super::super::api_objects(crate::Provider::Stripe, scenario, &scenario_options)
                        .expect("objects");
                for object in objects {
                    all.push(object.value);
                    all.extend(object.expandable.into_values());
                }
                let all = Value::Array(all);
                let values = |keys: &[&str]| {
                    let mut found = Vec::new();
                    under(&all, keys, &mut found);
                    found.retain(|value| !value.is_null());
                    assert!(!found.is_empty(), "{keys:?}");
                    found
                };
                assert!(values(&["currency"]).iter().all(|value| value == "krw"));
                let amounts = [
                    "amount",
                    "amount_due",
                    "amount_paid",
                    "amount_remaining",
                    "amount_requested",
                    "amount_subtotal",
                    "amount_total",
                    "subtotal",
                    "total",
                    "unit_amount",
                ];
                for amount in values(&amounts) {
                    assert!(amount == 118_800 || amount == 0, "{scenario}: {amount}");
                }
                for decimal in values(&["unit_amount_decimal", "amount_decimal"]) {
                    assert_eq!(decimal, "118800");
                }
                let text = all.to_string();
                assert!(!text.contains("4900") && !text.contains("49.00"), "{text}");
                assert!(text.contains("1 × Pro 연간 (at ₩118,800 / year)"));
                for metadata in [r#"{"plan":"pro"}"#, r#"{"seats":"5"}"#] {
                    assert!(text.contains(metadata), "{metadata}");
                }
                assert!(text.contains(r#""price_mine""#) && text.contains(r#""prod_mine""#));
            }
        }

        let options = StripeOptions {
            prices: vec![price],
            ..StripeOptions::default()
        };
        let paid = &events(&options, "subscription-lifecycle")[5]["data"]["object"];
        let period = &paid["lines"]["data"][0]["period"];
        assert_eq!(
            period["end"].as_i64().zip(period["start"].as_i64()),
            paid["created"].as_i64().map(|at| (at + 365 * DAY, at))
        );
        let renewal = &events(&options, "payment-failure")[0]["data"]["object"];
        assert_eq!(renewal["period_end"], renewal["created"]);
    }

    #[test]
    fn a_price_that_does_not_fit_is_an_error_and_never_ignored() {
        let monthly = StripePrice::recurring("usd", 900, Interval::Month).with_id("price_month");
        let yearly = StripePrice::recurring("usd", 9_000, Interval::Year).with_id("price_year");
        let pack = StripePrice::one_time("usd", 500).with_id("price_pack");
        let subscription = ["subscription-lifecycle"];
        assert_eq!(check_prices(&[], &subscription), Ok(()));
        assert_eq!(
            check_prices(std::slice::from_ref(&monthly), &subscription),
            Ok(())
        );
        for (prices, unused) in [
            (vec![monthly, yearly], "price_year"),
            (vec![pack.clone()], "price_pack"),
        ] {
            let err = check_prices(&prices, &subscription)
                .expect_err(unused)
                .to_string();
            assert!(err.contains(unused), "{err}");
        }

        let options = super::super::ScenarioOptions {
            stripe: StripeOptions {
                prices: vec![pack],
                ..StripeOptions::default()
            },
            ..Default::default()
        };
        let err = super::super::build_scenario(
            crate::Provider::Stripe,
            "subscription-lifecycle",
            &options,
        )
        .expect_err("a subscription has no one-time price");
        assert!(err.to_string().contains("recurring"), "{err}");
    }

    #[test]
    fn pinned_ids_replace_generated_ones_everywhere() {
        let mut options = StripeOptions::default();
        let generated = events(&options, "subscription-lifecycle");
        options.pinned_ids = [
            "price=price_mine",
            "customer=cus_mine",
            "subscription=sub_x",
        ]
        .map(|raw| raw.parse().expect(raw))
        .to_vec();
        let pinned = events(&options, "subscription-lifecycle");

        let mut text = Value::Array(generated.clone()).to_string();
        let (sub, paid) = (
            &generated[2]["data"]["object"],
            &generated[5]["data"]["object"],
        );
        for (old, new) in [
            (&sub["items"]["data"][0]["price"]["id"], "price_mine"),
            (&paid["customer"], "cus_mine"),
            (&sub["id"], "sub_x"),
        ] {
            text = text.replace(old.as_str().expect("id"), new);
        }
        assert_eq!(text, Value::Array(pinned).to_string());

        for bad in ["price", "price=", "charge=ch_1", "=x"] {
            let err = bad.parse::<PinnedId>().expect_err(bad).to_string();
            assert!(err.contains("customer, price, product"), "{err}");
        }
    }
}
