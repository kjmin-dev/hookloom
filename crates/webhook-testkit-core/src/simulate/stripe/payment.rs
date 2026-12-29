//! Chains without a subscription: a payment, a saved card, refunds and disputes. Refunds and
//! disputes start with the payment they are about, because a handler looks that up.

use serde_json::{Value, json};

use super::super::{ApiObject, Ids, Spec};
use super::price::{PriceType, StripePrice};
use super::{Chain, DAY, Parts, StripeOptions, list, merge};

/// From here on every refund has events of its own. Before, only one without a charge had, and all
/// that told of a card's refund was `charge.refunded`.
const REFUND_EVENTS: (u16, u8, u8) = (2024, 10, 28);

/// The events of the scenario and the objects behind them; `None` if it is not one of these.
pub(super) fn chain(
    ids: &mut Ids,
    scenario: &str,
    options: &StripeOptions,
    price: Option<StripePrice>,
    end_sec: i64,
) -> Option<Parts> {
    let price = price.unwrap_or_else(|| StripePrice::example(PriceType::OneTime));
    let start_of = |events: i64| end_sec - (events - 1);
    let new = |ids: &mut Ids, events: i64| Payment::new(ids, options, price, start_of(events));
    Some(match scenario {
        "one-time-payment" => new(ids, 5).one_time(),
        "payment-retry" => new(ids, 5).retry(),
        "card-setup" => new(ids, 4).card_setup(),
        "refund" => {
            let (year, month, day) = REFUND_EVENTS;
            let has_events = options.api_version.since(year, month, day);
            new(ids, if has_events { 8 } else { 5 }).refund(has_events)
        }
        "dispute-lost" => new(ids, 7).dispute(false),
        "dispute-won" => new(ids, 8).dispute(true),
        _ => return None,
    })
}

struct Payment<'a> {
    /// Its customer, card, price, payment intent, checkout and the charge that succeeds.
    chain: Chain<'a>,
    /// What the charge added to the balance.
    settlement: String,
    declined_charge: String,
    setup_intent: String,
    refunds: [Refund; 2],
    dispute: String,
    withdrawal: String,
    reinstatement: String,
}

struct Refund {
    id: String,
    settlement: String,
    /// Bank reference, with which the customer finds the refund.
    reference: String,
}

/// How the payment intent stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Intent {
    Created,
    Declined,
    Succeeded,
}

impl<'a> Payment<'a> {
    fn new(ids: &mut Ids, options: &'a StripeOptions, price: StripePrice, start: i64) -> Self {
        let chain = Chain::new(ids, options, price, start, start);
        let mut id = |prefix: &str| ids.prefixed(prefix, 24);
        let settlement = id("txn_");
        let declined_charge = id("ch_");
        let setup_intent = id("seti_");
        let ids_of_refunds = [(); 2].map(|()| (id("re_"), id("txn_")));
        let dispute = id("du_");
        let withdrawal = id("txn_");
        let reinstatement = id("txn_");
        Self {
            chain,
            settlement,
            declined_charge,
            setup_intent,
            refunds: ids_of_refunds.map(|(id, settlement)| Refund {
                id,
                settlement,
                reference: ids.digits(23),
            }),
            dispute,
            withdrawal,
            reinstatement,
        }
    }

    const fn amount(&self) -> i64 {
        self.chain.terms.unit_amount
    }

    /// The time of the event number `index`.
    const fn at(&self, index: i64) -> i64 {
        self.chain.start + index
    }

    /// A payment in Checkout. The charge gets its balance transaction later than it succeeds,
    /// since Stripe captures it asynchronously.
    fn one_time(&self) -> Parts {
        let chain = &self.chain;
        let charge = self.charge(self.at(1));
        let settled = self.settled(charge.clone());
        let events = vec![
            chain.event("payment_intent.created", &self.intent(Intent::Created)),
            chain.event("charge.succeeded", &charge),
            chain.event("payment_intent.succeeded", &self.intent(Intent::Succeeded)),
            chain.event("checkout.session.completed", &self.session()),
            chain.update(
                "charge.updated",
                &settled,
                json!({ "balance_transaction": null }),
            ),
        ];
        let mut objects = self.objects(settled, &[]);
        objects.push(self.session_object());
        (events, objects)
    }

    /// A payment that the merchant's server makes with a saved card, such as an automatic top-up.
    /// The card is declined at first, and the same payment intent succeeds with a second charge.
    fn retry(&self) -> Parts {
        let chain = &self.chain;
        let mut declined = chain.charge(false);
        declined["id"] = json!(self.declined_charge);
        self.one_off(&mut declined, self.at(1), false);
        let charge = self.charge(self.at(3));
        let events = vec![
            chain.event("payment_intent.created", &self.intent(Intent::Created)),
            chain.event("charge.failed", &declined),
            chain.event(
                "payment_intent.payment_failed",
                &self.intent(Intent::Declined),
            ),
            chain.event("charge.succeeded", &charge),
            chain.event("payment_intent.succeeded", &self.intent(Intent::Succeeded)),
        ];
        let mut objects = self.objects(charge, &[]);
        objects.push(Self::with_refunds(declined, &[]));
        (events, objects)
    }

    /// A card saved in Checkout, without a payment.
    fn card_setup(&self) -> Parts {
        let chain = &self.chain;
        let events = vec![
            chain.event("setup_intent.created", &self.setup_intent(false)),
            chain.event("payment_method.attached", &chain.payment_method()),
            chain.event("setup_intent.succeeded", &self.setup_intent(true)),
            chain.event("checkout.session.completed", &self.setup_session()),
        ];
        let objects = vec![
            ApiObject::plain(chain.customer()),
            ApiObject::plain(chain.payment_method()),
            ApiObject::plain(self.setup_intent(true)),
            ApiObject::plain(self.setup_session()),
        ];
        (events, objects)
    }

    /// The payment as a handler of refunds and disputes has to know it.
    fn paid(&self, charge: &Value) -> Vec<Spec> {
        let chain = &self.chain;
        vec![
            chain.event("charge.succeeded", charge),
            chain.event("payment_intent.succeeded", &self.intent(Intent::Succeeded)),
            chain.event("checkout.session.completed", &self.session()),
        ]
    }

    /// A third of the payment is refunded, then the rest.
    fn refund(&self, has_events: bool) -> Parts {
        let chain = &self.chain;
        let charge = self.charge(self.at(0));
        let first = (self.amount() / 3).max(1);
        let mut events = self.paid(&charge);
        let mut charge = self.settled(charge);
        let mut refunds = Vec::new();
        for (i, amount) in [first, self.amount() - first].into_iter().enumerate() {
            let refund = self.refund_object(i, amount, self.at(events.len() as i64));
            if has_events {
                events.push(chain.event("refund.created", &refund));
            }
            let mut before = json!({ "amount_refunded": charge["amount_refunded"] });
            let refunded = charge["amount_refunded"].as_i64().unwrap_or_default() + amount;
            charge["amount_refunded"] = json!(refunded);
            if refunded == self.amount() {
                before["refunded"] = json!(false);
                charge["refunded"] = json!(true);
            }
            events.push(chain.update("charge.refunded", &charge, before));
            refunds.push(refund);
        }
        // The bank's reference comes days later.
        let card = json!({
            "reference": self.refunds[0].reference, "reference_status": "available",
        });
        let update = json!({ "destination_details": { "card": card } });
        merge(&mut refunds[0], update);
        if has_events {
            events.push(chain.update(
                "refund.updated",
                &refunds[0],
                json!({ "destination_details": { "card": { "reference_status": "pending" } } }),
            ));
        }
        // Newest first, as in every list of the API.
        refunds.reverse();
        let mut objects = self.objects(charge, &refunds);
        for refund in refunds {
            objects.push(ApiObject::plain(self.balance_transaction(
                refund["balance_transaction"].as_str().unwrap_or_default(),
                -refund["amount"].as_i64().unwrap_or_default(),
                0,
                ("refund", "refund"),
                &refund,
            )));
            objects.push(ApiObject::plain(refund));
        }
        objects.push(self.session_object());
        (events, objects)
    }

    /// The customer's bank takes the money back, the merchant answers with evidence, and the bank
    /// decides.
    fn dispute(&self, won: bool) -> Parts {
        let chain = &self.chain;
        let charge = self.charge(self.at(0));
        let mut events = self.paid(&charge);
        let created = self.at(3);
        let opened = self.dispute_object("needs_response", false, &[]);
        let withdrawal = self.balance_transaction(
            &self.withdrawal,
            -self.amount(),
            DISPUTE_FEE,
            ("adjustment", "dispute"),
            &opened,
        );
        let moved = |status: &str, answered: bool| {
            self.dispute_object(status, answered, std::slice::from_ref(&withdrawal))
        };
        let answered = moved("under_review", true);
        let mut before = json!({ "evidence": {}, "status": "needs_response" });
        for field in EVIDENCE {
            before["evidence"][field] = Value::Null;
        }
        before["evidence_details"] = json!({ "has_evidence": false, "submission_count": 0 });
        let mut last = moved(if won { "won" } else { "lost" }, true);
        events.extend([
            chain.event("charge.dispute.created", &opened),
            chain.event(
                "charge.dispute.funds_withdrawn",
                &moved("needs_response", false),
            ),
            chain.update("charge.dispute.updated", &answered, before),
            chain.update(
                "charge.dispute.closed",
                &last,
                json!({ "status": "under_review" }),
            ),
        ]);
        let mut transactions = vec![withdrawal];
        if won {
            let mut back = self.balance_transaction(
                &self.reinstatement,
                self.amount(),
                0,
                ("adjustment", "dispute_reversal"),
                &opened,
            );
            back["created"] = json!(created + 4);
            transactions.push(back);
            last["balance_transactions"] = json!(transactions);
            events.push(chain.event("charge.dispute.funds_reinstated", &last));
        }
        let mut objects = self.objects(self.settled(charge), &[]);
        for object in &mut objects {
            if object.value["object"] == "charge" {
                // No event says so.
                let after = json!({ "balance_transaction": self.settlement, "disputed": true });
                object.changed_later = after.as_object().cloned().unwrap_or_default();
            }
        }
        objects.push(ApiObject::plain(last));
        objects.extend(transactions.into_iter().map(ApiObject::plain));
        objects.push(self.session_object());
        (events, objects)
    }

    /// What the API has about every payment.
    fn objects(&self, charge: Value, refunds: &[Value]) -> Vec<ApiObject> {
        let chain = &self.chain;
        let mut objects = vec![
            ApiObject::plain(chain.customer()),
            ApiObject::plain(chain.product()),
            ApiObject::plain(chain.price()),
            ApiObject::plain(chain.payment_method()),
            ApiObject::plain(self.intent(Intent::Succeeded)),
        ];
        if !charge["balance_transaction"].is_null() {
            objects.push(ApiObject::plain(self.balance_transaction(
                &self.settlement,
                self.amount(),
                fee(self.amount()),
                ("charge", "charge"),
                &charge,
            )));
        }
        objects.push(Self::with_refunds(charge, refunds));
        objects
    }

    /// The API has a charge's refunds only when they are asked for.
    fn with_refunds(charge: Value, refunds: &[Value]) -> ApiObject {
        let url = format!(
            "/v1/charges/{}/refunds",
            charge["id"].as_str().unwrap_or_default()
        );
        ApiObject::new(charge, json!({ "refunds": list(&url, refunds) }))
    }

    /// The charge that succeeds, before it is settled.
    fn charge(&self, created: i64) -> Value {
        let mut charge = self.chain.charge(true);
        self.one_off(&mut charge, created, true);
        charge["receipt_url"] = json!(format!(
            "https://pay.stripe.com/receipts/payment/{}",
            self.chain.charge
        ));
        charge
    }

    fn settled(&self, mut charge: Value) -> Value {
        charge["balance_transaction"] = json!(self.settlement);
        charge
    }

    /// Makes the charge of an invoice one without an invoice, and says which card it was.
    fn one_off(&self, charge: &mut Value, created: i64, paid: bool) {
        charge["created"] = json!(created);
        if let Some(invoice) = charge.get_mut("invoice") {
            *invoice = Value::Null;
        }
        let mut card = json!({
            "amount_authorized": paid.then_some(self.amount()),
            "authorization_code": paid.then_some("123456"),
            "brand": "visa",
            "checks": {
                "address_line1_check": null,
                "address_postal_code_check": "pass",
                "cvc_check": "pass",
            },
            "country": "US",
            "exp_month": 12,
            "exp_year": 2034,
            "extended_authorization": { "status": "disabled" },
            "fingerprint": "Xt5EWLLDS7FJjR1c",
            "funding": "credit",
            "incremental_authorization": { "status": "unavailable" },
            "installments": null,
            "last4": "4242",
            "mandate": null,
            "multicapture": { "status": "unavailable" },
            "network": "visa",
            "network_token": { "used": false },
            "overcapture": { "maximum_amount_capturable": self.amount(), "status": "unavailable" },
            "three_d_secure": null,
            "wallet": null,
        });
        for (since, fields) in [
            (
                (2025, 1, 27),
                json!({ "network_transaction_id": null, "regulated_status": "unregulated" }),
            ),
            ((2026, 6, 24), json!({ "transaction_link_id": null })),
            (
                (2026, 9, 30),
                json!({ "electronic_commerce_indicator": null }),
            ),
        ] {
            self.chain.add_since(since, &mut card, fields);
        }
        charge["payment_method_details"] = json!({ "card": card, "type": "card" });
    }

    fn intent(&self, state: Intent) -> Value {
        let mut intent = self.chain.payment_intent(state == Intent::Succeeded);
        intent["capture_method"] = json!("automatic_async");
        intent["description"] = Value::Null;
        intent["setup_future_usage"] = Value::Null;
        if let Some(invoice) = intent.get_mut("invoice") {
            *invoice = Value::Null;
        }
        match state {
            Intent::Created => {
                intent["last_payment_error"] = Value::Null;
                intent["latest_charge"] = Value::Null;
            }
            Intent::Declined => {
                intent["last_payment_error"]["charge"] = json!(self.declined_charge);
                intent["last_payment_error"]["payment_method"] = self.chain.payment_method();
                intent["latest_charge"] = json!(self.declined_charge);
            }
            Intent::Succeeded => {}
        }
        intent
    }

    fn session(&self) -> Value {
        let mut session = self.chain.checkout_session();
        for (field, value) in [
            ("customer_creation", Value::Null),
            ("invoice", Value::Null),
            ("mode", json!("payment")),
            ("payment_intent", json!(self.chain.payment_intent)),
            ("payment_method_collection", json!("if_required")),
            ("subscription", Value::Null),
        ] {
            session[field] = value;
        }
        session
    }

    fn session_object(&self) -> ApiObject {
        let url = format!("/v1/checkout/sessions/{}/line_items", self.chain.checkout);
        let items = list(&url, &[self.chain.checkout_line_item()]);
        ApiObject::new(self.session(), json!({ "line_items": items }))
    }

    fn setup_session(&self) -> Value {
        let mut session = self.session();
        for (field, value) in [
            ("amount_subtotal", Value::Null),
            ("amount_total", Value::Null),
            ("currency", Value::Null),
            ("mode", json!("setup")),
            ("payment_intent", Value::Null),
            ("payment_method_collection", json!("always")),
            ("payment_status", json!("no_payment_required")),
            ("setup_intent", json!(self.setup_intent)),
            ("total_details", Value::Null),
        ] {
            session[field] = value;
        }
        session
    }

    fn setup_intent(&self, succeeded: bool) -> Value {
        let mut intent = json!({
            "id": self.setup_intent,
            "object": "setup_intent",
            "application": null,
            "automatic_payment_methods": null,
            "cancellation_reason": null,
            "client_secret": format!("{}_secret_test", self.setup_intent),
            "created": self.chain.start,
            "customer": self.chain.customer,
            "description": null,
            "flow_directions": null,
            "last_setup_error": null,
            "latest_attempt": null,
            "livemode": false,
            "mandate": null,
            "metadata": {},
            "next_action": null,
            "on_behalf_of": null,
            "payment_method": succeeded.then_some(&self.chain.payment_method),
            "payment_method_configuration_details": null,
            "payment_method_options": {
                "card": {
                    "mandate_options": null,
                    "network": null,
                    "request_three_d_secure": "automatic",
                },
            },
            "payment_method_types": ["card"],
            "single_use_mandate": null,
            "status": if succeeded { "succeeded" } else { "requires_payment_method" },
            "usage": "off_session",
        });
        for (since, fields) in [
            (
                (2025, 10, 29),
                json!({ "excluded_payment_method_types": null }),
            ),
            ((2026, 2, 25), json!({ "customer_account": null })),
            (
                (2026, 8, 26),
                json!({ "allowed_payment_method_types": null, "managed_payments": null }),
            ),
        ] {
            self.chain.add_since(since, &mut intent, fields);
        }
        intent
    }

    fn refund_object(&self, index: usize, amount: i64, created: i64) -> Value {
        let Refund { id, settlement, .. } = &self.refunds[index];
        let mut refund = json!({
            "id": id,
            "object": "refund",
            "amount": amount,
            "balance_transaction": settlement,
            "charge": self.chain.charge,
            "created": created,
            "currency": self.chain.terms.currency,
            "destination_details": {
                "card": {
                    "reference_status": "pending",
                    "reference_type": "acquirer_reference_number",
                    "type": "refund",
                },
                "type": "card",
            },
            "metadata": {},
            "payment_intent": self.chain.payment_intent,
            "reason": "requested_by_customer",
            "receipt_number": null,
            "source_transfer_reversal": null,
            "status": "succeeded",
            "transfer_reversal": null,
        });
        for (since, fields) in [
            (
                (2026, 7, 29),
                json!({
                    "customer": self.chain.customer,
                    "customer_account": null,
                    "payment_method": self.chain.payment_method,
                }),
            ),
            ((2026, 11, 18), json!({ "application": null })),
        ] {
            self.chain.add_since(since, &mut refund, fields);
        }
        refund
    }

    /// `answered` once the merchant has submitted evidence.
    fn dispute_object(&self, status: &str, answered: bool, transactions: &[Value]) -> Value {
        let created = self.at(3);
        let mut dispute = json!({
            "id": self.dispute,
            "object": "dispute",
            "amount": self.amount(),
            "balance_transactions": transactions,
            "charge": self.chain.charge,
            "created": created,
            "currency": self.chain.terms.currency,
            "evidence": {
                "access_activity_log": null,
                "billing_address": null,
                "cancellation_policy": null,
                "cancellation_policy_disclosure": null,
                "cancellation_rebuttal": null,
                "customer_communication": null,
                "customer_email_address": answered.then_some(&self.chain.email),
                "customer_name": answered.then_some("Jenny Rosen"),
                "customer_purchase_ip": null,
                "customer_signature": null,
                "duplicate_charge_documentation": null,
                "duplicate_charge_explanation": null,
                "duplicate_charge_id": null,
                "product_description": answered.then_some(&self.chain.terms.product.name),
                "receipt": null,
                "refund_policy": null,
                "refund_policy_disclosure": null,
                "refund_refusal_explanation": null,
                "service_date": null,
                "service_documentation": null,
                "shipping_address": null,
                "shipping_carrier": null,
                "shipping_date": null,
                "shipping_documentation": null,
                "shipping_tracking_number": null,
                "uncategorized_file": null,
                "uncategorized_text": answered.then_some("The customer used what they paid for."),
            },
            "evidence_details": {
                "due_by": created + 9 * DAY,
                "has_evidence": answered,
                "past_due": false,
                "submission_count": u8::from(answered),
            },
            "is_charge_refundable": false,
            "livemode": false,
            "metadata": {},
            "payment_intent": self.chain.payment_intent,
            "payment_method_details": {
                "card": {
                    "brand": "visa",
                    "case_type": "chargeback",
                    "network_reason_code": "10.4",
                },
                "type": "card",
            },
            "reason": "fraudulent",
            "status": status,
        });
        for (since, fields) in [
            (
                (2024, 10, 28),
                json!({
                    "enhanced_eligibility_types": [],
                    "evidence": { "enhanced_evidence": {} },
                    "evidence_details": { "enhanced_eligibility": {} },
                }),
            ),
            (
                (2026, 7, 29),
                json!({ "payment_method_details": { "card": { "network": "visa" } } }),
            ),
            (
                (2026, 10, 28),
                json!({
                    "evidence_details": { "submission_method": "manual" },
                    "intended_submission_method": null,
                }),
            ),
            ((2026, 11, 18), json!({ "evidence": { "appeal": null } })),
        ] {
            self.chain.add_since(since, &mut dispute, fields);
        }
        dispute
    }

    /// What `source` did to the merchant's balance. `kind` is its type and reporting category.
    fn balance_transaction(
        &self,
        id: &str,
        amount: i64,
        fee: i64,
        kind: (&str, &str),
        source: &Value,
    ) -> Value {
        let currency = &self.chain.terms.currency;
        let created = source["created"].as_i64().unwrap_or_default();
        let fees = if fee == 0 {
            json!([])
        } else {
            json!([{
                "amount": fee, "application": null, "currency": currency,
                "description": if kind.1 == "dispute" { "Dispute fee" } else { "Stripe processing fees" },
                "type": "stripe_fee",
            }])
        };
        let mut transaction = json!({
            "id": id,
            "object": "balance_transaction",
            "amount": amount,
            "available_on": created + 2 * DAY,
            "created": created,
            "currency": currency,
            "description": null,
            "exchange_rate": null,
            "fee": fee,
            "fee_details": fees,
            "net": amount - fee,
            "reporting_category": kind.1,
            "source": source["id"],
            "status": "pending",
            "type": kind.0,
        });
        let since = (2025, 5, 28);
        self.chain.add_since(
            since,
            &mut transaction,
            json!({ "balance_type": "payments" }),
        );
        transaction
    }
}

/// What the merchant fills in to answer a dispute.
const EVIDENCE: [&str; 4] = [
    "customer_email_address",
    "customer_name",
    "product_description",
    "uncategorized_text",
];

/// An example: the real fees depend on the country and the contract.
const DISPUTE_FEE: i64 = 1_500;

/// An example like [`DISPUTE_FEE`], never more than the payment.
const fn fee(amount: i64) -> i64 {
    let fee = amount * 29 / 1_000 + 30;
    if fee < amount { fee } else { amount }
}

#[cfg(test)]
mod tests {
    use super::super::super::{ScenarioOptions, api_objects, build_scenario};
    use super::*;
    use crate::Provider;

    fn run(scenario: &str, version: &str, amount: i64) -> (Vec<Value>, Vec<ApiObject>) {
        let options = ScenarioOptions {
            seed: 7,
            end_sec: 1_764_590_000,
            stripe: StripeOptions {
                api_version: version.parse().expect(version),
                prices: vec![StripePrice::one_time("krw", amount)],
                ..StripeOptions::default()
            },
            ..ScenarioOptions::default()
        };
        let events = build_scenario(Provider::Stripe, scenario, &options).expect(scenario);
        (
            events
                .iter()
                .map(|event| serde_json::from_slice(&event.body).expect("json"))
                .collect(),
            api_objects(Provider::Stripe, scenario, &options).expect(scenario),
        )
    }

    const CURRENT: &str = "2026-12-16.endive";

    fn names(events: &[Value]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|event| event["type"].as_str())
            .collect()
    }

    fn of_type<'v>(objects: &'v [ApiObject], kind: &str) -> Vec<&'v Value> {
        objects
            .iter()
            .map(|object| &object.value)
            .filter(|value| value["object"] == kind)
            .collect()
    }

    #[test]
    fn a_charge_is_settled_after_the_checkout_is_completed() {
        let (events, _) = run("one-time-payment", CURRENT, 9_900);
        assert_eq!(
            names(&events),
            [
                "payment_intent.created",
                "charge.succeeded",
                "payment_intent.succeeded",
                "checkout.session.completed",
                "charge.updated",
            ]
        );
        let object = |i: usize| &events[i]["data"]["object"];
        assert_eq!(object(0)["status"], "requires_payment_method");
        assert_eq!(object(0)["latest_charge"], Value::Null);
        assert_eq!(object(1)["balance_transaction"], Value::Null);
        assert_eq!(object(2)["latest_charge"], object(1)["id"]);
        assert_eq!(object(3)["mode"], "payment");
        assert_eq!(object(3)["payment_intent"], object(2)["id"]);
        assert_eq!(object(3)["amount_total"], 9_900);
        assert!(object(4)["balance_transaction"].is_string());
        for event in &events {
            let object = &event["data"]["object"];
            assert!(object.get("subscription").is_none_or(Value::is_null));
            assert!(object.get("invoice").is_none_or(Value::is_null));
        }
    }

    #[test]
    fn a_retried_payment_has_two_charges_and_one_intent() {
        let (events, objects) = run("payment-retry", CURRENT, 9_900);
        let object = |i: usize| &events[i]["data"]["object"];
        assert_eq!(object(1)["status"], "failed");
        assert_eq!(object(2)["last_payment_error"]["charge"], object(1)["id"]);
        assert_eq!(object(3)["status"], "succeeded");
        assert_ne!(object(3)["id"], object(1)["id"]);
        assert_eq!(object(3)["payment_intent"], object(1)["payment_intent"]);
        assert_eq!(object(4)["last_payment_error"], Value::Null);
        assert_eq!(of_type(&objects, "charge").len(), 2);
    }

    #[test]
    fn a_saved_card_is_no_payment() {
        let (events, objects) = run("card-setup", CURRENT, 9_900);
        let object = |i: usize| &events[i]["data"]["object"];
        assert_eq!(object(2)["payment_method"], object(1)["id"]);
        assert_eq!(object(1)["customer"], object(2)["customer"]);
        assert_eq!(object(3)["mode"], "setup");
        assert_eq!(object(3)["setup_intent"], object(2)["id"]);
        assert_eq!(object(3)["payment_status"], "no_payment_required");
        assert!(of_type(&objects, "charge").is_empty() && of_type(&objects, "price").is_empty());
    }

    #[test]
    fn refunds_add_up_to_the_payment() {
        for amount in [9_900, 10_000, 2] {
            let (events, objects) = run("refund", CURRENT, amount);
            assert_eq!(
                names(&events)[3..],
                [
                    "refund.created",
                    "charge.refunded",
                    "refund.created",
                    "charge.refunded",
                    "refund.updated",
                ]
            );
            let object = |i: usize| &events[i]["data"]["object"];
            let refunded = |i: usize| object(i)["amount_refunded"].as_i64();
            assert_eq!(refunded(4), object(3)["amount"].as_i64());
            assert_eq!(object(4)["refunded"], false, "a partial refund");
            assert_eq!(refunded(6), Some(amount));
            assert_eq!(object(6)["refunded"], true);
            assert_eq!(
                events[6]["data"]["previous_attributes"]["amount_refunded"],
                object(4)["amount_refunded"]
            );
            assert_eq!(object(7)["id"], object(3)["id"]);
            let refunds = of_type(&objects, "refund");
            let total: i64 = refunds.iter().filter_map(|r| r["amount"].as_i64()).sum();
            assert_eq!((refunds.len(), total), (2, amount));
            let charge = objects
                .iter()
                .find(|object| object.value["object"] == "charge")
                .expect("charge");
            assert_eq!(
                charge.expandable["refunds"]["data"],
                json!([refunds[0], refunds[1]])
            );
        }

        // Then a card's refund had no event of its own.
        let (events, objects) = run("refund", "2024-09-30.acacia", 9_900);
        assert_eq!(names(&events)[3..], ["charge.refunded", "charge.refunded"]);
        assert_eq!(of_type(&objects, "refund").len(), 2);
    }

    #[test]
    fn a_dispute_takes_the_money_and_returns_it_only_when_won() {
        for (scenario, status, net) in [
            ("dispute-lost", "lost", -9_900 - DISPUTE_FEE),
            ("dispute-won", "won", -DISPUTE_FEE),
        ] {
            let (events, objects) = run(scenario, CURRENT, 9_900);
            assert_eq!(
                names(&events)[3..7],
                [
                    "charge.dispute.created",
                    "charge.dispute.funds_withdrawn",
                    "charge.dispute.updated",
                    "charge.dispute.closed",
                ]
            );
            let last = &events.last().expect("last")["data"]["object"];
            assert_eq!(last["status"], status);
            let moved: i64 = last["balance_transactions"]
                .as_array()
                .expect("transactions")
                .iter()
                .filter_map(|transaction| transaction["net"].as_i64())
                .sum();
            assert_eq!(moved, net, "{scenario}");
            let charge = objects
                .iter()
                .find(|object| object.value["object"] == "charge")
                .expect("charge");
            assert_eq!(charge.changed_later["disputed"], true);
            assert_eq!(last["charge"], charge.value["id"]);
        }
    }
}
