//! PortOne V2 event chains, webhook version `2024-04-25`. The events carry only IDs, and PortOne's
//! own sample handler looks the payment up, so a chain comes with what its API would answer.

use serde_json::{Value, json};

use super::{ApiObject, Ids, OrderOptions, Spec, compact, headers, spec};
use crate::time::iso8601_ms;

const DEFAULT_AMOUNT: i64 = 15_000;

struct Chain {
    start: i64,
    amount: i64,
    store: String,
    merchant: String,
    channel: String,
    payment: String,
    transaction: String,
    cancellations: [String; 2],
    billing_key: String,
    pg_tx: String,
}

impl Chain {
    fn new(ids: &mut Ids, order: &OrderOptions, start: i64) -> Self {
        let generated = ids.prefixed("payment-", 20);
        Self {
            start,
            amount: order.amount.unwrap_or(DEFAULT_AMOUNT),
            store: format!("store-{}", ids.uuid()),
            merchant: format!("merchant-{}", ids.uuid()),
            channel: format!("channel-key-{}", ids.uuid()),
            payment: order.id.clone().unwrap_or(generated),
            transaction: ids.uuid(),
            cancellations: [ids.uuid(), ids.uuid()],
            billing_key: format!("billing-key-{}", ids.uuid()),
            pg_tx: ids.prefixed("tviva", 20),
        }
    }

    fn at(&self, step: i64) -> String {
        iso8601_ms(self.start + step)
    }

    /// What was canceled first when the payment is canceled in two parts.
    const fn first_part(&self) -> i64 {
        self.amount / 3
    }

    fn payment_event(&self, name: &'static str, cancellation: Option<usize>) -> Spec {
        let mut data = json!({
            "paymentId": self.payment, "storeId": self.store, "transactionId": self.transaction,
        });
        if let Some(i) = cancellation {
            data["cancellationId"] = json!(self.cancellations[i]);
        }
        event(name, data)
    }

    fn billing_key_event(&self, name: &'static str) -> Spec {
        event(
            name,
            json!({ "storeId": self.store, "billingKey": self.billing_key }),
        )
    }

    fn channel(&self) -> Value {
        json!({ "type": "TEST", "id": self.channel, "key": self.channel, "name": "토스페이먼츠 테스트",
                "pgProvider": "TOSSPAYMENTS", "pgMerchantId": "tosstest" })
    }

    fn customer() -> Value {
        json!({ "id": "customer-1", "name": "홍길동", "email": "gildong@example.com",
                "phoneNumber": "01012345678" })
    }

    fn card() -> Value {
        json!({ "publisher": "SHINHAN_CARD", "issuer": "SHINHAN_CARD", "brand": "LOCAL",
                "type": "CREDIT", "ownerType": "PERSONAL", "bin": "43301234",
                "name": "신한카드", "number": "43301234****123*" })
    }

    /// `GET /payments/{paymentId}` once the chain is over. `changed` is the step of its last event.
    fn payment(&self, status: &str, changed: i64, method: &Value, cancelled: &[i64]) -> Value {
        let paid = matches!(status, "PAID" | "PARTIAL_CANCELLED" | "CANCELLED");
        let vat = (self.amount + 5) / 11;
        let total_cancelled: i64 = cancelled.iter().sum();
        let mut payment = json!({
            "status": status, "id": self.payment, "transactionId": self.transaction,
            "merchantId": self.merchant, "storeId": self.store, "method": method,
            "channel": self.channel(), "version": "V2", "requestedAt": self.at(0),
            "updatedAt": self.at(changed), "statusChangedAt": self.at(changed),
            "orderName": "토스 티셔츠 외 2건",
            "amount": {
                "total": self.amount, "taxFree": 0, "vat": vat, "supply": self.amount - vat,
                "discount": 0, "paid": if paid { self.amount } else { 0 },
                "cancelled": total_cancelled, "cancelledTaxFree": 0,
            },
            "currency": "KRW", "customer": Self::customer(),
            "origin": { "platformType": "PC", "userAgent": "Mozilla/5.0", "ipAddress": "203.0.113.7" },
            "isCulturalExpense": false, "country": "KR", "pgTxId": self.pg_tx,
        });
        if paid {
            payment["paidAt"] = json!(self.at(if cancelled.is_empty() { changed } else { 1 }));
        }
        if status == "PAID" {
            payment["disputes"] = json!([]);
        }
        if status == "FAILED" {
            payment["failedAt"] = json!(self.at(changed));
            payment["failure"] = json!({
                "reason": "잔액부족으로 결제에 실패했습니다.", "pgCode": "REJECT_ACCOUNT_PAYMENT",
                "pgMessage": "잔액부족으로 결제에 실패했습니다.",
            });
        }
        if !cancelled.is_empty() {
            payment["cancelledAt"] = json!(self.at(changed));
            payment["cancellations"] = cancelled
                .iter()
                .zip(&self.cancellations)
                .enumerate()
                .map(|(i, (amount, id))| {
                    let at = self.at(changed + 1 - cancelled.len() as i64 + i as i64);
                    json!({
                        "status": "SUCCEEDED", "id": id, "totalAmount": amount, "taxFreeAmount": 0,
                        "vatAmount": (amount + 5) / 11, "reason": "고객 요청", "cancelledAt": at,
                        "requestedAt": at, "trigger": "API",
                    })
                })
                .collect();
        }
        payment
    }

    fn card_method() -> Value {
        json!({ "type": "PaymentMethodCard", "card": Self::card(), "approvalNumber": "00000000",
                "installment": { "month": 0, "isInterestFree": false }, "pointUsed": false })
    }
}

fn event(name: &'static str, data: Value) -> Spec {
    spec(name, move |_, ts| {
        let body = json!({ "type": name, "timestamp": iso8601_ms(ts), "data": data });
        (
            headers(&[("content-type", "application/json".to_owned())]),
            compact(&body),
        )
    })
}

/// The events of a chain, and what the API returns about it once they have all happened.
pub(super) fn chain(
    ids: &mut Ids,
    scenario: &str,
    order: &OrderOptions,
    end_sec: i64,
) -> Option<(Vec<Spec>, Vec<ApiObject>)> {
    let steps = match scenario {
        "payment-cancellation" => 4,
        "virtual-account" => 3,
        "card-payment" | "payment-failure" | "billing-key" => 2,
        _ => return None,
    };
    let chain = Chain::new(ids, order, end_sec - (steps - 1));
    let pay = |name, cancellation| chain.payment_event(name, cancellation);
    let (events, object) = match scenario {
        "card-payment" => (
            vec![
                pay("Transaction.Ready", None),
                pay("Transaction.Paid", None),
            ],
            chain.payment("PAID", 1, &Chain::card_method(), &[]),
        ),
        "payment-cancellation" => (
            vec![
                pay("Transaction.Ready", None),
                pay("Transaction.Paid", None),
                pay("Transaction.PartialCancelled", Some(0)),
                pay("Transaction.Cancelled", Some(1)),
            ],
            chain.payment(
                "CANCELLED",
                3,
                &Chain::card_method(),
                &[chain.first_part(), chain.amount - chain.first_part()],
            ),
        ),
        "virtual-account" => (
            vec![
                pay("Transaction.Ready", None),
                pay("Transaction.VirtualAccountIssued", None),
                pay("Transaction.Paid", None),
            ],
            chain.payment(
                "PAID",
                2,
                &json!({
                    "type": "PaymentMethodVirtualAccount", "bank": "SHINHAN",
                    "accountNumber": "56211234567890", "accountType": "NORMAL",
                    "remitteeName": "홍길동", "remitterName": "홍길동",
                    "expiredAt": iso8601_ms(chain.start + 7 * 86_400), "issuedAt": chain.at(1),
                }),
                &[],
            ),
        ),
        "payment-failure" => (
            vec![
                pay("Transaction.Ready", None),
                pay("Transaction.Failed", None),
            ],
            chain.payment("FAILED", 1, &Chain::card_method(), &[]),
        ),
        _ => (
            vec![
                chain.billing_key_event("BillingKey.Issued"),
                chain.billing_key_event("BillingKey.Deleted"),
            ],
            json!({
                "status": "DELETED", "billingKey": chain.billing_key, "merchantId": chain.merchant,
                "storeId": chain.store,
                "methods": [{ "type": "BillingKeyPaymentMethodCard", "card": Chain::card() }],
                "channels": [chain.channel()], "customer": Chain::customer(),
                "requestedAt": chain.at(0), "issuedAt": chain.at(0), "deletedAt": chain.at(1),
            }),
        ),
    };
    Some((events, vec![ApiObject::plain(object)]))
}
