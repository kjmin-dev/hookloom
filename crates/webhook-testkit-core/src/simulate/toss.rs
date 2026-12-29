//! Toss Payments event chains. `PAYMENT_STATUS_CHANGED` carries the whole Payment object, with
//! every field of the core API reference; `DEPOSIT_CALLBACK` carries a few fields and no type.

use serde_json::{Value, json};

use super::{ApiObject, Ids, OrderOptions, Spec, compact, headers, spec};
use crate::time::{KST_OFFSET_SEC, iso8601_kst, local};

/// The version the current documentation shows its objects in.
const API_VERSION: &str = "2024-06-01";
const DEFAULT_AMOUNT: i64 = 15_000;
const HEX: &[u8] = b"0123456789ABCDEF";

struct Chain {
    start: i64,
    amount: i64,
    order: String,
    payment: String,
    secret: String,
    /// One per approval, deposit or cancellation.
    transactions: [String; 3],
}

impl Chain {
    fn new(ids: &mut Ids, order: &OrderOptions, start: i64) -> Self {
        let generated = ids.prefixed("order_", 21);
        Self {
            start,
            amount: order.amount.unwrap_or(DEFAULT_AMOUNT),
            order: order.id.clone().unwrap_or(generated),
            payment: format!("tgen_{}{}", ids.digits(14), ids.base62(5)),
            secret: ids.prefixed("ps_", 28),
            transactions: [(); 3].map(|()| ids.pick(HEX, 32)),
        }
    }

    const fn first_part(&self) -> i64 {
        self.amount / 3
    }

    /// The Payment object in `status`. `cancelled` are the amounts canceled so far.
    fn payment(&self, status: &str, method: Method, cancelled: &[i64]) -> Value {
        let at = |step: i64| iso8601_kst(self.start + step);
        let approved = matches!(status, "DONE" | "PARTIAL_CANCELED" | "CANCELED");
        // A bank transfer is approved when the money arrives, a card right away.
        let approved_at = if method == Method::VirtualAccount {
            2
        } else {
            0
        };
        let balance = self.amount - cancelled.iter().sum::<i64>();
        let vat = tax(balance);
        let last = if cancelled.is_empty() {
            &self.transactions[usize::from(approved && method == Method::VirtualAccount)]
        } else {
            &self.transactions[cancelled.len()]
        };
        let mut left = self.amount;
        let cancels: Vec<Value> = cancelled
            .iter()
            .enumerate()
            .map(|(i, amount)| {
                left -= amount;
                json!({
                    "transactionKey": self.transactions[i + 1], "cancelReason": "고객 변심",
                    "taxExemptionAmount": 0, "canceledAt": at(i as i64 + 1),
                    "cardDiscountAmount": 0, "transferDiscountAmount": 0, "easyPayDiscountAmount": 0,
                    "receiptKey": null, "cancelAmount": amount, "taxFreeAmount": 0,
                    "refundableAmount": left, "cancelStatus": "DONE", "cancelRequestId": null,
                })
            })
            .collect();
        let card = json!({
            "issuerCode": "41", "acquirerCode": "41", "number": "43301234****123*",
            "installmentPlanMonths": 0, "isInterestFree": false, "interestPayer": null,
            "approveNo": "00000000", "useCardPoint": false, "cardType": "신용",
            "ownerType": "개인", "acquireStatus": "READY", "amount": self.amount,
        });
        let account = json!({
            "accountType": "일반", "accountNumber": "X6505636518308", "bankCode": "20",
            "customerName": "홍길동", "depositorName": if approved { "홍길동" } else { "" },
            "dueDate": local(self.start + 7 * 86_400 + KST_OFFSET_SEC), "refundStatus": "NONE",
            "expired": false, "settlementStatus": "INCOMPLETED", "refundReceiveAccount": null,
        });
        let is_card = method == Method::Card;
        let receipt = approved.then(|| {
            json!({ "url": format!("https://dashboard.tosspayments.com/receipt/redirection?transactionId={}&ref=PX", self.payment) })
        });
        json!({
            "mId": "tosspayments", "lastTransactionKey": last, "transactionKey": last,
            "paymentKey": self.payment, "orderId": self.order, "orderName": "토스 티셔츠 외 2건",
            "taxExemptionAmount": 0, "status": status, "requestedAt": at(-20),
            "approvedAt": approved.then(|| at(approved_at)), "useEscrow": false, "escrowKey": null,
            "cultureExpense": false,
            "card": if is_card { card } else { Value::Null },
            "virtualAccount": if is_card { Value::Null } else { account },
            "transfer": null, "mobilePhone": null, "giftCertificate": null,
            "cashReceipt": null, "cashReceipts": null, "discount": null,
            "cancels": if cancels.is_empty() { Value::Null } else { json!(cancels) },
            "secret": self.secret, "type": "NORMAL", "easyPay": null, "easyPayAmount": 0,
            "easyPayDiscountAmount": 0, "country": "KR",
            "failure": if status == "ABORTED" {
                json!({ "code": "REJECT_CARD_COMPANY", "message": "결제 승인이 거절되었습니다." })
            } else {
                Value::Null
            },
            "isPartialCancelable": true, "receipt": receipt,
            "checkout": { "url": format!("https://api.tosspayments.com/v1/payments/{}/checkout", self.payment) },
            "currency": "KRW", "totalAmount": self.amount, "balanceAmount": balance,
            "suppliedAmount": balance - vat, "vat": vat, "taxFreeAmount": 0, "metadata": null,
            "method": if is_card { "카드" } else { "가상계좌" }, "version": API_VERSION,
        })
    }

    /// The events of a virtual account, for a merchant that registered both of the event types it
    /// concerns: Toss Payments then sends both for one change.
    fn deposit(&self, status: &str, transaction: usize) -> Spec {
        let data = json!({
            "secret": self.secret, "status": status,
            "transactionKey": self.transactions[transaction], "orderId": self.order,
        });
        spec("DEPOSIT_CALLBACK", move |ids, ts| {
            let mut body = json!({ "createdAt": created_at(ts) });
            for (field, value) in data.as_object().into_iter().flatten() {
                body[field.as_str()] = value.clone();
            }
            delivery(ids, &body)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Card,
    VirtualAccount,
}

/// The VAT contained in `amount`, rounded to whole won.
const fn tax(amount: i64) -> i64 {
    (amount + 5) / 11
}

/// Payment events are dated in Korean time without saying so.
fn created_at(ts: i64) -> String {
    format!("{}.000000", local(ts + KST_OFFSET_SEC))
}

fn delivery(ids: &mut Ids, body: &Value) -> (std::collections::BTreeMap<String, String>, Vec<u8>) {
    let transmission = ids.pick(b"0123456789abcdefghjkmnpqrstvwxyz", 26);
    (
        headers(&[
            ("content-type", "application/json".to_owned()),
            (
                "tosspayments-webhook-transmission-id",
                format!("whtrans_a{transmission}"),
            ),
            (
                "tosspayments-webhook-transmission-retried-count",
                "0".to_owned(),
            ),
        ]),
        compact(body),
    )
}

fn payment_event(payment: Value) -> Spec {
    const NAME: &str = "PAYMENT_STATUS_CHANGED";
    spec(NAME, move |ids, ts| {
        delivery(
            ids,
            &json!({ "eventType": NAME, "createdAt": created_at(ts), "data": payment }),
        )
    })
}

/// A `payout.changed` or `seller.changed` event, which names itself with an `eventId`.
fn entity_event(name: &'static str, entity: &'static str, body: Value) -> Spec {
    spec(name, move |ids, ts| {
        let event_id = ids.pick(b"0123456789abcdefghjkmnpqrstvwxyz", 26);
        delivery(
            ids,
            &json!({
                "eventType": name, "createdAt": iso8601_kst(ts), "version": API_VERSION,
                "eventId": format!("whevt_a{event_id}"), "entityType": entity, "entityBody": body,
            }),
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
        "card-payment" | "payment-failure" => 1,
        "payment-cancellation" => 3,
        "virtual-account" => 4,
        "payout" => return Some((payout(ids, end_sec), Vec::new())),
        _ => return None,
    };
    let chain = Chain::new(ids, order, end_sec - (steps - 1));
    let card = |status, cancelled: &[i64]| chain.payment(status, Method::Card, cancelled);
    let (events, last) = match scenario {
        "card-payment" => {
            let done = card("DONE", &[]);
            (vec![payment_event(done.clone())], done)
        }
        "payment-failure" => {
            let aborted = card("ABORTED", &[]);
            (vec![payment_event(aborted.clone())], aborted)
        }
        "payment-cancellation" => {
            let first = chain.first_part();
            let canceled = card("CANCELED", &[first, chain.amount - first]);
            (
                vec![
                    payment_event(card("DONE", &[])),
                    payment_event(card("PARTIAL_CANCELED", &[first])),
                    payment_event(canceled.clone()),
                ],
                canceled,
            )
        }
        _ => {
            let account = |status| chain.payment(status, Method::VirtualAccount, &[]);
            let done = account("DONE");
            (
                vec![
                    payment_event(account("WAITING_FOR_DEPOSIT")),
                    chain.deposit("WAITING_FOR_DEPOSIT", 0),
                    payment_event(done.clone()),
                    chain.deposit("DONE", 1),
                ],
                done,
            )
        }
    };
    Some((events, vec![ApiObject::plain(last)]))
}

/// A marketplace seller is approved and paid.
fn payout(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let seller = format!("seller_{}", ids.base62(22));
    let reference = format!("my-seller-{}", ids.digits(8));
    let metadata = json!({ "region": "seoul" });
    let approved = json!({
        "id": seller, "refSellerId": reference, "businessType": "INDIVIDUAL_BUSINESS",
        "company": { "name": "테스트 상호", "representativeName": "김토페",
                     "businessRegistrationNumber": "1234567890", "email": "seller@example.com",
                     "phone": "01000000000" },
        "individual": null,
        "account": { "bankCode": "092", "accountNumber": "123*****90123", "holderName": "김토페" },
        "status": "PARTIALLY_APPROVED", "metadata": metadata,
    });
    let paid = json!({
        "id": format!("FPA_{}", ids.digits(12)),
        "refPayoutId": format!("my-payout-{}", ids.digits(8)), "destination": seller,
        "scheduleType": "EXPRESS", "payoutDate": &local(end_sec + KST_OFFSET_SEC)[..10],
        "amount": { "currency": "KRW", "value": 5_000.0 }, "transactionDescription": "대금지급",
        "requestedAt": iso8601_kst(end_sec), "status": "COMPLETED", "error": null,
        "metadata": metadata,
    });
    vec![
        entity_event("seller.changed", "seller", approved),
        entity_event("payout.changed", "payout", paid),
    ]
}
