//! Shopify deliveries: classic webhooks, which carry the whole REST resource, and Events, which say
//! what changed. Orders have every field of the sample payloads for API version `2026-10`.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Ids, Spec, compact, headers, spec};
use crate::time::{iso8601_ms, local};

/// The latest stable version on 29 December 2026.
const API_VERSION: &str = "2026-10";
const SHOP: &str = "acme-dev.myshopify.com";
const PRICE: &str = "29.00";
const TOTAL: &str = "58.00";

fn delivery(
    ids: &mut Ids,
    topic: &str,
    ts: i64,
    event_id: &str,
    body: &Value,
) -> (BTreeMap<String, String>, Vec<u8>) {
    (
        headers(&[
            ("content-type", "application/json".to_owned()),
            ("user-agent", "Shopify-Captain-Hook".to_owned()),
            ("x-shopify-api-version", API_VERSION.to_owned()),
            ("x-shopify-event-id", event_id.to_owned()),
            ("x-shopify-shop-domain", SHOP.to_owned()),
            ("x-shopify-topic", topic.to_owned()),
            ("x-shopify-triggered-at", format!("{}.000000Z", local(ts))),
            ("x-shopify-webhook-id", ids.uuid()),
        ]),
        compact(body),
    )
}

/// Resources are dated in the time zone of the shop.
fn shop_time(ts: i64) -> String {
    format!("{}-05:00", local(ts - 5 * 3_600))
}

fn money(amount: &str) -> Value {
    let money = json!({ "amount": amount, "currency_code": "USD" });
    json!({ "shop_money": money, "presentment_money": money })
}

struct Order {
    id: u64,
    line_item: u64,
    product: u64,
    variant: u64,
    customer: u64,
    fulfillment: u64,
    shipping_line: u64,
    number: u64,
    token: String,
    created: i64,
}

impl Order {
    fn new(ids: &mut Ids, created: i64) -> Self {
        let mut id = |base: u64| base + ids.next() % 900_000_000_000;
        Self {
            id: id(5_000_000_000_000),
            line_item: id(13_000_000_000_000),
            product: id(8_000_000_000_000),
            variant: id(44_000_000_000_000),
            customer: id(7_000_000_000_000),
            fulfillment: id(4_000_000_000_000),
            shipping_line: id(3_000_000_000_000),
            number: 1_000 + ids.next() % 9_000,
            token: ids.hex(32),
            created,
        }
    }

    fn address() -> Value {
        json!({
            "first_name": "Kim", "address1": "123 Main Street", "phone": null, "city": "New York",
            "zip": "10001", "province": "New York", "country": "United States",
            "last_name": "Lee", "address2": null, "company": null, "latitude": null,
            "longitude": null, "name": "Kim Lee", "country_code": "US", "province_code": "NY",
        })
    }

    fn customer(&self) -> Value {
        let mut address = json!({ "id": self.customer + 1, "customer_id": self.customer });
        for (field, value) in Self::address().as_object().into_iter().flatten() {
            if !matches!(field.as_str(), "latitude" | "longitude") {
                address[field.as_str()] = value.clone();
            }
        }
        address["country_name"] = json!("United States");
        address["default"] = json!(true);
        json!({
            "id": self.customer, "created_at": shop_time(self.created),
            "updated_at": shop_time(self.created), "first_name": "Kim", "last_name": "Lee",
            "state": "disabled", "note": null, "verified_email": true, "multipass_identifier": null,
            "tax_exempt": false, "email": "kim@example.com", "phone": null, "currency": "USD",
            "tax_exemptions": [],
            "admin_graphql_api_id": format!("gid://shopify/Customer/{}", self.customer),
            "default_address": address,
        })
    }

    fn line_item(&self, fulfilled: bool) -> Value {
        json!({
            "id": self.line_item,
            "admin_graphql_api_id": format!("gid://shopify/LineItem/{}", self.line_item),
            "attributed_staffs": [], "current_quantity": 2,
            "fulfillable_quantity": if fulfilled { 0 } else { 2 }, "fulfillment_service": "manual",
            "fulfillment_status": fulfilled.then_some("fulfilled"), "gift_card": false,
            "grams": 350, "name": "Webhook Mug", "price": PRICE, "price_set": money(PRICE),
            "product_exists": true, "product_id": self.product, "properties": [], "quantity": 2,
            "requires_shipping": true, "sales_line_item_group_id": null, "selling_plan_id": null,
            "sku": "MUG-01", "taxable": true, "title": "Webhook Mug", "total_discount": "0.00",
            "total_discount_set": money("0.00"), "variant_id": self.variant,
            "variant_inventory_management": "shopify", "variant_title": null, "vendor": "Acme",
            "tax_lines": [], "duties": [], "discount_allocations": [],
        })
    }

    fn fulfillment(&self, ts: i64) -> Value {
        let tracking = "1Z999AA10123456784";
        let url =
            format!("https://www.ups.com/WebTracking?loc=en_US&requester=ST&trackNums={tracking}");
        // An order's line items have these fields, a fulfillment's do not.
        let mut item = self.line_item(true);
        if let Some(fields) = item.as_object_mut() {
            for absent in [
                "attributed_staffs",
                "current_quantity",
                "sales_line_item_group_id",
                "selling_plan_id",
            ] {
                fields.shift_remove(absent);
            }
        }
        json!({
            "id": self.fulfillment, "order_id": self.id, "status": "success",
            "created_at": shop_time(ts), "service": "manual", "updated_at": shop_time(ts),
            "tracking_company": "UPS", "shipment_status": null, "location_id": null,
            "origin_address": null, "email": "kim@example.com", "destination": Self::address(),
            "line_items": [item], "tracking_number": tracking, "tracking_numbers": [tracking],
            "tracking_url": url, "tracking_urls": [url], "receipt": {},
            "name": format!("#{}.1", self.number),
            "admin_graphql_api_id": format!("gid://shopify/Fulfillment/{}", self.fulfillment),
        })
    }

    /// `fulfilled` is when it was shipped.
    fn order(&self, ts: i64, financial: &str, fulfilled: Option<i64>) -> Value {
        let zero = money("0.00");
        let total = money(TOTAL);
        json!({
            "id": self.id, "admin_graphql_api_id": format!("gid://shopify/Order/{}", self.id),
            "app_id": 580_111, "browser_ip": null, "buyer_accepts_marketing": false,
            "cancel_reason": null, "cancelled_at": null, "cart_token": null, "checkout_token": null,
            "client_details": null, "closed_at": null, "confirmation_number": null,
            "confirmed": true, "contact_email": "kim@example.com",
            "created_at": shop_time(self.created), "currency": "USD",
            "current_shipping_price_set": zero, "current_subtotal_price": TOTAL,
            "current_subtotal_price_set": total, "current_total_additional_fees_set": null,
            "current_total_discounts": "0.00", "current_total_discounts_set": zero,
            "current_total_duties_set": null, "current_total_price": TOTAL,
            "current_total_price_set": total, "current_total_tax": "0.00",
            "current_total_tax_set": zero, "customer_locale": "en", "device_id": null,
            "discount_codes": [], "duties_included": false, "email": "kim@example.com",
            "estimated_taxes": false, "financial_status": financial,
            "fulfillment_status": fulfilled.map(|_| "fulfilled"), "landing_site": null,
            "landing_site_ref": null, "location_id": null, "merchant_business_entity_id": null,
            "merchant_of_record_app_id": null, "name": format!("#{}", self.number), "note": null,
            "note_attributes": [], "number": self.number - 1_000, "order_number": self.number,
            "order_status_url": format!("https://{SHOP}/orders/{}/authenticate?key=dev", self.token),
            "original_total_additional_fees_set": null, "original_total_duties_set": null,
            "payment_gateway_names": ["bogus"], "phone": null, "po_number": null,
            "presentment_currency": "USD", "processed_at": shop_time(self.created),
            "reference": null, "referring_site": null, "source_identifier": null,
            "source_name": "web", "source_url": null, "subtotal_price": TOTAL,
            "subtotal_price_set": total, "tags": "", "tax_exempt": false, "tax_lines": [],
            "taxes_included": false, "test": true, "token": self.token,
            "total_cash_rounding_payment_adjustment_set": zero,
            "total_cash_rounding_refund_adjustment_set": zero, "total_discounts": "0.00",
            "total_discounts_set": zero, "total_line_items_price": TOTAL,
            "total_line_items_price_set": total,
            "total_outstanding": if financial == "paid" { "0.00" } else { TOTAL },
            "total_price": TOTAL, "total_price_set": total, "total_shipping_price_set": zero,
            "total_tax": "0.00", "total_tax_set": zero, "total_tip_received": "0.00",
            "total_weight": 700, "updated_at": shop_time(ts), "user_id": null,
            "billing_address": Self::address(), "customer": self.customer(),
            "discount_applications": [],
            "fulfillments": fulfilled.map_or_else(|| json!([]), |at| json!([self.fulfillment(at)])),
            "line_items": [self.line_item(fulfilled.is_some())], "payment_terms": null,
            "refunds": [], "shipping_address": Self::address(),
            "shipping_lines": [{
                "id": self.shipping_line, "carrier_identifier": null, "code": "Standard",
                "current_discounted_price_set": zero, "discounted_price": "0.00",
                "discounted_price_set": zero, "is_removed": false, "phone": null, "price": "0.00",
                "price_set": zero, "requested_fulfillment_service_id": null, "source": "shopify",
                "title": "Standard", "tax_lines": [], "discount_allocations": [],
            }],
            "returns": [], "line_item_groups": [],
        })
    }
}

fn event(topic: &'static str, event_id: &str, body: Value) -> Spec {
    let event_id = event_id.to_owned();
    spec(topic, move |ids, ts| {
        delivery(ids, topic, ts, &event_id, &body)
    })
}

pub(super) fn order_lifecycle(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let start = end_sec - 3;
    let order = Order::new(ids, start);
    let shipped = Some(start + 2);
    // One merchant action (fulfilling the order) emits both deliveries: they share an event ID.
    let [created, paid, fulfilled] = [ids.uuid(), ids.uuid(), ids.uuid()];
    vec![
        event(
            "orders/create",
            &created,
            order.order(start, "pending", None),
        ),
        event("orders/paid", &paid, order.order(start + 1, "paid", None)),
        event(
            "fulfillments/create",
            &fulfilled,
            order.fulfillment(start + 2),
        ),
        event(
            "orders/fulfilled",
            &fulfilled,
            order.order(start + 3, "paid", shipped),
        ),
    ]
}

/// A subscription to `Product` with `triggers = ["product.title", "product.variants.price"]`.
pub(super) fn product_events(ids: &mut Ids) -> Vec<Spec> {
    const HANDLE: &str = "product-updates";
    let product = 8_000_000_000_000 + ids.next() % 900_000_000_000;
    let variant = 44_000_000_000_000 + ids.next() % 900_000_000_000;
    let product_gid = format!("gid://shopify/Product/{product}");
    let variant_gid = format!("gid://shopify/ProductVariant/{variant}");
    let product_path = format!("product[id: '{product_gid}']");
    let variant_path = format!("{product_path}.variants[id: '{variant_gid}']");
    let both = json!({ "productId": product_gid, "variantsId": variant_gid });
    let change = |name: &'static str, action: &'static str, changed: Value, variables: Value| {
        let mut fields = json!({ "added": [], "updated": [], "removed": [] });
        for (kind, paths) in changed.as_object().into_iter().flatten() {
            fields[kind.as_str()] = paths.clone();
        }
        let body = json!({
            "topic": "Product", "action": action, "handle": HANDLE, "fields_changed": fields,
            "query_variables": variables,
        });
        spec(name, move |ids, ts| {
            (
                headers(&[
                    ("content-type", "application/json".to_owned()),
                    ("shopify-action", action.to_owned()),
                    ("shopify-api-version", API_VERSION.to_owned()),
                    ("shopify-handle", HANDLE.to_owned()),
                    ("shopify-shop-domain", SHOP.to_owned()),
                    ("shopify-topic", "Product".to_owned()),
                    ("shopify-triggered-at", iso8601_ms(ts)),
                    ("shopify-webhook-id", ids.uuid()),
                    ("user-agent", "Shopify-Captain-Hook".to_owned()),
                ]),
                compact(&body),
            )
        })
    };
    let only_product = json!({ "productId": product_gid });
    vec![
        change(
            "Product.create",
            "create",
            json!({ "added": [product_path] }),
            only_product.clone(),
        ),
        change(
            "Product.update",
            "update",
            json!({ "updated": [format!("{variant_path}.price")] }),
            both,
        ),
        change(
            "Product.update",
            "update",
            json!({ "updated": [format!("{product_path}.title")] }),
            only_product.clone(),
        ),
        change(
            "Product.delete",
            "delete",
            json!({ "removed": [product_path] }),
            only_product,
        ),
    ]
}
