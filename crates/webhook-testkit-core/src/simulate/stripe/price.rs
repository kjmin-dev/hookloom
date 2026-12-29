//! What a chain is paid for. Every amount, currency and billing period in a chain comes from one
//! price, so that a handler which compares them with its own price list finds what it expects.

use std::fmt;

use serde_json::{Map, Value, json};

use super::super::SimulateError;
use super::DAY;

/// Whether a price is paid once or again and again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceType {
    OneTime,
    Recurring,
}

impl PriceType {
    /// Stripe's `type` of a price.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OneTime => "one_time",
            Self::Recurring => "recurring",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interval {
    Day,
    Week,
    Month,
    Year,
}

impl Interval {
    const ALL: [(&'static str, Self); 4] = [
        ("day", Self::Day),
        ("week", Self::Week),
        ("month", Self::Month),
        ("year", Self::Year),
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Year => "year",
        }
    }

    /// A month has 30 days here, so that a chain depends on nothing but its arguments.
    const fn seconds(self) -> i64 {
        match self {
            Self::Day => DAY,
            Self::Week => 7 * DAY,
            Self::Month => 30 * DAY,
            Self::Year => 365 * DAY,
        }
    }
}

/// How often a recurring price is billed: every `count` intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Billing {
    pub interval: Interval,
    pub count: u32,
}

/// A price of the merchant and its product, with a fixed amount per unit.
///
/// ```
/// use webhook_testkit_core::simulate::{Interval, StripePrice};
///
/// let pro = StripePrice::recurring("krw", 9_900, Interval::Month)
///     .with_id("price_1Abc")
///     .with_product("prod_1Abc", "Pro")
///     .with_metadata("plan", "pro");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripePrice {
    /// `None` for a generated ID.
    pub id: Option<String>,
    /// ISO code in lower case, as Stripe writes it.
    pub currency: String,
    /// In the smallest unit of the currency: cents, or whole won and yen.
    pub unit_amount: i64,
    /// `None` for a price that is paid once.
    pub billing: Option<Billing>,
    pub active: bool,
    pub nickname: Option<String>,
    pub lookup_key: Option<String>,
    pub tax_behavior: String,
    pub metadata: Map<String, Value>,
    pub product: StripeProduct,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeProduct {
    /// `None` for a generated ID.
    pub id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub metadata: Map<String, Value>,
}

impl StripePrice {
    /// A price that is paid once, such as for a pack of credits.
    pub fn one_time(currency: &str, unit_amount: i64) -> Self {
        Self::new(currency, unit_amount, None, "Credits")
    }

    /// The price of a subscription, billed every `interval`.
    pub fn recurring(currency: &str, unit_amount: i64, interval: Interval) -> Self {
        let billing = Billing { interval, count: 1 };
        Self::new(currency, unit_amount, Some(billing), "Pro")
    }

    fn new(currency: &str, unit_amount: i64, billing: Option<Billing>, product: &str) -> Self {
        Self {
            id: None,
            currency: currency.to_ascii_lowercase(),
            unit_amount,
            billing,
            active: true,
            nickname: None,
            lookup_key: None,
            tax_behavior: "unspecified".to_owned(),
            metadata: Map::new(),
            product: StripeProduct {
                id: None,
                name: product.to_owned(),
                description: None,
                metadata: Map::new(),
            },
        }
    }

    /// What a chain is about when the user has no price of their own to test with.
    pub fn example(kind: PriceType) -> Self {
        match kind {
            PriceType::OneTime => Self::one_time("usd", 5_000),
            PriceType::Recurring => Self::recurring("usd", 4_900, Interval::Month),
        }
    }

    #[must_use]
    pub fn with_id(mut self, id: &str) -> Self {
        self.id = Some(id.to_owned());
        self
    }

    #[must_use]
    pub fn with_product(mut self, id: &str, name: &str) -> Self {
        self.product.id = Some(id.to_owned());
        name.clone_into(&mut self.product.name);
        self
    }

    /// Adds an entry to the metadata of the price. That of the product is `product.metadata`.
    #[must_use]
    pub fn with_metadata(mut self, key: &str, value: &str) -> Self {
        self.metadata.insert(key.to_owned(), json!(value));
        self
    }

    pub const fn price_type(&self) -> PriceType {
        if self.billing.is_some() {
            PriceType::Recurring
        } else {
            PriceType::OneTime
        }
    }

    /// Reads a Price as the Stripe API returns it. With `product` expanded, the chain also has the
    /// name and the metadata of the product. `name` is what an error calls the input.
    ///
    /// Refuses what a chain could not be right about: tiers, metered usage, amounts that the
    /// customer chooses or that are not a whole number, and transformed quantities.
    pub fn parse(name: &str, json: &[u8]) -> Result<Self, SimulateError> {
        let invalid = |reason: String| SimulateError::InvalidPrice {
            name: name.to_owned(),
            reason,
        };
        let value: Value = serde_json::from_slice(json).map_err(|err| invalid(err.to_string()))?;
        Self::from_json(&value).map_err(invalid)
    }

    fn from_json(value: &Value) -> Result<Self, String> {
        if value["object"] != "price" {
            return Err(
                "it is not a Stripe Price object, as `stripe prices retrieve price_…` prints it"
                    .to_owned(),
            );
        }
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let metadata = |value: &Value| value["metadata"].as_object().cloned().unwrap_or_default();
        let given = |field: &str| !value[field].is_null();
        if given("billing_scheme") && value["billing_scheme"] != "per_unit" || given("tiers_mode") {
            return Err("prices with tiers are not supported".to_owned());
        }
        if given("custom_unit_amount") {
            return Err("prices whose amount the customer chooses are not supported".to_owned());
        }
        if given("transform_quantity") {
            return Err("prices with `transform_quantity` are not supported".to_owned());
        }
        let unit_amount = value["unit_amount"]
            .as_i64()
            .filter(|amount| *amount >= 0)
            .ok_or("it has no `unit_amount` that is a whole number")?;
        let currency = text(&value["currency"]).ok_or("it has no `currency`")?;
        let recurring = &value["recurring"];
        let billing = if recurring.is_null() {
            None
        } else {
            if recurring["usage_type"] == "metered" {
                return Err("metered prices are not supported".to_owned());
            }
            let interval = Interval::ALL
                .into_iter()
                .find(|(name, _)| recurring["interval"] == *name)
                .map(|(_, interval)| interval)
                .ok_or("its `recurring.interval` is not day, week, month or year")?;
            let count = recurring["interval_count"].as_u64().unwrap_or(1);
            Some(Billing {
                interval,
                count: u32::try_from(count)
                    .ok()
                    .filter(|count| *count > 0)
                    .ok_or("its `recurring.interval_count` is not a positive number")?,
            })
        };
        let example = Self::new(&currency, unit_amount, billing, "Pro");
        let product = &value["product"];
        Ok(Self {
            id: Some(text(&value["id"]).ok_or("it has no `id`")?),
            active: value["active"].as_bool().unwrap_or(true),
            nickname: text(&value["nickname"]),
            lookup_key: text(&value["lookup_key"]),
            tax_behavior: text(&value["tax_behavior"]).unwrap_or(example.tax_behavior),
            metadata: metadata(value),
            product: StripeProduct {
                // An ID, or the product itself when it is expanded.
                id: text(product).or_else(|| text(&product["id"])),
                name: text(&product["name"]).unwrap_or(example.product.name),
                description: text(&product["description"]),
                metadata: metadata(product),
            },
            ..example
        })
    }

    /// The length of one billing period.
    pub(super) fn period(&self) -> i64 {
        self.billing.map_or(0, |billing| {
            billing.interval.seconds() * i64::from(billing.count)
        })
    }

    /// How an invoice describes the subscription: `1 × Pro (at $49.00 / month)`.
    pub(super) fn line_description(&self) -> String {
        let amount = Money(self.unit_amount, &self.currency);
        let name = &self.product.name;
        match self.billing {
            None => name.clone(),
            Some(Billing { interval, count: 1 }) => {
                format!("1 × {name} (at {amount} / {})", interval.as_str())
            }
            Some(Billing { interval, count }) => {
                format!(
                    "1 × {name} (at {amount} every {count} {}s)",
                    interval.as_str()
                )
            }
        }
    }
}

/// An amount as Stripe writes it for people, such as `$1,049.00` or `₩9,900`.
struct Money<'a>(i64, &'a str);

impl fmt::Display for Money<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// From <https://docs.stripe.com/currencies#zero-decimal>. The list there also has the
        /// Ugandan shilling, but its amounts are written with two decimals all the same.
        const WHOLE: [&str; 15] = [
            "bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "vnd", "vuv",
            "xaf", "xof", "xpf",
        ];
        let Self(amount, currency) = *self;
        let (whole, cents) = if WHOLE.contains(&currency) {
            (amount, None)
        } else {
            (amount / 100, Some(amount % 100))
        };
        match currency {
            "usd" => f.write_str("$")?,
            "eur" => f.write_str("€")?,
            "gbp" => f.write_str("£")?,
            "jpy" => f.write_str("¥")?,
            "krw" => f.write_str("₩")?,
            other => write!(f, "{} ", other.to_ascii_uppercase())?,
        }
        let whole = whole.to_string();
        for (i, digit) in whole.chars().enumerate() {
            if i > 0 && (whole.len() - i).is_multiple_of(3) {
                f.write_str(",")?;
            }
            write!(f, "{digit}")?;
        }
        if let Some(cents) = cents {
            write!(f, ".{cents:02}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_amounts_as_people_read_them() {
        for (amount, currency, expected) in [
            (4_900, "usd", "$49.00"),
            (104_905, "usd", "$1,049.05"),
            (9_900, "krw", "₩9,900"),
            (1_234_567, "jpy", "¥1,234,567"),
            (4_900, "chf", "CHF 49.00"),
            (500, "ugx", "UGX 5.00"),
            (5, "eur", "€0.05"),
        ] {
            assert_eq!(Money(amount, currency).to_string(), expected);
        }
    }

    #[test]
    fn reads_a_price_as_stripe_returns_it() {
        let mut price = json!({
            "id": "price_1", "object": "price", "active": true, "billing_scheme": "per_unit",
            "created": 1_700_000_000, "currency": "krw", "custom_unit_amount": null,
            "livemode": true, "lookup_key": "pro_monthly", "metadata": { "plan": "pro" },
            "nickname": "Pro", "product": "prod_1",
            "recurring": { "interval": "month", "interval_count": 3, "usage_type": "licensed" },
            "tax_behavior": "inclusive", "tiers_mode": null, "transform_quantity": null,
            "type": "recurring", "unit_amount": 29_700, "unit_amount_decimal": "29700",
        });
        let parse = |value: &Value| StripePrice::parse("p.json", value.to_string().as_bytes());
        let read = parse(&price).expect("price");
        assert_eq!(read.id.as_deref(), Some("price_1"));
        assert_eq!(read.price_type(), PriceType::Recurring);
        assert_eq!(read.period(), 90 * DAY);
        assert_eq!(read.metadata["plan"], "pro");
        assert_eq!(read.product.id.as_deref(), Some("prod_1"));
        assert_eq!(
            read.line_description(),
            "1 × Pro (at ₩29,700 every 3 months)"
        );

        price["product"] = json!({ "id": "prod_1", "object": "product", "name": "Pro 3개월",
                                   "metadata": { "seats": "5" } });
        let read = parse(&price).expect("expanded");
        assert_eq!(read.product.name, "Pro 3개월");
        assert_eq!(read.product.metadata["seats"], "5");

        price["recurring"] = Value::Null;
        assert_eq!(
            parse(&price).expect("one-time").price_type(),
            PriceType::OneTime
        );
    }

    #[test]
    fn refuses_prices_that_a_chain_would_get_wrong() {
        let price = json!({ "id": "price_1", "object": "price", "currency": "usd",
                            "unit_amount": 100, "recurring": { "interval": "month" } });
        for (field, value, reason) in [
            ("object", json!("plan"), "not a Stripe Price"),
            ("billing_scheme", json!("tiered"), "tiers"),
            ("custom_unit_amount", json!({ "minimum": 1 }), "chooses"),
            (
                "transform_quantity",
                json!({ "divide_by": 10 }),
                "transform_quantity",
            ),
            // `unit_amount_decimal` has a fraction of a cent then.
            ("unit_amount", Value::Null, "whole number"),
            ("currency", Value::Null, "currency"),
            ("id", Value::Null, "`id`"),
            (
                "recurring",
                json!({ "interval": "month", "usage_type": "metered" }),
                "metered",
            ),
            ("recurring", json!({ "interval": "decade" }), "interval"),
        ] {
            let mut bad = price.clone();
            bad[field] = value;
            let err = StripePrice::parse("p.json", bad.to_string().as_bytes())
                .expect_err(field)
                .to_string();
            assert!(err.contains("p.json") && err.contains(reason), "{err}");
        }
        assert!(StripePrice::parse("p.json", b"[").is_err());
    }
}
