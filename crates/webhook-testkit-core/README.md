# webhook-testkit-core

The library behind [`webhook-testkit`](https://crates.io/crates/webhook-testkit), a command-line tool that tests webhook handlers. Install that crate if you want the tool.

It contains:

- signing and constant-time verification for Stripe, Paddle, Polar, Toss Payments, PortOne, Shopify, GitHub, Standard Webhooks, Clerk (Svix), Linear and ElevenLabs, always over the raw body bytes
- signed event chains for those providers (`simulate`)
- seeded schedules of duplicated, reordered, expired and delayed deliveries (`build_chaos_schedule`)
- the envelopes of the tunnel protocol (`TunnelEnvelope`)
- a SQLite store for captured deliveries (`CaptureStore`), with the feature `capture-store`

## In your tests

```toml
[dev-dependencies]
webhook-testkit-core = "0.3"
```

```rust
use webhook_testkit_core::Provider;
use webhook_testkit_core::simulate::{ScenarioOptions, build_scenario};

let options = ScenarioOptions { end_sec: 1_800_000_000, ..ScenarioOptions::default() };
for event in build_scenario(Provider::Stripe, "subscription-lifecycle", &options)? {
    let (headers, body) = event.signed_at(Provider::Stripe, "whsec_dev", 1_800_000_000)?;
    // Call your handler with these headers and exactly these bytes.
}
```

- **SQLite is opt-in.** `capture-store` builds SQLite from source. Leave it off if you only sign and simulate: it needs a C compiler, and Cargo refuses two versions of `libsqlite3-sys` in one project, so it can conflict with `sqlx` or `diesel`.
- **`serde_json` keeps the order of keys in your tests.** This crate turns on `serde_json/preserve_order`, and Cargo then uses it for every crate of a test build. `serde_json::Value` objects keep their insertion order in `cargo test`, but are sorted in a normal build of your product. Do not let a test depend on the order in which a `Value` is written, for example by comparing a hash of it. `webhook-testkit ci-gate` runs your real binary and is not affected.

The API follows the needs of the tool and may change in any 0.x release.

## License

MIT
