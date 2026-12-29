# webhook-testkit-core

The library behind [`webhook-testkit`](https://crates.io/crates/webhook-testkit), a command-line tool that tests webhook handlers. Install that crate if you want the tool.

It contains:

- signing and constant-time verification for Stripe, Paddle, Polar, Toss Payments, PortOne, Shopify, GitHub, Standard Webhooks, Clerk (Svix), Linear and ElevenLabs, always over the raw body bytes
- signed event chains for those providers (`simulate`)
- a SQLite store for captured deliveries (`CaptureStore`)
- seeded schedules of duplicated, reordered, expired and delayed deliveries (`build_chaos_schedule`)
- the envelopes of the tunnel protocol (`TunnelEnvelope`)

The API follows the needs of the tool and may change in any 0.x release.

## License

MIT
