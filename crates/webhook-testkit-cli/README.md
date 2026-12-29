# webhook-testkit

Test webhook handlers locally and in CI: capture real deliveries, send signed simulated ones, and find out what a handler does with duplicates, reordering, forgeries and crashes.

Supports Stripe, Paddle, Polar, Toss Payments, PortOne, Shopify, GitHub, Standard Webhooks, Clerk (Svix), Linear and ElevenLabs.

```sh
cargo install webhook-testkit
```

This needs Rust 1.100 or newer and a C compiler, because SQLite is built in.

## Watch what your app receives

```sh
stripe listen --forward-to localhost:4242/webhooks/stripe
webhook-testkit listen --forward http://localhost:3000 --secret whsec_...
```

## Send signed events without a provider account

```sh
webhook-testkit simulate stripe subscription-lifecycle \
  --target http://localhost:3000/webhooks/stripe --secret whsec_dev
webhook-testkit simulate --list
```

## Replay a capture as 32 concurrent copies

```sh
webhook-testkit chaos run --db webhook-testkit.db \
  --target http://localhost:3000/webhooks/stripe \
  --mode duplicate-storm --copies 32 --secret whsec_...
```

## Fail the build when a route regresses

```sh
webhook-testkit ci-gate --target "npm start" --provider stripe
```

The same gate is available as a GitHub Action:

```yaml
- uses: kjmin-dev/webhook-testkit@v0.3.0
  with:
    command: npm start
    provider: stripe
```

The [project README](https://github.com/kjmin-dev/webhook-testkit#readme) covers matching events to your Stripe API version and data, comparing what a handler stored, the stand-ins for the Stripe, Toss Payments and PortOne APIs (also for a server whose API address is fixed in its code), and receiving real webhooks through your own Cloudflare relay. Checks, options and exit codes are specified in the [design document](https://github.com/kjmin-dev/webhook-testkit/blob/main/docs/design.md).

## License

MIT
