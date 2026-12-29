# Webhook Testkit

[한국어](README.ko.md)

Local-first webhook wiretap, self-hosted Cloudflare Workers + Durable Objects tunnel, constant-time HMAC verifier, and idempotency chaos studio.

Webhook Testkit captures exact raw webhook payload bytes before any JSON re-serialization, verifies provider signatures (Stripe, Paddle, Polar, Toss Payments, PortOne, Shopify, GitHub, Standard Webhooks, Clerk / Svix, Linear, ElevenLabs) in constant time with replay-window enforcement, fires realistic signed provider event chains offline (`webhook-testkit simulate`), stress-tests local handlers with seeded chaos schedules (`DuplicateStorm`, `OutOfOrderBurst`, `ExpiredTimestampReplay`, `LatencyJitter`), and compiles multi-sample captures directly into Zod schemas and ready-to-run Vitest idempotency regression suites.

- [Wiretap, HMAC, and chaos architecture](docs/design.md) — raw-byte preservation invariants, dual-mode local + self-hosted Durable Object tunnel protocol, and chaos planner semantics.
- [Roadmap and acceptance gates](ROADMAP.md) — milestone plan and cryptographic/chaos verification targets.
- [Repository rules](AGENTS.md) — crate/package ownership, security rules, and `mise` verification commands.

## Workspace layout

| Path                          | Stack                                               | Purpose                                                                                                                           |
| ----------------------------- | --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `crates/webhook-testkit-core` | Rust 1.100, SQLite WAL, SHA-256, Base64             | Constant-time RFC 2104 HMAC signers/verifiers, `CaptureStore`, `TunnelEnvelope`, and seeded `ChaosPlanner`                        |
| `crates/webhook-testkit-cli`  | Rust 1.100, Hyper, Tokio, Clap                      | `webhook-testkit` single binary (`listen`, `connect`, `simulate`, `chaos plan`, `chaos run`, `ci-gate`, `export`, `sign`, `seed`) |
| `packages/codegen`            | TypeScript 7.1 (`tsrs`)                             | `@webhook-testkit/codegen` multi-sample JSON -> Zod schema compiler and Vitest idempotency suite generator                        |
| `apps/relay-worker`           | Cloudflare Workers, Durable Objects, TypeScript 7.1 | Self-hostable edge relay: `/ingest/:endpointId` ingress, `/connect/:endpointId` token-gated CLI WebSocket                         |
| `apps/console`                | React 19, Vite 8, Tailwind v4, `@lumen-ticks/core`  | Capture vault inspector, payload editor with re-signed replay, live Zod/Vitest codegen previewer, and endpoint latency chart      |

## Quickstart

```sh
cargo install webhook-testkit
```

This needs Rust 1.100 or newer and a C compiler, because SQLite is built in. In a checkout of this repository, run `mise trust && mise install` once and use `cargo run -p webhook-testkit --` in place of `webhook-testkit`; `mise run check` runs every check.

Sign payloads, generate chaos schedules, or run the local wiretap from the CLI:

```sh
webhook-testkit sign --provider stripe --secret whsec_dev --payload '{"id":"evt_1"}'
webhook-testkit chaos plan --events evt_created,evt_paid --copies 5
webhook-testkit listen --listen 127.0.0.1:4242 --secret whsec_dev
```

`listen` and `connect` detect the provider from the signature header unless `--provider` is given, and record unsigned or unrecognized deliveries too (provider `unknown`), with their HTTP method and path.

## Watch the webhooks your app receives locally

Put the wiretap between the Stripe CLI (or any local sender) and your app:

```sh
stripe listen --forward-to localhost:4242/webhooks/stripe
webhook-testkit listen --forward http://localhost:3000 --secret whsec_...
```

Your app gets the exact bytes and headers, Stripe gets your app's answer, and every delivery is kept in `webhook-testkit.db` for the console and `chaos run`. `--secret` is the one `stripe listen` prints, and is only used to mark captures as verified. No relay and no Cloudflare account are needed.

Other providers have a tool that delivers test events to a local address too. Point it at the wiretap instead of your app:

| Provider | Command                                                                                                                                        | `--secret` for `listen`              |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| Polar    | `polar webhook listen http://localhost:4242/webhooks/polar`, then `polar webhook trigger order.paid`                                           | The one it prints (`--print-secret`) |
| GitHub   | `gh webhook forward --repo=OWNER/REPO --events=push --url=http://localhost:4242/webhooks/github --secret=dev` (extension `cli/gh-webhook`)     | The one you give it                  |
| Shopify  | `shopify app webhook trigger --topic=orders/create --api-version=2026-10 --address=http://localhost:4242/webhooks/shopify --client-secret=dev` | The one you give it                  |

Paddle's simulator, the PortOne console and Toss Payments send to public addresses only. Receive those through a relay.

## Receive real webhooks through your own relay

Deploy the relay Worker to your Cloudflare account and give it a token:

```sh
cd apps/relay-worker
pnpm exec wrangler deploy
openssl rand -hex 32 | tee /dev/stderr | pnpm exec wrangler secret put WEBHOOK_TESTKIT_RELAY_TOKEN
```

Attach the CLI with the same token and point the provider at the printed ingest URL (`https://<relay>/ingest/<endpoint>`):

```sh
export WEBHOOK_TESTKIT_RELAY_TOKEN=<token>
webhook-testkit connect \
  --relay wss://webhook-testkit-relay.<account>.workers.dev \
  --endpoint stripe-dev \
  --forward http://localhost:3000/webhooks/stripe \
  --secret whsec_...
```

Each delivery reaches your app with the exact bytes and headers the provider sent. The relay answers the provider with your app's status code, and the CLI stores the delivery, status and latency in `webhook-testkit.db`. `--secret` is optional and only marks captures as verified; your app still does its own verification. `--forward` also accepts `https://`; add `--forward-ca dev-ca.pem` when the local server uses a self-signed or mkcert certificate. Tunnel routes, envelopes and failure statuses are specified in [docs/design.md](docs/design.md#5-tunnel-protocol).

To run the whole path locally on workerd (relay, CLI and an HMAC-verifying target), run `mise run e2e:tunnel`.

For PortOne, add `--provider portone`: its deliveries look like any Standard Webhooks sender's.

## Simulate provider event chains offline

Fire a realistic, signed event chain at your handler without any provider account:

```sh
webhook-testkit simulate stripe subscription-lifecycle \
  --target http://localhost:3000/webhooks/stripe --secret whsec_dev
webhook-testkit simulate --list
```

Each chain shares its customer, subscription, order or issue IDs across events, carries the provider's own metadata headers, and is signed over the exact bytes when it is sent. Scenarios cover subscriptions with renewals, failed payments and cancellations (Stripe, Paddle, Polar), one-time payments, saved cards, refunds and disputes (Stripe), card payments, virtual accounts and refunds (Toss Payments, PortOne), orders and product changes (Shopify), pull requests (GitHub), and more for Standard Webhooks, Clerk, Linear and ElevenLabs. The command exits `3` if any delivery is not answered with a 2xx. `--dry-run` prints the signed requests, `--seed` and `--at` make the bytes reproducible, and `--db webhook-testkit.db` records the chain so `chaos run` can replay it. Details are in [docs/design.md](docs/design.md#7-offline-provider-simulation).

Make Stripe events match your backend, so that it finds the user and the price it looks up:

```sh
webhook-testkit simulate stripe subscription-lifecycle \
  --target http://localhost:3000/webhooks/stripe --secret whsec_dev \
  --api-version 2025-02-24.acacia \
  --price price.json \
  --set checkout.session.completed:data.object.client_reference_id=user_1
```

`--api-version` defaults to `2026-12-16.endive`. Use the version your SDK is pinned to: the Go and .NET SDKs reject events from another release train. `--price` is a Price object as `stripe prices retrieve price_1Abc` prints it: every event and the stand-in for the API then have its ID, amount, currency, billing period and metadata. To change only the amount, use `--amount 9900 --currency krw`; to change only the ID, `--id price=price_1Abc`. If your handler fetches objects from Stripe, add `--api` and point your SDK at `http://127.0.0.1:12111`.

Toss Payments and PortOne tell you to look a payment up before you trust its amount. `--api` answers those requests too, and the payment can be for an order in your database:

```sh
webhook-testkit simulate tosspayments virtual-account \
  --target http://localhost:3000/webhooks/tosspayments --secret <security key> \
  --api --order-id order-2026-0001 --amount 42000
```

For events the scenarios do not cover, send real ones of any provider with `--fixture events.json`. `webhook-testkit export` writes such a file from your captures, and the output of `stripe events list`, `paddle simulation-run-events list … -o json` and [others](docs/design.md#7-offline-provider-simulation) is read as it is.

## Replay captures under chaos

Replay what you captured at your handler and fail when it is not idempotent:

```sh
webhook-testkit chaos run --db webhook-testkit.db \
  --target http://localhost:3000/webhooks/stripe \
  --mode duplicate-storm --copies 32 --secret whsec_...
```

The exact captured bytes are re-signed with `--secret` at the current timestamp and released through a barrier, so all copies of an event arrive together. Responses are diffed per event: a 5xx, different statuses, or different bodies across copies (a new order ID per copy, for example) are findings, and the command exits `3`. A handler that answers only the first copy differently, such as with `{"duplicate":true}` for the rest, gets a warning. Replays keep the captured HTTP method, and a `--target` that is only an origin (`http://localhost:3000`) sends each replay to the path it was originally delivered to. Other modes are `out-of-order`, `expired-timestamp` (fails if a 15-minute-old signature is accepted) and `latency-jitter`; `--json` prints the full report. Modes, findings and exit codes are specified in [docs/design.md](docs/design.md#6-chaos-replay-executor).

## Fail the build when a webhook route regresses

Add the gate to a GitHub Actions job, after your install and build steps:

```yaml
- uses: kjmin-dev/webhook-testkit@v0.2.0
  with:
    command: npm start
    provider: stripe
```

It starts your server and sends signed, simulated Stripe events to `http://localhost:3000/webhooks/stripe`: in order, as concurrent duplicates, out of order, expired, tampered with, and unsigned. The step fails when the route crashes, answers copies of one event differently, or accepts a forgery. Your server receives the signing secret as `STRIPE_WEBHOOK_SECRET`; set `url` and `secret-env` if yours differ. Pin a release tag or a commit SHA instead of `main` to keep builds reproducible.

If your handler looks up its own data, put that data into the events. All of these are optional, and one per line:

```yaml
api-version: 2025-02-24.acacia
prices: test/fixtures/price.json
set: |
  checkout.session.completed:data.object.client_reference_id=user_1
  customer.subscription.*:data.object.metadata.userId=user_1
fixtures: test/fixtures/recorded.json
# Send only what your endpoint is registered for.
events: |
  checkout.session.completed
  customer.subscription.*
  invoice.paid
  charge.refunded
```

`scenarios` picks the chains to send; by default all of the provider's are. If your handler rejects an event on purpose until what it is about has arrived, set `redeliver: true`.

Most handlers answer `{"received":true}` whatever happens. Give the gate a command that prints what yours stored, and it compares that instead: duplicates, reordering, two events for one change and crashes must all leave the same data as one delivery in order.

```yaml
state: psql "$DATABASE_URL" -Atc "select id, status from subscriptions union all select invoice_id, amount::text from credits"
# Also kill the server while it handles an event, restart it, and redeliver.
crash-points: 3
# If a worker does the writing, say how to tell that it is done.
settle: test "$(redis-cli llen webhooks)" = 0
```

If your handler fetches objects from Stripe, let the gate run an API that knows the simulated ones, and pass its address (`STRIPE_API_BASE`) to your SDK:

```yaml
api: true
```

```js
const api = process.env.STRIPE_API_BASE && new URL(process.env.STRIPE_API_BASE);
const stripe = new Stripe(key, api ? { host: api.hostname, port: api.port, protocol: 'http' } : {});
```

If the address of the API is fixed in your code, use `api-proxy: true` instead. The gate then gives your server an HTTPS proxy and a certificate for this run that lead `api.stripe.com` to the simulated one. This works with most HTTP clients on Linux, but not with those that bring their own root certificates, such as reqwest with `rustls-tls-webpki-roots`; the report tells you when yours is one of them. See [which clients work](docs/design.md#9-ci-gate).

It also fails this API during each event, to see whether a retry finishes the work.

A payment webhook is about an order that already exists. `prepare` creates the orders before each check, from the JSON it reads on its standard input:

```yaml
command: npm start
provider: portone # or tosspayments
api: true # your server gets PORTONE_API_BASE or TOSSPAYMENTS_API_BASE
amount: 42000
prepare: node test/create-orders.mjs
```

```js
// test/create-orders.mjs
for (const { objects } of JSON.parse(await new Response(process.stdin).text())) {
  for (const payment of objects) {
    if (payment.amount) await db.createOrder(payment.id, payment.amount.total);
    // Toss Payments: payment.orderId, payment.totalAmount
  }
}
```

A handler that lets the last event to arrive win fails like this:

```
FAIL  out-of-order       12 events, reversed and then shuffled within their scenario
      [state_divergence] subscription-lifecycle: the reverse order left another state than one delivery in order (- expected, + found):
          - <sub_1>|active
          + <sub_1>|incomplete
```

For rules of your own, `assert` runs a command that fails when the data is wrong.

The same check runs anywhere:

```sh
webhook-testkit ci-gate --target "npm start" --provider stripe
```

The checks, options and exit codes are specified in [docs/design.md](docs/design.md#9-ci-gate).

## Chaos Studio console

```sh
pnpm dev:console
```

The console talks to `webhook-testkit listen` or `webhook-testkit connect` through a same-origin proxy to `http://127.0.0.1:4242`; set `WEBHOOK_TESTKIT_API` to use another address. Without a running CLI it shows demo data.

Select a capture to edit its body and replay it at your local handler:

- **Re-sign with the dev secret** computes a valid signature over the edited bytes, dated now. The CLI signs with its own `--secret`, which never reaches the browser.
- **Keep the captured signature** sends the original headers, so your handler should reject the edited body.

The editor shows what changed, whether the request went out with a valid signature, and how the handler answered. Replays go only to loopback addresses or the `--forward` origin, and are not added to the capture vault. The API is specified in [docs/design.md](docs/design.md#8-edit-re-sign-and-replay).

## Schema & Vitest regression codegen

```ts
import { generateVitestIdempotencySuite, inferZodSchemaSource } from '@webhook-testkit/codegen';

const zodSource = inferZodSchemaSource('InvoicePaidSchema', capturedPayloads);
const vitestSource = generateVitestIdempotencySuite({
  provider: 'stripe',
  eventName: 'invoice.paid',
  sampleRawBody: rawJsonString,
});
```

The suite sends the captured event to your running handler, freshly signed for its provider: once, as concurrent copies, changed after signing, unsigned, and with an old signature. Run it with `WEBHOOK_URL` and `WEBHOOK_SECRET` set. Responses cannot show a second write, so fill in its `countEffects()` with a query against your database; until then that test is reported as skipped.

## License

[MIT](LICENSE)
