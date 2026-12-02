# Hookloom

[한국어](README.ko.md)

Local-first webhook wiretap, self-hosted Cloudflare Workers + Durable Objects tunnel, constant-time HMAC verifier, and idempotency chaos studio.

Hookloom captures exact raw webhook payload bytes before any JSON re-serialization, verifies provider signatures (Stripe, Paddle, GitHub, Standard Webhooks / Svix) in constant time with replay-window enforcement, stress-tests local handlers with seeded chaos schedules (`DuplicateStorm`, `OutOfOrderBurst`, `ExpiredTimestampReplay`, `LatencyJitter`), and compiles multi-sample captures directly into Zod schemas and ready-to-run Vitest idempotency regression suites.

- [Wiretap, HMAC, and chaos architecture](docs/design.md) — raw-byte preservation invariants, dual-mode local + self-hosted Durable Object tunnel protocol, and chaos planner semantics.
- [Roadmap and acceptance gates](ROADMAP.md) — milestone plan and cryptographic/chaos verification targets.
- [Repository rules](AGENTS.md) — crate/package ownership, security rules, and `mise` verification commands.

## Workspace layout

| Path                   | Stack                                               | Purpose                                                                                                    |
| ---------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `crates/hookloom-core` | Rust 1.100, SQLite WAL, SHA-256, Base64             | Constant-time RFC 2104 HMAC signers/verifiers, `CaptureStore`, `TunnelEnvelope`, and seeded `ChaosPlanner` |
| `crates/hookloom-cli`  | Rust 1.100, Hyper, Tokio, Clap                      | `hookloom` single binary (`listen`, `connect`, `sign`, `chaos-plan`, `seed`)                               |
| `packages/codegen`     | TypeScript 7.1 (`tsrs`)                             | `@hookloom/codegen` multi-sample JSON -> Zod schema compiler and Vitest idempotency suite generator        |
| `apps/relay-worker`    | Cloudflare Workers, Durable Objects, TypeScript 7.1 | Self-hostable edge relay: `/ingest/:endpointId` ingress, `/connect/:endpointId` token-gated CLI WebSocket  |
| `apps/console`         | React 19, Vite 8, Tailwind v4, `@lumen-ticks/core`  | Capture vault inspector, live Zod/Vitest codegen previewer, and endpoint latency chart                     |

## Quickstart

```sh
mise trust
mise install
mise run check
```

Sign payloads, generate chaos schedules, or run the local wiretap from the CLI:

```sh
cargo run -p hookloom -- sign --provider stripe --secret whsec_dev --payload '{"id":"evt_1"}'
cargo run -p hookloom -- chaos-plan --events evt_created,evt_paid --copies 5
cargo run -p hookloom -- listen --listen 127.0.0.1:4242 --provider stripe --secret whsec_dev
```

## Receive real webhooks through your own relay

Deploy the relay Worker to your Cloudflare account and give it a token:

```sh
cd apps/relay-worker
pnpm exec wrangler deploy
openssl rand -hex 32 | tee /dev/stderr | pnpm exec wrangler secret put HOOKLOOM_RELAY_TOKEN
```

Attach the CLI with the same token and point the provider at the printed ingest URL (`https://<relay>/ingest/<endpoint>`):

```sh
export HOOKLOOM_RELAY_TOKEN=<token>
cargo run -p hookloom -- connect \
  --relay wss://hookloom-relay.<account>.workers.dev \
  --endpoint stripe-dev \
  --forward http://localhost:3000/webhooks/stripe \
  --secret whsec_...
```

Each delivery reaches your app with the exact bytes and headers the provider sent. The relay answers the provider with your app's status code, and the CLI stores the delivery, status and latency in `hookloom.db`. `--secret` is optional and only marks captures as verified; your app still does its own verification. Tunnel routes, envelopes and failure statuses are specified in [docs/design.md](docs/design.md#5-tunnel-protocol).

To run the whole path locally on workerd (relay, CLI and an HMAC-verifying target), run `mise run e2e:tunnel`.

## Chaos Studio console

```sh
pnpm dev:console
```

The console reads captures from `hookloom listen` or `hookloom connect` through a same-origin proxy to `http://127.0.0.1:4242/api/captures`; set `HOOKLOOM_API` to use another address. Without a running CLI it shows demo data.

## Schema & Vitest regression codegen

```ts
import { generateVitestIdempotencySuite, inferZodSchemaSource } from '@hookloom/codegen';

const zodSource = inferZodSchemaSource('InvoicePaidSchema', capturedPayloads);
const vitestSource = generateVitestIdempotencySuite({
  provider: 'stripe',
  eventName: 'invoice.paid',
  sampleRawBody: rawJsonString,
});
```

## License

[MIT](LICENSE)
