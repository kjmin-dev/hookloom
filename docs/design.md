# Hookloom wiretap, tunnel, and chaos engine design

## 1. Design verdicts

| Approach                                                                                         | Verdict      | Rationale                                                                                                 |
| ------------------------------------------------------------------------------------------------ | ------------ | --------------------------------------------------------------------------------------------------------- |
| Mandatory proprietary SaaS tunnel account for local webhook testing                              | Rejected     | Leaks production customer payloads to third parties and blocks air-gapped CI                              |
| Parse webhook body as JSON before forwarding through tunnel                                      | Rejected     | Alters whitespace/key order and breaks every downstream `Stripe-Signature` / `Paddle-Signature` check     |
| Dual-mode local Rust daemon + optional self-hosted Cloudflare DO relay carrying Base64 raw bytes | Adopted      | Works 100% offline for simulation/chaos and deploys to the user's own Cloudflare edge in one command      |
| Single-sample TypeScript type generation                                                         | Insufficient | Misses nullable fields and optional keys across event variants; merge ASTs across $N$ captured deliveries |

## 2. Core principles

1. **Byte-exact payload custody.** From edge ingress (`Uint8Array` -> `bodyBase64`) through SQLite `raw_body BLOB` to local replay, every byte received on the socket reaches the target handler unchanged.
2. **Idempotency is tested under adversarial schedules, not happy paths.** Production webhook bugs happen when `subscription.updated` arrives 20 ms before `subscription.created`, or when a gateway timeout triggers 5 concurrent retries. `ChaosPlanner` turns those failure modes into deterministic, seeded replay plans.
3. **Capture-to-test loop closure.** Inspecting a webhook in the console is half the job; `@hookloom/codegen` emits both the merged Zod validator and the Vitest idempotency test file in one step.

## 3. Architecture

```
External Webhook Sender (Stripe / Paddle / GitHub)
        │ HTTPS POST /ingest/:endpointId (exact bytes)
        ▼
Self-Hosted Cloudflare Worker + Durable Object (apps/relay-worker)
        │ WebSocket TunnelEnvelope (body_base64 + headers)
        ▼
Local `hookloom` Daemon (Rust + SQLite WAL CaptureStore)
        ├──▶ Constant-time HMAC & replay-window verifier (hookloom-core)
        ├──▶ ChaosPlanner (DuplicateStorm / OutOfOrder / LatencyJitter) ──▶ Local App (:3000)
        └──▶ Studio Console & @hookloom/codegen (Zod + Vitest suite)
```

## 4. Supported signature schemes

| Provider                 | Header(s)                                                        | Signed message                                | Replay window                     |
| ------------------------ | ---------------------------------------------------------------- | --------------------------------------------- | --------------------------------- |
| Stripe                   | `Stripe-Signature: t=<sec>,v1=<hex>`                             | `<sec>.<raw_body>`                            | Enforced (`±tolerance_sec`)       |
| Paddle                   | `Paddle-Signature: ts=<sec>;h1=<hex>`                            | `<sec>:<raw_body>`                            | Enforced (`±tolerance_sec`)       |
| GitHub                   | `X-Hub-Signature-256: sha256=<hex>`                              | `<raw_body>`                                  | N/A (header carries no timestamp) |
| Standard Webhooks / Svix | `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>` | `<id>.<sec>.<raw_body>` (`whsec_` base64 key) | Enforced (`±tolerance_sec`)       |

## 5. Measurement gates

| Gate                                        | Workload                                     | Target                             |
| ------------------------------------------- | -------------------------------------------- | ---------------------------------- |
| Local wiretap pass-through + SQLite capture | 64 KB signed Stripe payload on localhost     | Added p99 latency <= 1.2 ms        |
| Multi-sample Zod inference                  | 200 captured deliveries with nested objects  | Merge + codegen <= 5 ms in browser |
| Duplicate storm concurrency                 | 32 simultaneous replays against local target | Scheduled dispatch skew <= 2 ms    |
