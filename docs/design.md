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
        ├──▶ ChaosPlanner + `chaos run` executor (DuplicateStorm / OutOfOrder / ExpiredTimestamp / LatencyJitter) ──▶ Local App (:3000)
        └──▶ Studio Console & @hookloom/codegen (Zod + Vitest suite)
```

## 4. Supported signature schemes

| Provider                 | Header(s)                                                        | Signed message                                | Replay window                     |
| ------------------------ | ---------------------------------------------------------------- | --------------------------------------------- | --------------------------------- |
| Stripe                   | `Stripe-Signature: t=<sec>,v1=<hex>`                             | `<sec>.<raw_body>`                            | Enforced (`±tolerance_sec`)       |
| Paddle                   | `Paddle-Signature: ts=<sec>;h1=<hex>`                            | `<sec>:<raw_body>`                            | Enforced (`±tolerance_sec`)       |
| GitHub                   | `X-Hub-Signature-256: sha256=<hex>`                              | `<raw_body>`                                  | N/A (header carries no timestamp) |
| Standard Webhooks / Svix | `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>` | `<id>.<sec>.<raw_body>` (`whsec_` base64 key) | Enforced (`±tolerance_sec`)       |

## 5. Tunnel protocol

One Durable Object (`TunnelEndpointRoom`) per endpoint ID holds the attached CLIs as hibernatable WebSockets, so an idle tunnel costs no duration charges.

| Route                      | Caller             | Auth                                                                                                                                                 |
| -------------------------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /healthz`             | Anyone             | None                                                                                                                                                 |
| `* /ingest/:endpointId`    | Webhook sender     | None. Senders sign their own payloads and the local app verifies them                                                                                |
| `GET /connect/:endpointId` | `hookloom connect` | `Upgrade: websocket` plus `Authorization: Bearer <HOOKLOOM_RELAY_TOKEN>`, compared by SHA-256 digest; fails closed with 503 when the secret is unset |

Endpoint IDs match `[A-Za-z0-9_-]{1,64}`.

Wire envelopes are `hookloom_core::TunnelEnvelope` serialized by serde: an internally tagged object with snake_case `type` and field names. `fixtures/tunnel/*.json` pins the format, and both the Rust and TypeScript test suites check against it.

| Envelope          | Direction   | Purpose                                                                        |
| ----------------- | ----------- | ------------------------------------------------------------------------------ |
| `bind_endpoint`   | CLI → relay | Sent once after the upgrade; a mismatched `endpoint_id` closes with 1008       |
| `webhook_ingress` | relay → CLI | Method, headers and `body_base64` of the exact received bytes                  |
| `forward_ack`     | CLI → relay | Local target status and latency for one `delivery_id`                          |
| `ping` / `pong`   | Both        | Application keepalive; the CLI reconnects after 60 s without any inbound frame |

How the relay answers an ingress request:

| Condition                          | Response to the sender                                             |
| ---------------------------------- | ------------------------------------------------------------------ |
| No CLI attached                    | `503` with `Retry-After: 10`, so providers retry later             |
| Body over 16 MiB                   | `413`; base64 keeps the frame under the 32 MiB DO message limit    |
| First `forward_ack` arrives        | The target's status (`200`–`599`, otherwise `502`) and timing JSON |
| No ack within 30 s                 | `504`                                                              |
| Last CLI disconnects while waiting | `502`                                                              |

The relay fans each delivery out to every attached CLI and answers with the first ack. The forward target may be `http://` or `https://`; HTTPS trusts the platform roots plus any PEM certificates given with `--forward-ca` (for self-signed or mkcert dev certificates), and a certificate it does not trust is acked `502`. The CLI strips hop-by-hop headers (`host`, `content-length`, `connection`, `transfer-encoding`, …), forwards every other header and the decoded bytes unchanged, times out the target after 25 s (`504` ack) and acks `502` when the target is unreachable. It reconnects with capped exponential backoff (0.5 s → 30 s, +25% jitter) and stops without retrying on handshake `400`/`401`/`403`/`404`/`426` or a `1008` policy close.

## 6. Chaos replay executor

`hookloom chaos run --db hookloom.db --target <url>` replays captures from the vault (`--delivery <id>`, repeatable, or the most recent `--count`, oldest first) on a seeded `build_chaos_schedule` plan:

| `--mode`                    | Plan                                                            | Fails the run when                                  |
| --------------------------- | --------------------------------------------------------------- | --------------------------------------------------- |
| `duplicate-storm` (default) | `--copies` identical copies of each capture, released at once   | Any 5xx, or copies get different statuses or bodies |
| `out-of-order`              | Each capture once, seeded shuffle, 15 ms apart                  | Any 5xx                                             |
| `expired-timestamp`         | Each capture re-signed `--rewind-sec` (900) seconds in the past | The target accepts it with a 2xx                    |
| `latency-jitter`            | Each capture once after a seeded 0–`--max-delay-ms` delay       | Any 5xx                                             |

Every mode also fails on transport errors (unreachable or `--timeout-sec` exceeded) and when every copy of a capture is rejected with 4xx, which means the handler logic never ran (usually a wrong `--secret`), so a misconfigured run cannot pass.

- **Raw bytes, fresh signatures.** The body is always the captured bytes. With `--secret` (or `HOOKLOOM_WEBHOOK_SECRET`) the provider's signature headers are replaced by a signature over those exact bytes at the current (or rewound) timestamp; a Standard Webhooks `webhook-id` is kept so duplicates stay recognizable. Without a secret the captured headers go out unchanged and a verifying target rejects them once they leave its replay window.
- **Barriers.** Every delivery of one `concurrent_group` sleeps until its scheduled offset, then waits on a shared barrier and is handed to the HTTP client as the last member arrives. The report records each dispatch instant, the largest skew inside a group, and the largest lateness against the schedule.
- **Response diffing.** Copies of one capture are compared by status and by SHA-256 of the response body (`--status-only` skips bodies). An idempotent handler returns the same result for every copy; a handler that creates a row per copy returns a new ID each time and shows up as body divergence.
- **Exit codes.** `0` no findings, `3` findings, `1` the run itself failed (missing capture, bad URL, unreadable CA), `2` usage error. `--json` prints the full report on stdout and the summary on stderr.

`crates/hookloom-cli/tests/chaos_cli.rs` runs the real binary against a SQLite-backed reference handler: a naive handler (32 copies write 32 orders, body divergence), a check-then-insert handler (31 of 32 copies hit the `UNIQUE` index, 500), an order-dependent handler (500 when the invoice precedes its customer), a handler that skips the timestamp check (accepted expired signature), and an idempotent upsert that passes.

## 7. Measurement gates

| Gate                                        | Workload                                     | Target                             | Status                                                                                                                                |
| ------------------------------------------- | -------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Local wiretap pass-through + SQLite capture | 64 KB signed Stripe payload on localhost     | Added p99 latency <= 1.2 ms        | Not measured                                                                                                                          |
| Multi-sample Zod inference                  | 200 captured deliveries with nested objects  | Merge + codegen <= 5 ms in browser | Not measured                                                                                                                          |
| Duplicate storm concurrency                 | 32 simultaneous replays against local target | Scheduled dispatch skew <= 2 ms    | Group skew 0.35–1.6 ms (release) and 0.5–0.7 ms (debug) on an Apple-silicon laptop; dispatch lands 2–4 ms after the scheduled instant |
