# Webhook Testkit wiretap, tunnel, and chaos engine design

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
3. **Capture-to-test loop closure.** Inspecting a webhook in the console is half the job; `@webhook-testkit/codegen` emits both the merged Zod validator and the Vitest idempotency test file in one step.

## 3. Architecture

```
External Webhook Sender (Stripe / Paddle / GitHub / Clerk / Linear / Shopify / ElevenLabs)
        │ HTTPS POST /ingest/:endpointId (exact bytes)
        ▼
Self-Hosted Cloudflare Worker + Durable Object (apps/relay-worker)
        │ WebSocket TunnelEnvelope (body_base64 + headers)
        ▼
Local `webhook-testkit` Daemon (Rust + SQLite WAL CaptureStore)
        ├──▶ `connect --forward` / `listen --forward`: exact bytes to the Local App (:3000)
        ├──▶ Constant-time HMAC & replay-window verifier (webhook-testkit-core)
        ├──▶ ChaosPlanner + `chaos run` executor (DuplicateStorm / OutOfOrder / ExpiredTimestamp / LatencyJitter) ──▶ Local App (:3000)
        └──▶ Studio Console & @webhook-testkit/codegen (Zod + Vitest suite)
```

## 4. Supported signature schemes

| Provider          | Header(s)                                                                                         | Signed message                                   | Replay window                                                                             |
| ----------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| Stripe            | `Stripe-Signature: t=<sec>,v1=<hex>[,v1=<hex>]`                                                   | `<sec>.<raw_body>`; any `v1` may match (rolling) | Enforced (`±tolerance_sec`)                                                               |
| Paddle            | `Paddle-Signature: ts=<sec>;h1=<hex>`                                                             | `<sec>:<raw_body>`                               | Enforced (`±tolerance_sec`)                                                               |
| GitHub            | `X-Hub-Signature-256: sha256=<hex>`                                                               | `<raw_body>`                                     | None (no timestamp is signed)                                                             |
| Standard Webhooks | `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>`                                  | `<id>.<sec>.<raw_body>` (`whsec_` base64 key)    | Enforced (`±tolerance_sec`)                                                               |
| Clerk (Svix)      | `svix-id`, `svix-timestamp`, `svix-signature: v1,<b64>` (white-labeled `webhook-*` also accepted) | `<id>.<sec>.<raw_body>` (`whsec_` base64 key)    | Enforced (`±tolerance_sec`)                                                               |
| Linear            | `Linear-Signature: <hex>`                                                                         | `<raw_body>`                                     | Enforced on the signed body field `webhookTimestamp` (ms); `Linear-Timestamp` is unsigned |
| Shopify           | `X-Shopify-Hmac-Sha256: <base64>`                                                                 | `<raw_body>`                                     | None; dedupe on `X-Shopify-Webhook-Id`                                                    |
| ElevenLabs        | `ElevenLabs-Signature: t=<sec>,v0=<hex>`                                                          | `<sec>.<raw_body>`                               | Enforced (`±tolerance_sec`)                                                               |

Every digest is compared with `constant_time_eq`. Linear is the one scheme whose timestamp lives inside the signed body: `verify_webhook` checks the HMAC over the raw bytes first and only then parses the body to read `webhookTimestamp`, so an unauthenticated body is never interpreted. `webhook-testkit listen` and `webhook-testkit connect` detect the scheme from the signature header when `--provider` is omitted, and record deliveries with no recognized header as provider `unknown` (`null` in the capture API) together with their method and path.

## 5. Tunnel protocol

One Durable Object (`TunnelEndpointRoom`) per endpoint ID holds the attached CLIs as hibernatable WebSockets, so an idle tunnel costs no duration charges.

| Route                      | Caller                    | Auth                                                                                                                                                        |
| -------------------------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /healthz`             | Anyone                    | None                                                                                                                                                        |
| `* /ingest/:endpointId`    | Webhook sender            | None. Senders sign their own payloads and the local app verifies them                                                                                       |
| `GET /connect/:endpointId` | `webhook-testkit connect` | `Upgrade: websocket` plus `Authorization: Bearer <WEBHOOK_TESTKIT_RELAY_TOKEN>`, compared by SHA-256 digest; fails closed with 503 when the secret is unset |

Endpoint IDs match `[A-Za-z0-9_-]{1,64}`.

Wire envelopes are `webhook_testkit_core::TunnelEnvelope` serialized by serde: an internally tagged object with snake_case `type` and field names. `fixtures/tunnel/*.json` pins the format, and both the Rust and TypeScript test suites check against it.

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

### Without a relay

`webhook-testkit listen --forward <url>` does the same on one machine, for a sender that can already reach it (`stripe listen --forward-to localhost:4242/webhooks/stripe`, `webhook-testkit simulate`, another local service). It forwards the exact bytes and headers with the same rules, and answers with the app's own status, content type and body plus `X-Webhook-Testkit-Delivery-Id`. An unreachable app gives `502`, one that takes longer than `--forward-timeout-sec` (25) gives `504`, and both deliveries are captured. A forward URL that is only an origin keeps the path of each delivery. The sender is answered before the capture is written, so that a WAL checkpoint never delays it. Deliveries whose signature does not verify are forwarded too, because rejecting them is the app's job. Without `--forward`, `listen` answers by itself: `200` for a verified delivery and `401` for any other.

## 6. Chaos replay executor

`webhook-testkit chaos run --db webhook-testkit.db --target <url>` replays captures from the vault (`--delivery <id>`, repeatable, or the most recent `--count`, oldest first) on a seeded `build_chaos_schedule` plan:

| `--mode`                    | Plan                                                            | Fails the run when                                  |
| --------------------------- | --------------------------------------------------------------- | --------------------------------------------------- |
| `duplicate-storm` (default) | `--copies` identical copies of each capture, released at once   | Any 5xx, or copies get different statuses or bodies |
| `out-of-order`              | Each capture once, seeded shuffle, 15 ms apart                  | Any 5xx                                             |
| `expired-timestamp`         | Each capture re-signed `--rewind-sec` (900) seconds in the past | The target accepts it with a 2xx                    |
| `latency-jitter`            | Each capture once after a seeded 0–`--max-delay-ms` delay       | Any 5xx                                             |

Every mode also fails on transport errors (unreachable or `--timeout-sec` exceeded) and when every copy of a capture is rejected with 4xx, which means the handler logic never ran (usually a wrong `--secret`), so a misconfigured run cannot pass.

- **Raw bytes, fresh signatures.** The body is always the captured bytes. With `--secret` (or `WEBHOOK_TESTKIT_SECRET`) the provider's signature headers are replaced by a signature over those exact bytes at the current (or rewound) timestamp; a Standard Webhooks `webhook-id` is kept so duplicates stay recognizable. Without a secret the captured headers go out unchanged and a verifying target rejects them once they leave its replay window.
- **Route and method.** Each replay uses the captured HTTP method. A `--target` that is only an origin (`http://localhost:3000`) sends every replay to the path the capture was originally delivered to; a target with a path overrides it.
- **Per-provider re-dating.** Re-signing rewrites only what the provider signs. Linear's timestamp is inside the signed body, so only the digits of `"webhookTimestamp"` are spliced (every other byte is kept) before the body is re-signed. GitHub and Shopify sign no timestamp, so `expired-timestamp` refuses them instead of reporting a false acceptance; their replays are caught only by delivery-ID dedupe, which `duplicate-storm` tests. Captures with provider `unknown` are always replayed verbatim and listed as such in the report.
- **Barriers.** Every delivery of one `concurrent_group` sleeps until its scheduled offset, then waits on a shared barrier and is handed to the HTTP client as the last member arrives. The report records each dispatch instant, the largest skew inside a group, and the largest lateness against the schedule.
- **Response diffing.** Copies of one capture are compared by status and by SHA-256 of the response body (`--status-only` skips bodies). A handler that creates a row per copy returns a new ID each time and shows up as body divergence. One pattern is only a warning: exactly one copy differs, at least two others agree with each other, and all are 2xx. That is a handler that recognizes duplicates and says so (`{"received":true}`, then `{"duplicate":true}`), and a sender reads nothing but the status. With `--copies 2` the two cases look the same, so any difference is a finding.
- **Exit codes.** `0` no findings, `3` findings, `1` the run itself failed (missing capture, bad URL, unreadable CA), `2` usage error. `--json` prints the full report on stdout and the summary on stderr.

`crates/webhook-testkit-cli/tests/chaos_cli.rs` runs the real binary against a SQLite-backed reference handler: a naive handler (32 copies write 32 orders, body divergence), a check-then-insert handler (31 of 32 copies hit the `UNIQUE` index, 500), an order-dependent handler (500 when the invoice precedes its customer), a handler that skips the timestamp check (accepted expired signature), and an idempotent upsert that passes.

## 7. Offline provider simulation

`webhook-testkit simulate <provider> <scenario> --target <url> --secret <dev secret>` sends a provider's realistic event chain in order, signed over the exact bytes, without any network access beyond the target. `webhook-testkit simulate --list` prints the catalog:

| Provider            | Scenarios                                                                                                                                                                                 |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `stripe`            | `subscription-lifecycle` (customer → checkout → subscription → invoice created / finalized / paid → subscription active), `payment-failure` (two failed renewals → `past_due` → canceled) |
| `paddle`            | `subscription-lifecycle` (customer → transaction created / paid / completed → subscription created / activated)                                                                           |
| `github`            | `pull-request-lifecycle` (opened → synchronize → review approved → closed merged → push to `main`)                                                                                        |
| `standard_webhooks` | `subscription-lifecycle`                                                                                                                                                                  |
| `clerk`             | `user-lifecycle` (user created → session created → user updated → session ended → user deleted)                                                                                           |
| `linear`            | `issue-lifecycle` (Issue create → In Progress → Comment create → Done, with `updatedFrom`)                                                                                                |
| `shopify`           | `order-lifecycle` (`orders/create` → `orders/paid` → `fulfillments/create` → `orders/fulfilled`; the last two share one `X-Shopify-Event-Id`)                                             |
| `elevenlabs`        | `post-call` (`post_call_transcription` → `post_call_audio`), `call-failure` (`call_initiation_failure`)                                                                                   |

- **Consistent chains.** One chain shares its customer, subscription, order and issue IDs across events, and each delivery carries the provider's metadata headers (`X-GitHub-Event`, `X-GitHub-Delivery`, `Linear-Event`, `Linear-Delivery`, `X-Shopify-Topic`, …). Stripe bodies are pretty-printed as Stripe sends them; the others are compact JSON in the provider's field order.
- **Deterministic.** IDs come from a SplitMix64 generator seeded by `--seed`, the provider and the scenario. Events are dated one second apart with the last at `--at` (default: now), so a chain sent right away never carries a future timestamp, and `--at` with a fixed seed reproduces identical bytes and signatures.
- **Stripe API versions.** `--api-version` (default `2026-12-16.endive`) sets the event's `api_version` and puts fields where that version has them. Before `2025-03-31.basil`, for example, a subscription has `current_period_end` and an invoice has `subscription`, `paid` and `payment_intent`; from then on they are on the subscription item, in `parent`, and behind the API. The version matters even to a handler that reads none of these: the Go and .NET SDKs refuse an event from another release train, and the Java SDK returns no object. Objects carry every field that the official Node SDK declares as always present, checked against its types for eight versions from `2024-06-20` to `2026-12-16.endive`. Fields that Stripe returns only when expanded, such as an invoice's `payments`, are left out, as in a real delivery.
- **The user's own data.** `--id price=price_1Abc` replaces a generated Stripe ID everywhere in the chain (`customer`, `price`, `product`, `subscription`, `invoice`, `checkout_session`). `--set [EVENT:]PATH=VALUE` sets any field of any provider's events before they are signed, e.g. `checkout.session.completed:data.object.client_reference_id=user_1`; the event name may end in `*`, `\.` is a dot inside a key, and the value is JSON or else text. An override that matches no event is an error.
- **Objects a handler can fetch.** Stripe does not guarantee the order of events and suggests fetching the current object, but `api.stripe.com` does not know simulated ones. `--stripe-api[=ADDR]` runs a stand-in that does, while the chain is delivered (`127.0.0.1:12111` by default; `ci-gate` picks a free port). Point the SDK's API base at it: `host`, `port` and `protocol` in Node, `api_base` in Python and Ruby, `BackendConfig.URL` in Go.
  - It returns every object as the last event of its chain leaves it, however far the deliveries have come, as Stripe does when events are late. It also has the objects that no event carries: product, price, payment intent, charge, payment method, invoice payment and line items.
  - It retrieves, lists with filters and pagination, expands, updates top-level fields and metadata, and cancels subscriptions. Anything else is refused with a `400` and named in the report, never answered with made-up data. `stripe-mock` cannot take this place: it is stateless and returns the same fixture for every ID.
- **Recorded Stripe events.** `--fixture events.json` sends the events in a file instead of a scenario: one event, an array in delivery order, or the output of `stripe events list`. `webhook-testkit export` prints captured Stripe events in that format. They hold whatever customer data Stripe sent, so review them before committing.
- **Delivery.** Events go out one at a time, each after the previous response (plus `--delay-ms`). The run exits `0` when every delivery got a 2xx and `3` otherwise. `--dry-run` prints the signed headers and bodies as JSON without sending, `--json` prints the delivery report, and `--db` records each delivery as a verified capture so `webhook-testkit chaos run` can replay the chain.

`crates/webhook-testkit-cli/tests/simulate_cli.rs` runs every scenario through the real binary against a handler that verifies each provider's signature with a 60 s window and checks that it received exactly the dry-run bytes in order, then feeds a recorded Stripe chain into `chaos run`.

## 8. Edit, re-sign and replay

The console edits one captured body and replays it at a local handler, either re-signed or with the captured signature. The CLI does the signing and the sending, through the same address that serves `GET /api/captures`:

| Request            | Purpose                                                                                                                               |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/replay`  | `default_target` (the `--forward` URL of `connect` or `listen`, `null` without one) and `has_secret`; the secret itself is never sent |
| `POST /api/replay` | Sends one replay and returns what went out and what came back                                                                         |

`POST` body fields:

| Field             | Meaning                                                                                                                        |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `delivery_id`     | The capture to replay                                                                                                          |
| `signature`       | `resign`: sign the outgoing bytes with the dev secret at the current time. `preserve`: send the captured headers as they are   |
| `body_base64`     | The edited bytes. Omitted, the captured bytes are sent                                                                         |
| `target`          | Defaults to `--forward`. An origin alone keeps the captured path, as in `chaos run`                                            |
| `new_delivery_id` | With `resign`, replaces the provider's delivery-ID header (`X-GitHub-Delivery`, `svix-id`, …) so a deduping handler runs again |
| `secret`          | Signing secret for this request only; defaults to `--secret`                                                                   |

- **The result states the signature's validity.** The CLI verifies its own outgoing request with `verify_webhook` and returns `signature_status` (`valid`, `invalid`, or `unchecked` without a secret or known provider) and the reason. A `preserve` replay of an old capture fails on its timestamp before its digest, and the reason shows which one was tested.
- **Edits are byte-exact.** The console sends an edited body as the UTF-8 bytes of the text, and nothing at all when the text matches the capture. A body that does not survive decoding and re-encoding can be replayed but not edited, `\r\n` endings that a text area removes are restored, and _Indent_ / _Compact_ change only whitespace between tokens (`JSON.stringify` would rewrite numbers, escapes and duplicate keys). For Linear, re-signing also updates the digits of the signed `webhookTimestamp`.
- **Nothing is recorded.** The vault, and the schemas generated from it, hold only deliveries that were received.
- **Who may call it.** Both API paths require a loopback peer address and a loopback `Host`, and refuse requests that carry forwarding headers (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`), because a public tunnel in front of the wiretap also connects from loopback. `POST` also requires `Content-Type: application/json` and, when `Origin` is present, an `Origin` equal to `Host`, so another web page cannot trigger a replay.
- **Where it may send.** Only loopback targets (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`) and the `--forward` origin.

`crates/webhook-testkit-cli/tests/replay_cli.rs` captures one signed delivery per provider with the real `webhook-testkit listen`, edits it through this API, and checks that a verifying handler accepts the re-signed bytes and rejects the preserved signature.

## 9. CI gate

`webhook-testkit ci-gate --target <command> --provider <provider>` starts the user's server, fires simulated provider chains (section 7) at its webhook route, and turns the result into an exit code. The route defaults to `http://localhost:3000/webhooks/<provider>` (`--url`).

| Check               | Sends                                                                                                                                                                         | Fails when                                                                                                                                                                                        |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `baseline`          | Every event once, validly signed, in order                                                                                                                                    | Any answer is not a 2xx. The other checks are then skipped: they would mean nothing                                                                                                               |
| `duplicate-storm`   | `--copies` concurrent copies of each event, one event at a time in chain order                                                                                                | Any 5xx, every copy rejected, or copies get different statuses or bodies (`--status-only` ignores bodies). One differing copy among 2xx answers is a warning, as in section 6. Also another state |
| `twin-events`       | Every event twice, the second time under a new `evt_` ID. Stripe only, needs `--state`                                                                                        | An answer that is not a 2xx, or another state                                                                                                                                                     |
| `api-outage`        | With `--stripe-api`: every event while the API answers `500`, then once more if the handler did not accept it                                                                 | The redelivery is not answered with a 2xx, or another state                                                                                                                                       |
| `out-of-order`      | Each chain backwards, then shuffled by `--seed` with 15 ms between events                                                                                                     | Any 4xx or 5xx, or another state                                                                                                                                                                  |
| `expired-timestamp` | Every event signed 900 s in the past. Skipped for GitHub and Shopify                                                                                                          | A 2xx                                                                                                                                                                                             |
| `tampered-body`     | Every event with one space inserted into the JSON after signing                                                                                                               | A 2xx                                                                                                                                                                                             |
| `missing-signature` | Every event without its signature headers                                                                                                                                     | A 2xx                                                                                                                                                                                             |
| `crash-retry`       | With `--crash-points N`: every event N times, each time killing the server a bit later while it handles the event, then the same event again after a restart. Needs `--state` | The redelivery is not answered with a 2xx, or another state                                                                                                                                       |
| `assert`            | Nothing. Runs the `--assert` command while the server is still up                                                                                                             | The command exits non-zero                                                                                                                                                                        |

All checks also fail when the server cannot be reached. `--skip <check>` leaves one out.

- **Fresh events, fixed order.** Event IDs differ between checks and between runs. A repeated ID would be recognized as already handled, so the storm would pass without testing anything against a database that outlives the run. The shuffle depends only on `--seed`, so a verdict does not change from one run to the next because of it.
- **Events the handler can process.** `--api-version`, `--id` and `--set` work as in section 7, so a handler that looks up a user or a price finds it. `--fixture` (repeatable) fires recorded Stripe chains; without `--scenario` they replace the built-in ones. In a fixture every event ID and every `data.object.id` is new in each check, wherever it appears in the chain, and IDs the chain only refers to stay as recorded. `--id` takes only objects that exist before the chain (`customer`, `price`, `product`): with a fixed subscription or invoice, every check after the first would be about an object the handler already processed.
- **Backwards as well as shuffled.** Delivering a chain in reverse puts every event ahead of everything it depends on. One shuffle can leave the pair that matters in order.
- **Signing secret.** `--secret`, else the value the server would already read from `--secret-env` (default `<PROVIDER>_WEBHOOK_SECRET`), else a built-in test secret. The gate sets it in the server's environment under that name and as `WEBHOOK_TESTKIT_SECRET`. Reports name the source, never the value.
- **State, not only responses.** Most handlers answer `{"received":true}` whatever happens, so the gate can compare what they stored instead. `--state` is a command that prints it, one fact per line (`psql "$DATABASE_URL" -Atc 'select id, status from subscriptions'`). What it prints about the baseline chain is the reference, and every other way of delivering a chain must leave the same lines: a missing line is a lost event, an extra one a repeated effect, a different one an event that overwrote newer data. No expected values have to be written down.
  - Chains differ only in their generated values. The gate finds these by comparing two chains built from one scenario, and replaces them with names (`<sub_1>`, `<in_1>`), so that the lines of two chains can be compared. The order of the lines does not matter.
  - Only lines that mention a generated value of the chain count. Other data, earlier runs and seed rows are ignored. Row IDs and write times differ between any two deliveries, so the command must leave them out.
  - A baseline that leaves no line at all fails: the handler ignored the events, and every later comparison would be of nothing with nothing.
  - `--assert` remains for rules that a comparison cannot express: a command that exits non-zero when the data is wrong.
- **Twin events.** Stripe documents that two Event objects may be created for one change, and that they are recognized by `data.object.id` and `type`. A log of received event IDs may hold both, so a line that mentions only the second ID is ignored. A line that ties it to an object of the chain is a repeated effect.
- **Stripe API.** With `--stripe-api`, the server gets the address of the stand-in (section 7) in `STRIPE_API_BASE` (`--stripe-api-env`) and must pass it to its SDK. The report lists the requests the stand-in refused, and warns when the server never called it. `api-outage` uses it to fail work halfway at the same place in every run: a handler that marks an event as processed before it calls Stripe loses the event, and so does one that swallows the error and answers `200`.
- **Crashes.** A handler that marks an event as processed and then does the work loses the event when it dies in between, because the redelivery is taken for a duplicate. The server is killed (SIGKILL to its process group) after a fraction of the time the event took in the baseline, so where exactly it dies varies. A finding is always real, but a pass does not prove that no such window exists. Data must outlive the server, and the command must stay in the foreground.
- **Background work.** A handler that queues the event and answers at once has written nothing when the last response arrives, so the data would be read before a worker writes twice. Repeating an assertion until it passes does not help, because "no duplicates" is true from the start. `--settle` names a command that exits 0 once the work is done (nothing queued, no job in progress). It is repeated before `--state` and `--assert`, and the gate fails if it does not succeed within `--settle-timeout-sec` (30).
- **Supervision.** The command runs through `sh -c` in its own process group. The gate refuses to start if something already accepts connections at the route's address, waits up to `--ready-timeout-sec` for a TCP connection, and at the end (also on Ctrl-C and SIGTERM) sends the group SIGTERM, then SIGKILL after 10 s. The server's last output is printed when a check fails or the server does not start. Linux and macOS are supported.
- **Exit codes.** As for `chaos run`: `0` passed, `3` findings, `1` the gate could not run, `2` usage error.

`action.yml` wraps the command as a composite GitHub Action. It builds the CLI from the action's own sources, caches the binary under a digest of them, and exposes `exit-code`, so a workflow can tell findings from a gate that could not run.

`crates/webhook-testkit-cli/tests/ci_gate_cli.rs` runs the real binary against a real server process: a correct handler passes for all eight providers, and seven regressions (duplicated effects, check-then-insert, order dependence, accepted expired, unsigned, re-serialized and unverified deliveries) each fail the checks that cover them and no others. Four more that answer `{"received":true}` to everything (last arrival wins, dedupe by event ID only, marked before the work, ignored) are caught by their stored state alone. A handler that fetches from Stripe passes against the stand-in, and one that marks the event first fails `api-outage`. The `ci-gate-action` CI job uses the action itself on Linux and macOS.

## 10. Measurement gates

| Gate                                        | Workload                                     | Target                             | Status                                                                                                                                |
| ------------------------------------------- | -------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Local wiretap pass-through + SQLite capture | 64 KB signed Stripe payload on localhost     | Added p99 latency <= 1.2 ms        | Added p99 0.35 ms and p50 0.31 ms (release, 4,000 sequential requests each way, three runs, Apple-silicon laptop)                     |
| Multi-sample Zod inference                  | 200 captured deliveries with nested objects  | Merge + codegen <= 5 ms in browser | Not measured                                                                                                                          |
| Duplicate storm concurrency                 | 32 simultaneous replays against local target | Scheduled dispatch skew <= 2 ms    | Group skew 0.35–1.6 ms (release) and 0.5–0.7 ms (debug) on an Apple-silicon laptop; dispatch lands 2–4 ms after the scheduled instant |
