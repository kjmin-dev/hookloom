# Working in `webhook-testkit`

`webhook-testkit` combines a Rust webhook HMAC/chaos/capture core and CLI wiretap with a multi-sample TypeScript/Zod code generator, a self-hostable Cloudflare Durable Object tunnel relay, and a React 19 studio console.

## Directory map

| Path                          | Ownership                                                                                                                                                                                                                                       |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `crates/webhook-testkit-core` | RFC 2104 HMAC-SHA256, constant-time comparison, provider header signers/verifiers, `ChaosPlanner`, `TunnelEnvelope`, SQLite `CaptureStore`, and `simulate` scenario templates                                                                   |
| `crates/webhook-testkit-cli`  | `webhook-testkit` CLI: local HTTP wiretap, `connect` tunnel client, `chaos run` replay executor, `simulate` event chains, the stand-ins for provider APIs, the `ci-gate` server supervisor and checks, and the console's capture and replay API |
| `packages/codegen`            | `@webhook-testkit/codegen`: multi-sample JSON schema merger, Zod code emitter, and Vitest idempotency test suite generator                                                                                                                      |
| `apps/relay-worker`           | `@webhook-testkit/relay-worker`: Cloudflare Worker + Durable Object WebSocket tunnel relay                                                                                                                                                      |
| `apps/console`                | `@webhook-testkit/console`: interactive capture, edit-and-replay, chaos, and codegen UI                                                                                                                                                         |
| `docs/design.md`              | Canonical cryptographic, raw-byte, tunnel, and chaos design                                                                                                                                                                                     |
| `fixtures/tunnel`             | Wire-format fixtures for `TunnelEnvelope`; the Rust and TypeScript tests both check against them                                                                                                                                                |
| `fixtures/ci-gate`            | Reference webhook handler that CI runs the GitHub Action against                                                                                                                                                                                |
| `action.yml`                  | Composite GitHub Action around `webhook-testkit ci-gate`; its scripts are in `scripts/ci-gate-action`                                                                                                                                           |

## Engineering invariants

1. **Never parse-and-reserialize before HMAC verification.** Webhook providers sign the exact wire bytes (whitespace and key order included). `CaptureStore`, `TunnelEnvelope` (`body_base64`), and `verify_webhook` always transport and hash `raw_body: &[u8]` verbatim.
2. **Constant-time digest comparison.** All signature checks compare digests with `constant_time_eq` rather than slice `==`, and enforce replay windows (`tolerance_sec`) wherever providers include timestamps.
3. **Zero `unsafe` Rust and zero `any` TypeScript.** Enforced in CI by `mise run check`.

## Commands

| Task                         | Command                    |
| ---------------------------- | -------------------------- |
| Install JS dependencies      | `mise run install`         |
| Format Rust and TypeScript   | `mise run fmt`             |
| Run all CI checks locally    | `mise run check`           |
| Run only Rust checks         | `mise run check:rust`      |
| Run only TypeScript checks   | `mise run check:js`        |
| Audit the Rust dependencies  | `mise run check:deps`      |
| Verify Markdown links        | `mise run check:docs`      |
| Validate GitHub workflows    | `mise run check:workflows` |
| Tunnel end-to-end on workerd | `mise run e2e:tunnel`      |
