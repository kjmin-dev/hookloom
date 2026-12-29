# Contributing to Webhook Testkit

## Prerequisites

Install [mise](https://mise.jdx.dev) and pull the pinned toolchains:

```sh
mise trust
mise install
```

## Verification before submitting a pull request

Run every check enforced in `.github/workflows/ci.yml`:

```sh
mise run fmt
mise run check
```

Review [AGENTS.md](AGENTS.md) and [docs/design.md](docs/design.md) before changing signature verification, raw-body storage, or tunnel wire envelopes.
