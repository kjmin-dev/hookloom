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

## Releasing

1. Merge a pull request that sets the new version in `Cargo.toml`, the `package.json` files and the READMEs.
2. Tag the merge commit `vX.Y.Z`, push the tag, and create the GitHub release from it.
3. Publish both crates from that tag:

   ```sh
   gh workflow run publish.yml -f tag=vX.Y.Z
   ```

The workflow stops if the tag and the crate versions differ. It needs the repository secret `CARGO_REGISTRY_TOKEN`, a crates.io token with the `publish-update` scope for `webhook-testkit*`, and `publish-new` to add a crate. A version on crates.io cannot be replaced or deleted.
