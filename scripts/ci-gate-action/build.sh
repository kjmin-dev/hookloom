#!/usr/bin/env bash
# Builds the CLI with the toolchain it is developed with, whatever the calling repository uses.
set -euo pipefail

if ! command -v rustup >/dev/null; then
  echo "::error::The Webhook Testkit gate builds from source and needs rustup on the runner."
  exit 1
fi

cd "$GITHUB_ACTION_PATH"
toolchain=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)
rustup toolchain install "$toolchain" --profile minimal --no-self-update
RUSTFLAGS='' CARGO_TARGET_DIR="$RUNNER_TEMP/webhook-testkit-target" \
  cargo "+$toolchain" install --locked --path crates/webhook-testkit-cli --root "$WEBHOOK_TESTKIT_ROOT"
