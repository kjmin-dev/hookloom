#!/usr/bin/env bash
# Names the cache entry after the CLI sources, so a new version of the action builds a new binary.
set -euo pipefail

if [[ ${RUNNER_OS:-} == Windows ]]; then
  echo "::error::The Webhook Testkit gate supports Linux and macOS runners."
  exit 1
fi

cd "$GITHUB_ACTION_PATH"
digest=$(
  {
    cat Cargo.toml Cargo.lock
    find crates -type f \( -name '*.rs' -o -name '*.toml' \) -print | LC_ALL=C sort | tr '\n' '\0' | xargs -0 cat
  } | shasum -a 256 | cut -c1-32
)
{
  echo "digest=$digest"
  echo "root=$HOME/.cache/webhook-testkit-ci-gate/$digest"
} >>"$GITHUB_OUTPUT"
