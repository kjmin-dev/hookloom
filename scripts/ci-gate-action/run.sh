#!/usr/bin/env bash
# Turns the action's inputs into `webhook-testkit ci-gate` arguments. Inputs arrive as environment
# variables, so nothing in them is evaluated here.
set -euo pipefail

args=(
  --target "$GATE_COMMAND"
  --provider "$GATE_PROVIDER"
  --copies "$GATE_COPIES"
  --seed "$GATE_SEED"
  --ready-timeout-sec "$GATE_READY_TIMEOUT_SEC"
)

# add_each <flag> <newline-separated values>
add_each() {
  local value
  while IFS= read -r value; do
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    if [[ -n $value ]]; then args+=("$1" "$value"); fi
  done <<<"$2"
}
add_each --scenario "$GATE_SCENARIOS"
add_each --fixture "$GATE_FIXTURES"
add_each --id "$GATE_IDS"
add_each --price "$GATE_PRICES"
add_each --events "$GATE_EVENTS"
add_each --set "$GATE_SET"
add_each --secret-env "$GATE_SECRET_ENV"
add_each --skip "$GATE_SKIP"

if [[ -n $GATE_API_VERSION ]]; then args+=(--api-version "$GATE_API_VERSION"); fi
if [[ -n $GATE_AMOUNT ]]; then args+=(--amount "$GATE_AMOUNT"); fi
if [[ -n $GATE_CURRENCY ]]; then args+=(--currency "$GATE_CURRENCY"); fi
if [[ $GATE_API == true ]]; then args+=(--api); fi
if [[ $GATE_API_PROXY == true ]]; then args+=(--api-proxy); fi
if [[ -n $GATE_API_ENV ]]; then args+=(--api-env "$GATE_API_ENV"); fi
if [[ -n $GATE_PREPARE ]]; then args+=(--prepare "$GATE_PREPARE"); fi
if [[ -n $GATE_URL ]]; then args+=(--url "$GATE_URL"); fi
if [[ -n $GATE_ASSERT ]]; then args+=(--assert "$GATE_ASSERT"); fi
if [[ -n $GATE_STATE ]]; then args+=(--state "$GATE_STATE" --crash-points "$GATE_CRASH_POINTS"); fi
if [[ -n $GATE_SETTLE ]]; then args+=(--settle "$GATE_SETTLE"); fi
if [[ $GATE_REDELIVER == true ]]; then args+=(--redeliver); fi
if [[ $GATE_STATUS_ONLY == true ]]; then args+=(--status-only); fi
# Through the environment, because other processes can read arguments.
if [[ -n $GATE_SECRET ]]; then export WEBHOOK_TESTKIT_SECRET="$GATE_SECRET"; fi
unset GATE_SECRET

code=0
"$WEBHOOK_TESTKIT_ROOT/bin/webhook-testkit" ci-gate "${args[@]}" || code=$?
echo "exit-code=$code" >>"$GITHUB_OUTPUT"
exit "$code"
