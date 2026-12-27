#!/usr/bin/env bash
# Runs the TCP stack against the TCP of the Linux kernel in a private network namespace.
# Needs no root. Arguments select tests, for example: tests/stack/run.sh bulk
set -euo pipefail
cd "$(dirname "$0")/../.."
binary=$(cargo test --release -p tunnel-core --lib --no-run --message-format=json 2>/dev/null |
    jq -r 'select(.executable != null and .target.name == "tunnel_core") | .executable')
exec unshare --user --map-root-user --net sh -c \
    'ip link set lo up && exec "$0" --ignored --nocapture --test-threads=1 "$@"' "$binary" "${@:-stack_lab}"
