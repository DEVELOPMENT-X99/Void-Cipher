#!/usr/bin/env bash
# NODE_ID=1..5 -> run a node; no NODE_ID -> exec the given command (client use).
set -euo pipefail
if [[ -z "${NODE_ID:-}" ]]; then exec "$@"; fi

PRIV=/keys/private; PUB=/pubkeys
mkdir -p "$PRIV" "$PUB"; chmod 700 "$PRIV"
if [[ ! -f "$PRIV/node${NODE_ID}.kem.sec" ]]; then
  /app/build/network_node keygen --id "$NODE_ID" --dir "$PRIV"
fi
cp "$PRIV/node${NODE_ID}.kem.pub" "$PRIV/node${NODE_ID}.kem.meta" "$PUB/"     # DEV ONLY: shared pub dir replaces out-of-band pinning

exec /app/build/network_node serve --id "$NODE_ID" --bind "tcp://0.0.0.0:556${NODE_ID}" \
  --dir "$PRIV" --mpc-root /opt/MP-SPDZ --mpc-host0 node1 --mpc-port 14000 \
  --mpc-timeout "${MPC_TIMEOUT:-300}" ${NODE_EXTRA_ARGS:-}
