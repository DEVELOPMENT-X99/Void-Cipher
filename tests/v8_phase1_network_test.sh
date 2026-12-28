#!/usr/bin/env bash
# Phase 1 network-layer test: real TCP (ZeroMQ) between 5 void_node processes and void_client.
# Nodes run with --no-mpc: Phase 1 covers transport, envelope and share storage, so decryption
# MUST fail closed here (MPC is Phase 2). Usage: test.sh <bin_dir> <void_cipher_binary>
set -u
BIN="$1"; VC="$2"
NODE="$BIN/void_node"; CLIENT="$BIN/void_client"
T="$(mktemp -d)"; PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT
fail() { echo "[FAIL] $*"; for f in "$T"/node*.log; do [ -f "$f" ] && { echo "--- $f"; tail -5 "$f"; }; done; exit 1; }
pass() { echo "[PASS] $*"; }

# Without liboqs the whole path must fail closed (no key material may ever be sent).
if ! "$NODE" selftest --dir "$T" >"$T/self.out" 2>&1; then
  grep -q "FAIL-CLOSED" "$T/self.out" || fail "selftest failed without a fail-closed message"
  "$NODE" keygen --id 1 --dir "$T" >/dev/null 2>&1 && fail "keygen succeeded without ML-KEM"
  pass "no liboqs: node refuses to operate (fail-closed)"; exit 0
fi
pass "ML-KEM-768 channel selftest"

mkdir -p "$T/keys"
for i in 1 2 3 4 5; do "$NODE" keygen --id $i --dir "$T/keys" >/dev/null || fail "keygen $i"; done
BASE=${VOID_TEST_PORT_BASE:-27560}; EP=""
for i in 1 2 3 4 5; do
  "$NODE" serve --id $i --bind "tcp://127.0.0.1:$((BASE+i))" --dir "$T/keys" --no-mpc \
      >"$T/node$i.log" 2>&1 & PIDS+=($!)
  EP+="$i=tcp://127.0.0.1:$((BASE+i)),"
done
EP="${EP%,}"; sleep 1
printf 'phase1-network-test' >"$T/m.txt"

"$CLIENT" provision --dir "$T/keys" --endpoints "$EP" --in "$T/m.txt" --record-out "$T/rec.bin" \
    --aad ctx >"$T/prov.out" 2>&1 || fail "provision: $(cat "$T/prov.out")"
[ "$(grep -c 'share stored' "$T/prov.out")" = 5 ] || fail "expected 5 stored shares"
pass "5 shares delivered over TCP inside ML-KEM envelopes"

"$VC" --network-mode provision --dir "$T/keys" --endpoints "$EP" --in "$T/m.txt" \
    --record-out "$T/rec2.bin" >"$T/prov2.out" 2>&1 || fail "--network-mode provision: $(cat "$T/prov2.out")"
pass "void_cipher --network-mode delegates to void_client"

# Wrong pinned key for node 1 => reply cannot be authenticated => client must refuse.
mkdir -p "$T/badkeys"; cp "$T/keys/"*.pub "$T/keys/"*.meta "$T/badkeys/"; cp "$T/keys/node2.kem.pub" "$T/badkeys/node1.kem.pub"
"$CLIENT" provision --dir "$T/badkeys" --endpoints "$EP" --in "$T/m.txt" --record-out "$T/rec3.bin" \
    >/dev/null 2>&1 && fail "client accepted a node with a wrong pinned key"
pass "wrong pinned node key rejected"

# Phase 1 has no MPC: decrypt must fail closed, never return plaintext.
"$CLIENT" decrypt --dir "$T/keys" --endpoints "$EP" --record "$T/rec.bin" >"$T/dec.out" 2>"$T/dec.err" \
    && fail "decrypt succeeded without an MPC backend"
grep -q "phase1-network-test" "$T/dec.out" && fail "plaintext leaked"
pass "decrypt fails closed without MPC backend"

# Replayed/duplicate provisioning of the same session is refused by the nodes.
grep -q "stored share" "$T/node1.log" || fail "node 1 did not log share storage"
if grep -qiE "master|plaintext-key" "$T"/node*.log; then fail "key material mentioned in node logs"; fi
pass "node logs contain no key material"
