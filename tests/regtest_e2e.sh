#!/usr/bin/env bash
# regtest_e2e.sh — end-to-end test of ccw against a Bitcoin SV regtest node.
#
# Funds ccw-generated regtest addresses from the node, then exercises every
# transaction type ccw can build (pay, send multi-out, opreturn, split,
# consolidate, sweep). Each spend is BROADCAST to the node and MINED; a tx that
# the node's consensus accepts and mines is proof ccw built it correctly
# (sighash / scriptSig / serialization / fee all valid per a real BSV node).
#
# Usage: tests/regtest_e2e.sh
# Env overrides: BSVBIN, DATADIR, CCW (path to the ccw binary).
set -uo pipefail

BSVBIN="${BSVBIN:-$HOME/bitcoin-sv-src/src}"   # v1.2.2 (source build); or set to ~/bitcoin-sv-1.1.1/bin
DATADIR="${DATADIR:-$HOME/bitcoin_sv_regtest}"
CCW="${CCW:-$HOME/chain_c_wallet/build/ccw}"
CLI="$BSVBIN/bitcoin-cli -datadir=$DATADIR"

export CCW_HOME="$(mktemp -d)"
export CCW_NETWORK=regtest
export CCW_NODE_URL="${CCW_NODE_URL:-http://127.0.0.1:18332}"
export CCW_NODE_AUTH="${CCW_NODE_AUTH:-ccw:ccwregtestpass}"
export CCW_BROADCAST=yes

pass=0; fail=0
ok()   { echo "  PASS: $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $*"; fail=$((fail+1)); }
sat()  { python3 -c "print(int(round(float('$1')*1e8)))"; }   # BSV -> sats

mine() { $CLI generatetoaddress "${1:-1}" "$($CLI getnewaddress)" >/dev/null; }
# fund <address> <bsv>: node pays the address and confirms it
fund() { $CLI sendtoaddress "$1" "$2" >/dev/null && mine 1; }
# spendable sats for a ccw selector
bal()  { $CCW balance "$1" 2>/dev/null | sed -n 's/^spendable *: *//p' | awk '{print $1}'; }
# broadcast txid from a ccw spend command's output
btxid(){ sed -n 's/^BROADCAST OK: //p'; }
# assert a tx exists on the node (accepted + mined)
accepted() { $CLI getrawtransaction "$1" >/dev/null 2>&1; }

echo "=== ccw regtest E2E ==="
echo "node: $($CLI getblockchaininfo | sed -n 's/.*"chain": "\([a-z]*\)".*/\1/p') @ height $($CLI getblockcount)"
echo "ccw : $($CCW --help >/dev/null 2>&1 && echo ok) home=$CCW_HOME network=$CCW_NETWORK backend=node"
echo ""

# make sure the node has spendable coinbase
[ "$($CLI getblockcount)" -ge 101 ] || mine 101

A=$($CCW new alice); B=$($CCW new bob); C=$($CCW new carol)
echo "alice=$A  bob=$B  carol=$C"
echo ""

# ---- fund alice with several UTXOs (for consolidate/split later) ----
echo "== funding alice with 4 UTXOs (10 BSV each) =="
for i in 1 2 3 4; do fund "$A" 10; done
AB=$(bal alice); echo "alice spendable: $AB sats"
[ "$AB" = "$(sat 40)" ] && ok "alice funded 40 BSV over 4 UTXOs" || bad "alice balance $AB != $(sat 40)"
NU=$($CCW utxos alice | tail -1); echo "  $NU"
echo ""

# ---- 1) pay: alice -> bob 1 BSV ----
echo "== pay: alice -> bob 1 BSV =="
OUT=$($CCW pay "$B" "$(sat 1)" --from alice); echo "$OUT" | sed 's/^/  /'
TX=$(echo "$OUT" | btxid)
mine 1
if [ -n "$TX" ] && accepted "$TX"; then ok "pay accepted+mined ($TX)"; else bad "pay tx not accepted"; fi
[ "$(bal bob)" = "$(sat 1)" ] && ok "bob received 1 BSV" || bad "bob balance $(bal bob) != $(sat 1)"
echo ""

# ---- 2) send: alice -> bob 0.5, carol 0.3 (multi-output) ----
echo "== send: alice -> bob 0.5 + carol 0.3 =="
OUT=$($CCW send "$B" "$(sat 0.5)" "$C" "$(sat 0.3)" --from alice); echo "$OUT" | sed 's/^/  /'
TX=$(echo "$OUT" | btxid); mine 1
accepted "$TX" && ok "send (multi-output) accepted+mined ($TX)" || bad "send tx not accepted"
[ "$(bal carol)" = "$(sat 0.3)" ] && ok "carol received 0.3 BSV" || bad "carol balance $(bal carol) != $(sat 0.3)"
[ "$(bal bob)" = "$(sat 1.5)" ] && ok "bob now holds 1.5 BSV (2 utxos)" || bad "bob balance $(bal bob) != $(sat 1.5)"
echo ""

# ---- history: bob was funded by the pay and the send (2 txs) ----
echo "== history: bob's funding transactions =="
$CCW history "$B" | sed 's/^/  /'
HN=$($CCW history "$B" 2>/dev/null | tail -1 | awk '{print $1}')
[ "${HN:-0}" -ge 2 ] && ok "history shows $HN txs paid bob (pay + send)" || bad "history returned $HN (expected >=2)"
echo ""

# ---- 3) opreturn: alice writes data ----
echo "== opreturn: alice writes \"hello chain_c wallet\" =="
OUT=$($CCW opreturn "hello chain_c wallet" --from alice); echo "$OUT" | sed 's/^/  /'
TX=$(echo "$OUT" | btxid); mine 1
if accepted "$TX"; then
  ok "opreturn accepted+mined ($TX)"
  # verify an OP_RETURN (nulldata) output exists
  TYPE=$($CLI getrawtransaction "$TX" true | python3 -c "import sys,json; d=json.load(sys.stdin); print(','.join(o['scriptPubKey'].get('type','') for o in d['vout']))")
  echo "$TYPE" | grep -q "nulldata" && ok "tx has an OP_RETURN (nulldata) output" || bad "no nulldata output (types: $TYPE)"
else bad "opreturn tx not accepted"; fi
echo ""

# ---- 4) split: alice split remaining balance into 4 outputs ----
echo "== split: alice -> 4 equal outputs =="
BEFORE=$($CCW utxos alice | tail -1 | awk '{print $1}')
OUT=$($CCW split 4 --from alice); echo "$OUT" | sed 's/^/  /'
TX=$(echo "$OUT" | btxid); mine 1
if accepted "$TX"; then
  ok "split accepted+mined ($TX)"
  NOUT=$($CLI getrawtransaction "$TX" true | python3 -c "import sys,json;print(len(json.load(sys.stdin)['vout']))")
  [ "$NOUT" -ge 4 ] && ok "split produced $NOUT outputs (>=4)" || bad "split produced only $NOUT outputs"
else bad "split tx not accepted"; fi
echo ""

# ---- 5) consolidate: alice combine all UTXOs into one ----
echo "== consolidate: alice combine all UTXOs -> 1 =="
NIN=$($CCW utxos alice | tail -1 | awk '{print $1}')
OUT=$($CCW consolidate --from alice); echo "$OUT" | sed 's/^/  /'
TX=$(echo "$OUT" | btxid); mine 1
if accepted "$TX"; then
  ok "consolidate accepted+mined ($TX) (combined $NIN UTXOs)"
  UAFTER=$($CCW utxos alice | tail -1 | awk '{print $1}')
  [ "$UAFTER" = "1" ] && ok "alice now has exactly 1 UTXO" || bad "alice has $UAFTER UTXOs after consolidate"
else bad "consolidate tx not accepted"; fi
echo ""

# ---- 6) sweep: bob -> carol (send entire balance) ----
echo "== sweep: bob -> carol (entire balance) =="
BOB_BEFORE=$(bal bob)
OUT=$($CCW sweep "$C" --from bob); echo "$OUT" | sed 's/^/  /'
TX=$(echo "$OUT" | btxid); mine 1
if accepted "$TX"; then
  ok "sweep accepted+mined ($TX)"
  [ "$(bal bob)" = "0" ] && ok "bob swept to 0" || bad "bob still holds $(bal bob) sats"
else bad "sweep tx not accepted"; fi
echo ""

echo "=========================================="
echo "RESULT: $pass passed, $fail failed"
rm -rf "$CCW_HOME"
[ "$fail" -eq 0 ]
