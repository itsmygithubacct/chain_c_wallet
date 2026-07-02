# chain_c_wallet (`ccw`)

A pure-C Bitcoin SV wallet whose chain/crypto **core is
[`chain_c`](external/chain_c)** (`libbonsai_chain`). The wallet layer owns key
and address management, the address book, and command orchestration; **all**
cryptography, transaction construction, signing, fee/UTXO math, and network I/O
are delegated to chain_c — nothing security-bearing is re-implemented here.

It is a from-scratch, no-GUI rewrite of the Python `poorwallet` on top of the
chain_c engine.

`chain_c` is maintained as its own repository and is consumed here as the
`external/chain_c` git submodule. Local development can still point at any
checkout with `-DCHAIN_C_ROOT=/path/to/chain_c`.

## Status

Working core wallet:

- **Keys/addresses:** `new`, `import`, `keys`, `address` — JSON `{wif,address}`
  key files (`0600`) plus an optional label book.
- **Reads:** `balance` (one / `--all`), `utxos`, `tx` (status).
- **Spends:** `pay`, `send` (multi-output), `sweep`, `consolidate`, `opreturn`,
  `broadcast` — built and signed by chain_c's `wallet_build_signed_spend`
  (every input signature is verified in chain_c's offline test suite).
- **Money-safe:** spends **DRY-RUN** (print the plan + raw tx) unless
  explicitly confirmed for the active network. Mainnet requires
  `CONFIRM_MAINNET_BROADCAST=yes`; `CCW_BROADCAST=yes` is accepted only on
  testnet/regtest.
- **Lifecycle:** `mothball`, `unmothball`, and `move-to-safe` cover address
  retirement and cold-address sweeping.
- **Encrypted vault:** `lock`, `unlock`, and `vault-status` encrypt/decrypt
  active and mothballed key files.
- **Backends / networks:** talks to mainnet via chain_c's WhatsOnChain client, or
  to a **Bitcoin SV node over JSON-RPC** (regtest/testnet/local) — selected by env.
- **Verified end-to-end against a BSV regtest node:** `tests/regtest_e2e.sh` funds
  ccw addresses from the node and exercises pay / send / opreturn / split /
  consolidate / sweep; every tx is broadcast, **mined, and accepted by the node's
  consensus** (15/15 checks pass).

## Networks & backends

ccw picks its chain backend and address format from the environment:

| env | values | effect |
|---|---|---|
| `CCW_NETWORK` | `mainnet` (default) / `testnet` / `regtest` | address version bytes (`1…` vs `m/n…`) |
| `CCW_BACKEND` | `woc` / `node` | force a backend (default: `node` for testnet/regtest or when `CCW_NODE_URL` is set, else `woc`) |
| `CCW_NODE_URL` | e.g. `http://127.0.0.1:18332` | bitcoind JSON-RPC endpoint |
| `CCW_NODE_AUTH` | `user:pass` | RPC basic auth (spliced into the URL; never shown in error output) |
| `CCW_MAX_FEE` | sats (default `100000`, `0` disables) | refuse any spend whose miner fee exceeds this (fat-finger guard) |

The node backend queries arbitrary addresses via `importaddress` (watch-only) +
`listunspent`, and broadcasts with `sendrawtransaction`. An address is imported
(with a one-time rescan) only the **first** time it is seen — repeat queries
check `validateaddress.iswatchonly` and skip the import, because Core-lineage
nodes re-scan the whole chain on every `importaddress` with `rescan=true`.

### Testing against a local BSV regtest node

```sh
# start a regtest node (bitcoind), then:
export CCW_NETWORK=regtest CCW_NODE_URL=http://127.0.0.1:18332 \
       CCW_NODE_AUTH=ccw:ccwregtestpass CCW_BROADCAST=yes
tests/regtest_e2e.sh            # funds ccw addrs + exercises every tx type
```

## Architecture

```
ccw (this repo)                         chain_c (submodule, external/chain_c)
├── bin/ccw_main.c     dispatcher       ├── libbonsai_chain.a
├── src/
│   ├── keystore.c     key store,       reuses:
│   │                  labels, home       wallet_generate_key       (keygen)
│   ├── cmd_keys.c     new/import/...     wallet_build_signed_spend (spend.c)
│   ├── cmd_chain.c    balance/utxos      wallet_fund_and_sign      (send.c)
│   └── cmd_send.c     pay/sweep/...      woc_client_*              (WhatsOnChain)
└── include/ccw/ccw.h                     ecdsa / address / sighash / tx_builder
```

The wallet's send/sweep/consolidate primitives — and the `keygen`, `pay`,
`opreturn` CLIs in chain_c's `bin/` — were added to chain_c as a reusable
`src/wallet/` module (`keygen.c`, `spend.c`, `send.c`), so the signing logic
lives in the byte-exact C core, not in the wallet.

## Build

Prerequisites are chain_c's: `cmake`, `gcc`/`clang`, `pkg-config`,
`libsecp256k1-dev`, `libssl-dev`, `libcurl4-openssl-dev`.

```sh
git clone --recurse-submodules <this repo> ~/chain_c_wallet
cd ~/chain_c_wallet
mkdir build && cd build
cmake ..                                    # uses external/chain_c
cmake --build . -j
ctest --output-on-failure                   # offline wallet tests
```

If you cloned without submodules:

```sh
git submodule update --init --recursive
```

If chain_c lives elsewhere: `cmake .. -DCHAIN_C_ROOT=/path/to/chain_c`.

Remove all build artifacts with `./clean.sh` (`--dry-run` to preview, `--all` to
also sweep stray in-source CMake files).

## Wallet home

Resolved in order: `$CCW_HOME`, else `$BONSAI_NOTARY_HOME/wallet`, else
`~/.local/trinote/wallet`. Layout:

```
<home>/keys/<address>.json   one {"wif","address"} key file per address (0600)
<home>/labels.tsv            optional "<address>\t<label>" lines
```

Key files are the same format chain_c's `deploy`/`cpfp`/`agentd` read, so a
`ccw` key works directly as a chain_c `KEY_FILE`.

## Commands

```
ccw new [label]                         generate a new key/address
ccw import <wif>|--stdin [label]        import a WIF (prefer --stdin)
ccw keys                                list addresses (+ labels)
ccw address [addr|label]                show a receiving address
ccw receive [addr|label]                alias for address
ccw balance [addr|label|--all]          show balance(s), in satoshis
ccw utxos [addr|label]                  list spendable UTXOs (ranked)
ccw tx <txid>                           show a transaction's status
ccw history [addr|label]                list txs that funded an address (node backend)
ccw pay <to> <sats> [--from x] [--fee r]        send sats to an address
ccw send <to> <sats> [<to> <sats> ...] [--fee r] send to multiple recipients
ccw sweep <to> [--from x]                       send the entire balance
ccw split <n> [--from x] [--size s] [--new]     split balance into n outputs
ccw consolidate [--from x] [--to y]             combine all UTXOs into one
ccw opreturn <text>|--hex <h> [--from x] [--fee r] write OP_RETURN data on-chain
ccw broadcast <raw-tx-hex>                      broadcast a signed raw tx
ccw mothball [addr|label] [--dry-run]           retire empty addresses (-> mothballed/)
ccw unmothball <address>                        restore a mothballed address
ccw move-to-safe <cold-address> [--fee r]       sweep ALL funds to a cold address
ccw lock / unlock / vault-status                encrypt / decrypt the key store
```

`--from <addr|label>` selects the funding key (required when the wallet holds
more than one key); `--fee <sats/KB>` overrides the default 50 sats/KB.

Argument handling is strict: misspelled options, extra positionals, and
malformed values (e.g. a bad `--fee`) are usage errors — never silently
ignored. Labels are ≤128 chars, may not contain tab/newline, and one label may
name only one address (labels select spending keys, so ambiguity is refused).
`mothball` verifies via the chain backend that an address is EMPTY before
hiding it; `move-to-safe` reports any address it could not sweep or verify
(including funded mothballed addresses) and exits non-zero.

### Encrypted vault

`ccw lock` encrypts every key file — **active and mothballed** — into
`<home>/wallet.vault` (AES-256-GCM, key = PBKDF2-HMAC-SHA256 of your password,
600k iters), **verifies the vault round-trips before deleting the plaintext
keys**, and writes it `0600`. `ccw unlock` reverses it, restoring each key to
the directory it came from (vault format v2; v1 vaults still unlock). Password
from `$CCW_VAULT_PASSWORD` or an interactive prompt; a wrong password or
tampered vault fails authentication (no partial decrypt), and an implausible
KDF iteration count in the header is rejected before the KDF runs. Keys created
*while locked* stay in plaintext until the next unlock+lock cycle — `ccw new`,
`ccw import`, and `ccw vault-status` all warn when that is the case. Note that
`labels.tsv` (address→name pairs, no secrets) remains readable while locked.

### Examples

```sh
ccw new savings                         # -> 1Abc...   (key file written 0600)
ccw balance --all                       # per-address + total
ccw pay 1Recipient... 100000 --from savings     # DRY RUN: prints plan + raw tx
CONFIRM_MAINNET_BROADCAST=yes ccw pay 1Recipient... 100000 --from savings   # send
echo "$WIF" | ccw import --stdin imported       # import without exposing the WIF
ccw opreturn "hello chain" --from savings       # data tx (dry-run by default)
```

## Money safety

- Every spend prints its full plan (inputs, outputs, change, fee, txid, raw tx)
  and **does not broadcast on mainnet** unless `CONFIRM_MAINNET_BROADCAST=yes`.
  On testnet/regtest, set `CCW_BROADCAST=yes`.
- A spend whose miner fee exceeds `CCW_MAX_FEE` (default 100000 sats) is
  **refused** even when broadcasting is enabled — a mistyped `--fee` cannot
  burn a balance. Raise or disable the cap explicitly if a large fee is meant.
- A mistyped/invalid recipient address is **rejected** (base58check-verified by
  chain_c), never burned. Insufficient funds are reported, not silently mis-built.
- Misspelled options and stray arguments on any command are errors, not
  silently dropped words — `ccw pay <a> <sats> <b> <sats>` (meant `send`) does
  not quietly pay only `<a>`.
- WIFs are read from `0600` key files; prefer `ccw import --stdin` over passing a
  WIF on the command line (which is visible in `ps`/shell history).
- There is no undo. Verify the printed plan before setting the confirm flag.
