# Contributing

Thanks for your interest in `chain_c_wallet`.

## Ground Rules

- Keep wallet logic thin. Cryptography, signing, transaction construction,
  UTXO ranking, fee math, and network primitives belong in `chain_c`.
- Preserve dry-run-by-default behavior. Mainnet broadcast must require
  `CONFIRM_MAINNET_BROADCAST=yes`.
- Never commit private keys, wallet homes, `wallet.vault`, API keys, or local
  node datadirs.
- Keep command argument handling strict. Misspelled options and extra
  positional arguments should fail with usage errors, not be silently ignored.

## Build And Test

Clone with the `chain_c` submodule:

```sh
git clone --recurse-submodules <repo-url> chain_c_wallet
cd chain_c_wallet
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

To use a local checkout of `chain_c` instead of the submodule:

```sh
cmake -S . -B build -DCHAIN_C_ROOT=/path/to/chain_c
```

The optional regtest E2E test requires a running Bitcoin SV regtest node:

```sh
BSVBIN=/path/to/bitcoin-sv/src DATADIR=/path/to/regtest/datadir tests/regtest_e2e.sh
```

## Pull Requests

- Keep changes focused and explain the behavior change.
- Add or update tests for command parsing, key handling, vault behavior, or spend
  behavior that changes.
- If a change belongs in `chain_c`, make it there and update the submodule
  pointer in the wallet repo.

## License

By contributing you agree your contributions are licensed under the Apache
License 2.0. See `LICENSE`.
