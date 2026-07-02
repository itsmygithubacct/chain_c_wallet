# Changelog

All notable changes to `chain_c_wallet` will be documented here.

## Unreleased

- Hardened key-file creation to use `0600` permissions from creation time.
- Hardened vault lock/unlock persistence so failed writes do not destroy key
  material and unlock failures keep the vault recoverable.
- Tightened mainnet broadcast gating: `CCW_BROADCAST=yes` is accepted only
  off-mainnet; mainnet broadcast requires `CONFIRM_MAINNET_BROADCAST=yes`.
- Replaced permissive OP_RETURN hex parsing with strict hex decoding.
- Added regression tests for vault recovery, strict CLI argument parsing, and
  key-file permissions.
- Documented the GitHub release layout with `chain_c` as the `external/chain_c`
  submodule.
- Added Apache-2.0 license metadata, `NOTICE`, `SECURITY.md`,
  `CONTRIBUTING.md`, `.gitignore`, and GitHub Actions CI.
