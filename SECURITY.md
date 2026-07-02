# Security

`chain_c_wallet` builds, signs, and can broadcast real Bitcoin SV transactions.
It also stores WIF private keys on disk. Read this before using the wallet with
funded keys.

## Money-Safety Model

- Spends are dry-run by default. On mainnet, wallet spend commands do not
  broadcast unless `CONFIRM_MAINNET_BROADCAST=yes` is set.
- `CCW_BROADCAST=yes` is accepted only off-mainnet, for testnet/regtest node
  workflows.
- `CCW_MAX_FEE` defaults to `100000` sats and refuses spends with larger miner
  fees unless you explicitly raise it or set it to `0`.
- There is no undo. Verify the printed inputs, outputs, change, fee, and network
  before enabling broadcast.

## Key Handling

- Never commit private keys, `keys/`, `mothballed/`, `wallet.vault`, or wallet
  home directories. The `.gitignore` is set up to keep common wallet material
  out of the repository, but do not rely on ignore rules as your only control.
- Key files are JSON `{ "wif": "...", "address": "..." }` and are created with
  `0600` permissions.
- Prefer `ccw import --stdin` over passing a WIF on the command line. Command
  lines can be visible through shell history and process listings.
- `ccw lock` encrypts key files into `<home>/wallet.vault` with AES-256-GCM and
  PBKDF2-HMAC-SHA256. Keep the vault password separate from the repository.

## Test Keys

Unit tests generate temporary keys under temporary wallet homes. The regtest E2E
script generates fresh regtest-only keys and removes its temporary wallet home at
the end of the run.

## Reporting A Vulnerability

Please report security issues privately rather than opening a public issue. Open
a GitHub Security Advisory for this repository, or contact the maintainers
directly. Do not include live private keys, wallet vault passwords, or other
secrets in a report.
