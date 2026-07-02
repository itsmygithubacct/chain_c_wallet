/*
 * ccw.h — chain_c_wallet: a pure-C BSV wallet built on the chain_c core
 * (libbonsai_chain). The wallet layer owns key/address management, the address
 * book, and command orchestration; ALL crypto / tx-construction / chain I/O is
 * delegated to chain_c (wallet_generate_key, wallet_build_signed_spend,
 * wallet_fund_and_sign, woc_client_*).
 *
 * Wallet home (in precedence order):
 *   $CCW_HOME, else $BONSAI_NOTARY_HOME/wallet, else ~/.local/trinote/wallet
 *   keys/<address>.json   one {"wif","address"} key file per address (0600)
 *   mothballed/<address>.json  retired (empty) addresses, hidden from listings
 *   labels.tsv            optional "<address>\t<label>" lines
 *   wallet.vault          the encrypted key store when locked (see cmd_vault.c)
 *
 * Money safety: spends DRY-RUN unless CONFIRM_MAINNET_BROADCAST=yes (the chain_c
 * convention; CCW_BROADCAST=yes works off-mainnet), and the miner fee of any
 * built spend must not exceed CCW_MAX_FEE sats (default 100000; 0 disables).
 */
#ifndef CCW_CCW_H
#define CCW_CCW_H

#include <stddef.h>
#include <stdbool.h>

#include "common/error.h"
#include "bsv/address.h"
#include "scripts/script_support.h"   /* key_file_t */
#include "chainSources/woc_client.h"

/* ---- wallet home / paths ------------------------------------------------- */

/* Resolve the wallet home directory (creating it + keys/ on demand). Returns a
 * pointer to a static buffer. Exits with an error if the configured home path
 * does not fit (a truncated path must never be used to store keys). */
const char *ccw_home(void);

/* Build "<home>/keys/<address>.json" into `out` (size `out_sz`).
 * BNS_EINVAL (and out[0]='\0') if the result would not fit. */
int ccw_key_path(const char *address, char *out, size_t out_sz);

/* Build "<home>/mothballed/<address>.json" into `out`. Same contract. */
int ccw_moth_path(const char *address, char *out, size_t out_sz);

/* Create <home>/mothballed/ if missing. BNS_OK / BNS_EPERSIST. */
int ccw_ensure_mothball_dir(void);

/* fsync the directory containing `path` (durability for freshly written or
 * renamed entries). BNS_OK / BNS_EPERSIST. */
int ccw_fsync_parent_dir(const char *path);

/* ---- key store ----------------------------------------------------------- */

typedef struct {
    char  address[80];
    char *label;        /* owned; NULL if none */
} ccw_keyref_t;

/* List every key in the store (addresses + labels), sorted by address.
 * *out is malloc'd (free via ccw_keyref_list_free). BNS_OK / BNS_ENOMEM. */
int ccw_keystore_list(ccw_keyref_t **out, size_t *out_count, bonsai_err_ctx *err);
void ccw_keyref_list_free(ccw_keyref_t *list, size_t count);

/* Generate a new key, write its key file (0600, durably), and (if `label`)
 * record it. *out_address malloc'd (caller frees). */
int ccw_keystore_new(const char *label, char **out_address, bonsai_err_ctx *err);

/* Import a WIF: derive its address, write the key file, optional label.
 * *out_address malloc'd (caller frees). */
int ccw_keystore_import(const char *wif, const char *label, char **out_address,
                        bonsai_err_ctx *err);

/* Write a {"wif","address"} key file at `path`: 0600, O_EXCL, fsync'd (file and
 * parent dir). If the file already exists: with `allow_existing_match` returns
 * BNS_OK when it holds exactly this wif/address (idempotent restore) and
 * BNS_EINTEGRITY otherwise; without it, BNS_EPERSIST. */
int ccw_write_key_file(const char *path, const char *wif, const char *address,
                       bool allow_existing_match);

/* Resolve an address OR a label to a loaded, WIF/address-verified key file.
 * `selector` may be NULL to mean "the sole key" (errors if 0 or >1 keys exist).
 * A label carried by more than one address is an error (ambiguous).
 * On success the caller owns *kf (key_file_free). */
int ccw_keystore_resolve(const char *selector, key_file_t *kf, bonsai_err_ctx *err);

/* ---- address lifecycle (mothballing) ------------------------------------- */
/* Mothballed keys live in <home>/mothballed/<address>.json — retained but hidden
 * from the default `keys` listing (e.g. spent/empty addresses). */
int ccw_keystore_mothball(const char *address, bonsai_err_ctx *err);   /* keys/ -> mothballed/ */
int ccw_keystore_unmothball(const char *address, bonsai_err_ctx *err); /* mothballed/ -> keys/ */
int ccw_mothballed_list(ccw_keyref_t **out, size_t *out_count, bonsai_err_ctx *err);

/* Set/overwrite a label for an address. Labels are at most 128 chars, may not
 * contain tab/newline (they would corrupt labels.tsv), and may not already be
 * in use by a different address (labels resolve spends — no ambiguity). */
int ccw_label_set(const char *address, const char *label, bonsai_err_ctx *err);
/* Look up a label for an address (malloc'd, or NULL). */
char *ccw_label_get(const char *address);

/* ---- vault --------------------------------------------------------------- */

/* True iff <home>/wallet.vault exists (the key store is locked). */
bool ccw_vault_exists(void);

/* ---- network helper ------------------------------------------------------ */

/* An owned WocClient + its libcurl transport (free via ccw_woc_close). */
typedef struct {
    woc_client_t          *client;
    http_transport_t       transport;
    bool                   own_transport;
} ccw_woc_t;

int  ccw_woc_open(ccw_woc_t *w, bonsai_err_ctx *err);
void ccw_woc_close(ccw_woc_t *w);

/* ---- command entry points (argc/argv after the subcommand) --------------- */
/* Each returns a process exit code (0 ok, 1 failure, 2 usage error). */
int ccw_cmd_new(int argc, char **argv);
int ccw_cmd_import(int argc, char **argv);
int ccw_cmd_keys(int argc, char **argv);
int ccw_cmd_address(int argc, char **argv);
int ccw_cmd_balance(int argc, char **argv);
int ccw_cmd_utxos(int argc, char **argv);
int ccw_cmd_tx(int argc, char **argv);        /* `tx <txid>` — status lookup   */
int ccw_cmd_history(int argc, char **argv);   /* `history [addr]` — funding txs */
int ccw_cmd_broadcast(int argc, char **argv);
int ccw_cmd_pay(int argc, char **argv);
int ccw_cmd_sweep(int argc, char **argv);
int ccw_cmd_send(int argc, char **argv);
int ccw_cmd_split(int argc, char **argv);
int ccw_cmd_opreturn(int argc, char **argv);
int ccw_cmd_consolidate(int argc, char **argv);
int ccw_cmd_mothball(int argc, char **argv);
int ccw_cmd_unmothball(int argc, char **argv);
int ccw_cmd_move_to_safe(int argc, char **argv);
int ccw_cmd_lock(int argc, char **argv);
int ccw_cmd_unlock(int argc, char **argv);
int ccw_cmd_vault_status(int argc, char **argv);

#endif /* CCW_CCW_H */
