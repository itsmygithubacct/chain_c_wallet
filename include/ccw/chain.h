/*
 * chain.h — the wallet's chain-access provider abstraction.
 *
 * ccw talks to the chain through one of two backends, selected at runtime:
 *   - "woc"  : chain_c's WhatsOnChain client (mainnet only).
 *   - "node" : a Bitcoin SV JSON-RPC node (regtest/testnet/local mainnet).
 *
 * Selection (env):
 *   CCW_NETWORK = mainnet (default) | testnet | regtest   -> address version bytes
 *   CCW_BACKEND = woc | node                              -> force a backend
 *   default: node when CCW_NETWORK is testnet/regtest OR CCW_NODE_URL is set;
 *            otherwise woc.
 *   CCW_NODE_URL  (default http://127.0.0.1:18332)
 *   CCW_NODE_AUTH (default ccw:ccwregtestpass, spliced into the URL for basic auth)
 */
#ifndef CCW_CHAIN_H
#define CCW_CHAIN_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "common/error.h"
#include "bsv/address.h"                 /* bsv_network_t */
#include "chainSources/utxo_select.h"    /* funding_utxos_t */

/* Active network (from CCW_NETWORK). regtest maps to BSV_TESTNET version bytes. */
bsv_network_t ccw_network(void);
const char   *ccw_network_name(void);   /* "mainnet" | "testnet" | "regtest" */
const char   *ccw_backend_name(void);   /* "woc" | "node" */

typedef struct ccw_chain ccw_chain_t;

/* Open the configured chain backend. */
int  ccw_chain_open(ccw_chain_t **out, bonsai_err_ctx *err);
void ccw_chain_close(ccw_chain_t *c);

/* Ranked (confirmed-first, largest-first) spendable UTXOs for `address`. */
int  ccw_chain_list_utxos(ccw_chain_t *c, const char *address,
                          funding_utxos_t *out, bonsai_err_ctx *err);

/* Confirmed / unconfirmed satoshi balance for `address`. */
int  ccw_chain_balance(ccw_chain_t *c, const char *address,
                       int64_t *confirmed, int64_t *unconfirmed, bonsai_err_ctx *err);

/* Broadcast a signed raw tx; *out_txid malloc'd (caller frees). */
int  ccw_chain_broadcast(ccw_chain_t *c, const char *rawhex,
                         char **out_txid, bonsai_err_ctx *err);

/* Transaction status: state ("confirmed"/"mempool"/"unknown"), confirmations,
 * and block height (valid iff *has_height). */
int  ccw_chain_tx_status(ccw_chain_t *c, const char *txid,
                         char state[16], int64_t *confs,
                         int64_t *height, bool *has_height, bonsai_err_ctx *err);

/* Per-address transaction history (txids that paid the address). *out_txids is a
 * malloc'd array of malloc'd strings (free each + the array). BNS_EUNSUPPORTED on
 * the WoC backend (mainnet). */
int  ccw_chain_history(ccw_chain_t *c, const char *address,
                       char ***out_txids, size_t *out_count, bonsai_err_ctx *err);

#endif /* CCW_CHAIN_H */
