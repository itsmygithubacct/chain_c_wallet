/*
 * rpc_node.h — Bitcoin SV JSON-RPC node backend (bitcoind).
 *
 * Uses chain_c's libcurl http_transport + cJSON to speak JSON-RPC. For UTXO
 * queries on arbitrary (non-wallet) addresses it registers them as watch-only
 * (importaddress) and reads them back with listunspent — the pre-scantxoutset
 * path that works on BSV 1.1.x.
 */
#ifndef CCW_RPC_NODE_H
#define CCW_RPC_NODE_H

#include <stdint.h>
#include <stdbool.h>

#include "common/error.h"
#include "chainSources/utxo_select.h"

typedef struct ccw_node ccw_node_t;

/* Open a node connection (reads CCW_NODE_URL / CCW_NODE_AUTH). */
int  ccw_node_open(ccw_node_t **out, bonsai_err_ctx *err);
void ccw_node_close(ccw_node_t *n);

int  ccw_node_list_utxos(ccw_node_t *n, const char *address,
                         funding_utxos_t *out, bonsai_err_ctx *err);
int  ccw_node_balance(ccw_node_t *n, const char *address,
                      int64_t *confirmed, int64_t *unconfirmed, bonsai_err_ctx *err);
int  ccw_node_broadcast(ccw_node_t *n, const char *rawhex,
                        char **out_txid, bonsai_err_ctx *err);
int  ccw_node_tx_status(ccw_node_t *n, const char *txid,
                        char state[16], int64_t *confs,
                        int64_t *height, bool *has_height, bonsai_err_ctx *err);

/* Ensure the node watches `address` (importaddress, no rescan) so subsequent
 * listunspent sees its funding UTXOs. Idempotent; ignores "already have" errors. */
int  ccw_node_watch(ccw_node_t *n, const char *address, bool rescan, bonsai_err_ctx *err);

/* Received-transaction history for `address` (txids that paid it), via
 * listreceivedbyaddress (watch-only). *out_txids is a malloc'd array of malloc'd
 * txid strings (free each + the array). */
int  ccw_node_history(ccw_node_t *n, const char *address,
                      char ***out_txids, size_t *out_count, bonsai_err_ctx *err);

#endif /* CCW_RPC_NODE_H */
