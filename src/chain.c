/*
 * chain.c — chain-access provider: network detection + backend dispatch (see
 * ccw/chain.h). Wraps either chain_c's WhatsOnChain client (mainnet) or the
 * bitcoind JSON-RPC node (regtest/testnet/local).
 */
#include "ccw/chain.h"
#include "ccw/ccw.h"        /* ccw_woc_t + ccw_woc_open/close */
#include "ccw/rpc_node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chainSources/woc_client.h"

bsv_network_t ccw_network(void)
{
    const char *nw = getenv("CCW_NETWORK");
    if (nw && (strcmp(nw, "regtest") == 0 || strcmp(nw, "testnet") == 0))
        return BSV_TESTNET;
    return BSV_MAINNET;
}

const char *ccw_network_name(void)
{
    const char *nw = getenv("CCW_NETWORK");
    if (nw && strcmp(nw, "regtest") == 0) return "regtest";
    if (nw && strcmp(nw, "testnet") == 0) return "testnet";
    return "mainnet";
}

typedef enum { BK_WOC, BK_NODE } backend_t;

static backend_t choose_backend(void)
{
    const char *b = getenv("CCW_BACKEND");
    if (b && strcmp(b, "node") == 0) return BK_NODE;
    if (b && strcmp(b, "woc") == 0)  return BK_WOC;
    const char *nu = getenv("CCW_NODE_URL");
    if (nu && nu[0])                 return BK_NODE;
    if (ccw_network() == BSV_TESTNET) return BK_NODE;  /* regtest/testnet -> node */
    return BK_WOC;
}

const char *ccw_backend_name(void) { return choose_backend() == BK_NODE ? "node" : "woc"; }

struct ccw_chain {
    backend_t   backend;
    ccw_woc_t   woc;    /* BK_WOC */
    ccw_node_t *node;   /* BK_NODE */
};

int ccw_chain_open(ccw_chain_t **out, bonsai_err_ctx *err)
{
    if (!out) return BNS_EINVAL;
    ccw_chain_t *c = calloc(1, sizeof *c);
    if (!c) return bns_fail(err, BNS_ENOMEM, "oom");
    c->backend = choose_backend();
    int rc = (c->backend == BK_NODE) ? ccw_node_open(&c->node, err)
                                     : ccw_woc_open(&c->woc, err);
    if (rc != BNS_OK) { free(c); return rc; }
    *out = c;
    return BNS_OK;
}

void ccw_chain_close(ccw_chain_t *c)
{
    if (!c) return;
    if (c->backend == BK_NODE) ccw_node_close(c->node);
    else                       ccw_woc_close(&c->woc);
    free(c);
}

int ccw_chain_list_utxos(ccw_chain_t *c, const char *address,
                         funding_utxos_t *out, bonsai_err_ctx *err)
{
    memset(out, 0, sizeof *out);
    if (c->backend == BK_NODE)
        return ccw_node_list_utxos(c->node, address, out, err);
    woc_utxos_t u;
    memset(&u, 0, sizeof u);
    int rc = woc_client_list_utxos(c->woc.client, address, &u);
    if (rc != BNS_OK) return bns_fail(err, rc, "UTXO listing failed");
    rc = rank_funding_utxos(u.items, u.count, NULL, out);
    woc_utxos_free(&u);
    if (rc != BNS_OK) return bns_fail(err, rc, "rank failed");
    return BNS_OK;
}

int ccw_chain_balance(ccw_chain_t *c, const char *address,
                      int64_t *confirmed, int64_t *unconfirmed, bonsai_err_ctx *err)
{
    if (c->backend == BK_NODE)
        return ccw_node_balance(c->node, address, confirmed, unconfirmed, err);
    woc_balance_t b;
    memset(&b, 0, sizeof b);
    int rc = woc_client_balance(c->woc.client, address, &b);
    if (rc != BNS_OK) return bns_fail(err, rc, "balance lookup failed");
    *confirmed = b.confirmed;
    *unconfirmed = b.unconfirmed;
    return BNS_OK;
}

int ccw_chain_broadcast(ccw_chain_t *c, const char *rawhex,
                        char **out_txid, bonsai_err_ctx *err)
{
    if (c->backend == BK_NODE)
        return ccw_node_broadcast(c->node, rawhex, out_txid, err);
    int rc = woc_client_broadcast(c->woc.client, rawhex, out_txid);
    if (rc != BNS_OK) return bns_fail(err, rc, "broadcast failed");
    return BNS_OK;
}

int ccw_chain_tx_status(ccw_chain_t *c, const char *txid,
                        char state[16], int64_t *confs,
                        int64_t *height, bool *has_height, bonsai_err_ctx *err)
{
    if (c->backend == BK_NODE)
        return ccw_node_tx_status(c->node, txid, state, confs, height, has_height, err);
    tx_status_t st;
    memset(&st, 0, sizeof st);
    int rc = woc_client_tx_status(c->woc.client, txid, &st);
    if (rc != BNS_OK) return bns_fail(err, rc, "tx status failed");
    snprintf(state, 16, "%s", st.state == TX_STATE_CONFIRMED ? "confirmed"
                            : st.state == TX_STATE_MEMPOOL   ? "mempool" : "unknown");
    *confs = st.confirmations;
    *height = st.block_height;
    *has_height = st.has_block_height;
    return BNS_OK;
}

int ccw_chain_history(ccw_chain_t *c, const char *address,
                      char ***out_txids, size_t *out_count, bonsai_err_ctx *err)
{
    *out_txids = NULL; *out_count = 0;
    if (c->backend == BK_NODE)
        return ccw_node_history(c->node, address, out_txids, out_count, err);
    return bns_fail(err, BNS_EUNSUPPORTED,
                    "per-address history requires the node backend (use a block explorer on mainnet WoC)");
}
