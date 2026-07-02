/*
 * cmd_chain.c — chain-query commands: balance, utxos, tx (status), history,
 * broadcast. Network I/O goes through the ccw_chain provider (WoC on mainnet,
 * bitcoind JSON-RPC on regtest/testnet/local).
 */
#include "ccw/ccw.h"
#include "ccw/chain.h"
#include "cli_args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

/* Resolve a selector to just an address string (loads+verifies the key). */
static int resolve_address(const char *sel, char *out, size_t out_sz, bonsai_err_ctx *err)
{
    key_file_t kf;
    int rc = ccw_keystore_resolve(sel, &kf, err);
    if (rc != BNS_OK) return rc;
    snprintf(out, out_sz, "%s", kf.address);
    key_file_free(&kf);
    return BNS_OK;
}

int ccw_cmd_balance(int argc, char **argv)
{
    bool all = take_flag(&argc, argv, "--all");
    if (!args_expect(argc, argv, 0, all ? 0 : 1, false, "balance",
                     "ccw balance [addr|label|--all]"))
        return 2;
    const char *sel = (argc > 0) ? argv[0] : NULL;

    bonsai_err_ctx err = {0};
    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw balance: %s\n", err.msg); return 1; }

    int ret = 0;
    if (all) {
        ccw_keyref_t *list = NULL; size_t n = 0;
        if (ccw_keystore_list(&list, &n, &err) != BNS_OK) { fprintf(stderr, "%s\n", err.msg); ccw_chain_close(chain); return 1; }
        int64_t tot_c = 0, tot_u = 0;
        for (size_t i = 0; i < n; i++) {
            int64_t c = 0, u = 0;
            if (ccw_chain_balance(chain, list[i].address, &c, &u, &err) != BNS_OK) { fprintf(stderr, "  %s: %s\n", list[i].address, err.msg); ret = 1; continue; }
            tot_c += c; tot_u += u;
            printf("%s\t%" PRId64 "\t%" PRId64 "%s%s\n", list[i].address, c, u,
                   list[i].label ? "\t" : "", list[i].label ? list[i].label : "");
        }
        printf("TOTAL\t%" PRId64 "\t%" PRId64 "\n", tot_c, tot_u);
        ccw_keyref_list_free(list, n);
    } else {
        char addr[80];
        if (resolve_address(sel, addr, sizeof addr, &err) != BNS_OK) { fprintf(stderr, "ccw balance: %s\n", err.msg); ccw_chain_close(chain); return 1; }
        int64_t c = 0, u = 0;
        if (ccw_chain_balance(chain, addr, &c, &u, &err) != BNS_OK) { fprintf(stderr, "ccw balance: %s\n", err.msg); ccw_chain_close(chain); return 1; }
        printf("address     : %s  [%s]\n", addr, ccw_network_name());
        printf("confirmed   : %" PRId64 " sats\n", c);
        printf("unconfirmed : %" PRId64 " sats\n", u);
        printf("spendable   : %" PRId64 " sats\n", c + u);
    }
    ccw_chain_close(chain);
    return ret;
}

int ccw_cmd_utxos(int argc, char **argv)
{
    if (!args_expect(argc, argv, 0, 1, false, "utxos", "ccw utxos [addr|label]"))
        return 2;
    const char *sel = (argc > 0) ? argv[0] : NULL;
    bonsai_err_ctx err = {0};
    char addr[80];
    if (resolve_address(sel, addr, sizeof addr, &err) != BNS_OK) { fprintf(stderr, "ccw utxos: %s\n", err.msg); return 1; }

    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw utxos: %s\n", err.msg); return 1; }
    funding_utxos_t ranked;
    memset(&ranked, 0, sizeof ranked);
    if (ccw_chain_list_utxos(chain, addr, &ranked, &err) != BNS_OK) { fprintf(stderr, "ccw utxos: %s\n", err.msg); ccw_chain_close(chain); return 1; }

    uint64_t total = 0;
    for (size_t i = 0; i < ranked.count; i++) {
        printf("%s:%" PRIu32 "\t%" PRId64 "\t%s\n", ranked.items[i].tx_id,
               ranked.items[i].output_index, ranked.items[i].satoshis,
               ranked.items[i].confirmed ? "confirmed" : "unconfirmed");
    }
    if (funding_utxos_total(ranked.items, ranked.count, &total) != BNS_OK) {
        fprintf(stderr, "ccw utxos: funding total out of range\n");
        funding_utxos_free(&ranked);
        ccw_chain_close(chain);
        return 1;
    }
    printf("%zu UTXO%s, %" PRIu64 " sats total\n", ranked.count, ranked.count == 1 ? "" : "s", total);
    funding_utxos_free(&ranked);
    ccw_chain_close(chain);
    return 0;
}

/* ccw tx <txid> — transaction status lookup. */
int ccw_cmd_tx(int argc, char **argv)
{
    if (!args_expect(argc, argv, 1, 1, false, "tx", "ccw tx <txid>"))
        return 2;
    const char *txid = argv[0];
    bonsai_err_ctx err = {0};
    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw tx: %s\n", err.msg); return 1; }
    char state[16]; int64_t confs = 0, height = 0; bool has_height = false;
    int rc = ccw_chain_tx_status(chain, txid, state, &confs, &height, &has_height, &err);
    ccw_chain_close(chain);
    if (rc != BNS_OK) { fprintf(stderr, "ccw tx: %s\n", err.msg); return 1; }
    printf("txid          : %s\n", txid);
    printf("state         : %s\n", state);
    printf("confirmations : %" PRId64 "\n", confs);
    if (has_height) printf("block height  : %" PRId64 "\n", height);
    return 0;
}

/* ccw history [addr|label] — txids that funded an address (node backend). */
int ccw_cmd_history(int argc, char **argv)
{
    if (!args_expect(argc, argv, 0, 1, false, "history", "ccw history [addr|label]"))
        return 2;
    const char *sel = (argc > 0) ? argv[0] : NULL;
    bonsai_err_ctx err = {0};
    char addr[80];
    if (resolve_address(sel, addr, sizeof addr, &err) != BNS_OK) { fprintf(stderr, "ccw history: %s\n", err.msg); return 1; }

    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw history: %s\n", err.msg); return 1; }
    char **txids = NULL; size_t n = 0;
    int rc = ccw_chain_history(chain, addr, &txids, &n, &err);
    if (rc != BNS_OK) { fprintf(stderr, "ccw history: %s\n", err.msg); ccw_chain_close(chain); return 1; }

    printf("history for %s  [%s]\n", addr, ccw_network_name());
    for (size_t i = 0; i < n; i++) {
        char state[16]; int64_t confs = 0, h = 0; bool hh = false;
        if (ccw_chain_tx_status(chain, txids[i], state, &confs, &h, &hh, &err) != BNS_OK) snprintf(state, sizeof state, "?");
        printf("  %s\t%s\tconf=%" PRId64 "\n", txids[i], state, confs);
        free(txids[i]);
    }
    free(txids);
    printf("%zu transaction%s paid this address\n", n, n == 1 ? "" : "s");
    ccw_chain_close(chain);
    return 0;
}

int ccw_cmd_broadcast(int argc, char **argv)
{
    if (!args_expect(argc, argv, 1, 1, false, "broadcast", "ccw broadcast <raw-tx-hex>"))
        return 2;
    bonsai_err_ctx err = {0};
    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw broadcast: %s\n", err.msg); return 1; }
    char *txid = NULL;
    int rc = ccw_chain_broadcast(chain, argv[0], &txid, &err);
    ccw_chain_close(chain);
    if (rc != BNS_OK) { fprintf(stderr, "ccw broadcast: %s\n", err.msg); free(txid); return 1; }
    printf("%s\n", txid ? txid : "");
    free(txid);
    return 0;
}
