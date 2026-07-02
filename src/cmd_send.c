/*
 * cmd_send.c — spending commands: pay, sweep, send (multi-output), opreturn,
 * split, consolidate, move-to-safe. All build a spend_plan and run it through
 * chain_c's wallet_build_signed_spend; broadcast is gated by
 * CONFIRM_MAINNET_BROADCAST=yes (CCW_BROADCAST=yes off-mainnet) and by the
 * CCW_MAX_FEE safety cap.
 */
#include "ccw/ccw.h"
#include "cli_args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>

#include "crypto/ecdsa.h"
#include "common/hex.h"
#include "wallet/spend.h"
#include "ccw/chain.h"

/* Refuse any spend whose miner fee exceeds this many sats unless CCW_MAX_FEE
 * raises it (0 disables). A fat-fingered --fee must not burn a balance. */
#define CCW_DEFAULT_MAX_FEE 100000ULL

/* Broadcast gate: send only when explicitly confirmed. Accepts the chain_c
 * mainnet flag (CONFIRM_MAINNET_BROADCAST=yes) or the wallet flag CCW_BROADCAST=yes
 * (handy on regtest/testnet, where "mainnet" wording is misleading). */
static bool ccw_should_broadcast(void)
{
    if (confirm_mainnet_broadcast()) return true;
    if (ccw_network() == BSV_MAINNET) return false;
    const char *b = getenv("CCW_BROADCAST");
    return b && strcmp(b, "yes") == 0;
}

/* Resolve the fee safety cap (sats). False on a malformed CCW_MAX_FEE. */
static bool fee_cap(uint64_t *out, const char *action)
{
    *out = CCW_DEFAULT_MAX_FEE;
    const char *e = getenv("CCW_MAX_FEE");
    if (!e || !e[0]) return true;
    int64_t v = 0;
    if (!parse_sats(e, &v)) {
        fprintf(stderr, "ccw %s: invalid CCW_MAX_FEE '%s' (sats; 0 disables the cap)\n",
                action, e);
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

/* Resolve the funding key, fetch UTXOs via the active backend, build+sign `plan`
 * (through chain_c), print the plan, and broadcast iff confirmed AND the fee is
 * within the safety cap. */
static int run_spend(const char *from_sel, const spend_plan_t *plan,
                     const char *action)
{
    bonsai_err_ctx err = {0};

    uint64_t cap = 0;
    if (!fee_cap(&cap, action)) return 1;

    key_file_t kf;
    int rc = ccw_keystore_resolve(from_sel, &kf, &err);
    if (rc != BNS_OK) { fprintf(stderr, "ccw %s: %s\n", action, err.msg); return 1; }

    ecdsa_key_t *key = NULL;
    rc = ecdsa_key_from_wif(kf.wif, &key, NULL);
    if (rc != BNS_OK) { fprintf(stderr, "ccw %s: invalid WIF\n", action); key_file_free(&kf); return 1; }

    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw %s: %s\n", action, err.msg); ecdsa_key_free(key); key_file_free(&kf); return 1; }

    funding_utxos_t ranked;
    memset(&ranked, 0, sizeof ranked);
    rc = ccw_chain_list_utxos(chain, kf.address, &ranked, &err);
    if (rc != BNS_OK) { fprintf(stderr, "ccw %s: %s\n", action, err.msg); ccw_chain_close(chain); ecdsa_key_free(key); key_file_free(&kf); return 1; }

    spend_plan_t p = *plan;
    if (!p.change_address) p.change_address = kf.address;

    spend_result_t res;
    rc = wallet_build_signed_spend(ccw_network(), key, kf.address,
                                   ranked.items, ranked.count, &p, &res, &err);
    funding_utxos_free(&ranked);
    if (rc != BNS_OK) {
        fprintf(stderr, "ccw %s: %s\n", action, err.msg[0] ? err.msg : bns_err_name((bonsai_err_t)rc));
        ccw_chain_close(chain); ecdsa_key_free(key); key_file_free(&kf);
        return 1;
    }

    printf("%-13s: %s\n", action, res.txid);
    printf("from         : %s  [%s]\n", kf.address, ccw_network_name());
    printf("inputs       : %zu  (%" PRIu64 " sats)\n", res.num_inputs, res.total_in);
    printf("outputs sent : %" PRIu64 " sats\n", res.total_out - res.change);
    printf("change       : %" PRIu64 " sats -> %s\n", res.change, p.change_address);
    printf("fee / size   : %" PRIu64 " sats / %zu bytes\n", res.fee, res.size_bytes);

    int ret = 0;
    if (cap && res.fee > cap) {
        fprintf(stderr, "\nccw %s: REFUSED — fee %" PRIu64 " sats exceeds the safety cap"
                        " (%" PRIu64 " sats).\nRaise it with CCW_MAX_FEE=<sats>"
                        " (0 disables) if this fee is intended.\n",
                action, res.fee, cap);
        ret = 1;
    } else if (!ccw_should_broadcast()) {
        printf("\nDRY RUN — set CONFIRM_MAINNET_BROADCAST=yes to send on mainnet; CCW_BROADCAST=yes is accepted only off-mainnet.\n");
        printf("raw tx: %s\n", res.raw_hex);
    } else {
        char *btxid = NULL;
        rc = ccw_chain_broadcast(chain, res.raw_hex, &btxid, &err);
        if (rc != BNS_OK) { fprintf(stderr, "ccw %s: broadcast failed: %s\n", action, err.msg); ret = 1; }
        else printf("\nBROADCAST OK: %s\n", btxid);
        free(btxid);
    }
    spend_result_free(&res);
    ccw_chain_close(chain); ecdsa_key_free(key); key_file_free(&kf);
    return ret;
}

/* ccw pay <to> <sats> [--from sel] [--fee rate] */
int ccw_cmd_pay(int argc, char **argv)
{
    static const char *U = "ccw pay <to-address> <sats> [--from <addr|label>] [--fee <sats/KB>]";
    const char *from = take_opt(&argc, argv, "--from");
    const char *feo = take_opt(&argc, argv, "--fee");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "pay")) return 2;
    if (!args_expect(argc, argv, 2, 2, false, "pay", U)) return 2;
    int64_t sats = 0;
    if (!parse_sats(argv[1], &sats) || sats <= 0) { fprintf(stderr, "ccw pay: bad amount '%s'\n", argv[1]); return 2; }

    spend_recipient_t r; memset(&r, 0, sizeof r);
    strncpy(r.address, argv[0], sizeof r.address - 1);
    r.satoshis = (uint64_t)sats;
    spend_plan_t plan; memset(&plan, 0, sizeof plan);
    plan.recipients = &r; plan.num_recipients = 1;
    plan.fee_per_kb = (uint64_t)fee;
    return run_spend(from, &plan, "pay");
}

/* ccw sweep <to> [--from sel] [--fee rate] */
int ccw_cmd_sweep(int argc, char **argv)
{
    static const char *U = "ccw sweep <to-address> [--from <addr|label>] [--fee <sats/KB>]";
    const char *from = take_opt(&argc, argv, "--from");
    const char *feo = take_opt(&argc, argv, "--fee");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "sweep")) return 2;
    if (!args_expect(argc, argv, 1, 1, false, "sweep", U)) return 2;

    spend_recipient_t r; memset(&r, 0, sizeof r);
    strncpy(r.address, argv[0], sizeof r.address - 1);
    spend_plan_t plan; memset(&plan, 0, sizeof plan);
    plan.recipients = &r; plan.num_recipients = 1; plan.send_all = true;
    plan.fee_per_kb = (uint64_t)fee;
    return run_spend(from, &plan, "sweep");
}

/* ccw send <to1> <sats1> [<to2> <sats2> ...] [--from sel] [--fee rate] */
int ccw_cmd_send(int argc, char **argv)
{
    static const char *U = "ccw send <to> <sats> [<to> <sats> ...] [--from <addr|label>] [--fee <sats/KB>]";
    const char *from = take_opt(&argc, argv, "--from");
    const char *feo = take_opt(&argc, argv, "--fee");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "send")) return 2;
    if (!args_expect(argc, argv, 2, argc > 2 ? argc : 2, false, "send", U)) return 2;
    if ((argc % 2) != 0) {
        fprintf(stderr, "ccw send: recipients come in <to> <sats> pairs\nusage: %s\n", U);
        return 2;
    }
    size_t nr = (size_t)argc / 2;
    spend_recipient_t *rs = calloc(nr, sizeof *rs);
    if (!rs) { fprintf(stderr, "ccw send: oom\n"); return 1; }
    for (size_t i = 0; i < nr; i++) {
        int64_t sats = 0;
        if (!parse_sats(argv[i * 2 + 1], &sats) || sats <= 0) {
            fprintf(stderr, "ccw send: bad amount '%s'\n", argv[i * 2 + 1]);
            free(rs); return 2;
        }
        strncpy(rs[i].address, argv[i * 2], sizeof rs[i].address - 1);
        rs[i].satoshis = (uint64_t)sats;
    }
    spend_plan_t plan; memset(&plan, 0, sizeof plan);
    plan.recipients = rs; plan.num_recipients = nr;
    plan.fee_per_kb = (uint64_t)fee;
    int ret = run_spend(from, &plan, "send");
    free(rs);
    return ret;
}

/* ccw opreturn <text> [--from sel] [--fee rate]  (use --hex for hex bytes) */
int ccw_cmd_opreturn(int argc, char **argv)
{
    static const char *U = "ccw opreturn <text>|--hex <hex> [--from <addr|label>] [--fee <sats/KB>]";
    const char *from = take_opt(&argc, argv, "--from");
    const char *feo = take_opt(&argc, argv, "--fee");
    const char *hex = take_opt(&argc, argv, "--hex");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "opreturn")) return 2;

    const uint8_t *data = NULL; size_t dlen = 0;
    byte_buf_t hexbuf;
    bool hexbuf_init = false;
    if (hex) {
        /* --hex form: no positionals may remain. */
        if (!args_expect(argc, argv, 0, 0, true, "opreturn", U)) return 2;
        hexbuf_init = true;
        int rc = hex_decode(hex, &hexbuf);
        if (rc != BNS_OK) {
            fprintf(stderr, "ccw opreturn: bad hex\n");
            byte_buf_free(&hexbuf);
            return 2;
        }
        data = hexbuf.data;
        dlen = hexbuf.len;
    } else {
        /* Text form: exactly one payload argument. The payload may begin with
         * '-' (it is free text), but a known option name here means its value
         * was forgotten — reject that instead of writing it on-chain. */
        if (argc >= 1 && (strcmp(argv[0], "--hex") == 0 ||
                          strcmp(argv[0], "--from") == 0 ||
                          strcmp(argv[0], "--fee") == 0)) {
            fprintf(stderr, "ccw opreturn: option '%s' requires a value\nusage: %s\n", argv[0], U);
            return 2;
        }
        if (!args_expect(argc, argv, 1, 1, true, "opreturn", U)) return 2;
        data = (const uint8_t *)argv[0];
        dlen = strlen(argv[0]);
    }

    spend_plan_t plan; memset(&plan, 0, sizeof plan);
    plan.op_return_data = data; plan.op_return_len = dlen;
    plan.fee_per_kb = (uint64_t)fee;
    int ret = run_spend(from, &plan, "opreturn");
    if (hexbuf_init) byte_buf_free(&hexbuf);
    return ret;
}

/* ccw split <n> [--from sel] [--fee rate] [--size sats] [--new]
 * Split the funding balance into <n> outputs. Default: <n> roughly-equal outputs
 * back to the funding address (change absorbs the remainder). --size <sats> makes
 * each output exactly that size; --new sends each output to a freshly-generated
 * wallet address (for UTXO/privacy spreading, like poorwallet's split_funds). */
int ccw_cmd_split(int argc, char **argv)
{
    static const char *U = "ccw split <count> [--from x] [--fee r] [--size sats] [--new]";
    const char *from = take_opt(&argc, argv, "--from");
    const char *feo  = take_opt(&argc, argv, "--fee");
    const char *szo  = take_opt(&argc, argv, "--size");
    bool newf = take_flag(&argc, argv, "--new");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "split")) return 2;
    if (!args_expect(argc, argv, 1, 1, false, "split", U)) return 2;
    int64_t nv = 0;
    if (!parse_sats(argv[0], &nv) || nv < 1 || nv > 1000) {
        fprintf(stderr, "ccw split: count must be an integer 1..1000\n");
        return 2;
    }
    long n = (long)nv;

    bonsai_err_ctx err = {0};
    key_file_t kf;
    if (ccw_keystore_resolve(from, &kf, &err) != BNS_OK) { fprintf(stderr, "ccw split: %s\n", err.msg); return 1; }
    char fund_addr[80]; snprintf(fund_addr, sizeof fund_addr, "%s", kf.address);
    key_file_free(&kf);

    int64_t per = 0;
    if (szo) {
        if (!parse_sats(szo, &per) || per < WALLET_DUST_THRESHOLD) { fprintf(stderr, "ccw split: --size must be >= %d\n", WALLET_DUST_THRESHOLD); return 2; }
    } else {
        /* Divide the spendable balance into n outputs; a reserve is left for the
         * fee and folds into the change output. */
        ccw_chain_t *chain = NULL;
        if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw split: %s\n", err.msg); return 1; }
        int64_t c = 0, u = 0;
        if (ccw_chain_balance(chain, fund_addr, &c, &u, &err) != BNS_OK) { fprintf(stderr, "ccw split: %s\n", err.msg); ccw_chain_close(chain); return 1; }
        ccw_chain_close(chain);
        int64_t total = c + u;
        int64_t reserve = 1000 + (int64_t)n * 50;
        per = (total - reserve) / n;
        if (per < WALLET_DUST_THRESHOLD) { fprintf(stderr, "ccw split: balance %" PRId64 " too small to split into %ld outputs\n", total, n); return 1; }
    }

    spend_recipient_t *rs = calloc((size_t)n, sizeof *rs);
    if (!rs) { fprintf(stderr, "ccw split: oom\n"); return 1; }
    for (long i = 0; i < n; i++) {
        if (newf) {
            char *a = NULL;
            if (ccw_keystore_new(NULL, &a, &err) != BNS_OK) { fprintf(stderr, "ccw split: %s\n", err.msg); free(rs); return 1; }
            snprintf(rs[i].address, sizeof rs[i].address, "%s", a);
            free(a);
        } else {
            snprintf(rs[i].address, sizeof rs[i].address, "%s", fund_addr);
        }
        rs[i].satoshis = (uint64_t)per;
    }
    spend_plan_t plan; memset(&plan, 0, sizeof plan);
    plan.recipients = rs; plan.num_recipients = (size_t)n;
    plan.fee_per_kb = (uint64_t)fee;
    int ret = run_spend(from, &plan, "split");
    free(rs);
    return ret;
}

/* ccw consolidate [--from sel] [--to addr|label] [--fee rate]
 * Sweeps every UTXO of the funding key into a single output (default: back to
 * the same address) — combining dust into one confirmed UTXO. */
int ccw_cmd_consolidate(int argc, char **argv)
{
    static const char *U = "ccw consolidate [--from <addr|label>] [--to <addr|label>] [--fee <sats/KB>]";
    const char *from = take_opt(&argc, argv, "--from");
    const char *to_sel = take_opt(&argc, argv, "--to");
    const char *feo = take_opt(&argc, argv, "--fee");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "consolidate")) return 2;
    if (!args_expect(argc, argv, 0, 0, false, "consolidate", U)) return 2;

    /* Resolve the destination address (default: the funding address). */
    bonsai_err_ctx err = {0};
    char to_addr[80] = {0};
    if (to_sel) {
        key_file_t tkf;
        if (ccw_keystore_resolve(to_sel, &tkf, &err) != BNS_OK) { fprintf(stderr, "ccw consolidate: --to: %s\n", err.msg); return 1; }
        snprintf(to_addr, sizeof to_addr, "%s", tkf.address);
        key_file_free(&tkf);
    } else {
        key_file_t fkf;
        if (ccw_keystore_resolve(from, &fkf, &err) != BNS_OK) { fprintf(stderr, "ccw consolidate: %s\n", err.msg); return 1; }
        snprintf(to_addr, sizeof to_addr, "%s", fkf.address);
        key_file_free(&fkf);
    }

    spend_recipient_t r; memset(&r, 0, sizeof r);
    snprintf(r.address, sizeof r.address, "%s", to_addr);
    spend_plan_t plan; memset(&plan, 0, sizeof plan);
    plan.recipients = &r; plan.num_recipients = 1; plan.send_all = true;
    plan.fee_per_kb = (uint64_t)fee;
    return run_spend(from, &plan, "consolidate");
}

/* ccw move-to-safe <cold-address> [--fee rate]
 * Sweep EVERY funded wallet address to one (usually cold/external) address —
 * poorwallet's move_to_safe. Each address is a separate sweep tx. Any address
 * that cannot be swept (or verified) is reported and fails the command:
 * "success" must mean ALL funds moved. */
int ccw_cmd_move_to_safe(int argc, char **argv)
{
    static const char *U = "ccw move-to-safe <cold-address> [--fee <sats/KB>]";
    const char *feo = take_opt(&argc, argv, "--fee");
    int64_t fee = 0;
    if (!parse_fee_opt(feo, &fee, "move-to-safe")) return 2;
    if (!args_expect(argc, argv, 1, 1, false, "move-to-safe", U)) return 2;
    const char *cold = argv[0];

    bonsai_err_ctx err = {0};
    ccw_keyref_t *list = NULL; size_t n = 0;
    if (ccw_keystore_list(&list, &n, &err) != BNS_OK) { fprintf(stderr, "ccw move-to-safe: %s\n", err.msg); return 1; }
    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw move-to-safe: %s\n", err.msg); ccw_keyref_list_free(list, n); return 1; }

    int swept = 0, ret = 0;
    for (size_t i = 0; i < n; i++) {
        int64_t c = 0, u = 0;
        if (ccw_chain_balance(chain, list[i].address, &c, &u, &err) != BNS_OK) {
            fprintf(stderr, "  %s: balance check FAILED (%s) — NOT swept\n",
                    list[i].address, err.msg);
            ret = 1;
            continue;
        }
        if (c + u < WALLET_DUST_THRESHOLD) continue;   /* skip empty/dust */
        printf("-- sweeping %s (%" PRId64 " sats) -> %s\n", list[i].address, c + u, cold);
        spend_recipient_t r; memset(&r, 0, sizeof r);
        snprintf(r.address, sizeof r.address, "%s", cold);
        spend_plan_t plan; memset(&plan, 0, sizeof plan);
        plan.recipients = &r; plan.num_recipients = 1; plan.send_all = true;
        plan.fee_per_kb = (uint64_t)fee;
        if (run_spend(list[i].address, &plan, "move-to-safe") == 0) swept++;
        else ret = 1;
    }
    ccw_keyref_list_free(list, n);

    /* Mothballed keys are not swept (their key files are hidden from the
     * active store) but funds there must never be silently left behind. */
    ccw_keyref_t *moth = NULL; size_t nm = 0;
    if (ccw_mothballed_list(&moth, &nm, &err) == BNS_OK) {
        for (size_t i = 0; i < nm; i++) {
            int64_t c = 0, u = 0;
            if (ccw_chain_balance(chain, moth[i].address, &c, &u, &err) != BNS_OK) {
                fprintf(stderr, "  mothballed %s: balance check FAILED (%s)\n",
                        moth[i].address, err.msg);
                ret = 1;
                continue;
            }
            if (c + u >= WALLET_DUST_THRESHOLD) {
                fprintf(stderr, "WARNING: mothballed address %s holds %" PRId64 " sats — "
                                "run 'ccw unmothball %s' and re-run move-to-safe\n",
                        moth[i].address, c + u, moth[i].address);
                ret = 1;
            }
        }
        ccw_keyref_list_free(moth, nm);
    }
    ccw_chain_close(chain);

    fprintf(stderr, "swept %d address%s to %s\n", swept, swept == 1 ? "" : "es", cold);
    if (ret)
        fprintf(stderr, "move-to-safe: INCOMPLETE — some funds were NOT swept (see above)\n");
    return ret;
}
