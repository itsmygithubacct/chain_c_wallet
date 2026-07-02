/*
 * cmd_lifecycle.c — address lifecycle: mothball / unmothball.
 *
 * Mothballing moves a key file into <home>/mothballed/ so spent/empty addresses
 * stop cluttering the active listing (retained, not deleted). Only EMPTY
 * addresses may be mothballed — a mothballed address is hidden from balance
 * --all and move-to-safe, so hiding funds is refused. Mirrors poorwallet's
 * mothball_old_addresses.
 */
#include "ccw/ccw.h"
#include "ccw/chain.h"
#include "cli_args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

/* ccw mothball [addr|label] [--dry-run]
 *   with a selector : mothball that address (verified empty first).
 *   without         : mothball every ACTIVE address whose balance is zero. */
int ccw_cmd_mothball(int argc, char **argv)
{
    static const char *U = "ccw mothball [addr|label] [--dry-run]";
    bool dry = false;
    const char *sel = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dry-run") == 0) {
            dry = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ccw mothball: unknown option '%s'\nusage: %s\n", argv[i], U);
            return 2;
        } else if (sel) {
            fprintf(stderr, "ccw mothball: unexpected extra argument '%s'\nusage: %s\n", argv[i], U);
            return 2;
        } else {
            sel = argv[i];
        }
    }
    bonsai_err_ctx err = {0};

    if (sel) {
        /* Resolve a label to its address if needed. */
        key_file_t kf;
        if (ccw_keystore_resolve(sel, &kf, &err) != BNS_OK) { fprintf(stderr, "ccw mothball: %s\n", err.msg); return 1; }
        char addr[80]; snprintf(addr, sizeof addr, "%s", kf.address); key_file_free(&kf);

        /* Never hide a funded address: verify the balance is zero first. */
        ccw_chain_t *chain = NULL;
        if (ccw_chain_open(&chain, &err) != BNS_OK) {
            fprintf(stderr, "ccw mothball: %s (cannot verify balance; refusing)\n", err.msg);
            return 1;
        }
        int64_t c = 0, u = 0;
        int brc = ccw_chain_balance(chain, addr, &c, &u, &err);
        ccw_chain_close(chain);
        if (brc != BNS_OK) {
            fprintf(stderr, "ccw mothball: cannot verify balance of %s (%s); refusing\n", addr, err.msg);
            return 1;
        }
        if (c + u != 0) {
            fprintf(stderr, "ccw mothball: %s holds %" PRId64 " sats; refusing to mothball a funded address (sweep it first)\n",
                    addr, c + u);
            return 1;
        }

        if (dry) { printf("would mothball %s\n", addr); return 0; }
        if (ccw_keystore_mothball(addr, &err) != BNS_OK) { fprintf(stderr, "ccw mothball: %s\n", err.msg); return 1; }
        printf("mothballed %s\n", addr);
        return 0;
    }

    ccw_keyref_t *list = NULL; size_t n = 0;
    if (ccw_keystore_list(&list, &n, &err) != BNS_OK) { fprintf(stderr, "%s\n", err.msg); return 1; }
    ccw_chain_t *chain = NULL;
    if (ccw_chain_open(&chain, &err) != BNS_OK) { fprintf(stderr, "ccw mothball: %s\n", err.msg); ccw_keyref_list_free(list, n); return 1; }

    int moved = 0, ret = 0;
    for (size_t i = 0; i < n; i++) {
        int64_t c = 0, u = 0;
        if (ccw_chain_balance(chain, list[i].address, &c, &u, &err) != BNS_OK) { fprintf(stderr, "  %s: %s\n", list[i].address, err.msg); ret = 1; continue; }
        if (c + u != 0) continue;   /* keep funded addresses */
        if (dry) { printf("would mothball %s%s%s\n", list[i].address, list[i].label ? "\t" : "", list[i].label ? list[i].label : ""); moved++; continue; }
        if (ccw_keystore_mothball(list[i].address, &err) == BNS_OK) { printf("mothballed %s\n", list[i].address); moved++; }
        else { fprintf(stderr, "  %s: %s\n", list[i].address, err.msg); ret = 1; }
    }
    ccw_chain_close(chain);
    ccw_keyref_list_free(list, n);
    fprintf(stderr, "%s %d empty address%s\n", dry ? "would mothball" : "mothballed", moved, moved == 1 ? "" : "es");
    return ret;
}

/* ccw unmothball <address> — restore a mothballed key to the active store. */
int ccw_cmd_unmothball(int argc, char **argv)
{
    if (!args_expect(argc, argv, 1, 1, false, "unmothball", "ccw unmothball <address>"))
        return 2;
    bonsai_err_ctx err = {0};
    if (ccw_keystore_unmothball(argv[0], &err) != BNS_OK) { fprintf(stderr, "ccw unmothball: %s\n", err.msg); return 1; }
    printf("restored %s\n", argv[0]);
    return 0;
}
