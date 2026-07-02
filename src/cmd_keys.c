/*
 * cmd_keys.c — key/address management commands: new, import, keys, address.
 */
#include "ccw/ccw.h"
#include "cli_args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>

/* A key created while the vault is locked lives in plaintext OUTSIDE the vault
 * until the next unlock+lock cycle — say so loudly. */
static void warn_if_locked(void)
{
    if (ccw_vault_exists())
        fprintf(stderr, "WARNING: the wallet is locked (wallet.vault present); this key is stored\n"
                        "         in PLAINTEXT and is NOT in the vault. Run 'ccw unlock' then\n"
                        "         'ccw lock' to protect it.\n");
}

int ccw_cmd_new(int argc, char **argv)
{
    if (!args_expect(argc, argv, 0, 1, false, "new", "ccw new [label]"))
        return 2;
    const char *label = (argc > 0) ? argv[0] : NULL;
    bonsai_err_ctx err = {0};
    char *addr = NULL;
    int rc = ccw_keystore_new(label, &addr, &err);
    if (rc != BNS_OK) { fprintf(stderr, "ccw new: %s\n", err.msg); return 1; }
    printf("%s\n", addr);
    if (label) fprintf(stderr, "new key '%s' -> %s\n", label, addr);
    else       fprintf(stderr, "new key -> %s (in %s/keys)\n", addr, ccw_home());
    warn_if_locked();
    free(addr);
    return 0;
}

int ccw_cmd_import(int argc, char **argv)
{
    static const char *U = "ccw import <wif> [label]\n"
                           "       ccw import --stdin [label]   (read WIF from stdin)";
    if (argc < 1 || argc > 2) {
        fprintf(stderr, "usage: %s\n", U);
        return 2;
    }
    const char *wif_arg = argv[0];
    if (wif_arg[0] == '-' && strcmp(wif_arg, "--stdin") != 0 && strcmp(wif_arg, "-") != 0) {
        fprintf(stderr, "ccw import: unknown option '%s'\nusage: %s\n", wif_arg, U);
        return 2;
    }
    if (argc == 2 && argv[1][0] == '-') {
        fprintf(stderr, "ccw import: unknown option '%s'\nusage: %s\n", argv[1], U);
        return 2;
    }
    const char *label = (argc > 1) ? argv[1] : NULL;
    char buf[256];
    const char *wif = wif_arg;

    if (strcmp(wif_arg, "--stdin") == 0 || strcmp(wif_arg, "-") == 0) {
        if (!fgets(buf, sizeof buf, stdin)) { fprintf(stderr, "ccw import: no WIF on stdin\n"); return 1; }
        size_t n = strlen(buf);
        while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = '\0';
        wif = buf;
    } else {
        fprintf(stderr, "ccw import: WARNING: a WIF on the command line is visible in "
                        "process listings and shell history; prefer 'ccw import --stdin'.\n");
    }

    bonsai_err_ctx err = {0};
    char *addr = NULL;
    int rc = ccw_keystore_import(wif, label, &addr, &err);
    /* Scrub the stdin buffer — OPENSSL_cleanse cannot be optimized away the
     * way a trailing memset can. */
    OPENSSL_cleanse(buf, sizeof buf);
    if (rc != BNS_OK) { fprintf(stderr, "ccw import: %s\n", err.msg); return 1; }
    printf("%s\n", addr);
    fprintf(stderr, "imported -> %s%s%s\n", addr, label ? " as " : "", label ? label : "");
    warn_if_locked();
    free(addr);
    return 0;
}

int ccw_cmd_keys(int argc, char **argv)
{
    bool all = take_flag(&argc, argv, "--all");
    if (!args_expect(argc, argv, 0, 0, false, "keys", "ccw keys [--all]"))
        return 2;
    bonsai_err_ctx err = {0};
    ccw_keyref_t *list = NULL; size_t n = 0;
    int rc = ccw_keystore_list(&list, &n, &err);
    if (rc != BNS_OK) { fprintf(stderr, "ccw keys: %s\n", err.msg); return 1; }
    for (size_t i = 0; i < n; i++) {
        if (list[i].label) printf("%s\t%s\n", list[i].address, list[i].label);
        else               printf("%s\n", list[i].address);
    }
    ccw_keyref_list_free(list, n);

    size_t m = 0;
    if (all) {
        ccw_keyref_t *moth = NULL;
        if (ccw_mothballed_list(&moth, &m, &err) == BNS_OK) {
            for (size_t i = 0; i < m; i++)
                printf("%s\t%s(mothballed)\n", moth[i].address,
                       moth[i].label ? moth[i].label : "");
            ccw_keyref_list_free(moth, m);
        }
    }

    if (n == 0 && m == 0) fprintf(stderr, "no keys yet — run 'ccw new'\n");
    else fprintf(stderr, "%zu active%s key%s in %s\n", n,
                 all ? "" : " (+ 'keys --all' for mothballed)",
                 n == 1 ? "" : "s", ccw_home());
    return 0;
}

int ccw_cmd_address(int argc, char **argv)
{
    if (!args_expect(argc, argv, 0, 1, false, "address", "ccw address [addr|label]"))
        return 2;
    const char *sel = (argc > 0) ? argv[0] : NULL;
    bonsai_err_ctx err = {0};
    key_file_t kf;
    int rc = ccw_keystore_resolve(sel, &kf, &err);
    if (rc != BNS_OK) { fprintf(stderr, "ccw address: %s\n", err.msg); return 1; }
    char *label = ccw_label_get(kf.address);
    printf("%s\n", kf.address);
    if (label) { fprintf(stderr, "label: %s\n", label); free(label); }
    key_file_free(&kf);
    return 0;
}
