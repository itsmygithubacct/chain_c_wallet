/*
 * test_vault.c — offline vault lock/unlock recovery checks: active AND
 * mothballed keys round-trip, restore failures keep the vault, and a tampered
 * iteration count is rejected before the KDF runs.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ccw/ccw.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

/* Overwrite the 4-byte big-endian iters field (offset 9) in the vault file. */
static int patch_iters(const char *vault, unsigned iters)
{
    FILE *f = fopen(vault, "r+b");
    if (!f) return -1;
    unsigned char b[4] = { (unsigned char)(iters >> 24), (unsigned char)(iters >> 16),
                           (unsigned char)(iters >> 8),  (unsigned char)iters };
    int rc = (fseek(f, 9, SEEK_SET) == 0 && fwrite(b, 1, 4, f) == 4) ? 0 : -1;
    fclose(f);
    return rc;
}

int main(void)
{
    char tmpl[] = "/tmp/ccw_vault_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) { perror("mkdtemp"); return 1; }
    setenv("CCW_HOME", dir, 1);
    setenv("CCW_VAULT_PASSWORD", "correct horse battery staple", 1);

    bonsai_err_ctx err = {0};
    char *a1 = NULL, *a2 = NULL;
    CHECK(ccw_keystore_new(NULL, &a1, &err) == BNS_OK);
    CHECK(ccw_keystore_new(NULL, &a2, &err) == BNS_OK);

    /* Mothball a2: lock must vault BOTH stores, unlock must restore the layout. */
    CHECK(ccw_keystore_mothball(a2, &err) == BNS_OK);

    char vault[2300];
    snprintf(vault, sizeof vault, "%s/wallet.vault", ccw_home());
    char keysdir[2300];
    snprintf(keysdir, sizeof keysdir, "%s/keys", ccw_home());

    CHECK(ccw_cmd_lock(0, NULL) == 0);
    CHECK(access(vault, F_OK) == 0);
    CHECK(ccw_vault_exists());

    char p1[2500], mp2[2600];
    CHECK(ccw_key_path(a1, p1, sizeof p1) == BNS_OK);
    CHECK(ccw_moth_path(a2, mp2, sizeof mp2) == BNS_OK);
    CHECK(access(p1, F_OK) != 0);   /* active plaintext gone   */
    CHECK(access(mp2, F_OK) != 0);  /* mothballed plaintext gone */

    /* Unwritable keys/ -> unlock must fail and KEEP the vault. */
    CHECK(chmod(keysdir, 0500) == 0);
    CHECK(ccw_cmd_unlock(0, NULL) != 0);
    CHECK(access(vault, F_OK) == 0);
    CHECK(chmod(keysdir, 0700) == 0);

    /* Tampered iteration count -> rejected up front (no multi-minute KDF). */
    CHECK(patch_iters(vault, 0x7FFFFFFFu) == 0);
    CHECK(ccw_cmd_unlock(0, NULL) != 0);
    CHECK(access(vault, F_OK) == 0);
    CHECK(patch_iters(vault, 600000u) == 0);

    CHECK(ccw_cmd_unlock(0, NULL) == 0);
    CHECK(access(vault, F_OK) != 0);
    CHECK(!ccw_vault_exists());
    CHECK(access(p1, F_OK) == 0);   /* a1 back in keys/       */
    CHECK(access(mp2, F_OK) == 0);  /* a2 back in mothballed/ */

    ccw_keyref_t *list = NULL;
    size_t n = 0;
    CHECK(ccw_keystore_list(&list, &n, &err) == BNS_OK);
    CHECK(n == 1);
    ccw_keyref_list_free(list, n);
    CHECK(ccw_mothballed_list(&list, &n, &err) == BNS_OK);
    CHECK(n == 1);
    CHECK(n == 1 && strcmp(list[0].address, a2) == 0);
    ccw_keyref_list_free(list, n);

    free(a1);
    free(a2);
    char cmd[2300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0) fprintf(stderr, "note: could not remove %s\n", dir);

    if (failures) { fprintf(stderr, "%d checks FAILED\n", failures); return 1; }
    printf("test_vault: all checks passed\n");
    return 0;
}
