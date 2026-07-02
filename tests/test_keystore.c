/*
 * test_keystore.c — offline tests for the ccw key store (new/import/list/resolve/
 * labels). Uses a temp $CCW_HOME so it touches no real wallet. No network.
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
#include "wallet/keygen.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void)
{
    /* Isolate to a temp wallet home BEFORE any ccw_home() call (it caches). */
    char tmpl[] = "/tmp/ccw_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) { perror("mkdtemp"); return 1; }
    setenv("CCW_HOME", dir, 1);

    bonsai_err_ctx err = {0};

    /* new + label */
    char *a1 = NULL;
    CHECK(ccw_keystore_new("alice", &a1, &err) == BNS_OK);
    CHECK(a1 && a1[0] == '1');
    char key_path[2500];
    struct stat st;
    CHECK(ccw_key_path(a1, key_path, sizeof key_path) == BNS_OK);
    CHECK(stat(key_path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    /* list shows 1 key with the label */
    ccw_keyref_t *list = NULL; size_t n = 0;
    CHECK(ccw_keystore_list(&list, &n, &err) == BNS_OK);
    CHECK(n == 1);
    CHECK(n == 1 && strcmp(list[0].address, a1) == 0);
    CHECK(n == 1 && list[0].label && strcmp(list[0].label, "alice") == 0);
    ccw_keyref_list_free(list, n);

    /* resolve by label and by address -> same verified key */
    key_file_t kf;
    CHECK(ccw_keystore_resolve("alice", &kf, &err) == BNS_OK);
    CHECK(strcmp(kf.address, a1) == 0);
    key_file_free(&kf);
    CHECK(ccw_keystore_resolve(a1, &kf, &err) == BNS_OK);
    key_file_free(&kf);

    /* resolve with no selector works while there is exactly one key */
    CHECK(ccw_keystore_resolve(NULL, &kf, &err) == BNS_OK);
    key_file_free(&kf);

    /* import a second (independently generated) WIF -> deterministic address */
    char *wif2 = NULL, *addr2 = NULL;
    CHECK(wallet_generate_key(BSV_MAINNET, &wif2, &addr2) == BNS_OK);
    char *imported = NULL;
    CHECK(ccw_keystore_import(wif2, "bob", &imported, &err) == BNS_OK);
    CHECK(imported && strcmp(imported, addr2) == 0);

    /* now 2 keys; resolve(NULL) must refuse (ambiguous) */
    CHECK(ccw_keystore_list(&list, &n, &err) == BNS_OK);
    CHECK(n == 2);
    ccw_keyref_list_free(list, n);
    CHECK(ccw_keystore_resolve(NULL, &kf, &err) == BNS_EINVAL);

    /* label get/set */
    char *lab = ccw_label_get(addr2);
    CHECK(lab && strcmp(lab, "bob") == 0);
    free(lab);
    CHECK(ccw_label_set(addr2, "bob2", &err) == BNS_OK);
    lab = ccw_label_get(addr2);
    CHECK(lab && strcmp(lab, "bob2") == 0);
    free(lab);

    /* importing the same WIF again is refused (no clobber) */
    char *dup = NULL;
    CHECK(ccw_keystore_import(wif2, NULL, &dup, &err) != BNS_OK);

    /* labels: control characters would corrupt labels.tsv -> rejected */
    CHECK(ccw_label_set(addr2, "evil\tlabel", &err) == BNS_EINVAL);
    CHECK(ccw_label_set(addr2, "evil\nlabel", &err) == BNS_EINVAL);
    CHECK(ccw_label_set(addr2, "", &err) == BNS_EINVAL);
    char big[200];
    memset(big, 'x', sizeof big - 1); big[sizeof big - 1] = '\0';
    CHECK(ccw_label_set(addr2, big, &err) == BNS_EINVAL);
    /* labels select spending keys: one label may not point at two addresses */
    CHECK(ccw_label_set(a1, "bob2", &err) == BNS_EINVAL);   /* bob2 is addr2's */
    CHECK(ccw_label_set(addr2, "bob2", &err) == BNS_OK);    /* re-set same addr ok */
    lab = ccw_label_get(addr2);
    CHECK(lab && strcmp(lab, "bob2") == 0);
    free(lab);

    /* a hand-edited labels.tsv with a duplicated label must fail resolve
     * (ambiguous), never silently pick one of the keys */
    char lpath[2300];
    snprintf(lpath, sizeof lpath, "%s/labels.tsv", ccw_home());
    FILE *lf = fopen(lpath, "w");
    CHECK(lf != NULL);
    if (lf) {
        fprintf(lf, "%s\tshared\n%s\tshared\n", a1, addr2);
        fclose(lf);
        CHECK(ccw_keystore_resolve("shared", &kf, &err) == BNS_EINVAL);
    }

    free(a1); free(wif2); free(addr2); free(imported); free(dup);

    /* best-effort cleanup */
    char cmd[2100];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0) fprintf(stderr, "note: could not remove %s\n", dir);

    if (failures) { fprintf(stderr, "%d checks FAILED\n", failures); return 1; }
    printf("test_keystore: all checks passed\n");
    return 0;
}
