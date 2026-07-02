/*
 * keystore.c — wallet home, key store (keys/<address>.json), labels (labels.tsv),
 * and the WocClient helper. All crypto is delegated to chain_c.
 */
#include "ccw/ccw.h"
#include "ccw/chain.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "wallet/keygen.h"
#include "crypto/ecdsa.h"

#define CCW_LABEL_MAX 128

/* ---- home / paths -------------------------------------------------------- */

static int mkdirs(const char *path)
{
    char buf[4096];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0700) != 0 && errno != EEXIST) return BNS_EPERSIST;
            *p = '/';
        }
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) return BNS_EPERSIST;
    return BNS_OK;
}

const char *ccw_home(void)
{
    static char home[2048];
    if (home[0]) return home;
    int n;
    const char *h = getenv("CCW_HOME");
    if (h && h[0]) {
        n = snprintf(home, sizeof home, "%s", h);
    } else {
        const char *bn = getenv("BONSAI_NOTARY_HOME");
        const char *hd = getenv("HOME");
        if (bn && bn[0])      n = snprintf(home, sizeof home, "%s/wallet", bn);
        else if (hd && hd[0]) n = snprintf(home, sizeof home, "%s/.local/trinote/wallet", hd);
        else                  n = snprintf(home, sizeof home, "./.local/trinote/wallet");
    }
    if (n < 0 || (size_t)n >= sizeof home) {
        /* A silently truncated home would scatter key files across a wrong,
         * half-named directory — refuse to run instead. */
        fprintf(stderr, "ccw: wallet home path too long (>%zu chars)\n", sizeof home - 1);
        exit(2);
    }
    char keys[2200];
    snprintf(keys, sizeof keys, "%s/keys", home);
    mkdirs(keys); /* best-effort; errors surface when we actually write */
    return home;
}

static int path_in(const char *subdir, const char *address, char *out, size_t out_sz)
{
    int n = snprintf(out, out_sz, "%s/%s/%s.json", ccw_home(), subdir, address);
    if (n < 0 || (size_t)n >= out_sz) { if (out_sz) out[0] = '\0'; return BNS_EINVAL; }
    return BNS_OK;
}

int ccw_key_path(const char *address, char *out, size_t out_sz)
{
    if (!address || !out) return BNS_EINVAL;
    return path_in("keys", address, out, out_sz);
}

int ccw_moth_path(const char *address, char *out, size_t out_sz)
{
    if (!address || !out) return BNS_EINVAL;
    return path_in("mothballed", address, out, out_sz);
}

int ccw_ensure_mothball_dir(void)
{
    char md[2300];
    snprintf(md, sizeof md, "%s/mothballed", ccw_home());
    return mkdirs(md);
}

static int labels_path(char *out, size_t out_sz)
{
    snprintf(out, out_sz, "%s/labels.tsv", ccw_home());
    return BNS_OK;
}

int ccw_fsync_parent_dir(const char *path)
{
    char dir[2500];
    int n = snprintf(dir, sizeof dir, "%s", path);
    if (n < 0 || (size_t)n >= sizeof dir) return BNS_EPERSIST;
    char *slash = strrchr(dir, '/');
    if (slash) {
        if (slash == dir) slash[1] = '\0';
        else *slash = '\0';
    } else {
        snprintf(dir, sizeof dir, ".");
    }
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return BNS_EPERSIST;
    int ok = (fsync(fd) == 0);
    int close_ok = (close(fd) == 0);
    return (ok && close_ok) ? BNS_OK : BNS_EPERSIST;
}

/* ---- key file write ------------------------------------------------------ */

/* Does an existing key file at `path` hold exactly this wif/address? */
static int existing_key_matches(const char *path, const char *wif, const char *address)
{
    bonsai_err_ctx err = {0};
    key_file_t kf;
    int rc = key_file_load(path, &kf, &err);
    if (rc != BNS_OK) return rc;
    int same = (kf.wif && kf.address &&
                strcmp(kf.wif, wif) == 0 &&
                strcmp(kf.address, address) == 0);
    key_file_free(&kf);
    return same ? BNS_OK : BNS_EINTEGRITY;
}

int ccw_write_key_file(const char *path, const char *wif, const char *address,
                       bool allow_existing_match)
{
    if (!path || !path[0] || !wif || !address) return BNS_EINVAL;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        if (errno == EEXIST && allow_existing_match)
            return existing_key_matches(path, wif, address);
        return BNS_EPERSIST;
    }
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        unlink(path);
        return BNS_EPERSIST;
    }

    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(path);
        return BNS_EPERSIST;
    }

    int rc = BNS_OK;
    if (fprintf(f, "{\n  \"wif\": \"%s\",\n  \"address\": \"%s\"\n}\n", wif, address) < 0)
        rc = BNS_EPERSIST;
    if (rc == BNS_OK && fflush(f) != 0)
        rc = BNS_EPERSIST;
    if (rc == BNS_OK && fsync(fileno(f)) != 0)
        rc = BNS_EPERSIST;
    if (fclose(f) != 0)
        rc = BNS_EPERSIST;
    if (rc == BNS_OK && ccw_fsync_parent_dir(path) != BNS_OK)
        rc = BNS_EPERSIST;
    if (rc != BNS_OK)
        unlink(path);
    return rc;
}

/* ---- labels -------------------------------------------------------------- */

char *ccw_label_get(const char *address)
{
    char path[2200];
    labels_path(path, sizeof path);
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    char line[1024];
    char *result = NULL;
    size_t alen = strlen(address);
    while (fgets(line, sizeof line, f)) {
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        if ((size_t)(tab - line) == alen && strncmp(line, address, alen) == 0) {
            char *lab = tab + 1;
            size_t n = strlen(lab);
            while (n && (lab[n - 1] == '\n' || lab[n - 1] == '\r')) lab[--n] = '\0';
            result = strdup(lab);
            break;
        }
    }
    fclose(f);
    return result;
}

int ccw_label_set(const char *address, const char *label, bonsai_err_ctx *err)
{
    if (!address || !label) return BNS_EINVAL;
    if (!label[0]) return bns_fail(err, BNS_EINVAL, "empty label");
    if (strlen(label) > CCW_LABEL_MAX)
        return bns_fail(err, BNS_EINVAL, "label too long (max %d chars)", CCW_LABEL_MAX);
    for (const char *p = label; *p; p++) {
        if (*p == '\t' || *p == '\n' || *p == '\r')
            return bns_fail(err, BNS_EINVAL, "label may not contain tabs or newlines");
    }

    char path[2200];
    labels_path(path, sizeof path);

    /* Read existing lines, dropping any for this address and refusing the
     * label if a DIFFERENT address already carries it (labels select spending
     * keys — an ambiguous label must never exist). */
    char *kept = NULL; size_t kept_len = 0;
    FILE *f = fopen(path, "r");
    if (f) {
        char line[1024];
        size_t alen = strlen(address);
        size_t llen = strlen(label);
        while (fgets(line, sizeof line, f)) {
            char *tab = strchr(line, '\t');
            if (tab && (size_t)(tab - line) == alen && strncmp(line, address, alen) == 0)
                continue; /* drop the old label for this address */
            if (tab) {
                const char *lab = tab + 1;
                size_t n = strlen(lab);
                while (n && (lab[n - 1] == '\n' || lab[n - 1] == '\r')) n--;
                if (n == llen && strncmp(lab, label, llen) == 0) {
                    free(kept); fclose(f);
                    return bns_fail(err, BNS_EINVAL,
                                    "label '%s' is already used by %.*s",
                                    label, (int)(tab - line), line);
                }
            }
            size_t ll = strlen(line);
            char *nk = realloc(kept, kept_len + ll + 1);
            if (!nk) { free(kept); fclose(f); return bns_fail(err, BNS_ENOMEM, "oom"); }
            kept = nk;
            memcpy(kept + kept_len, line, ll + 1);
            kept_len += ll;
        }
        fclose(f);
    }

    FILE *w = fopen(path, "w");
    if (!w) { free(kept); return bns_fail(err, BNS_EPERSIST, "cannot write %s", path); }
    if (kept) fwrite(kept, 1, kept_len, w);
    fprintf(w, "%s\t%s\n", address, label);
    free(kept);
    if (fclose(w) != 0) return bns_fail(err, BNS_EPERSIST, "write failed");
    return BNS_OK;
}

/* ---- list ---------------------------------------------------------------- */

static int cmp_keyref(const void *a, const void *b)
{
    return strcmp(((const ccw_keyref_t *)a)->address, ((const ccw_keyref_t *)b)->address);
}

/* List "<dir>/<address>.json" entries (dir is "keys" or "mothballed"). */
static int list_key_dir(const char *dirname, ccw_keyref_t **out, size_t *out_count,
                        bonsai_err_ctx *err)
{
    *out = NULL; *out_count = 0;
    char dpath[2300];
    snprintf(dpath, sizeof dpath, "%s/%s", ccw_home(), dirname);
    DIR *d = opendir(dpath);
    if (!d) return BNS_OK; /* empty store */

    ccw_keyref_t *list = NULL;
    size_t n = 0, cap = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *nm = e->d_name;
        size_t len = strlen(nm);
        if (len < 6 || strcmp(nm + len - 5, ".json") != 0) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            ccw_keyref_t *nl = realloc(list, cap * sizeof *list);
            if (!nl) { ccw_keyref_list_free(list, n); closedir(d); return bns_fail(err, BNS_ENOMEM, "oom"); }
            list = nl;
        }
        memset(&list[n], 0, sizeof list[n]);
        size_t alen = len - 5;
        if (alen >= sizeof list[n].address) alen = sizeof list[n].address - 1;
        memcpy(list[n].address, nm, alen);
        list[n].address[alen] = '\0';
        list[n].label = ccw_label_get(list[n].address);
        n++;
    }
    closedir(d);
    if (list) qsort(list, n, sizeof *list, cmp_keyref);
    *out = list; *out_count = n;
    return BNS_OK;
}

int ccw_keystore_list(ccw_keyref_t **out, size_t *out_count, bonsai_err_ctx *err)
{
    return list_key_dir("keys", out, out_count, err);
}

int ccw_mothballed_list(ccw_keyref_t **out, size_t *out_count, bonsai_err_ctx *err)
{
    return list_key_dir("mothballed", out, out_count, err);
}

void ccw_keyref_list_free(ccw_keyref_t *list, size_t count)
{
    if (!list) return;
    for (size_t i = 0; i < count; i++) free(list[i].label);
    free(list);
}

/* ---- mothballing (address lifecycle) ------------------------------------- */

int ccw_keystore_mothball(const char *address, bonsai_err_ctx *err)
{
    if (ccw_ensure_mothball_dir() != BNS_OK)
        return bns_fail(err, BNS_EPERSIST, "cannot create %s/mothballed", ccw_home());
    char src[2500], dst[2600];
    if (ccw_key_path(address, src, sizeof src) != BNS_OK ||
        ccw_moth_path(address, dst, sizeof dst) != BNS_OK)
        return bns_fail(err, BNS_EINVAL, "address too long");
    if (rename(src, dst) != 0)
        return bns_fail(err, BNS_EPERSIST, "cannot mothball %s: %s", address, strerror(errno));
    (void)ccw_fsync_parent_dir(dst);
    (void)ccw_fsync_parent_dir(src);
    return BNS_OK;
}

int ccw_keystore_unmothball(const char *address, bonsai_err_ctx *err)
{
    char src[2600], dst[2500];
    if (ccw_moth_path(address, src, sizeof src) != BNS_OK ||
        ccw_key_path(address, dst, sizeof dst) != BNS_OK)
        return bns_fail(err, BNS_EINVAL, "address too long");
    if (rename(src, dst) != 0)
        return bns_fail(err, BNS_EPERSIST, "cannot unmothball %s: %s", address, strerror(errno));
    (void)ccw_fsync_parent_dir(dst);
    (void)ccw_fsync_parent_dir(src);
    return BNS_OK;
}

/* ---- new / import -------------------------------------------------------- */

/* The key exists; labeling is best-effort — warn, never fail the creation. */
static void label_new_key(const char *addr, const char *label)
{
    if (!label || !label[0]) return;
    bonsai_err_ctx lerr = {0};
    if (ccw_label_set(addr, label, &lerr) != BNS_OK)
        fprintf(stderr, "warning: key %s created but label not saved: %s\n",
                addr, lerr.msg);
}

int ccw_keystore_new(const char *label, char **out_address, bonsai_err_ctx *err)
{
    if (!out_address) return BNS_EINVAL;
    *out_address = NULL;
    char *wif = NULL, *addr = NULL;
    int rc = wallet_generate_key(ccw_network(), &wif, &addr);
    if (rc != BNS_OK) return bns_fail(err, rc, "key generation failed");

    char path[2400];
    if (ccw_key_path(addr, path, sizeof path) != BNS_OK) {
        if (wif) memset(wif, 0, strlen(wif));
        free(wif); free(addr);
        return bns_fail(err, BNS_EINVAL, "key path too long");
    }
    rc = ccw_write_key_file(path, wif, addr, false);
    if (wif) memset(wif, 0, strlen(wif));
    free(wif);
    if (rc != BNS_OK) { free(addr); return bns_fail(err, rc, "cannot write key file"); }
    label_new_key(addr, label);
    *out_address = addr;
    return BNS_OK;
}

int ccw_keystore_import(const char *wif, const char *label, char **out_address,
                        bonsai_err_ctx *err)
{
    if (!wif || !out_address) return BNS_EINVAL;
    *out_address = NULL;

    ecdsa_key_t *key = NULL;
    int rc = ecdsa_key_from_wif(wif, &key, NULL);
    if (rc != BNS_OK) return bns_fail(err, rc, "invalid WIF");
    ecdsa_pubkey_t *pub = NULL;
    rc = ecdsa_key_derive_pubkey(key, &pub);
    if (rc != BNS_OK) { ecdsa_key_free(key); return bns_fail(err, rc, "pubkey derive failed"); }
    char *addr = NULL;
    rc = address_from_pubkey(pub, ccw_network(), &addr);
    ecdsa_pubkey_free(pub);
    ecdsa_key_free(key);
    if (rc != BNS_OK) return bns_fail(err, rc, "address derive failed");

    char path[2400];
    if (ccw_key_path(addr, path, sizeof path) != BNS_OK) {
        free(addr);
        return bns_fail(err, BNS_EINVAL, "key path too long");
    }
    rc = ccw_write_key_file(path, wif, addr, false);
    if (rc == BNS_EPERSIST) {
        FILE *ex = fopen(path, "r");
        if (ex) { fclose(ex); free(addr); return bns_fail(err, BNS_EPERSIST, "key already in wallet"); }
    }
    if (rc != BNS_OK) { free(addr); return bns_fail(err, rc, "cannot write key file"); }
    label_new_key(addr, label);
    *out_address = addr;
    return BNS_OK;
}

/* ---- resolve ------------------------------------------------------------- */

int ccw_keystore_resolve(const char *selector, key_file_t *kf, bonsai_err_ctx *err)
{
    if (!kf) return BNS_EINVAL;
    char addr_buf[80] = {0};

    if (selector && selector[0]) {
        /* (1) selector is an address with a key file? (never a path) */
        char path[2400];
        if (!strchr(selector, '/') &&
            ccw_key_path(selector, path, sizeof path) == BNS_OK) {
            FILE *f = fopen(path, "r");
            if (f) { fclose(f); snprintf(addr_buf, sizeof addr_buf, "%s", selector); }
        }
        if (!addr_buf[0]) {
            /* (2) selector is a label -> find its address (must be unique) */
            ccw_keyref_t *list = NULL; size_t n = 0;
            int rc = ccw_keystore_list(&list, &n, err);
            if (rc != BNS_OK) return rc;
            size_t matches = 0;
            for (size_t i = 0; i < n; i++) {
                if (list[i].label && strcmp(list[i].label, selector) == 0) {
                    if (!addr_buf[0])
                        snprintf(addr_buf, sizeof addr_buf, "%s", list[i].address);
                    matches++;
                }
            }
            ccw_keyref_list_free(list, n);
            if (matches > 1)
                return bns_fail(err, BNS_EINVAL,
                                "label '%s' matches %zu addresses; use the address",
                                selector, matches);
            if (!addr_buf[0])
                return bns_fail(err, BNS_ENOTFOUND, "no key matching '%s'", selector);
        }
    } else {
        /* (3) no selector -> the sole key */
        ccw_keyref_t *list = NULL; size_t n = 0;
        int rc = ccw_keystore_list(&list, &n, err);
        if (rc != BNS_OK) return rc;
        if (n == 0) { ccw_keyref_list_free(list, n); return bns_fail(err, BNS_ENOTFOUND, "wallet has no keys (run 'ccw new')"); }
        if (n > 1)  { ccw_keyref_list_free(list, n); return bns_fail(err, BNS_EINVAL, "multiple keys; specify --from <address|label>"); }
        snprintf(addr_buf, sizeof addr_buf, "%s", list[0].address);
        ccw_keyref_list_free(list, n);
    }

    char path[2400];
    if (ccw_key_path(addr_buf, path, sizeof path) != BNS_OK)
        return bns_fail(err, BNS_EINVAL, "key path too long");
    int rc = key_file_load(path, kf, err);
    if (rc != BNS_OK) return rc;
    rc = key_file_verify(kf, ccw_network(), err);
    if (rc != BNS_OK) { key_file_free(kf); return rc; }
    return BNS_OK;
}

/* ---- WocClient helper ---------------------------------------------------- */

int ccw_woc_open(ccw_woc_t *w, bonsai_err_ctx *err)
{
    if (!w) return BNS_EINVAL;
    memset(w, 0, sizeof *w);
    int rc = http_transport_curl(&w->transport);
    if (rc != BNS_OK) return bns_fail(err, rc, "HTTP transport init failed");
    w->own_transport = true;
    woc_client_opts_t o = { .transport = &w->transport, .sleep = NULL, .sleep_user = NULL };
    rc = woc_client_new(&o, &w->client);
    if (rc != BNS_OK) {
        w->transport.free(w->transport.ctx);
        w->own_transport = false;
        return bns_fail(err, rc, "WocClient init failed");
    }
    return BNS_OK;
}

void ccw_woc_close(ccw_woc_t *w)
{
    if (!w) return;
    if (w->client) woc_client_free(w->client);
    if (w->own_transport && w->transport.free) w->transport.free(w->transport.ctx);
    memset(w, 0, sizeof *w);
}
