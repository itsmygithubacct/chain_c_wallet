/*
 * cmd_vault.c — encrypted key vault: lock / unlock / vault-status.
 *
 * `lock` encrypts every key file — ACTIVE (keys/) and MOTHBALLED (mothballed/)
 * — into <home>/wallet.vault (AES-256-GCM, key = PBKDF2-HMAC-SHA256(password,
 * salt, 600k iters)), VERIFIES the vault round-trips, and only then deletes the
 * plaintext key files. `unlock` reverses it, restoring each key to the
 * directory it came from. The header is bound as AAD so tampering fails
 * authentication. Password from $CCW_VAULT_PASSWORD or an interactive prompt.
 * Mirrors poorwallet's lock_vault/unlock_vault (PWVAULT2).
 *
 * File: magic[8]="CCWVAULT" | ver[1] | iters[4 BE] | salt[16] | iv[12] | tag[16] | ciphertext
 * Plaintext, ver 2: one "address\twif\tflag\n" line per key (flag a=active,
 * m=mothballed). Ver 1 (no flag column, all active) is still read.
 */
#include "ccw/ccw.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "crypto/aes_gcm.h"
#include "crypto/rand.h"
#include "common/bytes.h"

#define VAULT_MAGIC   "CCWVAULT"
#define VAULT_MAGIC_LEN 8
#define VAULT_VER     2           /* writes v2; unlock also reads v1 */
#define VAULT_ITERS   600000u
#define VAULT_MIN_ITERS 10000u    /* plausibility bounds for the header field: */
#define VAULT_MAX_ITERS 10000000u /* a tampered count must not stall the KDF   */
#define SALT_LEN      16
#define HDR_LEN       (VAULT_MAGIC_LEN + 1 + 4 + SALT_LEN + BONSAI_AES_GCM_IV_LEN) /* AAD region */

static void vault_path(char *out, size_t sz) { snprintf(out, sz, "%s/wallet.vault", ccw_home()); }

bool ccw_vault_exists(void)
{
    char vpath[2300]; vault_path(vpath, sizeof vpath);
    struct stat st;
    return stat(vpath, &st) == 0;
}

static void scrub_free_str(char *s)
{
    if (!s) return;
    OPENSSL_cleanse(s, strlen(s));
    free(s);
}

static void cleanse_byte_buf(byte_buf_t *b)
{
    if (!b) return;
    if (b->data) OPENSSL_cleanse(b->data, b->len);
    byte_buf_free(b);
}

static int write_all(FILE *f, const void *data, size_t len)
{
    if (len == 0) return BNS_OK;
    return fwrite(data, 1, len, f) == len ? BNS_OK : BNS_EPERSIST;
}

static int write_vault_file(const char *vpath, const uint8_t *hdr,
                            const uint8_t *tag, const byte_buf_t *ct)
{
    char tmp[2600];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp.XXXXXX", vpath);
    if (n < 0 || (size_t)n >= sizeof tmp) return BNS_EPERSIST;

    int fd = mkstemp(tmp);
    if (fd < 0) return BNS_EPERSIST;
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        unlink(tmp);
        return BNS_EPERSIST;
    }

    FILE *vf = fdopen(fd, "wb");
    if (!vf) {
        close(fd);
        unlink(tmp);
        return BNS_EPERSIST;
    }

    int rc = write_all(vf, hdr, HDR_LEN);
    if (rc == BNS_OK) rc = write_all(vf, tag, BONSAI_AES_GCM_TAG_LEN);
    if (rc == BNS_OK) rc = write_all(vf, ct->data, ct->len);
    if (rc == BNS_OK && fflush(vf) != 0) rc = BNS_EPERSIST;
    if (rc == BNS_OK && fsync(fileno(vf)) != 0) rc = BNS_EPERSIST;
    if (fclose(vf) != 0) rc = BNS_EPERSIST;
    if (rc != BNS_OK) {
        unlink(tmp);
        return rc;
    }

    /* link(2) publishes without overwriting an existing vault created by a race. */
    if (link(tmp, vpath) != 0) {
        unlink(tmp);
        return BNS_EPERSIST;
    }
    rc = BNS_OK;
    if (unlink(tmp) != 0) rc = BNS_EPERSIST;
    if (rc == BNS_OK) rc = ccw_fsync_parent_dir(vpath);
    return rc;
}

/* getpass(3) with a defensive copy: glibc returns "" at EOF but musl returns
 * NULL without a controlling tty — never strdup(NULL). The libc static buffer
 * is scrubbed after copying. */
static char *prompt_password(const char *prompt)
{
    char *g = getpass(prompt);
    if (!g) return NULL;
    char *copy = strdup(g);
    OPENSSL_cleanse(g, strlen(g));
    return copy;
}

/* Obtain the vault password (env or prompt). Returns a malloc'd string (caller
 * scrubs+frees), or NULL on mismatch/empty/no-tty. */
static char *get_password(bool confirm)
{
    const char *e = getenv("CCW_VAULT_PASSWORD");
    if (e && e[0]) return strdup(e);
    char *p1 = prompt_password("Vault password: ");
    if (!p1 || !p1[0]) {
        free(p1);
        fprintf(stderr, "empty password (no tty? set CCW_VAULT_PASSWORD)\n");
        return NULL;
    }
    if (confirm) {
        char *p2 = prompt_password("Confirm password: ");
        int same = p2 && strcmp(p1, p2) == 0;
        scrub_free_str(p2);
        if (!same) { scrub_free_str(p1); fprintf(stderr, "passwords do not match\n"); return NULL; }
    }
    return p1;
}

static int derive_key(const char *pw, const uint8_t *salt, uint32_t iters, uint8_t key[32])
{
    return PKCS5_PBKDF2_HMAC(pw, (int)strlen(pw), salt, SALT_LEN,
                             (int)iters, EVP_sha256(), 32, key) == 1 ? BNS_OK : BNS_ECRYPTO;
}

static void put_u32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint32_t get_u32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Path of entry i across the concatenated active+mothballed lists. */
static int entry_path(const ccw_keyref_t *act, size_t na,
                      const ccw_keyref_t *moth, size_t i,
                      char *out, size_t out_sz)
{
    if (i < na) return ccw_key_path(act[i].address, out, out_sz);
    return ccw_moth_path(moth[i - na].address, out, out_sz);
}

int ccw_cmd_lock(int argc, char **argv)
{
    (void)argc; (void)argv;
    bonsai_err_ctx err = {0};

    char vpath[2300]; vault_path(vpath, sizeof vpath);
    FILE *ex = fopen(vpath, "r");
    if (ex) { fclose(ex); fprintf(stderr, "ccw lock: %s already exists (unlock first)\n", vpath); return 1; }

    /* Gather ACTIVE and MOTHBALLED key files into "address\twif\tflag" lines so
     * unlock can restore the exact keys/ vs mothballed/ layout. */
    ccw_keyref_t *act = NULL, *moth = NULL; size_t na = 0, nm = 0;
    if (ccw_keystore_list(&act, &na, &err) != BNS_OK) { fprintf(stderr, "ccw lock: %s\n", err.msg); return 1; }
    if (ccw_mothballed_list(&moth, &nm, &err) != BNS_OK) {
        fprintf(stderr, "ccw lock: %s\n", err.msg);
        ccw_keyref_list_free(act, na);
        return 1;
    }
    size_t n = na + nm;
    if (n == 0) {
        fprintf(stderr, "ccw lock: no keys to lock\n");
        ccw_keyref_list_free(act, na); ccw_keyref_list_free(moth, nm);
        return 1;
    }

    byte_buf_t blob; byte_buf_init(&blob);
    for (size_t i = 0; i < n; i++) {
        char path[2600];
        if (entry_path(act, na, moth, i, path, sizeof path) != BNS_OK) {
            fprintf(stderr, "ccw lock: key path too long\n");
            cleanse_byte_buf(&blob); ccw_keyref_list_free(act, na); ccw_keyref_list_free(moth, nm);
            return 1;
        }
        key_file_t kf;
        if (key_file_load(path, &kf, &err) != BNS_OK) {
            fprintf(stderr, "ccw lock: %s\n", err.msg);
            cleanse_byte_buf(&blob); ccw_keyref_list_free(act, na); ccw_keyref_list_free(moth, nm);
            return 1;
        }
        char line[512];
        int ln = snprintf(line, sizeof line, "%s\t%s\t%c\n",
                          kf.address, kf.wif, i < na ? 'a' : 'm');
        if (ln < 0 || (size_t)ln >= sizeof line ||
            byte_buf_append(&blob, (const uint8_t *)line, (size_t)ln) != BNS_OK) {
            OPENSSL_cleanse(line, sizeof line);
            key_file_free(&kf);
            fprintf(stderr, "ccw lock: out of memory while gathering keys\n");
            cleanse_byte_buf(&blob); ccw_keyref_list_free(act, na); ccw_keyref_list_free(moth, nm);
            return 1;
        }
        OPENSSL_cleanse(line, sizeof line);
        key_file_free(&kf);
    }

    /* Header + KDF. */
    uint8_t salt[SALT_LEN], iv[BONSAI_AES_GCM_IV_LEN], tag[BONSAI_AES_GCM_TAG_LEN], key[32];
    if (rand_bytes_secure(salt, sizeof salt) != BNS_OK || rand_bytes_secure(iv, sizeof iv) != BNS_OK) {
        fprintf(stderr, "ccw lock: RNG failed\n");
        cleanse_byte_buf(&blob); ccw_keyref_list_free(act, na); ccw_keyref_list_free(moth, nm);
        return 1;
    }
    uint8_t hdr[HDR_LEN];
    memcpy(hdr, VAULT_MAGIC, VAULT_MAGIC_LEN);
    hdr[VAULT_MAGIC_LEN] = VAULT_VER;
    put_u32be(hdr + VAULT_MAGIC_LEN + 1, VAULT_ITERS);
    memcpy(hdr + VAULT_MAGIC_LEN + 5, salt, SALT_LEN);
    memcpy(hdr + VAULT_MAGIC_LEN + 5 + SALT_LEN, iv, sizeof iv);

    char *pw = get_password(true);
    if (!pw) {
        cleanse_byte_buf(&blob); ccw_keyref_list_free(act, na); ccw_keyref_list_free(moth, nm);
        return 1;
    }
    int rc = derive_key(pw, salt, VAULT_ITERS, key);
    if (rc != BNS_OK) { fprintf(stderr, "ccw lock: KDF failed\n"); goto scrub_fail; }

    {
        byte_buf_t ct; byte_buf_init(&ct);
        rc = aes256gcm_seal(key, iv, blob.data, blob.len, hdr, HDR_LEN, &ct, tag);
        if (rc != BNS_OK) { fprintf(stderr, "ccw lock: encryption failed\n"); byte_buf_free(&ct); goto scrub_fail; }

        /* Verify round-trip BEFORE deleting any plaintext. */
        byte_buf_t verify; byte_buf_init(&verify);
        rc = aes256gcm_open(key, iv, ct.data, ct.len, hdr, HDR_LEN, tag, &verify);
        int roundtrip_ok = (rc == BNS_OK && verify.len == blob.len && memcmp(verify.data, blob.data, blob.len) == 0);
        cleanse_byte_buf(&verify);
        if (!roundtrip_ok) { fprintf(stderr, "ccw lock: self-verify failed; NOT deleting keys\n"); byte_buf_free(&ct); goto scrub_fail; }

        /* Write and publish the vault file (0600) before deleting plaintext keys. */
        rc = write_vault_file(vpath, hdr, tag, &ct);
        byte_buf_free(&ct);
        if (rc != BNS_OK) { fprintf(stderr, "ccw lock: cannot safely write %s\n", vpath); goto scrub_fail; }
    }

    /* Only now delete the plaintext key files (active and mothballed). */
    {
        int remove_failed = 0;
        for (size_t i = 0; i < n; i++) {
            char path[2600];
            if (entry_path(act, na, moth, i, path, sizeof path) != BNS_OK) continue;
            if (remove(path) != 0) {
                fprintf(stderr, "ccw lock: vault written, but cannot remove %s: %s\n",
                        path, strerror(errno));
                remove_failed = 1;
            }
        }
        if (remove_failed) {
            fprintf(stderr, "ccw lock: vault retained and remaining plaintext keys were not all removed\n");
            goto scrub_fail;
        }
    }
    printf("locked %zu key%s (%zu mothballed) into %s (0600)\n",
           n, n == 1 ? "" : "s", nm, vpath);
    OPENSSL_cleanse(key, sizeof key);
    scrub_free_str(pw);
    cleanse_byte_buf(&blob);
    ccw_keyref_list_free(act, na);
    ccw_keyref_list_free(moth, nm);
    return 0;

scrub_fail:
    OPENSSL_cleanse(key, sizeof key);
    scrub_free_str(pw);
    cleanse_byte_buf(&blob);
    ccw_keyref_list_free(act, na);
    ccw_keyref_list_free(moth, nm);
    return 1;
}

int ccw_cmd_unlock(int argc, char **argv)
{
    (void)argc; (void)argv;
    char vpath[2300]; vault_path(vpath, sizeof vpath);
    FILE *vf = fopen(vpath, "rb");
    if (!vf) { fprintf(stderr, "ccw unlock: no vault at %s\n", vpath); return 1; }
    byte_buf_t file; byte_buf_init(&file);
    uint8_t chunk[4096]; size_t got;
    while ((got = fread(chunk, 1, sizeof chunk, vf)) > 0) {
        if (byte_buf_append(&file, chunk, got) != BNS_OK) {
            fclose(vf);
            byte_buf_free(&file);
            fprintf(stderr, "ccw unlock: out of memory reading vault\n");
            return 1;
        }
    }
    int rerr = ferror(vf);
    int cerr = fclose(vf);
    if (rerr || cerr != 0) {
        byte_buf_free(&file);
        fprintf(stderr, "ccw unlock: cannot read %s\n", vpath);
        return 1;
    }

    if (file.len < HDR_LEN + BONSAI_AES_GCM_TAG_LEN ||
        memcmp(file.data, VAULT_MAGIC, VAULT_MAGIC_LEN) != 0 ||
        file.data[VAULT_MAGIC_LEN] < 1 || file.data[VAULT_MAGIC_LEN] > VAULT_VER) {
        fprintf(stderr, "ccw unlock: not a CCWVAULT file (or unsupported version)\n");
        byte_buf_free(&file); return 1;
    }
    uint8_t ver = file.data[VAULT_MAGIC_LEN];
    uint32_t iters = get_u32be(file.data + VAULT_MAGIC_LEN + 1);
    if (iters < VAULT_MIN_ITERS || iters > VAULT_MAX_ITERS) {
        /* Bound BEFORE the KDF: an implausible count can only come from
         * tampering and must not stall (or skip) the derivation. */
        fprintf(stderr, "ccw unlock: implausible KDF iteration count %u (tampered vault?)\n", iters);
        byte_buf_free(&file); return 1;
    }
    const uint8_t *salt = file.data + VAULT_MAGIC_LEN + 5;
    const uint8_t *iv   = file.data + VAULT_MAGIC_LEN + 5 + SALT_LEN;
    const uint8_t *hdr  = file.data;                 /* AAD region = first HDR_LEN bytes */
    const uint8_t *tag  = file.data + HDR_LEN;
    const uint8_t *ct   = file.data + HDR_LEN + BONSAI_AES_GCM_TAG_LEN;
    size_t ct_len = file.len - HDR_LEN - BONSAI_AES_GCM_TAG_LEN;

    char *pw = get_password(false);
    if (!pw) { byte_buf_free(&file); return 1; }
    uint8_t key[32];
    int rc = derive_key(pw, salt, iters, key);
    if (rc != BNS_OK) { fprintf(stderr, "ccw unlock: KDF failed\n"); OPENSSL_cleanse(key, sizeof key); scrub_free_str(pw); byte_buf_free(&file); return 1; }

    byte_buf_t pt; byte_buf_init(&pt);
    rc = aes256gcm_open(key, iv, ct, ct_len, hdr, HDR_LEN, tag, &pt);
    OPENSSL_cleanse(key, sizeof key);
    scrub_free_str(pw);
    byte_buf_free(&file);
    if (rc != BNS_OK) { fprintf(stderr, "ccw unlock: wrong password or corrupt vault\n"); cleanse_byte_buf(&pt); return 1; }

    /* Parse "address\twif[\tflag]\n" lines and write key files (0600) back to
     * the directory each came from. */
    size_t written = 0;
    size_t text_len = pt.len;
    char *text = malloc(text_len + 1);
    if (!text) { cleanse_byte_buf(&pt); return 1; }
    memcpy(text, pt.data, text_len); text[text_len] = '\0';
    cleanse_byte_buf(&pt);

    char *save = NULL;
    int restore_rc = BNS_OK;
    bool have_mothdir = false;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *tab1 = strchr(line, '\t');
        if (!tab1 || tab1 == line || tab1[1] == '\0') {
            fprintf(stderr, "ccw unlock: corrupt vault entry; keeping vault\n");
            restore_rc = BNS_EPARSE;
            break;
        }
        *tab1 = '\0';
        const char *addr = line;
        char *wif = tab1 + 1;
        bool mothballed = false;
        if (ver >= 2) {
            char *tab2 = strchr(wif, '\t');
            if (!tab2 || tab2 == wif || tab2[1] == '\0' ||
                (strcmp(tab2 + 1, "a") != 0 && strcmp(tab2 + 1, "m") != 0)) {
                fprintf(stderr, "ccw unlock: corrupt vault entry; keeping vault\n");
                restore_rc = BNS_EPARSE;
                break;
            }
            mothballed = (tab2[1] == 'm');
            *tab2 = '\0';
        }

        char path[2600];
        if (mothballed) {
            if (!have_mothdir) {
                if (ccw_ensure_mothball_dir() != BNS_OK) {
                    fprintf(stderr, "ccw unlock: cannot create mothballed/; keeping vault\n");
                    restore_rc = BNS_EPERSIST;
                    break;
                }
                have_mothdir = true;
            }
            restore_rc = ccw_moth_path(addr, path, sizeof path);
        } else {
            restore_rc = ccw_key_path(addr, path, sizeof path);
        }
        if (restore_rc == BNS_OK)
            restore_rc = ccw_write_key_file(path, wif, addr, true);
        if (restore_rc != BNS_OK) {
            fprintf(stderr, "ccw unlock: cannot safely restore %s; keeping vault\n", addr);
            break;
        }
        written++;
    }
    OPENSSL_cleanse(text, text_len);
    free(text);
    if (restore_rc != BNS_OK || written == 0) {
        if (written == 0 && restore_rc == BNS_OK)
            fprintf(stderr, "ccw unlock: vault contains no key entries; keeping vault\n");
        return 1;
    }

    if (remove(vpath) != 0) {
        fprintf(stderr, "ccw unlock: restored keys but cannot remove %s: %s\n",
                vpath, strerror(errno));
        return 1;
    }
    (void)ccw_fsync_parent_dir(vpath);
    printf("unlocked %zu key%s from vault\n", written, written == 1 ? "" : "s");
    return 0;
}

int ccw_cmd_vault_status(int argc, char **argv)
{
    (void)argc; (void)argv;
    char vpath[2300]; vault_path(vpath, sizeof vpath);
    bonsai_err_ctx err = {0};
    ccw_keyref_t *act = NULL, *moth = NULL; size_t na = 0, nm = 0;
    ccw_keystore_list(&act, &na, &err);
    ccw_mothballed_list(&moth, &nm, &err);
    ccw_keyref_list_free(act, na);
    ccw_keyref_list_free(moth, nm);

    struct stat st;
    if (stat(vpath, &st) == 0) {
        printf("LOCKED — vault present: %s (%lld bytes)\n", vpath, (long long)st.st_size);
        if (na + nm > 0)
            printf("WARNING — %zu plaintext key file%s ALSO on disk (created while locked?);\n"
                   "          NOT protected by the vault: run 'ccw unlock' then 'ccw lock' to include %s.\n",
                   na + nm, (na + nm) == 1 ? "" : "s", (na + nm) == 1 ? "it" : "them");
    } else {
        printf("UNLOCKED — %zu active + %zu mothballed key%s in the clear (%s)\n",
               na, nm, (na + nm) == 1 ? "" : "s", ccw_home());
    }
    return 0;
}
