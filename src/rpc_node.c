/*
 * rpc_node.c — Bitcoin SV JSON-RPC node backend (see ccw/rpc_node.h).
 *
 * JSON-RPC over chain_c's libcurl http_transport (credentials are spliced into
 * the URL so libcurl performs HTTP basic auth; error messages only ever show
 * the REDACTED url). JSON via the vendored cJSON.
 */
#include "ccw/rpc_node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include "chainSources/http_transport.h"
#include "common/bytes.h"
#include "cJSON.h"

struct ccw_node {
    http_transport_t tp;
    bool             tp_open;
    char             url[1200];       /* http://user:pass@host:port (secret) */
    char             url_safe[1200];  /* userinfo stripped, for messages     */
};

/* Build "http://user:pass@host:port" from CCW_NODE_URL + CCW_NODE_AUTH. */
static int build_url(char *out, size_t out_sz)
{
    const char *base = getenv("CCW_NODE_URL");
    const char *auth = getenv("CCW_NODE_AUTH");
    if (!base || !base[0]) base = "http://127.0.0.1:18332";
    if (!auth || !auth[0]) auth = "ccw:ccwregtestpass";

    int n;
    /* Splice auth after the scheme if the URL has no '@' already. */
    const char *scheme_end = strstr(base, "://");
    if (scheme_end && !strchr(scheme_end, '@')) {
        size_t scheme_len = (size_t)(scheme_end - base) + 3;
        n = snprintf(out, out_sz, "%.*s%s@%s", (int)scheme_len, base, auth, scheme_end + 3);
    } else {
        n = snprintf(out, out_sz, "%s", base);
    }
    return (n < 0 || (size_t)n >= out_sz) ? BNS_EINVAL : BNS_OK;
}

/* Copy `url` with any userinfo ("user:pass@") removed — credentials must never
 * reach stderr or logs. */
static void redact_url(const char *url, char *out, size_t out_sz)
{
    const char *scheme_end = strstr(url, "://");
    if (scheme_end) {
        const char *host = scheme_end + 3;
        const char *stop = strchr(host, '/');
        const char *at = NULL;
        for (const char *p = host; *p && (!stop || p < stop); p++)
            if (*p == '@') at = p;
        if (at) {
            snprintf(out, out_sz, "%.*s%s", (int)(host - url), url, at + 1);
            return;
        }
    }
    snprintf(out, out_sz, "%s", url);
}

int ccw_node_open(ccw_node_t **out, bonsai_err_ctx *err)
{
    if (!out) return BNS_EINVAL;
    *out = NULL;
    ccw_node_t *n = calloc(1, sizeof *n);
    if (!n) return bns_fail(err, BNS_ENOMEM, "oom");
    if (build_url(n->url, sizeof n->url) != BNS_OK) {
        free(n);
        return bns_fail(err, BNS_EINVAL, "node URL too long");
    }
    redact_url(n->url, n->url_safe, sizeof n->url_safe);
    int rc = http_transport_curl(&n->tp);
    if (rc != BNS_OK) { free(n); return bns_fail(err, rc, "HTTP transport init failed"); }
    n->tp_open = true;
    *out = n;
    return BNS_OK;
}

void ccw_node_close(ccw_node_t *n)
{
    if (!n) return;
    if (n->tp_open && n->tp.free) n->tp.free(n->tp.ctx);
    free(n);
}

/* Perform an RPC call. Takes ownership of `params` (a cJSON array; may be NULL).
 * On success *out_root is the parsed response root (caller cJSON_Delete's it) and
 * *out_result points into it at "result" (do not free separately).
 * A JSON-RPC-level "not found" error (code -5, e.g. an unknown tx or an address
 * the wallet doesn't index) returns BNS_ENOTFOUND; transport failures and other
 * node errors return BNS_ENET. */
static int rpc_call(ccw_node_t *n, const char *method, cJSON *params,
                    cJSON **out_root, cJSON **out_result, bonsai_err_ctx *err)
{
    *out_root = NULL;
    if (out_result) *out_result = NULL;

    cJSON *req = cJSON_CreateObject();
    if (!req) { cJSON_Delete(params); return bns_fail(err, BNS_ENOMEM, "oom"); }
    cJSON_AddStringToObject(req, "jsonrpc", "1.0");
    cJSON_AddStringToObject(req, "id", "ccw");
    cJSON_AddStringToObject(req, "method", method);
    cJSON_AddItemToObject(req, "params", params ? params : cJSON_CreateArray());

    char *body = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    if (!body) return bns_fail(err, BNS_ENOMEM, "oom");

    const char *headers[] = { "Content-Type: application/json" };
    http_response_t resp;
    memset(&resp, 0, sizeof resp);
    int rc = n->tp.request(n->tp.ctx, "POST", n->url, headers, 1,
                           body, strlen(body), &resp);
    free(body);
    if (rc != BNS_OK) return bns_fail(err, BNS_ENET, "node unreachable at %s", n->url_safe);

    /* NUL-terminate the body for cJSON. */
    char *s = malloc(resp.body.len + 1);
    if (!s) { http_response_free(&resp); return bns_fail(err, BNS_ENOMEM, "oom"); }
    if (resp.body.len) memcpy(s, resp.body.data, resp.body.len);
    s[resp.body.len] = '\0';
    int status = resp.status;
    http_response_free(&resp);

    cJSON *root = cJSON_Parse(s);
    free(s);
    if (!root) return bns_fail(err, BNS_EPARSE, "%s: bad JSON-RPC response (HTTP %d)", method, status);

    cJSON *error = cJSON_GetObjectItem(root, "error");
    if (error && !cJSON_IsNull(error)) {
        cJSON *msg = cJSON_GetObjectItem(error, "message");
        cJSON *codej = cJSON_GetObjectItem(error, "code");
        int ecode = (codej && cJSON_IsNumber(codej)) ? (int)codej->valuedouble : 0;
        char m[200];
        snprintf(m, sizeof m, "%s", (msg && cJSON_IsString(msg)) ? msg->valuestring : "RPC error");
        cJSON_Delete(root);
        /* -5 == RPC_INVALID_ADDRESS_OR_KEY: bitcoind's "no such tx/address". */
        return bns_fail(err, ecode == -5 ? BNS_ENOTFOUND : BNS_ENET,
                        "node %s: %s", method, m);
    }

    *out_root = root;
    if (out_result) *out_result = cJSON_GetObjectItem(root, "result");
    return BNS_OK;
}

/* Does the node's wallet already track `address` (watch-only or otherwise)?
 * validateaddress carries ismine/iswatchonly on BSV's Core-0.14-era RPC API. */
static bool node_is_watched(ccw_node_t *n, const char *address)
{
    cJSON *p = cJSON_CreateArray();
    cJSON_AddItemToArray(p, cJSON_CreateString(address));
    cJSON *root = NULL, *res = NULL;
    bonsai_err_ctx local = {0};
    if (rpc_call(n, "validateaddress", p, &root, &res, &local) != BNS_OK)
        return false;
    cJSON *w = res ? cJSON_GetObjectItem(res, "iswatchonly") : NULL;
    cJSON *m = res ? cJSON_GetObjectItem(res, "ismine") : NULL;
    bool watched = (cJSON_IsBool(w) && cJSON_IsTrue(w)) ||
                   (cJSON_IsBool(m) && cJSON_IsTrue(m));
    cJSON_Delete(root);
    return watched;
}

int ccw_node_watch(ccw_node_t *n, const char *address, bool rescan, bonsai_err_ctx *err)
{
    (void)err;
    /* Already watched -> nothing to do. This check is load-bearing: on
     * Core-lineage nodes importaddress with rescan=true re-scans the WHOLE
     * chain every call, even for an address it already watches — so a repeat
     * import must be skipped, not merely tolerated. */
    if (node_is_watched(n, address)) return BNS_OK;

    cJSON *p = cJSON_CreateArray();
    cJSON_AddItemToArray(p, cJSON_CreateString(address));
    cJSON_AddItemToArray(p, cJSON_CreateString("ccw"));
    cJSON_AddItemToArray(p, cJSON_CreateBool(rescan));
    cJSON *root = NULL, *res = NULL;
    bonsai_err_ctx local = {0};
    /* Best-effort: a failed import surfaces via the subsequent query. */
    (void)rpc_call(n, "importaddress", p, &root, &res, &local);
    if (root) cJSON_Delete(root);
    return BNS_OK;
}

/* amount (BSV float) -> satoshis. */
static int64_t bsv_to_sats(double amount)
{
    return (int64_t)llround(amount * 100000000.0);
}

/* Current chain tip height, or -1 if unavailable. */
static int64_t node_tip_height(ccw_node_t *n)
{
    cJSON *root = NULL, *res = NULL;
    bonsai_err_ctx local = {0};
    if (rpc_call(n, "getblockcount", NULL, &root, &res, &local) != BNS_OK) return -1;
    int64_t h = (res && cJSON_IsNumber(res)) ? (int64_t)res->valuedouble : -1;
    cJSON_Delete(root);
    return h;
}

/* Fetch listunspent for `address` into a woc_utxo_t array (caller frees *items). */
static int node_listunspent(ccw_node_t *n, const char *address,
                            woc_utxo_t **items, size_t *count, bonsai_err_ctx *err)
{
    *items = NULL; *count = 0;
    /* Ensure watched. rescan=true so the FIRST import of an address also picks
     * up UTXOs funded before it was ever seen; ccw_node_watch skips the import
     * (and thus the rescan) entirely once the node watches the address. */
    ccw_node_watch(n, address, true, err);

    cJSON *p = cJSON_CreateArray();
    cJSON_AddItemToArray(p, cJSON_CreateNumber(0));         /* minconf */
    cJSON_AddItemToArray(p, cJSON_CreateNumber(99999999));  /* maxconf */
    cJSON *addrs = cJSON_CreateArray();
    cJSON_AddItemToArray(addrs, cJSON_CreateString(address));
    cJSON_AddItemToArray(p, addrs);

    cJSON *root = NULL, *res = NULL;
    int rc = rpc_call(n, "listunspent", p, &root, &res, err);
    if (rc != BNS_OK) return rc;
    if (!res || !cJSON_IsArray(res)) { cJSON_Delete(root); return BNS_OK; /* empty */ }

    int nutxo = cJSON_GetArraySize(res);
    if (nutxo <= 0) { cJSON_Delete(root); return BNS_OK; }
    woc_utxo_t *arr = calloc((size_t)nutxo, sizeof *arr);
    if (!arr) { cJSON_Delete(root); return bns_fail(err, BNS_ENOMEM, "oom"); }

    int64_t tip = -2; /* lazily fetched once, only if a confirmed UTXO appears */
    size_t k = 0;
    for (int i = 0; i < nutxo; i++) {
        cJSON *u = cJSON_GetArrayItem(res, i);
        cJSON *txid = cJSON_GetObjectItem(u, "txid");
        cJSON *vout = cJSON_GetObjectItem(u, "vout");
        cJSON *amount = cJSON_GetObjectItem(u, "amount");
        cJSON *conf = cJSON_GetObjectItem(u, "confirmations");
        if (!cJSON_IsString(txid) || !cJSON_IsNumber(vout) || !cJSON_IsNumber(amount)) continue;
        snprintf(arr[k].tx_hash, sizeof arr[k].tx_hash, "%s", txid->valuestring);
        arr[k].tx_pos = (uint32_t)vout->valuedouble;
        arr[k].value  = bsv_to_sats(amount->valuedouble);
        int64_t confs = (conf && cJSON_IsNumber(conf)) ? (int64_t)conf->valuedouble : 0;
        if (confs > 0) {
            if (tip == -2) tip = node_tip_height(n);
            /* Real block height when the tip is known; degrade to 1 (any
             * positive value == "confirmed") if getblockcount failed. */
            arr[k].height = (tip >= 0) ? (tip - confs + 1) : 1;
        } else {
            arr[k].height = 0;
        }
        k++;
    }
    cJSON_Delete(root);
    *items = arr; *count = k;
    return BNS_OK;
}

int ccw_node_list_utxos(ccw_node_t *n, const char *address,
                        funding_utxos_t *out, bonsai_err_ctx *err)
{
    memset(out, 0, sizeof *out);
    woc_utxo_t *items = NULL; size_t count = 0;
    int rc = node_listunspent(n, address, &items, &count, err);
    if (rc != BNS_OK) return rc;
    rc = rank_funding_utxos(items, count, NULL, out);
    free(items);
    if (rc != BNS_OK) return bns_fail(err, rc, "rank failed");
    return BNS_OK;
}

int ccw_node_balance(ccw_node_t *n, const char *address,
                     int64_t *confirmed, int64_t *unconfirmed, bonsai_err_ctx *err)
{
    *confirmed = 0; *unconfirmed = 0;
    woc_utxo_t *items = NULL; size_t count = 0;
    int rc = node_listunspent(n, address, &items, &count, err);
    if (rc != BNS_OK) return rc;
    for (size_t i = 0; i < count; i++) {
        if (items[i].height > 0) *confirmed += items[i].value;
        else                     *unconfirmed += items[i].value;
    }
    free(items);
    return BNS_OK;
}

int ccw_node_broadcast(ccw_node_t *n, const char *rawhex,
                       char **out_txid, bonsai_err_ctx *err)
{
    *out_txid = NULL;
    cJSON *p = cJSON_CreateArray();
    cJSON_AddItemToArray(p, cJSON_CreateString(rawhex));
    cJSON *root = NULL, *res = NULL;
    int rc = rpc_call(n, "sendrawtransaction", p, &root, &res, err);
    if (rc != BNS_OK) return rc;
    if (res && cJSON_IsString(res)) *out_txid = strdup(res->valuestring);
    cJSON_Delete(root);
    if (!*out_txid) return bns_fail(err, BNS_EPARSE, "sendrawtransaction: no txid returned");
    return BNS_OK;
}

int ccw_node_history(ccw_node_t *n, const char *address,
                     char ***out_txids, size_t *out_count, bonsai_err_ctx *err)
{
    *out_txids = NULL; *out_count = 0;
    ccw_node_watch(n, address, true, err);   /* one-time import+rescan if new */

    cJSON *p = cJSON_CreateArray();
    cJSON_AddItemToArray(p, cJSON_CreateNumber(0));     /* minconf */
    cJSON_AddItemToArray(p, cJSON_CreateBool(true));    /* include_empty */
    cJSON_AddItemToArray(p, cJSON_CreateBool(true));    /* include_watchonly */
    cJSON *root = NULL, *res = NULL;
    int rc = rpc_call(n, "listreceivedbyaddress", p, &root, &res, err);
    if (rc != BNS_OK) return rc;
    if (!res || !cJSON_IsArray(res)) { cJSON_Delete(root); return BNS_OK; }

    char **txids = NULL; size_t k = 0, cap = 0;
    int na = cJSON_GetArraySize(res);
    for (int i = 0; i < na; i++) {
        cJSON *e = cJSON_GetArrayItem(res, i);
        cJSON *a = cJSON_GetObjectItem(e, "address");
        if (!cJSON_IsString(a) || strcmp(a->valuestring, address) != 0) continue;
        cJSON *tx = cJSON_GetObjectItem(e, "txids");
        if (cJSON_IsArray(tx)) {
            int nt = cJSON_GetArraySize(tx);
            for (int j = 0; j < nt; j++) {
                cJSON *t = cJSON_GetArrayItem(tx, j);
                if (!cJSON_IsString(t)) continue;
                if (k == cap) {
                    cap = cap ? cap * 2 : 8;
                    char **nn = realloc(txids, cap * sizeof *txids);
                    if (!nn) { for (size_t z = 0; z < k; z++) free(txids[z]); free(txids); cJSON_Delete(root); return bns_fail(err, BNS_ENOMEM, "oom"); }
                    txids = nn;
                }
                char *dup = strdup(t->valuestring);
                if (!dup) { for (size_t z = 0; z < k; z++) free(txids[z]); free(txids); cJSON_Delete(root); return bns_fail(err, BNS_ENOMEM, "oom"); }
                txids[k++] = dup;
            }
        }
        break;
    }
    cJSON_Delete(root);
    *out_txids = txids; *out_count = k;
    return BNS_OK;
}

int ccw_node_tx_status(ccw_node_t *n, const char *txid,
                       char state[16], int64_t *confs,
                       int64_t *height, bool *has_height, bonsai_err_ctx *err)
{
    snprintf(state, 16, "unknown");
    *confs = 0; *height = 0; *has_height = false;

    cJSON *p = cJSON_CreateArray();
    cJSON_AddItemToArray(p, cJSON_CreateString(txid));
    cJSON_AddItemToArray(p, cJSON_CreateBool(true)); /* verbose */
    cJSON *root = NULL, *res = NULL;
    int rc = rpc_call(n, "getrawtransaction", p, &root, &res, err);
    if (rc == BNS_ENOTFOUND) {
        /* The node genuinely doesn't know this tx (or lacks txindex): that is
         * an "unknown" status, not an error. */
        if (err) err->msg[0] = '\0';
        return BNS_OK;
    }
    if (rc != BNS_OK) return rc;   /* node down / auth / parse: a REAL error */

    cJSON *c = res ? cJSON_GetObjectItem(res, "confirmations") : NULL;
    if (c && cJSON_IsNumber(c)) {
        *confs = (int64_t)c->valuedouble;
        snprintf(state, 16, *confs >= 1 ? "confirmed" : "mempool");
    } else {
        snprintf(state, 16, "mempool"); /* known to node, unconfirmed */
    }
    cJSON_Delete(root);
    return BNS_OK;
}
