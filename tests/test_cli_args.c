/*
 * test_cli_args.c — offline argument validation checks for ccw commands.
 * Every case here must fail BEFORE any network access: misspelled options,
 * extra positionals, and malformed values are usage errors (exit 2), never
 * silently ignored.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>

#include "ccw/ccw.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void)
{
    /* Isolate: nothing here should touch a real wallet home. */
    char tmpl[] = "/tmp/ccw_cli_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) { perror("mkdtemp"); return 1; }
    setenv("CCW_HOME", dir, 1);

    /* opreturn --hex payload validation */
    char *bad_digit[] = { "--hex", "0g" };
    CHECK(ccw_cmd_opreturn(2, bad_digit) == 2);
    char *odd_len[] = { "--hex", "abc" };
    CHECK(ccw_cmd_opreturn(2, odd_len) == 2);
    /* opreturn: --hex AND a text payload is ambiguous */
    char *op_both[] = { "--hex", "aabb", "text-too" };
    CHECK(ccw_cmd_opreturn(3, op_both) == 2);
    /* opreturn: a bare option missing its value must not go on-chain */
    char *op_bare[] = { "--hex" };
    CHECK(ccw_cmd_opreturn(1, op_bare) == 2);

    /* pay: extra positionals are rejected, not silently dropped */
    char *pay_extra[] = { "1Addr", "1000", "1Addr2", "2000" };
    CHECK(ccw_cmd_pay(4, pay_extra) == 2);
    /* pay: a malformed or non-positive --fee is an error, not the default */
    char *pay_badfee[] = { "1Addr", "1000", "--fee", "5o" };
    CHECK(ccw_cmd_pay(4, pay_badfee) == 2);
    char *pay_zerofee[] = { "1Addr", "1000", "--fee", "0" };
    CHECK(ccw_cmd_pay(4, pay_zerofee) == 2);
    /* pay: trailing valueless --fee is caught */
    char *pay_novalue[] = { "1Addr", "1000", "--fee" };
    CHECK(ccw_cmd_pay(3, pay_novalue) == 2);

    /* sweep: extra positional */
    char *sw[] = { "1Addr", "junk" };
    CHECK(ccw_cmd_sweep(2, sw) == 2);

    /* send: odd pair count */
    char *sd[] = { "1A", "100", "1B" };
    CHECK(ccw_cmd_send(3, sd) == 2);

    /* split: non-numeric count must not strtol-prefix-parse */
    char *sp[] = { "12abc" };
    CHECK(ccw_cmd_split(1, sp) == 2);

    /* consolidate takes no positionals */
    char *co[] = { "1Addr" };
    CHECK(ccw_cmd_consolidate(1, co) == 2);

    /* mothball: a misspelled --dry-run must NOT fall through to a real run */
    char *mb[] = { "--dry" };
    CHECK(ccw_cmd_mothball(1, mb) == 2);
    char *mb2[] = { "addr1", "addr2" };
    CHECK(ccw_cmd_mothball(2, mb2) == 2);

    /* unmothball: exactly one address */
    char *um[] = { "mAddr", "junk" };
    CHECK(ccw_cmd_unmothball(2, um) == 2);
    CHECK(ccw_cmd_unmothball(0, NULL) == 2);

    /* move-to-safe: exactly one cold address */
    char *mts[] = { "1Cold", "junk" };
    CHECK(ccw_cmd_move_to_safe(2, mts) == 2);
    CHECK(ccw_cmd_move_to_safe(0, NULL) == 2);

    /* new: at most one label; unknown options rejected */
    char *nw[] = { "lbl", "extra" };
    CHECK(ccw_cmd_new(2, nw) == 2);
    char *nw2[] = { "--label" };
    CHECK(ccw_cmd_new(1, nw2) == 2);

    /* import: unknown option in place of a WIF */
    char *im[] = { "--sdtin" };
    CHECK(ccw_cmd_import(1, im) == 2);

    /* keys: no stray positionals */
    char *ks[] = { "bogus" };
    CHECK(ccw_cmd_keys(1, ks) == 2);

    /* tx / broadcast: exactly one argument */
    CHECK(ccw_cmd_tx(0, NULL) == 2);
    CHECK(ccw_cmd_broadcast(0, NULL) == 2);
    char *tx2[] = { "abc", "def" };
    CHECK(ccw_cmd_tx(2, tx2) == 2);

    char cmd[2100];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0) fprintf(stderr, "note: could not remove %s\n", dir);

    if (failures) { fprintf(stderr, "%d checks FAILED\n", failures); return 1; }
    printf("test_cli_args: all checks passed\n");
    return 0;
}
