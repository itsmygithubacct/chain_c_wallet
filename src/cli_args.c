/*
 * cli_args.c — shared argv helpers for the ccw command layer (see cli_args.h).
 */
#include "cli_args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

const char *take_opt(int *pargc, char **argv, const char *name)
{
    int argc = *pargc;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], name) == 0 && i + 1 < argc) {
            const char *val = argv[i + 1];
            for (int j = i; j + 2 < argc; j++) argv[j] = argv[j + 2];
            *pargc = argc - 2;
            return val;
        }
    }
    return NULL;
}

bool take_flag(int *pargc, char **argv, const char *name)
{
    int argc = *pargc;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            for (int j = i; j + 1 < argc; j++) argv[j] = argv[j + 1];
            *pargc = argc - 1;
            return true;
        }
    }
    return false;
}

bool parse_sats(const char *s, int64_t *out)
{
    if (!s || !*s) return false;
    char *end = NULL; errno = 0;
    long long v = strtoll(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < 0) return false;
    *out = (int64_t)v;
    return true;
}

bool parse_fee_opt(const char *feo, int64_t *fee, const char *cmd)
{
    *fee = 0;
    if (!feo) return true;
    if (!parse_sats(feo, fee) || *fee <= 0) {
        fprintf(stderr, "ccw %s: invalid --fee '%s' (sats/KB, a positive integer)\n",
                cmd, feo);
        return false;
    }
    return true;
}

bool args_expect(int argc, char **argv, int min, int max, bool allow_dash,
                 const char *cmd, const char *usage)
{
    if (!allow_dash) {
        for (int i = 0; i < argc; i++) {
            if (argv[i][0] == '-') {
                fprintf(stderr, "ccw %s: unknown option or missing value for '%s'\n"
                                "usage: %s\n", cmd, argv[i], usage);
                return false;
            }
        }
    }
    if (argc < min) {
        fprintf(stderr, "ccw %s: missing argument%s\nusage: %s\n",
                cmd, (min - argc) == 1 ? "" : "s", usage);
        return false;
    }
    if (argc > max) {
        fprintf(stderr, "ccw %s: unexpected extra argument '%s'\nusage: %s\n",
                cmd, argv[max], usage);
        return false;
    }
    return true;
}
