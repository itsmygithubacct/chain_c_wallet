/*
 * cli_args.h — shared argv helpers for the ccw command layer.
 *
 * Every ccw command parses options with take_opt/take_flag and then validates
 * the remaining positionals with args_expect, so misspelled options and extra
 * arguments are ERRORS, never silently ignored — a stray argument on a money
 * command must not change what gets spent.
 */
#ifndef CCW_CLI_ARGS_H
#define CCW_CLI_ARGS_H

#include <stdbool.h>
#include <stdint.h>

/* Remove "--name <value>" from argv (compacting it) and return <value>, or
 * NULL if the option is absent (a trailing valueless "--name" is left in argv
 * for args_expect to reject). */
const char *take_opt(int *pargc, char **argv, const char *name);

/* Remove a bare "--name" flag from argv (compacting it); return whether present. */
bool take_flag(int *pargc, char **argv, const char *name);

/* Strict base-10 non-negative integer parse of the WHOLE string. */
bool parse_sats(const char *s, int64_t *out);

/* Validate an extracted --fee value. feo == NULL (option absent) leaves *fee 0
 * (chain_c's default rate) and succeeds; a malformed or non-positive value
 * prints "ccw <cmd>: ..." and returns false. */
bool parse_fee_opt(const char *feo, int64_t *fee, const char *cmd);

/* Validate the positionals remaining AFTER all take_opt/take_flag extraction:
 * the count must be within [min,max] and (unless allow_dash, for free-text
 * arguments like OP_RETURN payloads) no argument may begin with '-'. On
 * violation prints "ccw <cmd>: ..." plus usage and returns false. */
bool args_expect(int argc, char **argv, int min, int max, bool allow_dash,
                 const char *cmd, const char *usage);

#endif /* CCW_CLI_ARGS_H */
