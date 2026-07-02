/*
 * ccw_main.c — the `ccw` (chain_c_wallet) multi-command CLI dispatcher.
 *
 * A pure-C BSV wallet whose chain/crypto engine is chain_c (libbonsai_chain).
 * Money-safe: spends DRY-RUN unless explicitly confirmed for the active network.
 */
#include "ccw/ccw.h"

#include <stdio.h>
#include <string.h>

typedef int (*cmd_fn)(int, char **);

static const struct { const char *name, *args, *help; cmd_fn fn; } CMDS[] = {
    { "new",        "[label]",                         "generate a new key/address",          ccw_cmd_new },
    { "import",     "<wif>|--stdin [label]",           "import a WIF private key",             ccw_cmd_import },
    { "keys",       "",                                "list addresses (+ labels)",            ccw_cmd_keys },
    { "address",    "[addr|label]",                    "show a receiving address",             ccw_cmd_address },
    { "receive",    "[addr|label]",                    "alias for address",                    ccw_cmd_address },
    { "balance",    "[addr|label|--all]",              "show balance(s)",                      ccw_cmd_balance },
    { "utxos",      "[addr|label]",                    "list spendable UTXOs",                 ccw_cmd_utxos },
    { "tx",         "<txid>",                          "show a transaction's status",          ccw_cmd_tx },
    { "history",    "[addr|label]",                    "list txs that funded an address",      ccw_cmd_history },
    { "pay",        "<to> <sats> [--from x] [--fee r]", "send sats to an address",             ccw_cmd_pay },
    { "send",       "<to> <sats> [<to> <sats>...]",    "send to multiple recipients",          ccw_cmd_send },
    { "sweep",      "<to> [--from x] [--fee r]",       "send the entire balance to an address", ccw_cmd_sweep },
    { "split",      "<n> [--from x] [--size s] [--new]", "split balance into n outputs",        ccw_cmd_split },
    { "consolidate","[--from x] [--to y] [--fee r]",   "combine all UTXOs into one output",    ccw_cmd_consolidate },
    { "opreturn",   "<text>|--hex <h> [--from x]",     "write OP_RETURN data on-chain",        ccw_cmd_opreturn },
    { "mothball",   "[addr|label] [--dry-run]",        "retire empty addresses",               ccw_cmd_mothball },
    { "unmothball", "<address>",                       "restore a mothballed address",         ccw_cmd_unmothball },
    { "move-to-safe","<cold-address> [--fee r]",       "sweep all funds to a cold address",    ccw_cmd_move_to_safe },
    { "broadcast",  "<raw-tx-hex>",                    "broadcast a signed raw transaction",   ccw_cmd_broadcast },
    { "lock",       "",                                "encrypt keys into wallet.vault",       ccw_cmd_lock },
    { "unlock",     "",                                "decrypt wallet.vault back to keys",    ccw_cmd_unlock },
    { "vault-status","",                               "show whether the wallet is locked",    ccw_cmd_vault_status },
};

static void usage(FILE *f)
{
    fprintf(f,
        "ccw — chain_c_wallet (BSV wallet on the chain_c core)\n\n"
        "usage: ccw <command> [args]\n\n"
        "commands:\n");
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++)
        fprintf(f, "  %-11s %-34s %s\n", CMDS[i].name, CMDS[i].args, CMDS[i].help);
    fprintf(f,
        "\nwallet home: $CCW_HOME, else $BONSAI_NOTARY_HOME/wallet, else ~/.local/trinote/wallet\n"
        "spends DRY-RUN unless CONFIRM_MAINNET_BROADCAST=yes on mainnet;\n"
        "CCW_BROADCAST=yes is accepted only on testnet/regtest.\n");
}

int main(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "help") == 0) {
        usage(argc < 2 ? stderr : stdout);
        return argc < 2 ? 2 : 0;
    }
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++) {
        if (strcmp(argv[1], CMDS[i].name) == 0)
            return CMDS[i].fn(argc - 2, argv + 2);
    }
    fprintf(stderr, "ccw: unknown command '%s'\n\n", argv[1]);
    usage(stderr);
    return 2;
}
