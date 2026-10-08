/*
 * Fuzz the tmux command parser (cmd_parse_from_buffer).
 *
 * This is the VulnPilot harness for target cmd_parse_from_buffer,
 * derived from the upstream OSS-Fuzz target fuzz/cmd-parse-fuzzer.c
 * (David Korczynski / Ada Logics, 2026).
 *
 * It exercises:
 *   - cmd-parse.y (yacc grammar, lexer, command building)
 *   - cmd.c (command lookup and validation)
 *   - arguments.c (argument parsing and flag handling)
 *   - cmd-find.c (target resolution)
 *   - options.c (option name lookups during parsing)
 *
 * Entry point: LLVMFuzzerTestOneInput(const uint8_t *, size_t)
 * Global one-time setup happens in LLVMFuzzerInitialize.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "tmux.h"

struct event_base *libevent;

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cmd_parse_input	 pi;
	struct cmd_parse_result	*pr;

	/* Reject empty input and cap the length like the upstream target. */
	if (size == 0 || size > 2048)
		return 0;

	memset(&pi, 0, sizeof pi);
	pi.flags = CMD_PARSE_QUIET;

	pr = cmd_parse_from_buffer(data, size, &pi);
	switch (pr->status) {
	case CMD_PARSE_SUCCESS:
		cmd_list_free(pr->cmdlist);
		break;
	case CMD_PARSE_ERROR:
		free(pr->error);
		break;
	default:
		break;
	}

	return 0;
}

int
LLVMFuzzerInitialize(__unused int *argc, __unused char ***argv)
{
	const struct options_table_entry	*oe;

	global_environ = environ_create();
	global_options = options_create(NULL);
	global_s_options = options_create(NULL);
	global_w_options = options_create(NULL);
	for (oe = options_table; oe->name != NULL; oe++) {
		if (oe->scope & OPTIONS_TABLE_SERVER)
			options_default(global_options, oe);
		if (oe->scope & OPTIONS_TABLE_SESSION)
			options_default(global_s_options, oe);
		if (oe->scope & OPTIONS_TABLE_WINDOW)
			options_default(global_w_options, oe);
	}
	libevent = osdep_event_init();
	socket_path = xstrdup("dummy");

	return 0;
}
