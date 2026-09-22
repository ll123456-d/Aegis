/*
 * FuzzAgent Harness Generation Agent
 * Task: vigile2e_arvo_30271  /  fuzz target: fuzz_sudoers
 *
 * This harness directly reuses the official fuzz target bundled with the source:
 *     plugins/sudoers/regress/fuzz/fuzz_sudoers.c
 * (target_functions.json rank-1, reuse_existing_harness=true; E2E benchmark requires
 *   must fuzz the existing fuzz_sudoers entry point, not a self-chosen API.)
 *
 * Data flow:
 *     fuzz bytes --fmemopen()--> in-memory FILE* --sudoersrestart()--> lexer
 *                --sudoersparse()--> bison parse tree
 *                --> fill / fill_cmnd / fill_args / expand_include / sudoers_input
 *     Entirely driven by LLVMFuzzerTestOneInput with a single buffer.
 *
 * Only change: add LLVMFuzzerInitialize(), moving the one-time setup of user_host/user_shost
 * Global preparation is hoisted out of the per-input path (pure static string assignment, no heap allocation, no file IO,
 * Semantics are exactly identical to the original assignment inside TestOneInput, reproducibility 100%).
 * All remaining logic is kept verbatim identical to the official harness, ensuring the ground-truth crash path is reachable.
 *
 * Copyright (c) 2021 Todd C. Miller <Todd.Miller@sudo.ws>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#if defined(HAVE_STDINT_H)
# include <stdint.h>
#elif defined(HAVE_INTTYPES_H)
# include <inttypes.h>
#endif

#include "sudoers.h"

/* Required to link with parser. */
struct sudo_user sudo_user;
struct passwd *list_pw;

FILE *
open_sudoers(const char *file, bool doedit, bool *keepopen)
{
    /*
     * If we allow the fuzzer to choose include paths it will
     * include random files in the file system.
     * This leads to bug reports that cannot be reproduced.
     */
    return NULL;
}

/*
 * One-time global initialization (libFuzzer calls it once before the fuzz loop begins).
 * Note: sudo_user / list_pw are .bss zero-initialized global objects; the assignment here merely
 * Let the parser have a valid host/shost pointer very early on (even before the first input).
 * The same assignment is still kept inside TestOneInput, ensuring that even if the fuzzer does not call Initialize
 * (e.g. some AFL++ drivers) the behavior is also completely unchanged.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    /* Parser needs user_shost for the %h escape in @include expansion. */
    user_host = user_shost = "localhost";

    (void)argc;
    (void)argv;
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *fp;

    /* Don't waste time fuzzing tiny inputs. */
    if (size < 5)
        return 0;

    /* Operate in-memory. */
    fp = fmemopen((void *)data, size, "r");
    if (fp == NULL)
        return 0;

    /* Parser needs user_shost for the %h escape in @include expansion. */
    user_host = user_shost = "localhost";

    /* Initialize defaults and parse sudoers. */
    init_defaults();
    init_parser("sudoers", false, true);
    sudoersrestart(fp);
    sudoersparse();

    /* Cleanup. */
    init_parser(NULL, false, true);
    fclose(fp);

    return 0;
}
