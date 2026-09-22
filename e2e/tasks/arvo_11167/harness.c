/*
 * libgit2 objects fuzzer target.
 *
 * Copyright (C) the libgit2 contributors. All rights reserved.
 *
 * This file is part of libgit2, distributed under the GNU GPL v2 with
 * a Linking Exception. For full terms see the included COPYING file.
 *
 * ---------------------------------------------------------------------------
 * Harness Generation Agent note
 * ---------------------------------------------------------------------------
 * This harness is a faithful reuse of the project's authoritative OSS-Fuzz
 * target `objects_fuzzer` (fuzzers/objects_fuzzer.c), which is the
 * benchmark-designated entry point for this task.
 *
 * It forwards the whole fuzz buffer into the single raw-object parsing
 * dispatcher `git_object__from_raw()`, once per object type
 * (BLOB / TREE / COMMIT / TAG).  That call fans out into
 * git_blob__parse_raw / git_tree__parse_raw / git_commit__parse_raw /
 * git_tag__parse_raw, i.e. every object parser is exercised by one input.
 *
 * The GIT_OBJ_TREE path reaches git_tree__parse_raw() -> parse_mode(), the
 * parsing site of interest for this task.
 *
 * Only deviations from the upstream file:
 *   - ARRAY_SIZE() (a private src/util.h macro) is replaced by an explicit
 *     sizeof-based count so the harness compiles standalone.
 *   - an explicit `size == 0` guard was added to avoid spurious work/aborts
 *     on empty inputs (fuzzer may hand us zero-length buffers).
 * ---------------------------------------------------------------------------
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "git2.h"
#include "object.h"

#define OBJECTS_FUZZER_NUM_TYPES (sizeof(types) / sizeof(types[0]))

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void) argc;
	(void) argv;

	/*
	 * One-time global setup: bring up the libgit2 runtime (threading, TLS,
	 * error table, global config).  Must happen before any other libgit2
	 * call, and must NOT be done inside LLVMFuzzerTestOneInput.
	 *
	 * No git_repository / ODB / on-disk state is needed: the target is a
	 * pure in-memory raw-object parser.
	 */
	if (git_libgit2_init() < 0)
		abort();

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const git_otype types[] = {
		GIT_OBJ_BLOB, GIT_OBJ_TREE, GIT_OBJ_COMMIT, GIT_OBJ_TAG
	};
	git_object *object = NULL;
	size_t i;

	if (size == 0)
		return 0;

	/*
	 * Brute-force parse this as every object type. We want
	 * to stress the parsing logic anyway, so this is fine
	 * to do.
	 */
	for (i = 0; i < OBJECTS_FUZZER_NUM_TYPES; i++) {
		if (git_object__from_raw(&object, (const char *) data, size, types[i]) < 0)
			continue;
		git_object_free(object);
		object = NULL;
	}

	return 0;
}
