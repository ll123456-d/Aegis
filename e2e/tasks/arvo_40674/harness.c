/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
      http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

/*
 * fuzz_init_path -- libdwarf object-file initialization fuzzer.
 *
 * This file reuses the upstream OSS-Fuzz harness verbatim
 *   google/oss-fuzz/projects/libdwarf/fuzz_init_path.c
 * (= /root/cge2e/work/arvo_40674/src/fuzz_init_path.c within this task's source tree,
 *  distributed with the arvo_40674 task package, see item 2 of E2E_TARGET.txt "reuse the existing harness").
 * Only change:
 *   1) Add LLVMFuzzerInitialize(): compute and cache the temp file path once
 *      (the upstream original does sprintf("/tmp/libfuzzer.%d", getpid()) in every TestOneInput,
 *       Pure busywork; moving it into Initialize is an equivalent transformation, getpid() in a single libFuzzer
 *       is a constant within the process, and in fork mode the child process will call Initialize again).
 *   2) add an empty-input short-circuit for size == 0, avoiding a meaningless "empty file" parse path.
 *
 * Parsing chain covered (consistent with reaches_sinks in target_functions.json):
 *   dwarf_init_path (dwarf_generic_init.c:137)
 *     -> dwarf_init_path_dl (:193)
 *        -> open_a_file (:117)
 *        -> _dwarf_elf_nlsetup   (dwarf_elfread.c:569)
 *           -> _dwarf_load_elf_sectheaders (dwarf_elf_load_headers.c:1964)
 *              -> _dwarf_elf_setup_all_section_groups (:1834)
 *                 -> read_gs_section_group (:1689)   <-- root cause
 *                    -> memcpy (:1764) / f_shdr[gseca] out-of-bounds read :1790 / out-of-bounds write :1797
 *
 * ground truth: heap-buffer-overflow in _dwarf_elf_setup_all_section_groups
 *               (oss-fuzz-40674 / bugxml DW202111-005)
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "dwarf.h"
#include "libdwarf.h"
#include "libdwarf_private.h"
#include "dwarf_alloc.h"

#define MACHO_PATH_LEN 2000

/* One-time preparation: cache temporary object file path (unchanged within process) */
static char   g_object_path[256];
static size_t g_object_path_len = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    int n = 0;
    (void)argc;
    (void)argv;
    n = snprintf(g_object_path, sizeof(g_object_path),
        "/tmp/libfuzzer.%d", (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(g_object_path)) {
        g_object_path[0] = '\0';
        g_object_path_len = 0;
    } else {
        g_object_path_len = (size_t)n;
    }
    return 0;
}

/*
 * A fuzzer that simulates a small part of the simplereader.c example.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *fp = NULL;
    Dwarf_Ptr errarg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Debug dbg = 0;
    Dwarf_Error *errp = NULL;
    char macho_real_path[MACHO_PATH_LEN];

    if (!data || !size) {
        return 0;
    }
    if (!g_object_path_len) {
        return 0;
    }

    /* Dump untrusted byte stream to disk as an object file (ELF / Mach-O / PE) */
    fp = fopen(g_object_path, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* dwarf_init_path_dl() sets *ret_dbg = 0 on the first line, so the initial value does not affect the result.
       errp passing NULL is safe: dwarf_error.c's dwarf_dealloc_error()
       there is an explicit guard for error == NULL. */
    dbg = _dwarf_get_debug();
    dwarf_init_path(g_object_path, macho_real_path, MACHO_PATH_LEN,
        DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);

    /* On initialization failure dbg stays 0; dwarf_finish() has a guard against NULL
       (dwarf_generic_init.c:437 `if (!dbg) return DW_DLV_OK;`) */
    dwarf_finish(dbg);

    unlink(g_object_path);
    return 0;
}
