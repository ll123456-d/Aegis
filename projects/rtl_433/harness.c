/**
 * VulnPilot fuzz harness for rtl_433
 *
 * Target (rank 1): pulse_data_load()  -- src/pulse_data.c:123
 *   void pulse_data_load(FILE *file, struct timeval *now, pulse_data_t *data, uint32_t sample_rate)
 *
 * Rationale: primary OOK/pulse text file-format entry point, called by main() for every
 * PULSE_OOK ('am'/'ook'/'.ook') input file. Line-by-line parser over untrusted text:
 * fixed char s[1024] fgets buffer, strtol() on ';freq1'/';freq2' and mark/space lines,
 * dispatch into rfraw_check()/rfraw_parse() (historically vulnerable: #3375, #1539), and
 * indexed writes into data->pulse[i]/data->gap[i].
 *
 * The fuzzer bytes are wrapped in an in-memory FILE* via fmemopen() because the target
 * calls fgets(); the copy is writable and NUL-terminated as the target requires.
 *
 * Build (Environment Agent): link against the built rtl_433 objects, e.g.
 *   clang -fsanitize=fuzzer,address -I<repo>/include harness.c <rtl_433 objects> -o fuzz_pulse_data_load
 *
 * The file is C (matches the C target); the LLVMFuzzerTestOneInput symbol is given C
 * linkage so both the C and C++ libFuzzer runtimes find it.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* fmemopen() */
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "pulse_data.h"
#include "compat_time.h"

/* Fixed sample rate for the simulated capture (1 us resolution => to_sample == 0.25). */
#define HARNESS_SAMPLE_RATE 250000u

/* Upper bound on the size of the in-memory input file handed to the parser. */
#define HARNESS_MAX_INPUT (1u << 20)

/**
 * libFuzzer / AFL++ entry point.
 *
 * Note: pulse_data_load() is entirely stateless with respect to globals
 * (it clears the passed pulse_data_t itself), so no LLVMFuzzerInitialize
 * step is required. If the Environment Agent links extra global state
 * (logging, etc.) it can be initialized there.
 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > HARNESS_MAX_INPUT) {
        return 0;
    }

    /* pulse_data_load() drives fgets(); fmemopen() needs a writable buffer and the
     * parser expects NUL-terminated lines, so make a private copy and terminate it. */
    char *buf = (char *)malloc(size + 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = '\0';

    FILE *file = fmemopen(buf, size, "r");
    if (file) {
        pulse_data_t pd;
        struct timeval now;

        memset(&pd, 0, sizeof(pd)); /* pulse_data_load() clears it too, but be explicit */
        memset(&now, 0, sizeof(now));

        pulse_data_load(file, &now, &pd, HARNESS_SAMPLE_RATE);

        fclose(file);
    }

    free(buf);
    return 0;
}
