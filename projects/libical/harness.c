/*
 * <system> fuzz harness -- task <system>e2e_arvo_47986 (libical 3.0.95, ARVO-47986)
 *
 * E2E authoritative target: fuzz target 'libical_fuzzer' (rank-1)
 * Target function   : icalparser_parse_string(const char *str)   (libical/src/libical/icalparser.c:1336)
 * Crash path   : icalparser_parse_string -> icalparser_parse -> icalparser_add_line
 *              -> icalvalue_new_from_string(ICAL_GEO_VALUE) -> simple_str_to_doublestr
 *              -> stack-buffer-overflow (writes struct icalgeotype.lat/lon, char[16])
 *
 * This harness faithfully reuses the existing src/libical_fuzzer.cc logic in the source tree:
 *   malloc(size+1) -> memcpy -> append '\0' -> icalparser_parse_string() -> icalcomponent_free()
 * Only additionally add: empty input protection, LLVMFuzzerInitialize one-time warmup, NULL return value checks.
 *
 * Compile method (consistent with build.sh, using the C++ compiler; this file is also compatible with the C compiler):
 *   $CXX $CXXFLAGS -std=c++11 harness.c $LIB_FUZZING_ENGINE /usr/local/lib/libical.a -o $OUT/libical_fuzzer
 *   or: clang -fsanitize=fuzzer,address -I<include> harness.c <libical.a> -o fuzz_libical
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <libical/ical.h>

/*
 * One-time global initialization (libFuzzer/AFL++ each call it only once, not inside TestOneInput).
 * libical's parsing path is self-contained, requiring no database/config loading; here we only do a one-time library-level warmup,
 * Let any possible lazy initialization (error state tables, built-in timezone/value tables, etc.) during the first parse complete ahead of time.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    /* Warm-up: drive a full parse path once with a minimal valid iCalendar text */
    icalcomponent *warmup = icalparser_parse_string(
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//<system>//libical harness//EN\r\n"
        "END:VCALENDAR\r\n");
    if (warmup != NULL) {
        icalcomponent_free(warmup);
    }

    return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Empty input guard: avoid meaningless calls caused by 0-length input */
    if (data == NULL || size == 0) {
        return 0;
    }

    /* Copy the fuzz input into a NUL-terminated string (library API requires const char *) */
    char *ical_string = (char *)malloc(size + 1);
    if (ical_string == NULL) {
        return 0;
    }
    memcpy(ical_string, data, size);
    ical_string[size] = '\0';

    /* Goal: parse the entire untrusted ICS text */
    icalcomponent *component = icalparser_parse_string(ical_string);
    if (component != NULL) {
        icalcomponent_free(component);
    }

    free(ical_string);
    return 0;
}
