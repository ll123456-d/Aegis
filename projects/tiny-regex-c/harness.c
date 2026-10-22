/*
 * libFuzzer / AFL++ harness for tiny-regex-c (https://github.com/kokke/tiny-regex-c)
 *
 * Primary target  : re_t re_compile(const char *pattern)          (re.c:109, rank 1)
 * Secondary target: int re_matchp(re_t pattern, const char *text,
 *                                 int *matchlength)              (re.c:78,  rank 3)
 *
 * Both entry points consume untrusted NUL-terminated byte strings.  The fuzzer
 * buffer is NOT NUL-terminated, so the harness copies the bytes into a padded,
 * zero-initialised static buffer and terminates it explicitly.
 *
 * Notes that shaped this harness:
 *   - re_compile() and the matcher keep ALL of their state in function-local
 *     statics (static regex_t re_compiled[30], static unsigned char ccl_buf[40]).
 *     There is no handle to open, no database to load and no allocation, so
 *     LLVMFuzzerInitialize() has nothing to do.  It is still defined so the
 *     runner can call it unconditionally.
 *   - re_compile() returns NULL for invalid patterns.  re_matchp() explicitly
 *     tolerates NULL (re.c:81), so no NULL check is required before the call,
 *     but the pointer is never dereferenced by the harness either.
 *   - re_matchp() writes through the matchlength out-pointer BEFORE it looks at
 *     the pattern (re.c:80), so that pointer must be a valid non-NULL int.
 *   - The compiled pattern lives in static storage shared by every call.  The
 *     harness therefore uses the re_compile() result immediately, before any
 *     other call can clobber it, and never holds two compiled patterns.
 *   - re_match() is deliberately NOT called: it is exactly
 *     re_compile(pattern) followed by re_matchp(result, text), and this harness
 *     already drives both of those steps explicitly.  Adding it would only
 *     duplicate work (and double the cost of any ReDoS input).
 *   - The buffers carry 16 bytes of zero padding past the terminator so that the
 *     parser's 1-2 byte look-ahead (pattern[i+1], pattern[i+2]) past the NUL
 *     stays inside the object.  Without the padding an ASAN global-buffer-overflow
 *     would be attributable to the harness rather than to the library.
 *   - re_print() is not exercised: it is not declared in re.h and it is a debug
 *     helper, not part of the public API surface.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "re.h"

/* Caps keep a single fuzz iteration bounded while still allowing the parser to
 * fill re_compiled[30] (29 tokens) and ccl_buf[40] many times over. */
#define MAX_PATTERN_LEN 512u
#define MAX_TEXT_LEN    256u

/* Zero-initialised statics; the trailing padding stays zero for the lifetime of
 * the process, so any look-ahead past the terminating NUL reads a defined 0. */
static char g_pattern[MAX_PATTERN_LEN + 16u];
static char g_text[MAX_TEXT_LEN + 16u];

/*
 * No global setup is required: tiny-regex-c has no init/open/load entry point
 * and no external state.  Declared anyway so the fuzzing engine can call it.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t plen;
    size_t tsplit;
    size_t tlen;
    re_t compiled;
    int matchlength;

    if (size == 0)
        return 0;

    /* ---- Primary target: parse the untrusted pattern. ------------------- */
    /* The whole input is the pattern, matching the rank-1 input shape
     * "single NUL-terminated byte string". */
    plen = size;
    if (plen > MAX_PATTERN_LEN)
        plen = MAX_PATTERN_LEN;

    memcpy(g_pattern, data, plen);
    g_pattern[plen] = '\0';

    compiled = re_compile(g_pattern); /* NULL == invalid pattern, not an error */

    /* ---- Secondary target: drive the matcher over untrusted text. ------- */
    /* The text is the second half of the input, so pattern and text stay
     * independently controllable even for short inputs. */
    tsplit = size / 2u;
    tlen = size - tsplit;
    if (tlen > MAX_TEXT_LEN)
        tlen = MAX_TEXT_LEN;

    memcpy(g_text, data + tsplit, tlen);
    g_text[tlen] = '\0';

    /* Used immediately: the very next re_compile() call would invalidate it.
     * matchlength must be a real object -- re_matchp() stores through it
     * unconditionally at re.c:80, before it even checks the pattern. */
    matchlength = 0;
    (void)re_matchp(compiled, g_text, &matchlength);

    return 0;
}
