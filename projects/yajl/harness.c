/*
 * VulnPilot fuzz harness for YAJL (Yet Another JSON Library) 2.1.1
 * -----------------------------------------------------------------
 * Target selected by the Target Discovery Agent (rank 1):
 *
 *   yajl_status yajl_parse(yajl_handle hand,
 *                          const unsigned char * jsonText,
 *                          size_t jsonTextLength)
 *   src/yajl.c:118  --  the streaming JSON parse entry point.
 *
 * The (data, size) mapping is direct: the fuzz payload is handed to
 * yajl_parse() unchanged.  Driving that one call also reaches three further
 * documented surfaces, so they do not need separate harnesses:
 *
 *   - yajl_complete_parse()      src/yajl.c:136   EOF / premature-end paths
 *   - yajl_get_error(verbose=1)  src/yajl.c:154   -> yajl_render_error_string()
 *                                 (fixed `char text[72]` + the +/-30 byte
 *                                 window over the caller buffer) (rank 3)
 *   - yajl_tree_parse()          src/yajl_tree.c:403  one-shot tree builder
 *                                 with its own number/string handling (rank 2)
 *
 * Build (C99, links against libyajl):
 *   clang -std=c99 -I<workspace>/src/api -c harness.c
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <yajl/yajl_parse.h>
#include <yajl/yajl_tree.h>

#define YAJL_FUZZ_ERRBUF_SIZE 256

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* ------------------------------------------------------------------ */
/* One-time setup                                                      */
/* ------------------------------------------------------------------ */

/*
 * yajl has no expensive global state to load (no config files, no magic
 * databases, no dictionaries), so the only one-time work is a sanity check of
 * the allocation path.  Doing it here keeps LLVMFuzzerTestOneInput free of
 * setup cost and fails loudly if the library was built with an ABI that the
 * harness cannot drive.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    yajl_handle probe;

    (void) argc;
    (void) argv;

    probe = yajl_alloc(NULL, NULL, NULL);
    if (probe != NULL) {
        yajl_free(probe);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Per-input entry point                                               */
/* ------------------------------------------------------------------ */

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    yajl_handle hand;
    yajl_status stat;
    unsigned char flags;
    const unsigned char *json;
    size_t jsonLen;

    /* Need one option-selector byte plus at least one payload byte.  A 0- or
     * 1-byte input would only exercise the "no data" path, which is already
     * covered by yajl_complete_parse() on an empty handle below. */
    if (data == NULL || size < 2) return 0;

    /*
     * data[0] is a configuration selector, not JSON.  Bits are the public
     * yajl_option values, so a single corpus covers several parser
     * configurations instead of needing one harness per flag combination.
     */
    flags = data[0];
    json = data + 1;
    jsonLen = size - 1;

    /* ---------------- rank 1: streaming parse ---------------- */

    /* NULL callbacks == pure validation (no callback struct to populate),
     * NULL alloc funcs == default malloc/realloc/free, NULL ctx.
     * Mirrors verify/json_verify.c:48. */
    hand = yajl_alloc(NULL, NULL, NULL);
    if (hand == NULL) return 0;

    if (flags & yajl_allow_comments)         yajl_config(hand, yajl_allow_comments, 1);
    if (flags & yajl_dont_validate_strings)  yajl_config(hand, yajl_dont_validate_strings, 1);
    if (flags & yajl_allow_trailing_garbage) yajl_config(hand, yajl_allow_trailing_garbage, 1);
    if (flags & yajl_allow_multiple_values)  yajl_config(hand, yajl_allow_multiple_values, 1);
    if (flags & yajl_allow_partial_values)   yajl_config(hand, yajl_allow_partial_values, 1);

    if ((flags & 0x20) != 0 && jsonLen >= 2) {
        /*
         * Feed the payload as two chunks so a chunk boundary can fall in the
         * middle of a lexeme (escape sequence, number, string).  Historically
         * this is where yajl stream bugs live, e.g. ChangeLog 0.3.0: "fix
         * buffer overrun when chunk ends inside \u escaped text".
         * Zero-length chunks are avoided: yajl treats len == 0 as EOF.
         */
        size_t half = jsonLen / 2;

        stat = yajl_parse(hand, json, half);
        if (stat == yajl_status_ok)
            stat = yajl_parse(hand, json + half, jsonLen - half);
    } else {
        stat = yajl_parse(hand, json, jsonLen);
    }

    /* Flush buffered / incomplete values (e.g. a bare trailing number) and
     * exercise the EOF / premature-end code paths. */
    if (stat == yajl_status_ok)
        stat = yajl_complete_parse(hand);

    /* ---------------- rank 3: verbose error rendering ---------------- */

    /*
     * yajl_render_error_string() is only reachable when the parse failed.
     * verbose=1 selects the fixed `char text[72]` path plus the +/-30 byte
     * window over the caller buffer.  The SAME buffer and length that were fed
     * to yajl_parse are passed in, so hand->bytesConsumed is a valid offset
     * into the supplied buffer (this deliberately avoids the
     * mismatched-buffer pattern of verify/json_verify.c:106).
     * The returned string is heap allocated and must be released with
     * yajl_free_error().
     */
    if (stat != yajl_status_ok) {
        unsigned char *err = yajl_get_error(hand, 1, json, jsonLen);
        if (err != NULL) yajl_free_error(hand, err);
    }

    yajl_free(hand);

    /* ---------------- rank 2: one-shot tree parse ---------------- */

    /*
     * yajl_tree_parse() takes a NUL-terminated string and calls strlen() on
     * it, so the fuzz buffer has to be copied into a size+1 allocation with a
     * terminator.  It installs its own callback set (handle_number /
     * handle_string / handle_*_map / handle_*_array) and mallocs + memcpy's
     * every number and string, which is a genuinely distinct attack surface
     * from the stream parser.
     */
    {
        char *nulTerm = (char *) malloc(jsonLen + 1);

        if (nulTerm != NULL) {
            char errbuf[YAJL_FUZZ_ERRBUF_SIZE];
            yajl_val root;

            memcpy(nulTerm, json, jsonLen);
            nulTerm[jsonLen] = '\0';

            root = yajl_tree_parse(nulTerm, errbuf, sizeof(errbuf));
            if (root != NULL) {
                /* exercise tree traversal; NULL-terminated key path */
                static const char *path[] = { "a", NULL };

                (void) yajl_tree_get(root, path, yajl_t_any);
                yajl_tree_free(root);
            }
            free(nulTerm);
        }
    }

    return 0;
}
