/*
 * flatcc runtime fuzz harness (harness.c)
 *
 * Targets (all three in one LLVMFuzzerTestOneInput):
 *
 *   rank1: flatcc_verify_table_as_root(buf, bufsiz, fid, tvf)
 *          (src/runtime/verifier.c:558)
 *   rank2: flatcc_verify_table_as_root_with_size(buf, bufsiz, fid, tvf)
 *          (src/runtime/verifier.c:564)
 *   rank3: flatcc_json_parser_table_as_root(B, ctx, buf, bufsiz, flags, fid, parser)
 *          (src/runtime/json_parser.c:1259)
 *
 * Input contract / allocation fidelity:
 *   The verifier treats `buf` as an opaque FlatBuffer blob and bounds-checks
 *   every read against `bufsiz`; there is NO NUL-termination contract, so the
 *   fuzz bytes are copied into a malloc()'d region of EXACTLY `size` bytes.
 *   malloc() returns memory aligned to max_align_t (>= 4), satisfying the
 *   documented "buffer must be aligned to uoffset_t" requirement WITHOUT adding
 *   padding that could mask the #221 "malicious string length" over-read class.
 *
 *   rank3 reuses the same byte-exact buffer: flatcc_json_parser_table_as_root
 *   drives parsing with an explicit (buf, buf + bufsiz) cursor pair, so no NUL
 *   terminator is required (README documents non-zero-terminated buffer
 *   support).  This keeps the #223 "unterminated JSON" attack surface exposed.
 *
 * rank1/rank2 table verifier callback:
 *   A schema-independent permissive walker that interprets every present
 *   vtable field id as every possible type (scalar / string / vector /
 *   string-vector / nested table / table-vector), recursing with itself.
 *   Recursion is bounded by FLATCC_VERIFIER_MAX_LEVELS (100) inside the
 *   library and the id walk by td->vsize (bufsiz-bounded), so it terminates.
 *
 * rank3 parser callback:
 *   flatcc_json_parser_table_as_root requires a schema-generated table parser.
 *   With no schema available we supply a permissive wrapper that (1) calls
 *   flatcc_json_parser_generic_json to actually validate/consume one full JSON
 *   value (exercising string escapes, strtod / float parse, nested containers
 *   and backtracking -- the #223 surface) and (2) builds an empty table as the
 *   root so flatcc_builder_end_buffer succeeds.  Errors from the generic parse
 *   propagate through ctx->error and abort the build normally.
 *
 * fid is passed as NULL to skip the identifier check (documented behavior).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "flatcc/flatcc_verifier.h"
#include "flatcc/flatcc_builder.h"
#include "flatcc/flatcc_json_parser.h"

/* ============================== rank1 / rank2 ============================== */

static int permissive_verify_table(flatcc_table_verifier_descriptor_t *td);

/*
 * Walk every field id that can exist in this vtable.  read_vt_entry() (used
 * by all flatcc_verify_*_field helpers) returns 0 for ids where
 * (id + 2) * sizeof(voffset_t) >= td->vsize, so the loop bound below exactly
 * covers all present-and-possible ids and is itself bounded by bufsiz.
 */
static int permissive_verify_table(flatcc_table_verifier_descriptor_t *td)
{
    flatbuffers_voffset_t id;

    for (id = 0; (id + 2u) * sizeof(flatbuffers_voffset_t) < td->vsize; ++id) {
        /* Scalar / enum / struct field (common sizes + aligns). */
        (void)flatcc_verify_field(td, id, 1, 1);
        (void)flatcc_verify_field(td, id, 2, 2);
        (void)flatcc_verify_field(td, id, 4, 4);
        (void)flatcc_verify_field(td, id, 8, 8);
        /* String field. */
        (void)flatcc_verify_string_field(td, id, 0);
        /* Vector of scalars / enums / structs. */
        (void)flatcc_verify_vector_field(td, id, 0, 1, 1, FLATBUFFERS_COUNT_MAX(1));
        (void)flatcc_verify_vector_field(td, id, 0, 4, 4, FLATBUFFERS_COUNT_MAX(4));
        (void)flatcc_verify_vector_field(td, id, 0, 8, 8, FLATBUFFERS_COUNT_MAX(8));
        /* Vector of strings. */
        (void)flatcc_verify_string_vector_field(td, id, 0);
        /* Nested table (recursion) and vector of tables (recursion). */
        (void)flatcc_verify_table_field(td, id, 0, permissive_verify_table);
        (void)flatcc_verify_table_vector_field(td, id, 0, permissive_verify_table);
    }

    return flatcc_verify_ok;
}

/* ================================= rank3 =================================== */

static flatcc_builder_t g_builder;
static int g_builder_ready = 0;

/*
 * Permissive root table parser for flatcc_json_parser_table_as_root.
 *
 * flatcc_json_parser_generic_json validates and advances past one JSON value
 * without needing a schema; the returned location is what the caller records
 * as end_loc.  We then materialize an empty table on the builder so that the
 * enclosing flatcc_builder_end_buffer() can close the buffer successfully.
 * ctx->ctx holds the builder pointer set by flatcc_json_parser_init().
 */
static const char *permissive_json_table_parser(flatcc_json_parser_t *ctx,
        const char *buf, const char *end, flatcc_builder_ref_t *pref)
{
    flatcc_builder_t *B = ctx->ctx;

    buf = flatcc_json_parser_generic_json(ctx, buf, end);
    if (ctx->error) {
        return buf;
    }
    if (flatcc_builder_start_table(B, 0)) {
        return flatcc_json_parser_set_error(ctx, buf, end,
                flatcc_json_parser_error_runtime);
    }
    *pref = flatcc_builder_end_table(B);
    return buf;
}

/* ============================= fuzz entry points =========================== */

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    if (flatcc_builder_init(&g_builder)) {
        return -1;
    }
    g_builder_ready = 1;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    void *buf;

    if (size == 0) {
        return 0;
    }

    /*
     * Copy the exact fuzz bytes into a malloc()'d buffer of exactly `size`
     * bytes (see allocation-fidelity note above).  No extra bytes, no NUL.
     */
    buf = malloc(size);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    /* rank1: plain FlatBuffer root table verification. */
    (void)flatcc_verify_table_as_root(buf, size, NULL, permissive_verify_table);

    /* rank2: size-prefixed variant (independent size_field boundary logic). */
    (void)flatcc_verify_table_as_root_with_size(buf, size, NULL, permissive_verify_table);

    /* rank3: same bytes reinterpreted as JSON text (text parsing path). */
    if (!g_builder_ready) {
        if (flatcc_builder_init(&g_builder)) {
            free(buf);
            return 0;
        }
        g_builder_ready = 1;
    }
    if (!flatcc_builder_reset(&g_builder)) {
        (void)flatcc_json_parser_table_as_root(&g_builder, NULL, (const char *)buf,
                size, 0, NULL, permissive_json_table_parser);
    }

    free(buf);

    return 0;
}
