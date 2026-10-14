/*
 * VulnPilot fuzz harness for prism (Ruby's official C99 parser), v1.9.0.
 *
 * Primary target (rank 1 in target_functions.json):
 *
 *   void pm_serialize_parse(pm_buffer_t *buffer,
 *                           const uint8_t *source,
 *                           size_t size,
 *                           const char *data);
 *
 * pm_serialize_parse is the canonical top-level parse entry. It accepts raw
 * untrusted bytes plus an explicit length and internally runs the whole
 * pipeline -- pm_options_read -> pm_parser_init -> pm_parse (recursive descent,
 * guarded by PRISM_DEPTH_MAXIMUM) -> pm_serialize_content. One call therefore
 * reaches every format handler in the parser with no setup beyond a single
 * pm_buffer_t.
 *
 * The harness keeps the structure of the in-tree fuzz/parse.c and additionally
 * drives two sibling entry points that share the identical input shape and are
 * all DEFINED in src/prism.c (compiled directly by the Makefile, which globs
 * every translation unit under src/):
 *
 *   pm_serialize_parse_comments()      (rank 3) -- metadata / magic-comment path
 *   pm_serialize_parse_errors_format() (rank 4) -- pm_errors_format() renderer
 *
 * pm_serialize_parse_lex (rank 2) is deliberately NOT referenced. It is
 * declared in include/prism/serialize.h but DEFINED only in the generated
 * src/serialize.c, which is .gitignore'd and absent from this checkout, so
 * calling it would leave an undefined symbol at link time.
 *
 * The `data` argument (a serialised pm_options_t blob) is always NULL: per
 * src/options.c:374 pm_options_read() returns immediately on NULL and leaves
 * default options; a non-NULL value reads an unlength-checked blob that is a
 * trusted build-time contract between prism instances, not an untrusted
 * surface.
 */

#include <stddef.h>
#include <stdint.h>

#include <prism.h>

/*
 * One-time setup hook.
 *
 * Prism needs no expensive global initialisation: there is no external
 * database, config file or lookup table to load (the encoding tables are
 * static const data in src/encoding.c and are ready on first use). Every parse
 * entry point builds its own per-call state internally. We keep this hook as an
 * explicit, documented no-op that returns 0 so libFuzzer / AFL++ proceed, which
 * keeps the harness uniform with the rest of the project's targets and leaves a
 * single obvious place to add setup if a future target needs it.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void) argc;
    (void) argv;
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /*
     * An empty input cannot reach any parser state worth exercising. Returning
     * early also satisfies the PRISM_NONNULL(1, 2) contract on the serialise
     * entry points: past this point `data` is non-NULL and `size` is > 0.
     */
    if (size == 0 || data == NULL) return 0;

    /* Rank 1 -- canonical parse + AST serialisation (primary target). */
    pm_buffer_t *buffer = pm_buffer_new();
    pm_serialize_parse(buffer, data, size, NULL);
    pm_buffer_free(buffer);

    /* Rank 3 -- comment / magic-comment metadata serialisation. */
    buffer = pm_buffer_new();
    pm_serialize_parse_comments(buffer, data, size, NULL);
    pm_buffer_free(buffer);

    /*
     * Rank 4 -- parse + error formatting renderer. format_type is derived from
     * the first input byte so a single harness covers all three renderers
     * (PM_ERRORS_FORMAT_PLAIN/STYLE/COLOR = 1/2/3).
     */
    buffer = pm_buffer_new();
    pm_errors_format_type_t format_type = (pm_errors_format_type_t) ((data[0] % 3) + 1);
    (void) pm_serialize_parse_errors_format(buffer, data, size, NULL, format_type);
    pm_buffer_free(buffer);

    return 0;
}
