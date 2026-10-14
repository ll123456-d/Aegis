/*
 * VulnPilot fuzz harness for EJDB2
 *
 * Target: iwrc jql_create2(struct jql **qptr, const char *coll,
 *                          const char *query, jql_create_mode_t mode)
 * Source: src/jql/jql.c:440      Decl: src/jql/jql.h:84
 *
 * jql_create2() is the primary public entry point that parses an untrusted JQL
 * query string into a query object. It calls jqp_aux_create() (strlen + memcpy
 * of the input into an iwpool) and then jqp_parse() (the generated PEG
 * recursive-descent parser in src/jql/inc/jqpx.c), which reaches
 * _jqp_malloc/_jqp_realloc and _jqp_unescape_json_string (\\uXXXX / surrogate
 * handling, historically UB-fixed in v2.92), plus the parser's longjmp fatal
 * error machinery.
 *
 * Entry points (libFuzzer / AFL++ compatible):
 *   LLVMFuzzerInitialize(int *argc, char ***argv)               - one-time setup
 *   LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)    - per-input
 *
 * Expected build (full target; Environment Agent links the library):
 *   clang -fsanitize=fuzzer,address \
 *         -I<src> -I<src>/jql -I<iowow>/src -I<build-dir> \
 *         harness.c -L<libdir> -lejdb2 -liowow -lpthread -o fuzz_jql_create2
 *   (EJDB2 natively supports -DENABLE_ASAN=1 -DENABLE_UBSAN=1.)
 *
 * Note: JSON text parsing lives in the external iowow jbl engine; this harness
 * deliberately targets the in-tree JQL query parser only.
 */

#include <jql/jql.h>          /* iwrc, jql_create2, jql_destroy, jql_init, mode flags */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * A fixed, non-empty collection name is passed so that a successful parse
 * always reaches _jql_init_expression_node(). With coll == NULL a query that
 * lacks a leading anchor would fail early with JQL_ERROR_NO_COLLECTION after
 * the parse, masking the post-parse initialization path.
 */
static const char *kColl = "fuzz";

/*
 * One-time process setup.
 * jql_init() registers the JQL error-code function used by jql_error(); it is
 * CAS-guarded and therefore safe to call more than once. It performs no
 * untrusted-input work, so it belongs in the initializer, not in the hot loop.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void) argc;
  (void) argv;
  jql_init();
  return 0;
}

/*
 * Per-input entry point. The fuzzer supplies raw bytes; this harness only
 * NUL-terminates them and forwards them to the target. No per-input logic.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Guard against empty input: jql_create2() uses strlen()+memcpy internally
   * and a 0-length buffer would be a pointless (and noisy) call. */
  if (!data || size == 0) {
    return 0;
  }

  /* jql_create2() requires a NUL-terminated C string. Copy the fuzzer bytes
   * into a fresh buffer and append the terminator. Embedded NUL bytes simply
   * truncate the logical query, which is legitimate query text. */
  char *buf = (char *) malloc(size + 1);
  if (!buf) {
    return 0;
  }
  memcpy(buf, data, size);
  buf[size] = '\0';

  struct jql *q = NULL;

  /*
   * JQL_SILENT_ON_PARSE_ERROR suppresses stderr noise on malformed queries.
   * JQL_KEEP_QUERY_ON_PARSE_ERROR is intentionally NOT set: on a parse error
   * jql_create2() then destroys the partially-built query object itself and
   * leaves *qptr NULL, so the unconditional jql_destroy() below is safe.
   */
  iwrc rc = jql_create2(&q, kColl, buf, JQL_SILENT_ON_PARSE_ERROR);
  (void) rc;

  /* jql_destroy() tolerates NULL / NULL-qptr, so this is correct on both the
   * success path (q != NULL) and the parse-error path (q == NULL). */
  jql_destroy(&q);

  free(buf);
  return 0;
}
