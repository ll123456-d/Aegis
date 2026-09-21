/*
 * <system> jsmn fuzz harness
 *
 * target chain (target_functions.json):
 *   rank1 jsmn_parse - library core parse entry (JSMN_API extern, inline in the header),
 *                       directly consuming the untrusted JSON byte stream data/size
 *   rank2 dump       - the static recursive print function of example/jsondump.c,
 *                       object/array branch t + 1 + j out of bounds + count - j underflow,
 *                       i.e. the high-risk OOB read path annotated in vulnerability_hints
 *
 * every fuzz iteration:
 *   1. jsmn_init(&p)         reset parser state (pos=0, toknext=0, toksuper=-1)
 *   2. jsmn_parse(&p, data, size, toks, NUM_TOKENS)
 *      parses with a fixed 1024-element token array; large input triggers the JSMN_ERROR_NOMEM branch
 *   3. after a successful parse (r >= 0) call dump(js, toks, p.toknext, 0)
 *      -- consistent with the behavior of jsondump.c main, making the token-tree recursive traversal path reachable
 *
 * output suppression: LLVMFuzzerInitialize redirects stdout to /dev/null,
 * avoid dump's printf output flooding the fuzzer and slowing execution (the sanitizer goes to stderr and is unaffected).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "jsmn.h"

#define NUM_TOKENS 1024

/* dump() inlined from example/jsondump.c -- static functions cannot be externally linked,
 * inlined directly per the suggestion of target_functions.json rank2 (its dependency realloc_it is not needed).
 * this function is exactly the target path this fuzz run intends to crash. */
static int dump(const char *js, jsmntok_t *t, size_t count, int indent) {
  int i, j, k;
  jsmntok_t *key;
  if (count == 0) {
    return 0;
  }
  if (t->type == JSMN_PRIMITIVE) {
    printf("%.*s", t->end - t->start, js + t->start);
    return 1;
  } else if (t->type == JSMN_STRING) {
    printf("'%.*s'", t->end - t->start, js + t->start);
    return 1;
  } else if (t->type == JSMN_OBJECT) {
    printf("\n");
    j = 0;
    for (i = 0; i < t->size; i++) {
      for (k = 0; k < indent; k++) {
        printf("  ");
      }
      key = t + 1 + j;
      j += dump(js, key, count - j, indent + 1);
      if (key->size > 0) {
        printf(": ");
        j += dump(js, t + 1 + j, count - j, indent + 1);
      }
      printf("\n");
    }
    return j + 1;
  } else if (t->type == JSMN_ARRAY) {
    j = 0;
    printf("\n");
    for (i = 0; i < t->size; i++) {
      for (k = 0; k < indent - 1; k++) {
        printf("  ");
      }
      printf("   - ");
      j += dump(js, t + 1 + j, count - j, indent + 1);
      printf("\n");
    }
    return j + 1;
  }
  return 0;
}

/* one-time init: jsmn has no external resources such as databases/config files.
 * only redirects dump's printf output to /dev/null to raise fuzz throughput. */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  /* ignore on failure: printf can still write to the original stdout, no impact on correctness */
  if (freopen("/dev/null", "w", stdout) == NULL) {
    /* nothing */
  }
  return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  jsmn_parser p;
  jsmntok_t toks[NUM_TOKENS];
  int r;

  /* return directly on empty input, avoiding a meaningless call */
  if (size == 0) {
    return 0;
  }

  /* reset the parser each iteration (pos=0, toknext=0, toksuper=-1) */
  jsmn_init(&p);

  r = jsmn_parse(&p, (const char *)data, size, toks, NUM_TOKENS);

  /* after a successful parse (returned token count >= 0), follow the approach of jsondump.c main
   * calls dump with p.toknext as the count, traversing the entire token tree */
  if (r >= 0) {
    dump((const char *)data, toks, (size_t)p.toknext, 0);
  }

  return 0;
}
