/*
  harness.c - libFuzzer entry point for the TRE regular expression library
  (TRE 0.9.0, libFuzzer/AFL++ compatible).

  Target functions, ranked by the target-discovery pass:

    rank 1  tre_regncomp()   lib/regcomp.c:21   length-explicit pattern
                                                compiler (PRIMARY TARGET)
    rank 2  tre_regnexec()   lib/regexec.c:208  length-explicit subject matcher
    rank 3  tre_reganexec()  lib/regexec.c:326  approximate matcher; reaches the
                                                signed-int allocation overflow in
                                                lib/tre-match-approx.c:276-289
    rank 4  tre_regncompb()  lib/regcomp.c:105  byte-literal pattern compiler
                                                (no multibyte decoding)
    rank 5  tre_reguexec()   lib/regexec.c:270  callback-driven matcher
                                                (STR_USER branch)

  All five entry points are driven from a single fuzz input:

    data[0]  FLAGS     bit 0-2 : index into cflags_table[] (compile flags)
                       bit 3   : also run the tre_reguexec() callback matcher
                       bit 4   : REG_NOTBOL
                       bit 5   : REG_NOTEOL
                       bit 6   : REG_BACKTRACKING_MATCHER
                       bit 7   : REG_APPROX_MATCHER
    data[1]  CONTROL   bit 0-3 : nmatch for the exact matcher (0 -> NULL)
                       bit 4-7 : nmatch for the approximate matcher
                                 (0 is forced to 1 so that the approximate
                                 matcher always allocates its tag array)
    data[2]  APPARAMS  cost_ins/cost_del/cost_subst/max_cost nibbles
    data[3]  APPARAMS  max_ins/max_del/max_subst nibbles
    data[4]  SPLIT     number of subject bytes (0 .. body_len/2); the rest of
                       the body is the pattern
    data[5..] BODY     pattern bytes followed by subject bytes

  The pattern is compiled twice - once with tre_regncomp() (which multibyte
  decodes when the locale allows it) and once with tre_regncompb() (which
  widens every byte literally) - so both compiler input surfaces and both
  matcher subject types (STR_MBS/STR_BYTE) are exercised by every input.

  This file only needs the public header; it is compiled by the environment
  agent against the installed/generated tre-config.h.
*/

#include <locale.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <tre/tre.h>

#ifdef TRE_USE_SYSTEM_REGEX_H
#error "harness.c requires TRE built with its native ABI (TRE_USE_SYSTEM_REGEX_H must be undefined), because tre_regncomp()/tre_regnexec()/tre_regncompb()/tre_reganexec()/tre_reguexec() are not declared by the system regex.h."
#endif

/* lib/tre-internal.h:28 - maximum pattern length accepted by tre_regn*comp(). */
#define TRE_MAX_RE_LEN 65536
/* Number of control bytes consumed before the pattern/subject body. */
#define HDR 5
/* Number of regmatch_t slots handed to the matchers. */
#define MAX_MATCHES 16

/*
  Scratch buffers.  They are static (and thus allocated once, never freed)
  so that the harness itself performs no allocation and cannot leak, while
  every entry point still receives an explicitly NUL-terminated buffer even
  though all the tre_regn*() entry points are length-explicit.
*/
static char g_pattern[TRE_MAX_RE_LEN + 1];
static size_t g_pattern_len;
static char g_subject[TRE_MAX_RE_LEN + 1];
static size_t g_subject_len;

/* Compile-flag combinations.  REG_NOSPEC and REG_LITERAL are the same bit in
   this version, so only one spelling is used. */
static const int cflags_table[8] = {
  0,
  REG_EXTENDED,
  REG_EXTENDED | REG_ICASE,
  REG_EXTENDED | REG_NEWLINE,
  REG_ICASE | REG_NEWLINE,
  REG_LITERAL,
  REG_EXTENDED | REG_UNGREEDY,
  REG_EXTENDED | REG_RIGHT_ASSOC,
};

/*
  tre_str_source callbacks for tre_reguexec() (rank 5), modelled on the
  reference implementation in tests/test-str-source.c.  The context keeps the
  subject buffer plus a position; get_next_char() reports end-of-string once
  the position leaves the buffer.
*/
typedef struct {
  const char *buf;
  size_t len;
  size_t pos;
} str_src_ctx_t;

static str_src_ctx_t g_str_ctx;

static int
str_src_get_next(tre_char_t *c, unsigned int *pos_add, void *context)
{
  str_src_ctx_t *ctx = (str_src_ctx_t *)context;

  *pos_add = 1;
  if (ctx->pos >= ctx->len)
    {
      *c = 0;
      return 1;			/* end of string */
    }
  *c = (tre_char_t)(unsigned char)ctx->buf[ctx->pos++];
  return 0;
}

static void
str_src_rewind(size_t pos, void *context)
{
  str_src_ctx_t *ctx = (str_src_ctx_t *)context;

  ctx->pos = (pos > ctx->len) ? ctx->len : pos;
}

static int
str_src_compare(size_t pos1, size_t pos2, size_t len, void *context)
{
  str_src_ctx_t *ctx = (str_src_ctx_t *)context;

  /* Stay inside the fuzz buffer.  The reference implementation uses
     strncmp() on a NUL-terminated string, which is not safe for an
     arbitrary byte buffer. */
  if (pos1 > ctx->len || pos2 > ctx->len
      || len > ctx->len - pos1 || len > ctx->len - pos2)
    return 1;
  return memcmp(ctx->buf + pos1, ctx->buf + pos2, len);
}

/* Exact match through tre_regnexec() (rank 2) or tre_regnexecb() (byte
   literal subject, paired with a tre_regncompb() pattern). */
static void
run_exact(const regex_t *preg, int eflags, size_t nmatch, int use_bytes)
{
  regmatch_t pmatch[MAX_MATCHES];
  regmatch_t *pm = NULL;

  if (nmatch > MAX_MATCHES)
    nmatch = MAX_MATCHES;
  if (nmatch > 0)
    {
      memset(pmatch, 0, sizeof(pmatch));
      pm = pmatch;
    }

  if (use_bytes)
    tre_regnexecb(preg, g_subject, g_subject_len, nmatch, pm, eflags);
  else
    tre_regnexec(preg, g_subject, g_subject_len, nmatch, pm, eflags);
}

/* Callback match through tre_reguexec() (rank 5). */
static void
run_callback(const regex_t *preg, int eflags, size_t nmatch)
{
  regmatch_t pmatch[MAX_MATCHES];
  regmatch_t *pm = NULL;
  tre_str_source src;

  if (nmatch > MAX_MATCHES)
    nmatch = MAX_MATCHES;
  if (nmatch > 0)
    {
      memset(pmatch, 0, sizeof(pmatch));
      pm = pmatch;
    }

  g_str_ctx.buf = g_subject;
  g_str_ctx.len = g_subject_len;
  g_str_ctx.pos = 0;

  memset(&src, 0, sizeof(src));
  src.get_next_char = str_src_get_next;
  src.rewind = str_src_rewind;
  src.compare = str_src_compare;
  src.context = &g_str_ctx;

  tre_reguexec(preg, &src, nmatch, pm, eflags);
}

#ifdef TRE_APPROX
/* Approximate match through tre_reganexec() (rank 3).  REG_APPROX_MATCHER is
   always forced so that tre_tnfa_run_approx() is reached even when the
   pattern itself contains no approximate syntax; nmatch is kept >= 1 so that
   the matcher allocates its tag array and the pattern-derived num_tags value
   reaches the allocation-size arithmetic in lib/tre-match-approx.c:276-289. */
static void
run_approx(const regex_t *preg, int eflags, size_t nmatch, const uint8_t *p)
{
  regamatch_t match;
  regaparams_t params;
  regmatch_t pmatch[MAX_MATCHES];

  if (nmatch == 0)
    nmatch = 1;
  if (nmatch > MAX_MATCHES)
    nmatch = MAX_MATCHES;

  memset(pmatch, 0, sizeof(pmatch));
  memset(&match, 0, sizeof(match));
  match.nmatch = nmatch;
  match.pmatch = pmatch;

  /* tre_regaparams_default() memsets the struct before filling it in, so no
     pre-zeroing is required; the fields are then overridden from the fuzz
     input because they feed the approximate matcher's size/loop arithmetic. */
  tre_regaparams_default(&params);
  params.cost_ins = 1 + (int)(p[2] & 0x03);
  params.cost_del = 1 + (int)((p[2] >> 2) & 0x03);
  params.cost_subst = 1 + (int)((p[2] >> 4) & 0x03);
  params.max_cost = (int)((p[2] >> 6) & 0x03) * 2;
  params.max_ins = (int)(p[3] & 0x07);
  params.max_del = (int)((p[3] >> 3) & 0x07);
  params.max_subst = (int)((p[3] >> 6) & 0x03);
  params.max_err = (int)(p[0] & 0x07);

  tre_reganexec(preg, g_subject, g_subject_len, &match, params,
		eflags | REG_APPROX_MATCHER);
}
#endif /* TRE_APPROX */

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;

  /* TRE selects its subject-input strategy at run time from MB_CUR_MAX:
     a single-byte locale gives STR_BYTE, a multibyte locale gives STR_MBS.
     Selecting a UTF-8 locale when one is available exercises the multibyte
     decoder inside tre_regncomp() and the STR_MBS matcher path; if no UTF-8
     locale is installed we silently stay in the default "C" locale, which
     makes tre_regncomp() behave like the byte-literal tre_regncompb(). */
  if (setlocale(LC_ALL, "C.UTF-8") == NULL
      && setlocale(LC_ALL, "en_US.UTF-8") == NULL)
    setlocale(LC_ALL, "C");

  return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  regex_t preg;
  unsigned char fl, ctl;
  int cflags, eflags, rc;
  size_t nmatch, body_len, slen, plen;
#ifdef TRE_APPROX
  size_t anmatch;
#endif

  if (size < HDR + 1)
    return 0;			/* not enough input for header + body */

  fl = data[0];
  ctl = data[1];

  cflags = cflags_table[fl & 0x07];

  eflags = 0;
  if (fl & 0x10)
    eflags |= REG_NOTBOL;
  if (fl & 0x20)
    eflags |= REG_NOTEOL;
  if (fl & 0x40)
    eflags |= REG_BACKTRACKING_MATCHER;
  if (fl & 0x80)
    eflags |= REG_APPROX_MATCHER;

  nmatch = (size_t)(ctl & 0x0f);
#ifdef TRE_APPROX
  anmatch = (size_t)((ctl >> 4) & 0x0f);
#endif

  body_len = size - HDR;
  if (body_len > TRE_MAX_RE_LEN)
    body_len = TRE_MAX_RE_LEN;

  /* The subject keeps at most half of the body; the pattern (the primary
     target) receives the rest. */
  slen = (size_t)data[4] % (body_len / 2 + 1);
  plen = body_len - slen;

  memcpy(g_pattern, data + HDR, plen);
  g_pattern[plen] = '\0';
  g_pattern_len = plen;

  memcpy(g_subject, data + HDR + plen, slen);
  g_subject[slen] = '\0';
  g_subject_len = slen;

  /* --- rank 1: tre_regncomp(), the primary target --------------------- */
  memset(&preg, 0, sizeof(preg));
  rc = tre_regncomp(&preg, g_pattern, g_pattern_len, cflags);
  if (rc == REG_OK)
    {
      run_exact(&preg, eflags, nmatch, 0);
#ifdef TRE_APPROX
      run_approx(&preg, eflags, anmatch, data);
#endif
      if (fl & 0x08)
	run_callback(&preg, eflags, nmatch);

      /* Only a successfully compiled pattern may be freed: on the error path
	 tre_compile() has already called tre_free() but left preg.value
	 pointing at the freed TNFA, so a second tre_regfree() would be a
	 double free. */
      tre_regfree(&preg);
    }

  /* --- rank 4: tre_regncompb(), the byte-literal compiler ------------- */
  if (plen > 0)
    {
      /* plen > 0 is required: for TRE_WCHAR builds tre_regncompb() does
	 xmalloc(sizeof(tre_char_t) * n) with no +1, and xmalloc() asserts
	 size > 0 when TRE is built with MALLOC_DEBUGGING. */
      memset(&preg, 0, sizeof(preg));
      rc = tre_regncompb(&preg, g_pattern, g_pattern_len, cflags);
      if (rc == REG_OK)
	{
	  run_exact(&preg, eflags, nmatch, 1);
#ifdef TRE_APPROX
	  run_approx(&preg, eflags, anmatch, data);
#endif
	  tre_regfree(&preg);
	}
    }

  return 0;
}
