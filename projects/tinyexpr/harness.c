/*
 * VulnPilot fuzz harness for tinyexpr (project: tinyexpr, C99, single TU tinyexpr.c)
 *
 * Target function (rank 1): te_compile
 *   te_expr *te_compile(const char *expression, const te_variable *variables,
 *                       int var_count, int *error);
 *   tinyexpr.c:665, declared in tinyexpr.h:70
 *
 * Why te_compile: it is the recursive-descent parser entry point. It drives
 * next_token() -> list() -> expr() -> term() -> factor() -> power() -> base(),
 * every new_expr()/malloc for the AST, optimize() constant folding, and -- only
 * when a non-NULL te_variable table is supplied -- find_lookup(), the
 * TE_CLOSURE* node types and the caller-supplied te_variable.type/context words.
 * te_interp() can never reach those paths because it always passes
 * variables = NULL, var_count = 0.
 *
 * The harness:
 *   1. NUL-terminates a bounded copy of the fuzzer bytes (te_compile takes a
 *      C string; there is no length argument -- strtod/identifier scanning walk
 *      until NUL).
 *   2. Calls te_compile() with a fixed, valid te_variable table containing
 *      plain variables, pure functions and TE_CLOSURE0/1/2 entries.
 *   3. Evaluates the returned tree with te_eval() (the highest-value indirect
 *      call / n->bound dereference sink) and releases it with te_free()
 *      (recursive destructor).
 *
 * Language: C (the target implementation is pure C99).
 *
 * NOTE: this is a C translation unit, so the fuzz entry points below already
 * carry C linkage; the C++-only "extern \"C\"" specifier is not valid in C and
 * is omitted. libFuzzer/AFL++ resolve the entry symbols by name.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "tinyexpr.h"

/* ------------------------------------------------------------------ */
/* Runtime-bound variables (addresses are handed to the parser).       */
/* ------------------------------------------------------------------ */
static double g_x = 1.0;
static double g_y = 2.0;
static double g_ctx = 3.0;   /* closure context, must stay alive */

/* ------------------------------------------------------------------ */
/* Plain functions reachable as TE_FUNCTIONn.                          */
/* ------------------------------------------------------------------ */
static double h_id(double a) { return a; }
static double h_nmul(double a, double b) { return a * b; }
static double h_zero(void) { return 4.0; }

/* ------------------------------------------------------------------ */
/* Closures reachable as TE_CLOSUREn (context passed as first arg).    */
/* ------------------------------------------------------------------ */
static double h_clo0(void *context) {
    return context ? *((double *)context) : 0.0;
}
static double h_clo1(void *context, double a) {
    return context ? (*((double *)context) + a) : a;
}
static double h_clo2(void *context, double a, double b) {
    return context ? (*((double *)context) + a + b) : (a + b);
}

/* ------------------------------------------------------------------ */
/* Caller-supplied lookup table. All type words are legal enum values: */
/* a malformed type word would be a harness bug, not a target bug.     */
/* ------------------------------------------------------------------ */
static const te_variable g_vars[] = {
    {"x",  &g_x,                        TE_VARIABLE,                   0},
    {"y",  &g_y,                        TE_VARIABLE,                   0},
    {"id", h_id,                        TE_FUNCTION1 | TE_FLAG_PURE,   0},
    {"nmul", h_nmul,                    TE_FUNCTION2 | TE_FLAG_PURE,   0},
    {"zero", h_zero,                    TE_FUNCTION0 | TE_FLAG_PURE,   0},
    {"c0", h_clo0,                      TE_CLOSURE0,                   (void *)&g_ctx},
    {"c1", h_clo1,                      TE_CLOSURE1,                   (void *)&g_ctx},
    {"c2", h_clo2,                      TE_CLOSURE2,                   (void *)&g_ctx}
};

#define G_VAR_COUNT ((int)(sizeof(g_vars) / sizeof(g_vars[0])))

/* NUL-terminated working buffer, grown on demand (never freed: process
 * lifetime; keeps the per-iteration path allocation-free for small inputs). */
static char  *g_buf = NULL;
static size_t g_cap = 0;

/* One-time global setup: pre-allocate the input buffer. */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    g_cap = 8192;
    g_buf = (char *)malloc(g_cap);
    if (!g_buf) {
        g_cap = 0;
        return -1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* te_compile needs a NUL-terminated string; nothing to parse otherwise. */
    if (size == 0) return 0;

    /* Guard the size + 1 arithmetic against SIZE_MAX wrap-around. */
    if (size > (size_t)-2) return 0;

    if (size + 1 > g_cap) {
        size_t ncap = size + 1;
        char *nbuf = (char *)realloc(g_buf, ncap);
        if (!nbuf) return 0;
        g_buf = nbuf;
        g_cap = ncap;
    }

    memcpy(g_buf, data, size);
    g_buf[size] = '\0';

    {
        int err = 0;
        te_expr *n = te_compile(g_buf, g_vars, G_VAR_COUNT, &err);

        if (n) {
            /* te_eval: indirect call / n->bound dereference sink. */
            volatile double r = te_eval(n);
            (void)r;
            /* te_free: recursive destructor (te_free_parameters). */
            te_free(n);
        }
    }

    return 0;
}
