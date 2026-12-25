#!/bin/bash
###############################################################################
# oss-fuzz-build.sh -- libimobiledevice / AFC fuzz target (AFL++ backend)
#
# Target:  static afc_error_t afc_receive_data(afc_client_t, char **, uint32_t *)
#          src/afc.c -- the single chokepoint behind ~20 public AFC APIs that
#          parses AFC packet headers coming from an untrusted (hostile) device.
#
# Harness: harness.c (libFuzzer-style entry point LLVMFuzzerTestOneInput).
#          harness.c #includes src/afc.c directly (afc_receive_data is
#          `static`) and replaces the service transport with a deterministic
#          stub, so neither src/afc.c nor src/service.c may be compiled or
#          linked separately.
#
# Backend: AFL++ 4.34a (afl-clang-fast / libAFLDriver.a + ASAN + UBSAN), as
#          bundled inside gcr.io/oss-fuzz-base/base-builder:latest at
#          /src/aflplusplus.  The Fuzz Agent MUST drive the resulting binary
#          with the version-matched /src/aflplusplus/afl-fuzz (4.34a).
#
# NOTE ON MOUNT LAYOUT: the AFL++ toolchain lives *inside* /src of the image,
# so the project source must NOT be bind-mounted on top of /src (that would
# mask /src/aflplusplus).  This script therefore auto-detects the project root
# instead of assuming a fixed path.
###############################################################################

set -u

# ---------------------------------------------------------------------------
# 1. Toolchain (AFL++ 4.34a bundled in base-builder)
# ---------------------------------------------------------------------------
# Locate the AFL++ installation.  Preferred (and the value recorded in
# build_report.json) is /src/aflplusplus; fall back to a few other common
# locations so the script keeps working under different mount layouts.
AFL_PATH=""
for d in /src/aflplusplus /aflplusplus /opt/aflplusplus /usr/local/aflplusplus; do
    if [ -x "$d/afl-clang-fast" ] && [ -x "$d/afl-fuzz" ]; then
        AFL_PATH="$d"
        break
    fi
done
if [ -z "$AFL_PATH" ]; then
    echo "FATAL: AFL++ (afl-clang-fast / afl-fuzz) not found." >&2
    echo "       Expected it at /src/aflplusplus (image gcr.io/oss-fuzz-base/base-builder)." >&2
    echo "       The project source must NOT be mounted directly on /src, because" >&2
    echo "       that masks /src/aflplusplus.  Mount it into a sub-directory." >&2
    exit 1
fi

export AFL_PATH
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_QUIET=1
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

SRC="${SRC:-/src}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

echo "== AFL_PATH          : $AFL_PATH"
"$AFL_PATH/afl-fuzz" --version 2>&1 | head -1 | sed 's/^/== afl-fuzz version  : /'
echo "== CC                : $CC"
echo "== LIB_FUZZING_ENGINE: $LIB_FUZZING_ENGINE"
echo "== SRC/OUT/WORK      : $SRC / $OUT / $WORK"

# ---------------------------------------------------------------------------
# 2. Locate the project source tree and the harness
# ---------------------------------------------------------------------------
SRC_ROOT=""
for cand in "$SRC" "$(cd "$(dirname "$0")" && pwd)" "$SRC/project" "$SRC/libimobiledevice" "$SRC/app"; do
    if [ -n "$cand" ] && [ -f "$cand/src/afc.c" ]; then
        SRC_ROOT="$cand"
        break
    fi
done
if [ -z "$SRC_ROOT" ] && [ -d "$SRC" ]; then
    # one level of indirection under $SRC
    for d in "$SRC"/*; do
        if [ -f "$d/src/afc.c" ]; then
            SRC_ROOT="$d"
            break
        fi
    done
fi
if [ -z "$SRC_ROOT" ]; then
    echo "FATAL: could not locate the libimobiledevice source tree (src/afc.c)." >&2
    exit 1
fi
echo "== SRC_ROOT          : $SRC_ROOT"

HARNESS=""
for f in "$SRC_ROOT/harness.c" "$SRC_ROOT/fuzz/harness.c" "$SRC/harness.c" \
         "$(dirname "$0")/harness.c" /src/harness_src/harness.c /harness/harness.c; do
    if [ -n "$f" ] && [ -f "$f" ]; then
        HARNESS="$f"
        break
    fi
done
if [ -z "$HARNESS" ]; then
    echo "FATAL: could not locate harness.c" >&2
    exit 1
fi
echo "== HARNESS           : $HARNESS"

SEED_DIR=""
for d in "$SRC_ROOT/fuzz/seeds" "$SRC_ROOT/seeds" \
         "$(dirname "$HARNESS")/seeds" /src/harness_src/seeds; do
    if [ -n "$d" ] && [ -d "$d" ]; then
        SEED_DIR="$d"
        break
    fi
done
echo "== SEED_DIR          : ${SEED_DIR:-<none>}"

# ---------------------------------------------------------------------------
# 3. Build-time shims for the missing third-party dependencies
#
#    libimobiledevice normally links against libplist-2.0,
#    libimobiledevice-glue-1.0 and (for the pairing code) gnutls.  None of
#    them -- nor even pkg-config -- is present in the base-builder image and
#    they cannot be downloaded here, so the small subset of declarations that
#    the AFC translation unit actually needs is provided by shims:
#      * plist/plist.h                -> the 5 plist_* calls used by afc.c
#      * libimobiledevice-glue/thread.h -> mutex_t + mutex_* macros
#      * gnutls/gnutls.h              -> gnutls_datum_t / x509 typedefs pulled
#                                        in by common/userpref.h
#    The corresponding implementations live in $WORK/shim/stubs.c.  The shim
#    does not affect the fuzzed code path: afc_receive_data() touches none of
#    these symbols (they are only reachable from AFC functions that need a
#    real device).
# ---------------------------------------------------------------------------
SHIM="$WORK/shim"
rm -rf "$SHIM"
mkdir -p "$SHIM/plist" "$SHIM/libimobiledevice-glue" "$SHIM/gnutls"

cat > "$SHIM/plist/plist.h" <<'PLIST_H_EOF'
/* Minimal stand-in for libplist-2.0 <plist/plist.h> (build-time shim only). */
#ifndef PLIST_SHIM_H
#define PLIST_SHIM_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef void *plist_t;
plist_t plist_new_dict(void);
plist_t plist_new_string(const char *val);
plist_t plist_new_uint(uint64_t val);
void plist_dict_set_item(plist_t node, const char *key, plist_t item);
void plist_free(plist_t plist);
#ifdef __cplusplus
}
#endif
#endif
PLIST_H_EOF

cat > "$SHIM/libimobiledevice-glue/thread.h" <<'THREAD_H_EOF'
/* Minimal stand-in for libimobiledevice-glue <libimobiledevice-glue/thread.h>. */
#ifndef GLUE_THREAD_SHIM_H
#define GLUE_THREAD_SHIM_H
#include <pthread.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t  cond;
} mutex_t;

#define mutex_init(m)      pthread_mutex_init(&(m)->mutex, NULL)
#define mutex_destroy(m)   pthread_mutex_destroy(&(m)->mutex)
#define mutex_lock(m)      pthread_mutex_lock(&(m)->mutex)
#define mutex_unlock(m)    pthread_mutex_unlock(&(m)->mutex)
#ifdef __cplusplus
}
#endif
#endif
THREAD_H_EOF

cat > "$SHIM/gnutls/gnutls.h" <<'GNUTLS_H_EOF'
/* Minimal stand-in for <gnutls/gnutls.h>: common/userpref.h only needs the
 * datum type plus two opaque x509 handle types when HAVE_OPENSSL/HAVE_MBEDTLS
 * are not defined. */
#ifndef GNUTLS_SHIM_H
#define GNUTLS_SHIM_H
#include <stddef.h>
typedef struct {
    unsigned char *data;
    unsigned int   size;
} gnutls_datum_t;
typedef struct gnutls_x509_privkey_int *gnutls_x509_privkey_t;
typedef struct gnutls_x509_crt_int     *gnutls_x509_crt_t;
#endif
GNUTLS_H_EOF

cat > "$SHIM/stubs.c" <<'STUBS_C_EOF'
/*
 * stubs.c -- build-time replacements for the library dependencies that are
 *            not available in the base-builder image (see oss-fuzz-build.sh).
 *
 * Nothing in here is exercised by the fuzzed path: afc_receive_data() only
 * calls the harness-supplied service_receive()/service_receive_with_timeout()
 * plus its own error-string helper.  These definitions exist so that the
 * remaining (device-only) AFC code links.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <plist/plist.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/service.h>

/* ------------------------------------------------------------------ *
 *  libplist-2.0 stand-in (only the five entry points afc.c calls)     *
 * ------------------------------------------------------------------ */

struct plist_shim_node {
    unsigned int type;            /* 5 = string, 6 = dict, 7 = uint       */
    char *str;
    unsigned long long u;
    unsigned int n_items;
    struct plist_shim_node **items;
};

plist_t plist_new_dict(void)
{
    struct plist_shim_node *n = (struct plist_shim_node *)calloc(1, sizeof(*n));
    if (n) {
        n->type = 6;
    }
    return (plist_t)n;
}

plist_t plist_new_string(const char *val)
{
    struct plist_shim_node *n = (struct plist_shim_node *)calloc(1, sizeof(*n));
    if (!n) {
        return NULL;
    }
    n->type = 5;
    n->str = strdup(val ? val : "");
    return (plist_t)n;
}

plist_t plist_new_uint(uint64_t val)
{
    struct plist_shim_node *n = (struct plist_shim_node *)calloc(1, sizeof(*n));
    if (!n) {
        return NULL;
    }
    n->type = 7;
    n->u = val;
    return (plist_t)n;
}

void plist_dict_set_item(plist_t node, const char *key, plist_t item)
{
    struct plist_shim_node *n = (struct plist_shim_node *)node;
    struct plist_shim_node **tmp;

    (void)key;
    if (!n || !item) {
        return;
    }
    tmp = (struct plist_shim_node **)realloc(n->items,
            sizeof(*tmp) * (n->n_items + 1));
    if (!tmp) {
        return;
    }
    n->items = tmp;
    n->items[n->n_items++] = (struct plist_shim_node *)item;
}

void plist_free(plist_t plist)
{
    struct plist_shim_node *n = (struct plist_shim_node *)plist;
    unsigned int i;

    if (!n) {
        return;
    }
    for (i = 0; i < n->n_items; i++) {
        plist_free((plist_t)n->items[i]);
    }
    free(n->items);
    free(n->str);
    free(n);
}

/* ------------------------------------------------------------------ *
 *  common/debug.c stand-in (silent; keeps the fuzz run quiet)         *
 * ------------------------------------------------------------------ */

void debug_info_real(const char *func, const char *file, int line,
                     const char *format, ...)
{
    (void)func; (void)file; (void)line; (void)format;
}

void debug_buffer(const char *data, const int length)
{
    (void)data; (void)length;
}

void debug_buffer_to_file(const char *file, const char *data, const int length)
{
    (void)file; (void)data; (void)length;
}

void debug_plist_real(const char *func, const char *file, int line, plist_t plist)
{
    (void)func; (void)file; (void)line; (void)plist;
}

void internal_set_debug_level(int level)
{
    (void)level;
}

/* ------------------------------------------------------------------ *
 *  src/service.c stand-in for the symbols that are NOT overridden by  *
 *  the harness.  service_receive() / service_receive_with_timeout()   *
 *  are deliberately absent here -- harness.c provides them.           *
 * ------------------------------------------------------------------ */

service_error_t service_send(service_client_t client, const char *data,
                             uint32_t size, uint32_t *sent)
{
    if (!client || !data) {
        return SERVICE_E_INVALID_ARG;
    }
    if (sent) {
        *sent = size;
    }
    return SERVICE_E_SUCCESS;
}

service_error_t service_client_new(idevice_t device,
                                   lockdownd_service_descriptor_t service,
                                   service_client_t *client)
{
    /* Never reached by this harness (it builds the service client itself). */
    (void)device; (void)service;
    if (client) {
        *client = NULL;
    }
    return SERVICE_E_INVALID_ARG;
}

service_error_t service_client_factory_start_service(idevice_t device,
        const char *service_name, void **client, const char *label,
        int32_t (*constructor_func)(idevice_t, lockdownd_service_descriptor_t, void **),
        int32_t *error_code)
{
    (void)device; (void)service_name; (void)client; (void)label;
    (void)constructor_func;
    if (error_code) {
        *error_code = SERVICE_E_START_SERVICE_ERROR;
    }
    return SERVICE_E_START_SERVICE_ERROR;
}

service_error_t service_client_free(service_client_t client)
{
    (void)client;
    return SERVICE_E_SUCCESS;
}

/* ------------------------------------------------------------------ *
 *  Sanitizer defaults: keep the run focused on memory corruption.     *
 *    abort_on_error=1          -> ASAN aborts (SIGABRT) instead of    *
 *                                 exiting; required by afl-fuzz when  *
 *                                 ASAN_OPTIONS is set explicitly, and *
 *                                 the signal afl-fuzz records.        *
 *    detect_leaks=0            -> the harness intentionally keeps the *
 *                                 fake object graph alive for the     *
 *                                 whole process (LSan would otherwise *
 *                                 report it as a leak at exit).       *
 *    allocator_may_return_null -> a header with entire_length < 40   *
 *                                 underflows to a ~4 GiB malloc; with *
 *                                 this option the code path degrades  *
 *                                 to a graceful error instead of an   *
 *                                 allocator abort that would mask the *
 *                                 heap-buffer-overflow defect.        *
 * ------------------------------------------------------------------ */

const char *__asan_default_options(void)
{
    return "abort_on_error=1:detect_leaks=0:allocator_may_return_null=1";
}
STUBS_C_EOF

# ---------------------------------------------------------------------------
# 4. Compile the fuzz target
#
#    -I flags: the project root (for "common/debug.h"), include/ (for
#    "endianness.h" and <libimobiledevice/...>), src/ (for "afc.h",
#    "idevice.h", "service.h") and the shim directory.
#
#    Link order: harness.o (defines LLVMFuzzerTestOneInput) and stubs.o come
#    first; libAFLDriver.a afterwards supplies main() (it calls
#    LLVMFuzzerInitialize() then LLVMFuzzerTestOneInput()).
# ---------------------------------------------------------------------------
TARGET="$OUT/afc_receive_data_fuzzer"

echo "== compiling $TARGET"
$CC $CFLAGS -g -O1 \
    -I"$SRC_ROOT" -I"$SRC_ROOT/include" -I"$SRC_ROOT/src" -I"$SHIM" \
    -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
    "$HARNESS" "$SHIM/stubs.c" \
    "$LIB_FUZZING_ENGINE" \
    -o "$TARGET" \
    -lpthread -lm

# Convenience alias: some drivers look for $OUT/fuzzer.
cp -f "$TARGET" "$OUT/fuzzer"

# ---------------------------------------------------------------------------
# 5. Seed corpus (AFL++ convention: $OUT/<target>_seed_corpus.zip)
# ---------------------------------------------------------------------------
if [ -n "$SEED_DIR" ] && [ -n "$(ls -A "$SEED_DIR" 2>/dev/null)" ]; then
    ( cd "$SEED_DIR" && zip -q -j "$OUT/afc_receive_data_fuzzer_seed_corpus.zip" ./* )
    echo "== seed corpus       : $OUT/afc_receive_data_fuzzer_seed_corpus.zip ($(ls -1 "$SEED_DIR" | wc -l) files)"
fi

# ---------------------------------------------------------------------------
# 6. Verify
# ---------------------------------------------------------------------------
if [ ! -x "$TARGET" ]; then
    echo "FATAL: $TARGET was not produced" >&2
    exit 1
fi
echo "== built             : $(ls -l "$TARGET" | awk '{print $5" bytes"}')"
file "$TARGET" 2>/dev/null | sed 's/^/== file              : /'
echo "== OK"
