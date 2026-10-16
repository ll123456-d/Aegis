#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh - TRE 0.9.0 (github.com/laurikari/tre)
#
# Fuzz backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++)
# Driver       : /src/aflplusplus/libAFLDriver.a  (provides main(), libFuzzer
#                compatible: it calls LLVMFuzzerInitialize / LLVMFuzzerTestOneInput)
# Sanitizers   : ASan + UBSan (abort on first error)
# Runner       : /src/aflplusplus/afl-fuzz   <-- VERSION MATCHED to the
#                instrumentation produced here (AFL++ 4.34a)
#
# WHY THERE IS NO ./configure STEP
#   TRE ships an autotools build, but the OSS-Fuzz base-builder image has no
#   autotools at all (no autoconf / automake / libtool / autoreconf / autopoint
#   / gettext).  AM_GNU_GETTEXT_VERSION(0.19) + autopoint therefore cannot run.
#   The library is a plain set of C files that only needs the generated
#   <config.h> and <tre-config.h>, so this script compiles lib/*.c directly and
#   generates both headers by hand into $WORK/gen (never touching the source
#   tree).
#
# MOUNTING NOTE (important)
#   /src/aflplusplus is baked into the base-builder image.  The project source
#   MUST NOT be mounted at /src itself, or it would shadow the AFL++ toolchain.
#   Mount it at e.g. /src/tre and run:
#     docker run --rm -v <project-src>:/src/tre \
#       gcr.io/oss-fuzz-base/base-builder:latest \
#       /bin/bash /src/tre/oss-fuzz-build.sh
#   The script auto-detects the project root (see below) so it also works when
#   the whole tree (sources + this script + harness.c) is mounted at /src/tre,
#   or when the harness lives next to this script.
# =============================================================================

set -eux

# ---------------------------------------------------------------------------
# 0. Locate the project root and the AFL++ toolchain
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Project root: $SRC if it really holds the TRE sources, else the directory
# this script lives in (the script is shipped inside the project tree).
if [ -n "${SRC:-}" ] && [ -f "$SRC/lib/regcomp.c" ]; then
  TRE_SRC="$SRC"
elif [ -f "$SCRIPT_DIR/lib/regcomp.c" ]; then
  TRE_SRC="$SCRIPT_DIR"
else
  TRE_SRC=/src/tre
fi

# AFL++ toolchain: /src/aflplusplus is baked into the base-builder image.
AFL_ROOT=""
for cand in /src/aflplusplus /src/aflplusplus-22 "$SCRIPT_DIR/../aflplusplus" /aflplusplus; do
  if [ -x "$cand/afl-clang-fast" ] && [ -f "$cand/libAFLDriver.a" ]; then
    AFL_ROOT="$cand"
    break
  fi
done
if [ -z "$AFL_ROOT" ]; then
  echo "FATAL: AFL++ toolchain (afl-clang-fast + libAFLDriver.a) not found." >&2
  echo "       /src/aflplusplus is probably shadowed by the source mount." >&2
  exit 1
fi

OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK/obj" "$WORK/gen"

# ---------------------------------------------------------------------------
# 1. Toolchain / flags (AFL++ + ASan + UBSan)
# ---------------------------------------------------------------------------
export AFL_PATH="$AFL_ROOT"
export PATH="$AFL_ROOT:$PATH"
export CC="$AFL_ROOT/afl-clang-fast"
export CXX="$AFL_ROOT/afl-clang-fast++"
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE="$AFL_ROOT/libAFLDriver.a"

# ---------------------------------------------------------------------------
# 2. Generate <config.h> and <tre/tre-config.h> (normally produced by
#    ./configure).  Both are written into $WORK/gen; the source tree is never
#    modified.
#
#    * config.h is picked up by the sources' own
#      `#ifdef HAVE_CONFIG_H / #include <config.h>` prologue.  It MUST exist
#      because tre-internal.h tests HAVE_WCTYPE_H / HAVE_WCHAR_H at the very
#      top, *before* it includes <tre/tre.h> (which is what pulls in
#      tre-config.h).  Without config.h, wctype_t would be undefined.
#    * tre-config.h is included by <tre/tre.h> as `#include "tre-config.h"`.
#
#    Configuration mirrors what configure.ac selects on a modern Linux/glibc
#    host: wide-character + multibyte support, approximate matching enabled,
#    system wctype, no system-ABI compatibility layer, no gettext, no
#    MALLOC_DEBUGGING (ASan does the heap checking), NDEBUG set so that the
#    upstream debug assertions cannot abort before the memory-safety bug is
#    reached.
# ---------------------------------------------------------------------------
write_config_h() {
  cat <<'TRE_CONFIG_EOF'
/* config.h / tre-config.h - hand generated for the OSS-Fuzz / AFL++ build.
   Mirrors the definitions ./configure would produce on a glibc host. */
#ifndef TRE_OSS_FUZZ_CONFIG_H
#define TRE_OSS_FUZZ_CONFIG_H

/* --- platform headers / types --------------------------------------- */
#define HAVE_SYS_TYPES_H 1
#define HAVE_WCHAR_H 1
#define HAVE_WCTYPE_H 1
#define HAVE_MBRTOWC 1
#define HAVE_MBSTATE_T 1
#define HAVE_ALLOCA_H 1

/* --- character classification functions ----------------------------- */
#define HAVE_ISASCII 1
#define HAVE_ISBLANK 1
#define HAVE_ISWBLANK 1
#define HAVE_WCTYPE 1
#define HAVE_ISWCTYPE 1

/* --- wide <-> multibyte conversion ---------------------------------- */
#define HAVE_WCSRTOMBS 1
#define HAVE_WCSTOMBS 1

/* --- feature toggles ------------------------------------------------ */
#define TRE_APPROX 1
#define TRE_MULTIBYTE 1
#define TRE_WCHAR 1

/* regex_t storage field used by tre-compile.c (preg->TRE_REGEX_T_FIELD).
   With TRE_USE_SYSTEM_REGEX_H undefined, regex_t is TRE's own struct whose
   pointer field is named `value`. */
#define TRE_REGEX_T_FIELD value

/* Release build: disable the upstream debug assertions. */
#define NDEBUG 1

/* --- version -------------------------------------------------------- */
#define TRE_VERSION "0.9.0"
#define TRE_VERSION_1 0
#define TRE_VERSION_2 9
#define TRE_VERSION_3 0

#endif /* TRE_OSS_FUZZ_CONFIG_H */
TRE_CONFIG_EOF
}

# config.h : everything (HAVE_* + TRE_*), seen first by every source file.
write_config_h > "$WORK/gen/config.h"
# tre-config.h : same content, consumed by <tre/tre.h>.
write_config_h > "$WORK/gen/tre-config.h"

INCS="-DHAVE_CONFIG_H -I$WORK/gen -I$TRE_SRC/include"

# ---------------------------------------------------------------------------
# 3. Compile the library
#    (lib/Makefile.am: libtre_la_SOURCES + tre-match-approx.c under TRE_APPROX)
# ---------------------------------------------------------------------------
LIB_SRCS="tre-ast.c tre-compile.c tre-match-backtrack.c tre-match-parallel.c \
tre-match-approx.c tre-mem.c tre-parse.c tre-stack.c regcomp.c regexec.c \
regerror.c xmalloc.c"

OBJS=""
for f in $LIB_SRCS; do
  o="$WORK/obj/${f%.c}.o"
  # shellcheck disable=SC2086
  $CC $CFLAGS $INCS -c "$TRE_SRC/lib/$f" -o "$o"
  OBJS="$OBJS $o"
done

# ---------------------------------------------------------------------------
# 4. Compile the fuzz harness and link the AFL++ target
#
#    harness.c drives all five ranked TRE entry points from one input:
#      tre_regncomp / tre_regnexec / tre_reganexec / tre_regncompb / tre_reguexec
#    The AFL++ driver (libAFLDriver.a) supplies main().
# ---------------------------------------------------------------------------
HARNESS="$TRE_SRC/harness.c"
if [ ! -f "$HARNESS" ]; then
  HARNESS="$SCRIPT_DIR/harness.c"
fi

# shellcheck disable=SC2086
$CC $CFLAGS $INCS -c "$HARNESS" -o "$WORK/obj/harness.o"

# shellcheck disable=SC2086
$CC $CFLAGS "$WORK/obj/harness.o" $OBJS $LIB_FUZZING_ENGINE -o "$OUT/tre_fuzzer" -lm

# ---------------------------------------------------------------------------
# 5. Report
# ---------------------------------------------------------------------------
ls -l "$OUT"
file "$OUT/tre_fuzzer" || true
echo "BUILD OK: $OUT/tre_fuzzer"
