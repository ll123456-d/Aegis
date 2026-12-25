#!/bin/bash -eu
# ===========================================================================
# oss-fuzz-build.sh -- AFL++ instrumented build of discount / libmarkdown 3.0.2.0
# ===========================================================================
#
# Project : discount 3.0.2.0 (libmarkdown) -- a C implementation of Markdown.
# Backend : AFL++ 4.34a (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanit.  : ASan + UBSan (-fsanitize=address,undefined -fno-sanitize-recover=all)
#
# The project is a flat, dependency-free C library (no third-party libs, no
# configure-time library probes beyond libc).  Everything is compiled straight
# from the repository root; no ./configure run is needed because config.h,
# mkdio.h and version.c are already generated and committed in the source tree.
#
# Produced binaries (in $OUT):
#   markdown_fuzzer           PRIMARY fuzz target.  Library built WITHOUT
#                             USE_AMALLOC so that ASan sees the real system
#                             allocator (the debug allocator in amalloc.c
#                             masks genuine heap overflows from ASan).
#   markdown_fuzzer_amalloc   Diagnostic-only build WITH USE_AMALLOC, ASan
#                             only.  Reproduces the known amalloc/non-amalloc
#                             allocator-mismatch defect (afree of a strdup()
#                             pointer) on the 3-byte input  02 23 23.
#                             DO NOT use this one for the main fuzzing
#                             campaign -- it aborts almost immediately.
#
# Harness: $SRC/harness.c -- libFuzzer-style LLVMFuzzerTestOneInput entry point.
#          libAFLDriver.a supplies main() and the AFL persistent loop, so the
#          same harness works unchanged under AFL++.
# ===========================================================================

set -eu
set -o pipefail

OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
SRC="${SRC:-/src}"

# ---------------------------------------------------------------------------
# 1. Locate the AFL++ toolchain
# ---------------------------------------------------------------------------
# /src is bind-mounted with the project source, which SHADOWS the AFL++ tree
# that ships inside gcr.io/oss-fuzz-base/base-builder at /src/aflplusplus.  A
# nested bind mount normally restores it, but be defensive: probe the usual
# locations and fail loudly instead of silently falling back to plain clang.
AFL_ROOT=""
for cand in "${AFL_PATH:-}" /src/aflplusplus /src/aflplusplus-22 /aflplusplus /opt/aflplusplus; do
    if [ -n "$cand" ] && [ -x "$cand/afl-clang-fast" ]; then
        AFL_ROOT="$cand"
        break
    fi
done

if [ -z "$AFL_ROOT" ]; then
    echo "FATAL: AFL++ toolchain not found." >&2
    echo "       Looked in: \$AFL_PATH, /src/aflplusplus, /src/aflplusplus-22," >&2
    echo "                  /aflplusplus, /opt/aflplusplus" >&2
    echo "       Mount it with:  -v <aflplusplus>:/src/aflplusplus" >&2
    exit 1
fi

export AFL_PATH="$AFL_ROOT"
export PATH="$AFL_PATH:$PATH"
export CC="$AFL_PATH/afl-clang-fast"
export CXX="$AFL_PATH/afl-clang-fast++"

echo "[build] AFL++ root : $AFL_ROOT"
echo "[build] CC         : $CC"
echo "[build] clang ver  : $($CC --version 2>&1 | head -n 1)"
echo "[build] afl-fuzz   : $($AFL_PATH/afl-fuzz --version 2>&1 | head -n 1)"

# ---------------------------------------------------------------------------
# 2. Sanitizer configuration
# ---------------------------------------------------------------------------
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# Do not let AFL++ append -O3; keep the base-builder -O1 so the build is fast
# and the sanitizer reports stay readable.
export AFL_DONT_OPTIMIZE=1
# The library is 1990s C; a few diagnostics are promoted to errors by default
# in modern clang (implicit-function-declaration, implicit-int).  Demote them
# to warnings -- we must not patch the project's sources.
# -fno-sanitize=function,nonnull-attribute: two checks in clang's `undefined`
# group fire on the *first byte of every document* in this 1990s code base and,
# combined with -fno-sanitize-recover=all, abort the process before the parser
# is reached -- leaving a target that can never explore anything.  Both were
# confirmed empirically (see build_report.json):
#
#   function           populate() calls `(*a->caller)(a->ctx)` where caller is
#                      typed `int (*)(void *)` but the target is
#                      `int __mkd_io_strget(struct string_stream *)`
#                      (mkdio.c:118).  Benign on every real ABI; OSS-Fuzz's own
#                      UBSan flag set omits this check for the same reason.
#   nonnull-attribute  qsort(T(footnotes->note), S(...), ...) at markdown.c:1582
#                      and bsearch(&key, T(footnotes->note), S(...), ...) at
#                      generate.c:872 both pass NULL with a count of 0, which
#                      glibc declares __nonnull((1)).  Benign NULL+0 calls.
#
# Everything else in the `undefined` group stays enabled (bounds, shift,
# signed-integer-overflow, object-size, pointer-overflow, ...), which is where
# this library's int-typed Cstring arithmetic is actually interesting.
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function,nonnull-attribute -Wno-error -Wno-implicit-int -Wno-implicit-function-declaration -Wno-return-type -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-parentheses-equality -Wno-constant-conversion"
export CXXFLAGS="$CFLAGS"
export LIB_FUZZING_ENGINE="$AFL_PATH/libAFLDriver.a"

if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    echo "FATAL: $LIB_FUZZING_ENGINE (AFL driver) is missing." >&2
    exit 1
fi

mkdir -p "$OUT" "$WORK"

# ---------------------------------------------------------------------------
# 3. Stage a pristine copy of the project sources in $WORK
# ---------------------------------------------------------------------------
# The copy exists so that the USE_AMALLOC toggle in the generated config.h can
# be changed for the primary target without touching the original source tree.
PROJ="$WORK/discount"
rm -rf "$PROJ"
mkdir -p "$PROJ"

( cd "$SRC" && tar cf - \
        --exclude=./.git \
        --exclude='*.o' \
        --exclude='*.a' \
        --exclude='*.so' \
        --exclude=./aflplusplus \
        . ) | ( cd "$PROJ" && tar xf - )

echo "[build] staged source tree at $PROJ"

# Library translation units (the OBJS list of the project Makefile).
LIBSRCS="mkdio markdown dumptree generate resource docheader version toc css \
         xml Csio xmlpage basename emmatch github_flavoured setup tags html5 \
         pgm_options flags v2compat flagprocs amalloc"

# ---------------------------------------------------------------------------
# 4. PRIMARY target: no USE_AMALLOC, ASan + UBSan
# ---------------------------------------------------------------------------
# config.h is generated by ./configure.sh; the workspace copy was produced with
# `./configure.sh --enable-amalloc`, i.e. the *debug* allocator.  USE_AMALLOC
# replaces malloc/free with a bookkeeping allocator, which (a) hides real
# heap-buffer-overflows in the library from ASan and (b) trips an unrelated
# allocator-mismatch bug immediately.  Drop the define for the primary build.
# amalloc.h tests it with #ifdef, so `-DUSE_AMALLOC=0` would NOT work -- the
# define has to be absent from config.h.
sed -i 's/^[[:space:]]*#define[[:space:]]\+USE_AMALLOC[[:space:]]\+1.*$//' "$PROJ/config.h"
if grep -q '^[[:space:]]*#define[[:space:]]\+USE_AMALLOC' "$PROJ/config.h"; then
    echo "FATAL: failed to disable USE_AMALLOC in config.h" >&2
    exit 1
fi
echo "[build] USE_AMALLOC disabled for the primary build"

OBJ_NM="$WORK/obj_nomalloc"
rm -rf "$OBJ_NM"
mkdir -p "$OBJ_NM"

for f in $LIBSRCS; do
    if [ "$f" = version ]; then
        # version.c is `char markdown_version[] = BRANCH VERSION ...`; BRANCH and
        # VERSION are only defined by the project Makefile rule
        #   version.o: version.c VERSION branch
        #       $(BUILD) -DBRANCH=`./branch` -DVERSION=\"`cat VERSION`\" -c version.c
        # Replicate it here.  `branch` shells out to git and prints "(name)-" when
        # the checkout is not on 'main'; it prints nothing in the staged tree
        # (no .git), which leaves BRANCH empty -- still valid C (string
        # concatenation of VERSION and the following literals).
        VER_STR=$(cat "$PROJ/VERSION")
        BR_STR=$("$PROJ/branch" 2>/dev/null || true)
        $CC $CFLAGS -I"$PROJ" -DBRANCH="$BR_STR" -DVERSION="\"$VER_STR\"" \
            -c "$PROJ/version.c" -o "$OBJ_NM/version.o"
    else
        $CC $CFLAGS -I"$PROJ" -c "$PROJ/$f.c" -o "$OBJ_NM/$f.o"
    fi
done

$CC $CFLAGS -I"$PROJ" \
    "$SRC/harness.c" \
    "$OBJ_NM"/*.o \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/markdown_fuzzer"

echo "[build] built $OUT/markdown_fuzzer"

# ---------------------------------------------------------------------------
# 5. Secondary (diagnostic) target: WITH USE_AMALLOC, ASan only
# ---------------------------------------------------------------------------
# ASan only: the amalloc debug allocator performs a misaligned int store in
# acalloc() (amalloc.c:47) which UBSan flags as an error on the very first
# allocation, before a single byte of fuzz input is processed -- with
# -fno-sanitize-recover=all the binary then dies inside LLVMFuzzerInitialize
# (mkd_flags -> acalloc) and never parses anything.  The compiles below
# therefore drop AFL_USE_UBSAN (env -u) so that only ASan instruments this
# variant; that lets it actually run and reach the afree() allocator-mismatch
# defect the harness report documents.
PROJ_AM="$WORK/discount_amalloc"
rm -rf "$PROJ_AM"
cp -a "$PROJ" "$PROJ_AM"
sed -i 's|^#define OS_LINUX 1$|#define OS_LINUX 1\n#define USE_AMALLOC 1|' "$PROJ_AM/config.h"
grep -q '^#define USE_AMALLOC 1' "$PROJ_AM/config.h" || {
    echo "FATAL: failed to re-enable USE_AMALLOC" >&2; exit 1; }

OBJ_AM="$WORK/obj_amalloc"
rm -rf "$OBJ_AM"
mkdir -p "$OBJ_AM"

AM_CFLAGS="${CFLAGS/-fsanitize=address,undefined/-fsanitize=address}"

for f in $LIBSRCS; do
    if [ "$f" = version ]; then
        VER_STR=$(cat "$PROJ_AM/VERSION")
        BR_STR=$("$PROJ_AM/branch" 2>/dev/null || true)
        env -u AFL_USE_UBSAN $CC $AM_CFLAGS -I"$PROJ_AM" \
            -DBRANCH="$BR_STR" -DVERSION="\"$VER_STR\"" \
            -c "$PROJ_AM/version.c" -o "$OBJ_AM/version.o"
    else
        env -u AFL_USE_UBSAN $CC $AM_CFLAGS -I"$PROJ_AM" \
            -c "$PROJ_AM/$f.c" -o "$OBJ_AM/$f.o"
    fi
done

env -u AFL_USE_UBSAN $CC $AM_CFLAGS -I"$PROJ_AM" \
    "$SRC/harness.c" \
    "$OBJ_AM"/*.o \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/markdown_fuzzer_amalloc"

echo "[build] built $OUT/markdown_fuzzer_amalloc (diagnostic only)"

# ---------------------------------------------------------------------------
# 6. Seed corpus for the primary target
# ---------------------------------------------------------------------------
# data[0] is a control byte selecting one of 8 curated flag combinations, so
# every seed is emitted once per flag set.  Sources: the project's own
# regression data plus the embedded literals of tests/crash.t.
CORPUS="$OUT/markdown_fuzzer_seed_corpus"
rm -rf "$CORPUS"
mkdir -p "$CORPUS"

seed_index=0
add_seed() {                       # $1 = file with the markdown payload
    local payload="$1" c oct
    for c in 0 1 2 3 4 5 6 7; do
        oct=$(printf '%03o' "$c")
        printf "\\$oct" > "$CORPUS/seed_${seed_index}_f${c}"
        head -c 4096 "$payload" >> "$CORPUS/seed_${seed_index}_f${c}"
    done
    seed_index=$((seed_index + 1))
}

for f in "$PROJ"/tests/data/*.text "$PROJ"/tests/syntax.text; do
    [ -f "$f" ] && add_seed "$f"
done

# Embedded regression literals from tests/crash.t (zero-length document,
# hanging quote in a list, ' - ', '<table></table', '<style>', '##' + -ftoc,
# a 700+ '#' ETX header).
TMPSEED="$WORK/tmp_seed"
: > "$TMPSEED"
printf ' - '                >> "$TMPSEED"; add_seed "$TMPSEED"
printf '<table></table'     >> "$TMPSEED"; add_seed "$TMPSEED"
printf '<style>'            >> "$TMPSEED"; add_seed "$TMPSEED"
printf '##'                 >> "$TMPSEED"; add_seed "$TMPSEED"
printf '> "hanging quote in a list\n' >> "$TMPSEED"; add_seed "$TMPSEED"
awk 'BEGIN { for (i = 0; i < 720; i++) printf "#"; printf "\n" }' > "$TMPSEED"
add_seed "$TMPSEED"

# Guarantee a non-empty corpus (one control byte only -> zero-length document).
for c in 0 1 2 3 4 5 6 7; do
    printf "\\$(printf '%03o' "$c")" > "$CORPUS/seed_empty_f${c}"
done

echo "[build] wrote $(ls -1 "$CORPUS" | wc -l) seed files to $CORPUS"

# ---------------------------------------------------------------------------
# 7. Summary
# ---------------------------------------------------------------------------
echo "[build] ------------------------------------------------------------"
echo "[build] artifacts in $OUT:"
ls -l "$OUT" || true
echo "[build] ------------------------------------------------------------"
echo "[build] DONE.  Fuzz with the version-matched driver:"
echo "[build]   $AFL_PATH/afl-fuzz -i $CORPUS -o <findings> -- $OUT/markdown_fuzzer"
echo "[build] ------------------------------------------------------------"
