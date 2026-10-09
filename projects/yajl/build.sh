#!/bin/bash -eu
# =============================================================================
# VulnPilot oss-fuzz-build.sh -- YAJL (Yet Another JSON Library) 2.1.1
# -----------------------------------------------------------------------------
# Backend : AFL++ 4.34a (afl-clang-fast + libAFLDriver.a) + ASAN + UBSAN
# Target  : yajl_parse (src/yajl.c:118) via harness.c:LLVMFuzzerTestOneInput
#
# Build model: yajl is self-contained ANSI C99 with NO third-party deps
# (only libc / libm).  Therefore there is no configure/cmake run at all --
# we compile the nine library translation units directly together with the
# harness into a single instrumented fuzz binary.  This keeps every yajl
# symbol instrumented by AFL++ (a separate uninstrumented libyajl.a would
# hide the parser internals from the coverage map).
# =============================================================================

# ---------------------------------------------------------------------------
# 0. Resolve paths.
#    The project is mounted at /src/yajl (NOT /src), because the image ships
#    the AFL++ toolchain inside /src/aflplusplus and a mount over /src would
#    mask it.  Derive the project root from this script's own location so the
#    build works regardless of the mount point.
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ="$SCRIPT_DIR"

if [ ! -f "$PROJ/harness.c" ]; then
    echo "FATAL: harness.c not found next to oss-fuzz-build.sh ($PROJ)" >&2
    exit 1
fi

: "${OUT:=/out}"
: "${WORK:=/work}"
mkdir -p "$OUT" "$WORK"

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain (version pinned to the flavour baked into the image).
#    NOTE for the Fuzz Agent: the resulting binaries MUST be driven by
#    /src/aflplusplus/afl-fuzz (AFL++ 4.34a) -- the same version that produced
#    the instrumentation.  Never use a system-wide afl-fuzz of another version.
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export AFL_QUIET=1
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_LLVM_DOCUMENT_IDS=1
# AFL++ refuses to compile without this when running as root in some images.
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_NO_UI=1

export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# $CFLAGS already carries -O1 -gline-tables-only -fno-omit-frame-pointer
# -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION from the base-builder image.
# -fno-sanitize-recover=all turns a UBSAN report into a hard abort so the
# fuzzer records it as a crash instead of silently continuing.
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# libAFLDriver.a provides main() and the AFL persistent-mode loop, and calls
# LLVMFuzzerInitialize()/LLVMFuzzerTestOneInput() from the harness.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    echo "FATAL: $LIB_FUZZING_ENGINE missing" >&2
    exit 1
fi

# The image ships YAJL_MAJOR/MINOR/MICRO == 2/1/1 (see top-level CMakeLists.txt).
YAJL_MAJOR=2
YAJL_MINOR=1
YAJL_MICRO=1

# ---------------------------------------------------------------------------
# 2. Stage the public headers as <yajl/*.h>.
#    The harness (and yajl_version.c) include <yajl/yajl_parse.h> etc., but the
#    repository keeps them flat in src/api/.  cmake normally installs them into
#    include/yajl/ and generates <yajl/yajl_version.h> from a .cmake template --
#    do the same by hand so no cmake/ruby run is needed.
# ---------------------------------------------------------------------------
INC="$WORK/include"
rm -rf "$INC"
mkdir -p "$INC/yajl"

cp "$PROJ"/src/api/yajl_common.h \
   "$PROJ"/src/api/yajl_parse.h \
   "$PROJ"/src/api/yajl_gen.h \
   "$PROJ"/src/api/yajl_tree.h \
   "$INC/yajl/"

sed -e "s/\${YAJL_MAJOR}/$YAJL_MAJOR/" \
    -e "s/\${YAJL_MINOR}/$YAJL_MINOR/" \
    -e "s/\${YAJL_MICRO}/$YAJL_MICRO/" \
    "$PROJ"/src/api/yajl_version.h.cmake > "$INC/yajl/yajl_version.h"

# Sanity: the generated version header must not still contain template markers.
if grep -q '\${' "$INC/yajl/yajl_version.h"; then
    echo "FATAL: yajl_version.h template substitution failed" >&2
    exit 1
fi

echo "== staged public headers =="
ls -l "$INC/yajl/"

# ---------------------------------------------------------------------------
# 3. Library translation units (exactly the list in src/CMakeLists.txt).
#    Compiled with $CC so they are AFL++-instrumented and sanitizer-covered.
# ---------------------------------------------------------------------------
YAJL_SRCS="
$PROJ/src/yajl.c
$PROJ/src/yajl_lex.c
$PROJ/src/yajl_parser.c
$PROJ/src/yajl_buf.c
$PROJ/src/yajl_encode.c
$PROJ/src/yajl_gen.c
$PROJ/src/yajl_alloc.c
$PROJ/src/yajl_tree.c
$PROJ/src/yajl_version.c
"

# -I$INC first so <yajl/...> resolves to the staged copies; -I$PROJ/src so the
# internal headers (yajl_parser.h, yajl_lex.h, yajl_buf.h, ...) resolve.
# -DYAJL_BUILD matches src/CMakeLists.txt (only meaningful for win32 DLLs).
INC_FLAGS="-I$INC -I$PROJ/src"
LIB_DEFS="-DYAJL_BUILD"

# ---------------------------------------------------------------------------
# 4. Build the fuzz target.
# ---------------------------------------------------------------------------
rm -f "$OUT/yajl_parse_fuzzer"

# shellcheck disable=SC2086
$CC $CFLAGS $INC_FLAGS $LIB_DEFS \
    "$PROJ/harness.c" \
    $YAJL_SRCS \
    $LIB_FUZZING_ENGINE \
    -lm \
    -o "$OUT/yajl_parse_fuzzer"

echo "== built =="
ls -l "$OUT/yajl_parse_fuzzer"

# ---------------------------------------------------------------------------
# 5. Seed corpus.
#    The harness reserves data[0] as a yajl_option selector byte and parses
#    data+1..size, so every seed must be prefixed with that byte.  We emit each
#    repository JSON test case under a few selector values so that the strict
#    path and the two-chunk / permissive paths all start from valid JSON.
# ---------------------------------------------------------------------------
SEEDSRC="$PROJ/test/parsing/cases"
SEEDDIR="$WORK/seeds/yajl_parse_fuzzer"

if [ -d "$SEEDSRC" ]; then
    rm -rf "$SEEDDIR"
    mkdir -p "$SEEDDIR"
    n=0
    for f in "$SEEDSRC"/*.json; do
        [ -e "$f" ] || continue
        base="$(basename "$f" .json)"
        for sel in 00 20 3f; do
            case "$sel" in
                00) sel_byte=$'\x00' ;;
                20) sel_byte=$'\x20' ;;
                3f) sel_byte=$'\x3f' ;;
            esac
            printf '%s' "$sel_byte" > "$SEEDDIR/${base}_opt${sel}"
            cat "$f" >> "$SEEDDIR/${base}_opt${sel}"
            n=$((n + 1))
        done
    done
    echo "== seeds: $n files in $SEEDDIR =="

    if command -v zip >/dev/null 2>&1; then
        ( cd "$SEEDDIR" && zip -q -r "$OUT/yajl_parse_fuzzer_seed_corpus.zip" . )
        echo "== seed corpus zip =="
        ls -l "$OUT/yajl_parse_fuzzer_seed_corpus.zip"
    else
        echo "WARNING: zip not available; seed corpus left as a plain directory" >&2
    fi
fi

# A minimal dictionary helps the lexer/state machine explore JSON tokens.
cat > "$OUT/yajl_parse_fuzzer.dict" <<'DICT'
kw_null="null"
kw_true="true"
kw_false="false"
str_open="\""
str_close="\""
obj_open="{"
obj_close="}"
arr_open="["
arr_close="]"
comma=","
colon=":"
escape_bs="\\\\"
escape_u="\\u"
escape_quote="\\\""
num_minus="-"
num_exp="e"
num_exp_plus="e+"
num_exp_minus="e-"
num_dot="."
num_zero="0"
utf8_bom="\xef\xbb\xbf"
DICT

# ---------------------------------------------------------------------------
# 6. Runtime env helper for the Fuzz Agent.
#    These binaries are AFL++-instrumented by /src/aflplusplus/afl-clang-fast
#    (AFL++ 4.34a) and must be driven by the version-matched
#    /src/aflplusplus/afl-fuzz.  ASAN/UBSAN options matter:
#
#    * detect_leaks=0 is REQUIRED for the fuzzing campaign.  yajl 2.1.1 has a
#      genuine leak on the yajl_tree_parse() error path (src/yajl_tree.c:439:
#      it returns NULL after yajl_free(handle) without freeing ctx.root), so
#      LeakSanitizer fires once at process exit on almost any malformed input
#      and would be mis-triaged as a crash.  Leak checking is done separately
#      with detect_leaks=1 (see build_report.json / known_library_findings).
#    * allocator_may_return_null=1 keeps an OOM from becoming a bogus abort.
# ---------------------------------------------------------------------------
cat > "$OUT/yajl_parse_fuzzer.env" <<'ENV'
# Source this before running afl-fuzz (built by oss-fuzz-build.sh).
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export AFL_SKIP_CPUFREQ=1
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_NO_AFFINITY=1
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:allocator_may_return_null=1:symbolize=0
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
# Version-matched driver: AFL++ 4.34a
export AFL_FUZZ=/src/aflplusplus/afl-fuzz
ENV

# ---------------------------------------------------------------------------
# 7. Crash-triage helper.
#    WHY THIS EXISTS: afl-clang-fast injects -fsanitize-trap=undefined and
#    -fno-sanitize-recover=undefined on its own, so a UBSAN violation in the
#    instrumented binary compiles down to an inline `ud2` and the process dies
#    on SIGILL **with no diagnostic output at all**.  A trap is detected as a
#    crash by afl-fuzz (which is what we want) but it is untriageable on its
#    own.  This helper rebuilds the exact same sources in UBSAN *recover* mode
#    so the violation prints file:line + check type, and replays a crash file.
#
#    Quick legend (verified on this target):
#      SIGILL  (4)  -> UBSAN trap          -> rebuild/replay with this helper
#      SIGABRT (6)  -> assert()/abort()    -> the assert message prints itself
# ---------------------------------------------------------------------------
cat > "$OUT/yajl_triage.sh" <<'TRIAGE'
#!/bin/bash -eu
# Usage: yajl_triage.sh <crashfile> [more-crashfiles...]
# Rebuilds the target in UBSAN recover mode (no traps) and replays the input
# so the sanitizer prints file:line instead of dying silently on SIGILL.
PROJ=${YAJL_SRC:-/src/yajl}
DIAG=/tmp/yajl_triage_diag
TINC=/tmp/yajl_triage/include
SRCS="$PROJ/src/yajl.c $PROJ/src/yajl_lex.c $PROJ/src/yajl_parser.c
      $PROJ/src/yajl_buf.c $PROJ/src/yajl_encode.c $PROJ/src/yajl_gen.c
      $PROJ/src/yajl_alloc.c $PROJ/src/yajl_tree.c $PROJ/src/yajl_version.c"

rm -rf /tmp/yajl_triage; mkdir -p "$TINC/yajl"
cp "$PROJ"/src/api/yajl_common.h "$PROJ"/src/api/yajl_parse.h \
   "$PROJ"/src/api/yajl_gen.h    "$PROJ"/src/api/yajl_tree.h \
   "$TINC/yajl/"
sed -e 's/${YAJL_MAJOR}/2/' -e 's/${YAJL_MINOR}/1/' -e 's/${YAJL_MICRO}/1/' \
    "$PROJ"/src/api/yajl_version.h.cmake > "$TINC/yajl/yajl_version.h"

cat > /tmp/yajl_triage_drv.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb"); if (!f) return 2;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc((size_t) n); if (fread(b, 1, (size_t) n, f) != (size_t) n) return 2;
    fclose(f);
    int r = LLVMFuzzerTestOneInput(b, (size_t) n);
    free(b); return r;
}
EOF

clang -O1 -g -fsanitize=address,undefined \
      -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
      -I"$TINC" -I"$PROJ/src" \
      /tmp/yajl_triage_drv.c "$PROJ/harness.c" $SRCS -lm -o "$DIAG"

for cf in "$@"; do
    echo "======== $cf"
    ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0 \
        "$DIAG" "$cf" 2>&1 | grep -E "runtime error|ERROR|Assertion|SUMMARY|#[0-9] " | head -20 || true
done
TRIAGE
chmod +x "$OUT/yajl_triage.sh"

echo "== BUILD OK =="
echo "   target           : $OUT/yajl_parse_fuzzer"
echo "   seeds            : $OUT/yajl_parse_fuzzer_seed_corpus.zip"
echo "   dictionary       : $OUT/yajl_parse_fuzzer.dict"
echo "   runtime env      : $OUT/yajl_parse_fuzzer.env"
echo "   driver (MATCHED) : /src/aflplusplus/afl-fuzz  (AFL++ 4.34a)"
echo "   fuzz cmd         : /src/aflplusplus/afl-fuzz -i <in> -o <out> -m none -t 2000+ -- $OUT/yajl_parse_fuzzer"
