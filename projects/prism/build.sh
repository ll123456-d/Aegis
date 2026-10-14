#!/bin/bash
# OSS-Fuzz style build script for prism (Ruby's C99 parser), v1.9.0
# Backend: AFL++ (afl-clang-fast) + libAFLDriver.a + ASAN + UBSAN
#
# The Fuzz Agent MUST reproduce crashes with the SAME AFL++ build that produced
# the binary, i.e.:
#   /src/aflplusplus/afl-fuzz        (AFL++ 4.34a)
#
# ---------------------------------------------------------------------------
# IMPORTANT (mount layout)
# The AFL++ toolchain lives at /src/aflplusplus. Therefore the *project* must
# NOT be bind-mounted directly onto /src, or it would mask the toolchain.
# This script auto-detects the project root, so both layouts work:
#   a) SRC=/src and the project in /src/<name>/     (OSS-Fuzz convention)
#   b) SRC=/src/prism                               (explicit project dir)
# ---------------------------------------------------------------------------

set -u

SRC="${SRC:-/src}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"

# ---------------------------------------------------------------------------
# 1. Locate the AFL++ toolchain (never assume /src/aflplusplus is reachable).
# ---------------------------------------------------------------------------
find_afl() {
    local d
    for d in "${AFL_PATH:-}" /src/aflplusplus /opt/aflplusplus /usr/local/aflplusplus ; do
        if [ -n "$d" ] && [ -x "$d/afl-cc" ]; then echo "$d"; return 0; fi
    done
    d=$(find /src /opt /usr/local -maxdepth 4 -name afl-cc -type f 2>/dev/null | head -1)
    if [ -n "$d" ]; then dirname "$d"; return 0; fi
    return 1
}

AFL_DIR="$(find_afl)" || {
    echo "FATAL: could not locate the AFL++ toolchain (afl-cc)."
    echo "       Expected bundled at /src/aflplusplus."
    echo "       If the project was mounted directly on /src, it masked /src/aflplusplus."
    echo "       Mount the project at /src/<project> instead."
    exit 1
}
echo "AFL++ dir: $AFL_DIR"

# ---------------------------------------------------------------------------
# 2. Locate the prism project root (contains Makefile + src/prism.c).
# ---------------------------------------------------------------------------
find_project() {
    local d p
    for d in "$SRC" "$SRC"/*/ ; do
        if [ -f "$d/Makefile" ] && [ -f "$d/src/prism.c" ]; then echo "${d%/}"; return 0; fi
    done
    p=$(find /src /work -maxdepth 4 -path '*/src/prism.c' 2>/dev/null | head -1)
    if [ -n "$p" ]; then ( cd "$(dirname "$p")/.." && pwd ); return 0; fi
    return 1
}

PROJECT="$(find_project)" || {
    echo "FATAL: could not locate the prism project root (no Makefile + src/prism.c)."
    exit 1
}
echo "Project dir: $PROJECT"

# ---------------------------------------------------------------------------
# 3. AFL++ toolchain environment
# ---------------------------------------------------------------------------
export AFL_PATH="$AFL_DIR"
export PATH="$AFL_DIR:$PATH"
export CC="$AFL_DIR/afl-clang-fast"
export CXX="$AFL_DIR/afl-clang-fast++"
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# The AFL++ driver archive provides main() and calls LLVMFuzzerTestOneInput().
export LIB_FUZZING_ENGINE="$AFL_DIR/libAFLDriver.a"

set -eux

mkdir -p "$OUT" "$WORK"

# ---------------------------------------------------------------------------
# 4. Sanity-check the toolchain (fail loudly, not silently)
# ---------------------------------------------------------------------------
test -x "$CC"                 || { echo "FATAL: $CC not found"; exit 1; }
test -f "$LIB_FUZZING_ENGINE" || { echo "FATAL: $LIB_FUZZING_ENGINE not found"; exit 1; }
test -x "$AFL_DIR/afl-fuzz"   || { echo "FATAL: $AFL_DIR/afl-fuzz not found"; exit 1; }

# ---------------------------------------------------------------------------
# 5. Generate the ERB-templated sources.
#
# include/prism/ast.h, include/prism/internal/diagnostic.h,
# src/serialize.c, src/node.c, src/diagnostic.c, src/json.c,
# src/prettyprint.c and src/tokens.c are .gitignore'd build artifacts produced
# by `templates/template.rb`. They are absent from a fresh checkout, and the C
# sources cannot compile (src/prism.c #includes prism/ast.h and
# prism/internal/diagnostic.h) until they exist.
# ---------------------------------------------------------------------------
cd "$PROJECT"

GEN_FILES="
include/prism/ast.h
include/prism/internal/diagnostic.h
src/serialize.c
src/node.c
src/diagnostic.c
src/json.c
src/prettyprint.c
src/tokens.c
"

need_generation=0
for f in $GEN_FILES; do
    if [ ! -f "$f" ]; then
        echo "MISSING generated file: $f"
        need_generation=1
    fi
done

if [ "$need_generation" -ne 0 ]; then
    if ! command -v ruby >/dev/null 2>&1; then
        echo "ruby not found -- installing it (templates/template.rb needs only Ruby stdlib: erb/yaml/fileutils)"
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq ruby
    fi
    echo "ruby: $(ruby -v)"
    # `templates/template.rb` renders every entry of Prism::Template::TEMPLATES.
    # No bundler / gems required.
    ruby templates/template.rb
fi

for f in $GEN_FILES; do
    test -f "$f" || { echo "FATAL: generated file still missing: $f"; exit 1; }
done

# ---------------------------------------------------------------------------
# 6. Locate the harness.
#    `harness.c` defines its own LLVMFuzzerTestOneInput + LLVMFuzzerInitialize,
#    so it must NOT be linked against the repo's fuzz/fuzz.c (which also defines
#    LLVMFuzzerTestOneInput -> duplicate symbol).
# ---------------------------------------------------------------------------
HARNESS=""
for cand in "$PROJECT/harness.c" "$PROJECT/../harness.c" /src/harness.c "$(dirname "$0")/harness.c" ; do
    if [ -f "$cand" ]; then HARNESS="$cand"; break; fi
done
test -n "$HARNESS" || { echo "FATAL: harness.c not found"; exit 1; }
echo "Using harness: $HARNESS"

# ---------------------------------------------------------------------------
# 7. Compile library + harness into a single AFL++-instrumented binary.
#    LIB_FUZZING_ENGINE (libAFLDriver.a) supplies main().
# ---------------------------------------------------------------------------
# shellcheck disable=SC2086
$CC $CFLAGS \
    -std=c99 \
    -I"$PROJECT/include" \
    -I"$PROJECT/src" \
    -I"$PROJECT" \
    "$HARNESS" \
    "$PROJECT"/src/*.c \
    "$LIB_FUZZING_ENGINE" \
    -lm \
    -o "$OUT/prism_fuzzer"

# ---------------------------------------------------------------------------
# 8. Seed corpus (small, realistic Ruby snippets + edge cases).
# ---------------------------------------------------------------------------
SEED_DIR="$WORK/seeds"
rm -rf "$SEED_DIR"
mkdir -p "$SEED_DIR"
printf 'a = 1\n'                                  > "$SEED_DIR/expr.rb"
printf '# encoding: utf-8\nx = "hello"\n'         > "$SEED_DIR/magic_comment.rb"
printf 'def f(a, b = 1, *c, d:, **e, &g)\nend\n'  > "$SEED_DIR/method_def.rb"
printf 'if a\n  b\nelse\n  c\nend\n'              > "$SEED_DIR/if_else.rb"
printf 'begin\n  a\nrescue => e\n  b\nend\n'      > "$SEED_DIR/rescue.rb"
printf 'r = /\\p{Alpha}+/\n'                      > "$SEED_DIR/regexp.rb"
printf 'class A < B\n  def c; end\nend\n'         > "$SEED_DIR/class.rb"
printf 'x = 999999999999999999999999999999999\n'  > "$SEED_DIR/bignum.rb"
printf ''                                         > "$SEED_DIR/empty.rb"
( cd "$SEED_DIR" && zip -q -r "$OUT/prism_fuzzer_seed_corpus.zip" . )

# ---------------------------------------------------------------------------
# 9. Report
# ---------------------------------------------------------------------------
echo "=== BUILD RESULT ==="
ls -la "$OUT"
file "$OUT/prism_fuzzer" || true
echo "OK"
