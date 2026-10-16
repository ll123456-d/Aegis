#!/bin/bash -eu
# =============================================================================
# VulnPilot oss-fuzz-build.sh  --  redcarpet (Ruby gem, C extension)
#
# Backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanit.  : ASAN + UBSAN, non-recovering (UBSan findings abort -> visible crash)
# Target  : sd_markdown_render()  -- ext/redcarpet/markdown.c:2883
#
# The C library is pure C and has NO Ruby dependency on this path: the fuzz
# target links only the 8 renderer/parser translation units and never touches
# rc_markdown.c / rc_render.c (the Ruby bindings, which need ruby.h).
# Verified by the Harness Agent.
#
# Layout expected inside gcr.io/oss-fuzz-base/base-builder:latest:
#   $SRC              -> /src                (OSS-Fuzz source root)
#   $SRC/redcarpet    -> redcarpet checkout  (contains ext/redcarpet + harness.c)
#   /src/aflplusplus  -> AFL++ 4.34a toolchain (afl-clang-fast + libAFLDriver.a)
#   $OUT              -> fuzz binaries + seed corpus
#
# NOTE ON MOUNTS: AFL++ 4.34a is baked into the image at /src/aflplusplus, so the
# project source must NOT be bind-mounted straight onto /src (that would mask
# the toolchain).  Mount it at /src/redcarpet instead, or re-mount
# /src/aflplusplus on top.  This script resolves both layouts.
#
# CRITICAL VERSION MATCH
#   These binaries are instrumented by AFL++ 4.34a (LLVM-PCGUARD, clang 22).
#   The Fuzz Agent MUST run them with the version-matched driver:
#       /src/aflplusplus/afl-fuzz
# =============================================================================

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# AFL++ sanitizer selection.  afl-cc injects -fsanitize=address / =undefined
# itself when these are set; keeping them exported means any nested compiler
# invocation is sanitized the same way.
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Quiet the afl-cc banner (keeps the build log readable).
export AFL_QUIET=1

# ---------------------------------------------------------------------------
# 2. Compiler / linker flags
# ---------------------------------------------------------------------------
# Explicit sanitizer flags as mandated.  afl-cc accepts them alongside
# AFL_USE_ASAN/AFL_USE_UBSAN (it only rejects *conflicting* sanitizer choices),
# so ASAN+UBSAN end up applied exactly once through both channels.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

# autolink.c / markdown.c call strncasecmp(), which is only declared under
# GNU/POSIX feature macros.  -std=gnu11 also matches the C dialect the library
# was written for.  The two -Wno- flags silence pre-existing library warnings
# that are unrelated to the build.
EXTRA_CFLAGS="-D_GNU_SOURCE -std=gnu11 -Wno-unused-parameter -Wno-sign-compare"

# The AFL driver provides main() and calls LLVMFuzzerTestOneInput().
LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export LIB_FUZZING_ENGINE

# ---------------------------------------------------------------------------
# 3. Paths
# ---------------------------------------------------------------------------
SRC_ROOT="${SRC:-/src}"

if [ -n "${PROJ_DIR:-}" ]; then
  PROJ="$PROJ_DIR"
elif [ -d "$SRC_ROOT/ext/redcarpet" ]; then
  PROJ="$SRC_ROOT"
elif [ -d "$SRC_ROOT/redcarpet/ext/redcarpet" ]; then
  PROJ="$SRC_ROOT/redcarpet"
else
  echo "[!] cannot locate the redcarpet checkout under $SRC_ROOT" >&2
  exit 1
fi

INCDIR="$PROJ/ext/redcarpet"
if [ -f "$PROJ/harness.c" ]; then
  HARNESS="$PROJ/harness.c"
elif [ -f "$SRC_ROOT/harness.c" ]; then
  HARNESS="$SRC_ROOT/harness.c"
else
  echo "[!] cannot find harness.c under $PROJ or $SRC_ROOT" >&2
  exit 1
fi

OUT="${OUT:-/out}"
mkdir -p "$OUT"

if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
  echo "[!] cannot find the AFL driver $LIB_FUZZING_ENGINE" >&2
  exit 1
fi

echo "[*] project : $PROJ"
echo "[*] harness : $HARNESS"
echo "[*] out     : $OUT"
echo "[*] CC      : $CC"
echo "[*] driver  : $LIB_FUZZING_ENGINE"

# ---------------------------------------------------------------------------
# 4. Library translation units (no Ruby runtime required).
#    rc_markdown.c / rc_render.c are intentionally excluded: they are the Ruby
#    bindings and need ruby.h.
# ---------------------------------------------------------------------------
LIB_SOURCES="
$INCDIR/markdown.c
$INCDIR/html.c
$INCDIR/html_smartypants.c
$INCDIR/autolink.c
$INCDIR/buffer.c
$INCDIR/stack.c
$INCDIR/houdini_href_e.c
$INCDIR/houdini_html_e.c
"

# ---------------------------------------------------------------------------
# 5. Build the fuzz target
# ---------------------------------------------------------------------------
echo "[*] building redcarpet_fuzzer (afl-clang-fast, ASAN+UBSAN, libAFLDriver)"
$CC $CFLAGS $EXTRA_CFLAGS -I"$INCDIR" \
    "$HARNESS" \
    $LIB_SOURCES \
    "$LIB_FUZZING_ENGINE" \
    -o "$OUT/redcarpet_fuzzer"

ls -l "$OUT/redcarpet_fuzzer"
echo "[*] built: $OUT/redcarpet_fuzzer"

# ---------------------------------------------------------------------------
# 6. Seed corpus (best effort).  The harness consumes the first 4 bytes as a
#    configuration header, so every seed is prefixed with a header that turns
#    on all 13 extensions, sets max_nesting = 17 and enables HTML_ESCAPE --
#    i.e. it biases towards the historically vulnerable quote+escape_html path.
#    Without the prefix the first 4 bytes of a Markdown fixture would be eaten
#    as configuration.
# ---------------------------------------------------------------------------
SEED_SRC="$PROJ/test"
if [ -d "$SEED_SRC" ]; then
  ZIP="$OUT/redcarpet_fuzzer_seed_corpus.zip"
  TMPD="$(mktemp -d)"
  n=0
  # 0x1f 0x1f -> all 13 extension bits | 0x10 -> max_nesting 17 | 0x02 -> HTML_ESCAPE
  for f in "$SEED_SRC"/*.rb "$SEED_SRC"/*.md "$SEED_SRC"/*.markdown \
           "$PROJ/README.markdown" "$PROJ/CHANGELOG.md"; do
    [ -f "$f" ] || continue
    { printf '\x1f\x1f\x10\x02'; head -c 65536 "$f"; } > "$TMPD/s$n"
    n=$((n + 1))
  done
  if [ "$n" -gt 0 ]; then
    (cd "$TMPD" && zip -q -r "$ZIP" .)
    echo "[*] seed corpus: $ZIP ($n seeds)"
  fi
  rm -rf "$TMPD"
fi

echo "[+] build finished successfully"
