#!/bin/bash -u
#
# VulnPilot oss-fuzz-build.sh  (backend: afl++)
#
# Target project : EJDB2 (Softmotions) - embeddable JSON database engine (C11)
# Fuzz target    : jql_create2()  ->  src/jql/jql.c:440
#                  (JQL query parser: jqp_aux_create -> jqp_parse, generated PEG
#                   parser jqp.c/inc/jqpx.c + _jqp_unescape_json_string)
# Harness        : harness.c (LLVMFuzzerInitialize + LLVMFuzzerTestOneInput)
#
# Toolchain      : AFL++ 4.34a (afl-clang-fast) + libAFLDriver.a + ASAN + UBSAN
#
# Dependency note: EJDB2's JQL parser is not standalone - it builds on the
# external IOWOW library (iwpool/iwlog/iwrc/iwjson(jbl)/iwre/utf8proc/...).
# The project's own build system (Autark) fetches IOWOW at build time; it is
# not vendored in the ejdb checkout, so it is provided at $SRC/iowow and is
# built here as a static library (libiowow.a) in $WORK with the same toolchain.
#
# Note: JB_HTTP (iwnet-based REST/WebSocket server, jbr.c) is disabled in the
# generated ejdb2cfg.h - the JQL parser target does not reach it and pulling in
# iwnet + BearSSL would add a large, unrelated build dependency.
#
set -x

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain environment
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export AFL_DONT_OPTIMIZE=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------------------------------------------------------------------------
# 2. Paths
# ---------------------------------------------------------------------------
EJDB_SRC=/src/ejdb
IOWOW_SRC=/src/iowow
HARNESS_DIR=/src/fuzz
HARNESS_C="$HARNESS_DIR/harness.c"

WORK_DIR=/work/vp
IOWOW_BUILD="$WORK_DIR/iowow"
GEN_DIR="$WORK_DIR/gen"
mkdir -p "$IOWOW_BUILD/include/iowow" "$GEN_DIR" "$WORK_DIR/obj"

# Common compile flags (mirrors the project's Autark release CFLAGS subset)
COMMON_DEFS="-O1 -gdwarf-4 -fno-omit-frame-pointer -fPIC -fsigned-char \
-D_XOPEN_SOURCE=700 -D_DEFAULT_SOURCE -D_LARGEFILE_SOURCE -D_FILE_OFFSET_BITS=64"

# ---------------------------------------------------------------------------
# 3. IOWOW: generate iwcfg.h and stage the public headers as <iowow/...>
# ---------------------------------------------------------------------------
sed -e 's/@META_VERSION@/1.6.1/g' \
    -e 's/@META_VERSION_MAJOR@/1/g' \
    -e 's/@META_VERSION_MINOR@/6/g' \
    -e 's/@META_VERSION_PATCH@/1/g' \
    -e 's|^//autarkdef IW_HAVE_CLOCK_MONOTONIC 1|#define IW_HAVE_CLOCK_MONOTONIC 1|' \
    "$IOWOW_SRC/src/iwcfg.h.in" > "$IOWOW_BUILD/include/iowow/iwcfg.h"

for h in $(find "$IOWOW_SRC/src" -name '*.h' \
             ! -path '*/tests/*' ! -path '*/win32/*'); do
  cp -f "$h" "$IOWOW_BUILD/include/iowow/"
done
ls "$IOWOW_BUILD/include/iowow/" | wc -l

IW_INC="-I$IOWOW_BUILD/include -I$IOWOW_BUILD/include/iowow -I$IOWOW_SRC/src"
IW_CFLAGS="$COMMON_DEFS -std=gnu11 -DIW_64 -DIW_NODLL -DIW_RELEASE -DNDEBUG -w"

# Compile iowow sources.
# NB: platform/iwp.c already #include's platform/unix/unix.c (and win32/win32.c
#     on Windows), so those must NOT be compiled as separate translation units.
#     tests/ examples/ perf/ and kv/dbg/ are build-time-only and are excluded.
IW_OBJS=""
for src in $(find "$IOWOW_SRC/src" -name '*.c' \
               ! -path '*/tests/*' ! -path '*/examples/*' \
               ! -path '*/perf/*' ! -path '*/dbg/*' \
               ! -path '*/win32/*' ! -path '*/unix/*'); do
  obj="$WORK_DIR/obj/iw_$(echo "$src" | sed -e "s|$IOWOW_SRC/src/||" -e 's|/|_|g' -e 's|\.c$|.o|')"
  $CC $CFLAGS $IW_CFLAGS $IW_INC -c "$src" -o "$obj"
  IW_OBJS="$IW_OBJS $obj"
done
echo "iowow objects: $(echo $IW_OBJS | wc -w)"

ar rcs "$IOWOW_BUILD/libiowow.a" $IW_OBJS
ls -la "$IOWOW_BUILD/libiowow.a"

# ---------------------------------------------------------------------------
# 4. EJDB2: generate the configured headers (ejdb2.h / ejdb2cfg.h)
#    JB_HTTP is turned off (see header comment).
# ---------------------------------------------------------------------------
sed -e 's/@META_REVISION@/9edee71/g' \
    -e 's/@META_VERSION@/0.9.14-dev/g' \
    -e 's/@META_VERSION_MAJOR@/0/g' \
    -e 's/@META_VERSION_MINOR@/9/g' \
    -e 's|^#define JB_HTTP$|/* #undef JB_HTTP - REST server not needed by this fuzz target */|' \
    "$EJDB_SRC/src/ejdb2cfg.h.in" > "$GEN_DIR/ejdb2cfg.h"
cp -f "$EJDB_SRC/src/ejdb2.h.in" "$GEN_DIR/ejdb2.h"
grep -n "JB_HTTP" "$GEN_DIR/ejdb2cfg.h" || true

EJ_INC="-I$EJDB_SRC/src -I$EJDB_SRC/src/jql -I$EJDB_SRC/src/jbi \
        -I$EJDB_SRC/src/jbr -I$EJDB_SRC/src/jbs -I$GEN_DIR \
        -I$IOWOW_BUILD/include -I$IOWOW_BUILD/include/iowow"

# ---------------------------------------------------------------------------
# 4b. Build the bundled `leg` parser generator (peg-0.1.19) and regenerate the
#     JQL parser: leg turns src/jql/jqp.leg into jqp.c, which in turn
#     #include "./inc/jqpx.c" (the parser actions + helper code).
# ---------------------------------------------------------------------------
PEG_DIR="$WORK_DIR/peg"
mkdir -p "$PEG_DIR"
tar -xzf "$EJDB_SRC/extra/peg-0.1.19.tar.gz" -C "$PEG_DIR" --strip-components=1
( cd "$PEG_DIR" && make leg CC=clang CFLAGS="-O2 -w -Isrc" )
LEG_BIN="$PEG_DIR/leg"
"$LEG_BIN" -o "$GEN_DIR/jqp.c" "$EJDB_SRC/src/jql/jqp.leg"
ls -la "$GEN_DIR/jqp.c"
grep -n 'inc/jqpx.c' "$GEN_DIR/jqp.c" || true

# ---------------------------------------------------------------------------
# 5. Compile the EJDB2 engine + JQL parser with AFL instrumentation
# ---------------------------------------------------------------------------
EJ_CFLAGS="$COMMON_DEFS -std=gnu11 -DIW_NODLL"

EJ_OBJS=""
# core engine (defines jb_collection_join_resolver / jb_proj_node_* used by jql)
for src in "$EJDB_SRC/src/ejdb2.c" \
           "$EJDB_SRC/src/jql/jql.c" \
           "$GEN_DIR/jqp.c" \
           "$EJDB_SRC"/src/jbi/jbi_*.c ; do
  obj="$WORK_DIR/obj/ej_$(basename "$src" .c).o"
  $CC $CFLAGS $EJ_CFLAGS $EJ_INC -c "$src" -o "$obj"
  EJ_OBJS="$EJ_OBJS $obj"
done
echo "ejdb objects: $(echo $EJ_OBJS | wc -w)"

# ---------------------------------------------------------------------------
# 6. Build the fuzz target: harness + ejdb2 objects + iowow + AFL driver
# ---------------------------------------------------------------------------
$CC $CFLAGS $EJ_CFLAGS $EJ_INC \
    "$HARNESS_C" \
    $EJ_OBJS \
    "$IOWOW_BUILD/libiowow.a" \
    $LIB_FUZZING_ENGINE \
    -lpthread -lm -ldl -lstdc++ \
    -o "$OUT/fuzz_jql_create2"

echo "=== $OUT ==="
ls -la "$OUT"
ls -la "$OUT/fuzz_jql_create2"
