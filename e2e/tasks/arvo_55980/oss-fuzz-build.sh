#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh -- libxml2 for ARVO-55980 (E2E target: "xml")
#
# Backend      : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++)
# Fuzz engine  : /src/aflplusplus/libAFLDriver.a  (provides main(); it references
#                the UNMANGLED C symbol `LLVMFuzzerTestOneInput`, therefore the
#                harness MUST be compiled as C, not C++).
# Sanitizers   : ASAN + UBSAN (-fno-sanitize-recover=all)
#
# Fuzz target  : $OUT/xml   <- upstream harness fuzz/xml.c + fuzz/fuzz.c
#                (E2E_TARGET.txt specifies that the existing fuzz/xml.c in the repo must be reused,
#                 do not create an unrelated harness)
#
# Vulnerability: heap-buffer-overflow READ of size 1 @ parser.c (~12112)
#   Trigger path LLVMFuzzerTestOneInput -> xmlParseChunk -> xmlParseTryOrFinish
#   -> xmlParseXMLDecl -> xmlParseEncodingDecl -> xmlSwitchToEncoding
#   -> xmlSwitchInputEncodingInt -> xmlBufCreate(4096) -> encoding_error
#   out-of-bounds branch read. Therefore the push parsing path (fuzz/xml.c:58-70) must be fully compiled in.
#
# Run method (source must be mounted at /src/libxml2, to avoid shadowing the image's built-in /src/aflplusplus):
#   docker run --rm \
#       -v <libxml2-src>:/src/libxml2 \
#       -v <workspace>:/workspace \
#       gcr.io/oss-fuzz-base/base-builder:latest \
#       /bin/bash /workspace/oss-fuzz-build.sh
# =============================================================================
set -u

# -----------------------------------------------------------------------------
# 0. AFL++ toolchain
# -----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# Keep base-builder's original -O1 -fno-omit-frame-pointer -gline-tables-only
# -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION, plus ASAN/UBSAN on top.
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# AFL driver: provides main(), which internally references the undecorated LLVMFuzzerTestOneInput
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

# -----------------------------------------------------------------------------
# 1. Locate source directory
#    Compatible with two mount layouts: /src/libxml2/<tree>  or  /src/<tree>
# -----------------------------------------------------------------------------
if [ -f "${SRC:-/src}/libxml2/configure.ac" ]; then
    SRC_LIBXML2="${SRC:-/src}/libxml2"
elif [ -f "${SRC:-/src}/configure.ac" ]; then
    SRC_LIBXML2="${SRC:-/src}"
else
    echo "FATAL: cannot locate libxml2 source tree (looked in ${SRC:-/src})" >&2
    exit 2
fi
echo "=== [1/6] libxml2 source: $SRC_LIBXML2"

# -----------------------------------------------------------------------------
# 2. Build dependencies
#    the base-builder image lacks autoconf/automake/libtool/pkg-config by default,
#    Nor is there zlib.h / lzma.h. configure.ac requires automake >= 1.16.3
#    (AM_INIT_AUTOMAKE([1.16.3 ...])), while Ubuntu focal only has 1.16.1,
#    Therefore we need to overwrite-install with the automake_1.16.5-1.3_all.deb shipped alongside the source.
# -----------------------------------------------------------------------------
echo "=== [2/6] installing build dependencies"
if ! command -v autoreconf >/dev/null 2>&1 || \
   ! command -v libtoolize >/dev/null 2>&1 || \
   [ ! -f /usr/include/zlib.h ] || [ ! -f /usr/include/lzma.h ]; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        autoconf automake libtool pkg-config zlib1g-dev liblzma-dev
fi

# automake >= 1.16.3 (AM_INIT_AUTOMAKE lower bound)
AUTOMAKE_VER=$(automake --version 2>/dev/null | head -1 | awk '{print $NF}')
if ! dpkg --compare-versions "${AUTOMAKE_VER:-0}" ge 1.16.3 2>/dev/null; then
    for deb in /workspace/deps/automake_1.16.5-1.3_all.deb \
               "$SRC_LIBXML2/../automake_1.16.5-1.3_all.deb" \
               "$SRC_LIBXML2/automake_1.16.5-1.3_all.deb" \
               "${SRC:-/src}/automake_1.16.5-1.3_all.deb" \
               "$WORK/automake_1.16.5-1.3_all.deb"; do
        [ -f "$deb" ] || continue
        echo "  -> dpkg -i $deb (automake ${AUTOMAKE_VER:-none} too old)"
        dpkg -i "$deb" || true
        break
    done
fi
echo "  automake: $(automake --version | head -1)"
echo "  autoconf: $(autoconf --version | head -1)"

# -----------------------------------------------------------------------------
# 3. autogen + configure + make  (options consistent with upstream OSS-Fuzz build.sh)
# -----------------------------------------------------------------------------
echo "=== [3/6] autogen.sh / configure / make"
cd "$SRC_LIBXML2" || exit 2

if [ ! -x ./configure ]; then
    # autogen.sh internally runs autoreconf -if -Wall, and requires pkg.m4 to be present in aclocal.m4
    NOCONFIGURE=1 ./autogen.sh >"$WORK/autogen.log" 2>&1 || {
        echo "FATAL: autogen.sh failed, tail of $WORK/autogen.log:"; tail -40 "$WORK/autogen.log"; exit 3; }
fi
[ -x ./configure ] || { echo "FATAL: ./configure not generated"; exit 3; }

./configure \
    --disable-shared \
    --without-debug \
    --without-ftp \
    --without-http \
    --without-legacy \
    --without-python \
    >"$WORK/configure.log" 2>&1 || {
        echo "FATAL: configure failed, tail of $WORK/configure.log:"; tail -40 "$WORK/configure.log"; exit 4;
    }

make -j"$(nproc)" >"$WORK/make.log" 2>&1 || {
    echo "FATAL: make failed, tail of $WORK/make.log"; tail -60 "$WORK/make.log"; exit 5;
}
[ -f .libs/libxml2.a ] || { echo "FATAL: .libs/libxml2.a not built"; exit 5; }
echo "  built $SRC_LIBXML2/.libs/libxml2.a"

# -----------------------------------------------------------------------------
# 4. Compile the fuzz target "xml"
#   harness must use a C compiler: libAFLDriver.a references undecorated symbols
#    LLVMFuzzerTestOneInput; using afl-clang-fast++ will produce C++ name mangling leading to
#    undefined reference.
# -----------------------------------------------------------------------------
echo "=== [4/6] building fuzz target: xml"
FUZZ_DIR="$SRC_LIBXML2/fuzz"

$CC $CFLAGS \
    -I"$SRC_LIBXML2/include" \
    -I"$SRC_LIBXML2" \
    -c "$FUZZ_DIR/xml.c"  -o "$WORK/xml.o"  || exit 6
$CC $CFLAGS \
    -I"$SRC_LIBXML2/include" \
    -I"$SRC_LIBXML2" \
    -c "$FUZZ_DIR/fuzz.c" -o "$WORK/fuzz.o" || exit 6

$CC $CFLAGS \
    "$WORK/xml.o" "$WORK/fuzz.o" \
    -o "$OUT/xml" \
    $LIB_FUZZING_ENGINE \
    "$SRC_LIBXML2/.libs/libxml2.a" \
    -lz -llzma -lpthread -lm -ldl \
    || exit 6

# Fallback: the equivalent harness generated by the Harness Agent in the workspace (reuses the same fuzz.c utility functions),
# Its signature is the standard (const uint8_t*, size_t). The main target is still upstream fuzz/xml.c.
if [ -f /workspace/harness.c ]; then
    if $CC $CFLAGS -I"$SRC_LIBXML2/include" -I"$SRC_LIBXML2" \
           -c /workspace/harness.c -o "$WORK/harness.o" 2>"$WORK/harness.log" && \
       $CC $CFLAGS "$WORK/harness.o" "$WORK/fuzz.o" \
           -o "$OUT/xml_harness" \
           $LIB_FUZZING_ENGINE \
           "$SRC_LIBXML2/.libs/libxml2.a" \
           -lz -llzma -lpthread -lm -ldl 2>>"$WORK/harness.log"; then
        echo "  also built $OUT/xml_harness"
    else
        echo "  (xml_harness build skipped)"; tail -5 "$WORK/harness.log"
    fi
fi

# -----------------------------------------------------------------------------
# 5. seed corpus + dictionary
#    libxml2's fuzz input is not bare XML, but rather the format defined by fuzz.c
#   "options(int) + entity table + main entity" format, must be generated with genSeed.
#
#    Note: test/recurse/good.xml, test/valid/lol_*.xml, etc. are deliberately constructed by upstream
#    Deep recursion/overlong-name stress sample, a single execution can take several seconds. AFL++'s dry run encounters
#   Initial testcases with >1s are aborted immediately, so samples with rc!=0 or duration >300ms are filtered out here.
#
#    Calling convention pitfall: libAFLDriver treats "argv[1] starting with a digit" as the deprecated
#    loop count parameter (atoi -> N) and enters the persistent loop, which hangs when run standalone.
#    Therefore always invoke with an absolute path (atoi()==0), going through ExecuteFilesOnyByOne for single execution.
# -----------------------------------------------------------------------------
echo "=== [5/6] seed corpus"
cd "$FUZZ_DIR" || exit 7
if make genSeed >>"$WORK/make.log" 2>&1; then
    rm -rf seed/xml && mkdir -p seed/xml
    ./genSeed xml \
        '../test/*' \
        '../test/errors/*.xml' \
        '../test/errors10/*.xml' \
        '../test/namespaces/*' \
        '../test/recurse/*.xml' \
        '../test/SVG/*.xml' \
        '../test/valid/*.xml' \
        '../test/VC/*' \
        '../test/VCM/*' \
        '../test/xmlid/*' \
        >>"$WORK/make.log" 2>&1

    : >"$WORK/dropped_seeds.txt"
    FILTERED="$WORK/seed_xml_filtered"
    rm -rf "$FILTERED"; mkdir -p "$FILTERED"
    kept=0; dropped=0
    for f in seed/xml/*; do
        [ -f "$f" ] || continue
        t0=$(date +%s%N)
        timeout 2 "$OUT/xml" "$FUZZ_DIR/$f" >/dev/null 2>&1; rc=$?
        t1=$(date +%s%N)
        ms=$(( (t1 - t0) / 1000000 ))
        if [ "$rc" = "0" ] && [ "$ms" -le 300 ]; then
            cp "$f" "$FILTERED/"
            kept=$((kept + 1))
        else
            dropped=$((dropped + 1))
            echo "$(basename "$f") rc=$rc ${ms}ms" >>"$WORK/dropped_seeds.txt"
        fi
    done
    if [ "$kept" -gt 0 ]; then
        (cd "$FILTERED" && zip -q -j "$OUT/xml_seed_corpus.zip" ./*)
        echo "  $OUT/xml_seed_corpus.zip ($kept seeds kept, $dropped dropped as slow)"
    else
        echo "  WARN: no usable seeds after filtering"
    fi
else
    echo "  WARN: genSeed build failed (see $WORK/make.log)"
fi
cp -f xml.dict "$OUT/" 2>/dev/null || true
cp -f xml.options "$OUT/" 2>/dev/null || true

# -----------------------------------------------------------------------------
# 6. Verify Artifacts
#   libAFLDriver calling convention:
#     * Fuzzing mode : afl-fuzz -i <corpus> -o <out> -m none -- $OUT/xml   <== official usage
#                        (input passed via AFL shm, no argv pitfall)
#     * single-file mode   : $OUT/xml /abs/path/to/seed      (must be an absolute path or start with ./)
#     * stdin mode   : $OUT/xml - < seed
#      * Counterexample         : $OUT/xml 127772.xml hangs (interpreted as loop count N=127772)
# -----------------------------------------------------------------------------
echo "=== [6/6] verification"
[ -x "$OUT/xml" ] || { echo "FATAL: missing $OUT/xml"; exit 8; }
file "$OUT/xml" | sed 's/^/  /'

for sym in __afl_area_ptr __afl_fuzz_ptr __afl_persistent_loop __afl_manual_init; do
    nm "$OUT/xml" 2>/dev/null | grep -q "$sym" \
        && echo "  AFL sym OK: $sym" \
        || { echo "FATAL: $OUT/xml is not AFL-instrumented ($sym missing)"; exit 8; }
done
nm "$OUT/xml" 2>/dev/null | grep -qE "__asan_init|__ubsan_handle" \
    && echo "  ASAN/UBSAN runtime OK" \
    || { echo "FATAL: sanitizer runtime missing"; exit 8; }

SEED=$(ls "$WORK/seed_xml_filtered"/* 2>/dev/null | head -1)
if [ -n "${SEED:-}" ]; then
    timeout 60 "$OUT/xml" "$SEED" 2>&1 | tail -2 | sed 's/^/  /'
    echo "  smoke-run rc=${PIPESTATUS[0]} (expect 'Execution successful.')"
fi

ls -la "$OUT" | sed 's/^/  /'
echo "=== BUILD SUCCESS (AFL++ 4.34a; drive with /src/aflplusplus/afl-fuzz) ==="
