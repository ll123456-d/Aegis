#!/bin/bash
###############################################################################
# oss-fuzz-build.sh -- libfyaml (fy_document_build_from_string harness)
#
# Backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanitize: ASAN + UBSAN
# Image   : gcr.io/oss-fuzz-base/base-builder:latest
#
# Version-matched driver: the produced binaries are instrumented by AFL++ 4.34a
# that ships inside the base-builder image at /src/aflplusplus.  The Fuzz Agent
# MUST run them with the SAME driver:  /src/aflplusplus/afl-fuzz
# (NOT /usr/bin/afl-fuzz, which on this host is an older 4.00c build and is not
#  version-matched with the instrumentation baked into these binaries.)
#
# Layout assumed when this script is executed inside the container:
#   /src/aflplusplus      - AFL++ 4.34a toolchain, provided by the image
#   /src/libfyaml         - the libfyaml source tree (bind-mounted, NOT /src
#                           itself, so that the image's /src/aflplusplus is not
#                           shadowed by the source mount)
#   /taskws/harness.c     - the fuzz harness produced by the Harness Agent
#   /out                  - build output directory (bind-mounted)
#
# $SRC is /src in the base-builder image.  The script auto-detects the project
# root so it also works if the source tree is mounted directly at /src.
###############################################################################

set -u

# --------------------------------------------------------------------------
# 1. Toolchain: AFL++ 4.34a, keep it in front so nothing shadows it
# --------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL++ driver: supplies main() for the LLVMFuzzerTestOneInput harness
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep the bundled AFL++ unshadowed (some images put an older afl in /usr/bin)
hash -r 2>/dev/null || true

: "${OUT:=/out}"
: "${WORK:=/work}"
: "${SRC:=/src}"

# --------------------------------------------------------------------------
# 2. Locate the project root and the harness
# --------------------------------------------------------------------------
if [ -f "$SRC/libfyaml/CMakeLists.txt" ]; then
    PROJECT="$SRC/libfyaml"
elif [ -f "$SRC/CMakeLists.txt" ]; then
    PROJECT="$SRC"
else
    echo "ERROR: cannot locate libfyaml project root under $SRC" >&2
    exit 1
fi

HARNESS=""
for cand in "$SRC/harness.c" "/taskws/harness.c" "$(dirname "$PROJECT")/harness.c" \
            "$PROJECT/harness.c" "$WORK/harness.c"; do
    if [ -f "$cand" ]; then
        HARNESS="$cand"
        break
    fi
done

if [ -z "$HARNESS" ]; then
    echo "ERROR: harness.c not found (looked in $SRC, /taskws, $(dirname "$PROJECT"))" >&2
    exit 1
fi

echo "=== libfyaml AFL++ build ==="
echo "PROJECT        = $PROJECT"
echo "HARNESS        = $HARNESS"
echo "CC             = $CC"
echo "CFLAGS         = $CFLAGS"
echo "LIB_FUZZING_ENGINE = $LIB_FUZZING_ENGINE"
"$CC" --version | head -1 || true
ls -la /src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT" "$WORK"

# --------------------------------------------------------------------------
# 3. Build libfyaml as a static library, instrumented with AFL++ + ASAN/UBSAN
#    BUILD_SHARED_LIBS=OFF keeps everything static; the `fyaml_static` target
#    always exists.  CMAKE_BUILD_TYPE=Debug keeps assert() enabled (the
#    harness report shows a real bug - assert(fyn_key) in
#    fy_parse_document_load_mapping() - that only fires on assert-enabled
#    builds), while CMAKE_C_FLAGS_DEBUG pins the optimisation level to -O1
#    so Debug's default -O0 does not win over the OSS-Fuzz CFLAGS.
# --------------------------------------------------------------------------
BUILD_DIR="$WORK/libfyaml-build"
rm -rf "$BUILD_DIR"

cmake -S "$PROJECT" -B "$BUILD_DIR" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_C_FLAGS_DEBUG="-O1 -g" \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_TESTING=OFF \
    -DENABLE_NETWORK=OFF \
    -DENABLE_LIBCLANG=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON

make -C "$BUILD_DIR" fyaml_static -j"$(nproc)"

LIBF="$BUILD_DIR/libfyaml_static.a"
if [ ! -f "$LIBF" ]; then
    echo "ERROR: libfyaml_static.a was not produced" >&2
    exit 1
fi
echo "static library: $LIBF"

# --------------------------------------------------------------------------
# 4. Compile + link the fuzz target
#    The harness is C (including <libfyaml.h> from C++ fails inside the
#    library header: libfyaml-atomics.h uses an undeclared __ptr identifier in
#    its atomic fallback macro), so it is compiled with afl-clang-fast.
# --------------------------------------------------------------------------
TARGET="$OUT/fy_document_build_from_string_fuzzer"

"$CC" $CFLAGS \
    -I"$PROJECT/include" \
    "$HARNESS" \
    "$LIBF" \
    "$LIB_FUZZING_ENGINE" \
    -o "$TARGET" \
    -lm -lpthread

echo "built: $TARGET"
ls -la "$TARGET"

# Sanity check: the binary must be an AFL-instrumented executable.
if command -v strings >/dev/null 2>&1; then
    if strings "$TARGET" | grep -q "__afl_area_ptr\|__afl_prev_loc"; then
        echo "AFL++ instrumentation: OK"
    else
        echo "WARNING: no AFL++ instrumentation markers found in $TARGET" >&2
    fi
fi

# --------------------------------------------------------------------------
# 5. Seed corpus: the in-tree *.yaml files (harness layout = YAML payload +
#    trailing flag-selector byte, so a raw .yaml file is directly usable).
# --------------------------------------------------------------------------
SEED_ZIP="$OUT/fy_document_build_from_string_fuzzer_seed_corpus.zip"
python3 - "$PROJECT" "$SEED_ZIP" <<'PY' || true
import os, sys, zipfile
project, outzip = sys.argv[1], sys.argv[2]
n = 0
with zipfile.ZipFile(outzip, "w", zipfile.ZIP_DEFLATED) as z:
    for root, _dirs, files in os.walk(project):
        for f in files:
            if not f.endswith((".yaml", ".yml")):
                continue
            p = os.path.join(root, f)
            try:
                if os.path.getsize(p) > 200000:
                    continue
                arc = "%06d_%s" % (n, f)
                z.write(p, arc)
                n += 1
            except OSError:
                pass
print("seed corpus entries: %d -> %s" % (n, outzip))
PY

echo "=== build finished ==="
ls -la "$OUT"
