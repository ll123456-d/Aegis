#!/bin/bash -eu
# OSS-Fuzz / Aegis build script for vgmstream (libvgmstream)
# Backend: AFL++ (afl-clang-fast + libAFLDriver.a) with ASAN + UBSAN
#
# Container layout:
#   $SRC      -> project checkout (vgmstream tree; harness.c sits at its root)
#   $SRC/src  -> libvgmstream sources (base/ coding/ layout/ meta/ util/)
#   $WORK     -> scratch build dir
#   $OUT      -> fuzz binaries
#
# Run with:
#   docker run --rm \
#     -v <SOURCE>:/src -v /src/aflplusplus:/src/aflplusplus:ro \
#     -v <OUT_DIR>:/out gcr.io/oss-fuzz-base/base-builder:latest \
#     bash -c 'export SRC=/src OUT=/out WORK=/work; mkdir -p /work /out; bash /src/oss-fuzz-build.sh'
#
# IMPORTANT: /src/aflplusplus MUST be bind-mounted back into the container, otherwise
# the project checkout mounted at /src shadows the AFL++ toolchain that ships inside
# the image and afl-clang-fast / libAFLDriver.a disappear.

echo "=== vgmstream oss-fuzz build (AFL++ backend) ==="

# --------------------------------------------------------------------------
# 1. AFL++ toolchain (bundled in the base-builder image at /src/aflplusplus)
# --------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Sanitizers: ASAN + UBSAN, abort on the first finding.
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL_UBSAN_VERBOSE=1 is REQUIRED. Without it afl-cc injects
# -fsanitize-trap=undefined, which turns every UBSAN hit into a bare SIGILL with no
# diagnostic output at all (unusable for triage). With it, afl-cc injects
# -fno-sanitize-recover=undefined and UBSAN prints a proper "runtime error: ..."
# report before aborting.
export AFL_UBSAN_VERBOSE=1

# Two UBSAN sub-checks are disabled on purpose; everything else stays on:
#
#  -fno-sanitize=function
#     vgmstream's STREAMFILE vtable deliberately stores callbacks taking a derived
#     pointer type (e.g. api_read(API_STREAMFILE*, ...)) into fields declared with the
#     base type (STREAMFILE*). That is an ABI-identical downcast and is the intended
#     design, but clang's "function" check fires on it for every single input.
#
#  -fno-sanitize=signed-integer-overflow
#     Two format parsers perform a signed multiply in their very first "checks" line,
#     before any magic/extension test, so it fires on ~88% of all inputs during the
#     569-parser dispatch loop and aborts before the remaining parsers are reached:
#       src/meta/mjh_mjb.c:16   read_s32le(0x00,sf) * 0x40 + 0x40 != get_streamfile_size(sf)
#       src/meta/smh_smc.c:16   (same idiom)
#       src/meta/rage_aud.c:166, src/meta/ngc_ssm.c:20, src/meta/vas_kceo.c:35
#     Keeping this check would make the fuzzer abort on nearly every input and destroy
#     coverage of the rest of the format registry, so it is disabled here. All memory
#     safety checks (bounds, object-size, alignment, null, pointer-overflow, shift,
#     vla-bound, unreachable, enum, bool, float-cast-overflow, divide-by-zero) stay on.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function -fno-sanitize=signed-integer-overflow"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function -fno-sanitize=signed-integer-overflow"

# libAFLDriver.a provides main() and drives LLVMFuzzerTestOneInput
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

export AFL_QUIET=1

echo "CC=$CC"
$CC --version | head -1
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
test -x "$CC" || { echo "FATAL: $CC not found (is /src/aflplusplus bind-mounted?)"; exit 1; }
test -f "$LIB_FUZZING_ENGINE" || { echo "FATAL: $LIB_FUZZING_ENGINE not found"; exit 1; }

# --------------------------------------------------------------------------
# 2. Build the vgmstream static library (all .c under $SRC/src, recursively)
# --------------------------------------------------------------------------
export INCFLAGS="-I$SRC/src -I$SRC/src/base -I$SRC/src/coding -I$SRC/src/layout -I$SRC/src/meta -I$SRC/src/util -I$SRC/ext_includes"

# Only bundled (in-tree) codecs are enabled. External deps (libvorbis, libmpg123,
# FFmpeg, libspeex, libcelt, fdk-aac, mp4v2) are not present in the base image and
# are left disabled; all of their call sites are #ifdef-guarded.
export DEFINES="-DVGM_LOG_OUTPUT -DVGM_USE_ATRAC9 -DVGM_USE_G719 -DVGM_USE_G7221"

# Diagnostics that clang 22 promotes to errors on this older C codebase.
# (The base image's $CFLAGS already carries -Wno-error=... for most of these;
#  they are repeated here so the script also works with a plain clang.)
export WARNFLAGS="-Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-function-pointer-types -Wno-implicit-int -Wno-parentheses-equality -Wno-shift-negative-value -Wno-unused-function -Wno-header-guard -Wno-unknown-warning-option -Wno-deprecated-declarations"

mkdir -p "$WORK/obj"

BUILD_ONE="$WORK/build_one.sh"
cat > "$BUILD_ONE" <<'EOS'
#!/bin/bash -eu
f="$1"
obj="$2"
"$CC" $CFLAGS $WARNFLAGS $DEFINES $INCFLAGS -c "$f" -o "$obj"
EOS
chmod +x "$BUILD_ONE"

# Object name derived from the path relative to $SRC so nothing collides.
find "$SRC/src" -name '*.c' | sort > "$WORK/srcs.txt"
N_SRC=$(wc -l < "$WORK/srcs.txt")
echo "compiling $N_SRC source files"

: > "$WORK/objs.txt"
while IFS= read -r f; do
    rel="${f#$SRC/}"
    obj="$WORK/obj/$(echo "$rel" | tr '/' '_').o"
    printf '%s %s\n' "$f" "$obj" >> "$WORK/objs.txt"
done < "$WORK/srcs.txt"

# Parallel compile (two args per invocation); fail the whole build if any TU fails.
set +e
xargs -P "$(nproc)" -n 2 -a "$WORK/objs.txt" "$BUILD_ONE" > "$WORK/build.log" 2>&1
RC=$?
set -e

if [ "$RC" -ne 0 ]; then
    echo "=== COMPILE FAILURES (exit $RC) ==="
    grep -E "error:|fatal error:" "$WORK/build.log" | sort -u | head -n 60
    exit 1
fi
echo "compiled $N_SRC translation units OK"

# --------------------------------------------------------------------------
# 3. Archive the static library
# --------------------------------------------------------------------------
awk '{print $2}' "$WORK/objs.txt" > "$WORK/objlist.txt"
ar crs "$WORK/libvgmstream.a" $(cat "$WORK/objlist.txt")
echo "built $WORK/libvgmstream.a ($(stat -c%s "$WORK/libvgmstream.a") bytes)"

# --------------------------------------------------------------------------
# 4. Build the fuzz target (harness.c + libvgmstream.a + libAFLDriver.a)
# --------------------------------------------------------------------------
# harness.c normally sits at the root of $SRC; also accept an externally
# mounted harness directory ($HARNESS_DIR / /harness) as a fallback.
HARNESS=""
for cand in "$SRC/harness.c" "${HARNESS_DIR:-/nonexistent}/harness.c" /harness/harness.c; do
    if [ -f "$cand" ]; then HARNESS="$cand"; break; fi
done
test -n "$HARNESS" || { echo "FATAL: harness.c not found"; exit 1; }
echo "harness: $HARNESS"

mkdir -p "$OUT"
"$CC" $CFLAGS $WARNFLAGS $DEFINES -I"$SRC/src" \
    "$HARNESS" \
    "$WORK/libvgmstream.a" \
    "$LIB_FUZZING_ENGINE" \
    -lm -lpthread \
    -o "$OUT/vgmstream_fuzzer"

ln -sf vgmstream_fuzzer "$OUT/fuzzer"

echo "=== fuzz targets ==="
ls -la "$OUT"
echo "=== build done ==="
