#!/bin/bash -eux
# =============================================================================
# oss-fuzz-build.sh  --  LVGL binary-font loader fuzz target (AFL++ backend)
#
# Target: lv_font_t * lv_binfont_create_from_buffer(void *buffer, uint32_t size)
#         src/font/binfont_loader/lv_binfont_loader.c:172
#
# Strategy
#   * instrument with AFL++ (afl-clang-fast) + ASan + UBSan
#   * compile the whole LVGL src/ tree (options are gated by #if in each TU)
#     into a static archive, then link the LLVMFuzzerTestOneInput harness
#     against the AFL++ driver (/src/aflplusplus/libAFLDriver.a, provides main)
#   * the original source tree is never modified: it is copied to $WORK and the
#     one upstream compile error is fixed in the copy (see STEP 3b)
# =============================================================================

# -----------------------------------------------------------------------------
# 1. Toolchain: AFL++ 4.34a from the base-builder image (baked at /src/aflplusplus)
# -----------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# By default AFL++ injects -fsanitize-trap=undefined, so every UBSan finding
# becomes a bare SIGILL with no diagnostic.  AFL_UBSAN_VERBOSE=1 makes afl-cc
# emit -fno-sanitize-recover=undefined instead: the target still aborts (so
# afl-fuzz still records a crash) but the "runtime error: ..." message and the
# source location are printed, which makes triage possible.
export AFL_UBSAN_VERBOSE=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep AFL++ quiet / deterministic inside the build container.
export AFL_NO_AFFINITY=1
export AFL_QUIET=1

: "${SRC:=/src}"
: "${WORK:=/work}"
: "${OUT:=/out}"
mkdir -p "$WORK" "$OUT"

# -----------------------------------------------------------------------------
# 2. Locate the LVGL source root.
#    The project may be mounted directly at $SRC (classic oss-fuzz layout) or at
#    a sub-directory such as /src/lvgl so that the image's baked-in
#    /src/aflplusplus toolchain is NOT masked by the source bind mount.
# -----------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT=""
for cand in "$SCRIPT_DIR" "${SRC}" "/src/lvgl" "/src" "$(pwd)"; do
    if [ -n "$cand" ] && [ -f "$cand/lvgl.h" ] && [ -d "$cand/src/font" ]; then
        PROJECT_ROOT="$cand"
        break
    fi
done
if [ -z "$PROJECT_ROOT" ]; then
    echo "FATAL: could not locate the LVGL source root (lvgl.h + src/font)" >&2
    exit 1
fi
echo "==> LVGL project root: $PROJECT_ROOT"

# -----------------------------------------------------------------------------
# 3a. Stage an isolated build copy.
#     The harness and the fuzz lv_conf.h are placed at the root of the copy so
#     that lv_conf_internal.h's __has_include("lv_conf.h") picks the fuzz config
#     up through -I$BUILD_SRC.  Only include/ + src/ are needed to compile.
# -----------------------------------------------------------------------------
BUILD_SRC="$WORK/lvgl_src"
rm -rf "$BUILD_SRC"
mkdir -p "$BUILD_SRC"
cp -a "$PROJECT_ROOT/include" "$BUILD_SRC/"
cp -a "$PROJECT_ROOT/src"     "$BUILD_SRC/"
cp -a "$PROJECT_ROOT/lvgl.h" "$PROJECT_ROOT/lvgl_private.h" "$BUILD_SRC/"

for f in lv_conf.h harness.c fuzz_sanitizer_options.c; do
    if [ -f "$SCRIPT_DIR/$f" ]; then
        cp "$SCRIPT_DIR/$f" "$BUILD_SRC/$f"
    elif [ -f "$PROJECT_ROOT/$f" ]; then
        cp "$PROJECT_ROOT/$f" "$BUILD_SRC/$f"
    else
        echo "FATAL: $f not found (looked in $SCRIPT_DIR and $PROJECT_ROOT)" >&2
        exit 1
    fi
done

# -----------------------------------------------------------------------------
# 3b. Upstream compile fix (applied to the COPY only).
#     src/draw/sw/lv_draw_sw_img.c uses an undeclared identifier `t` in four
#     places -- `max_buf_size(t->target_layer)` -- inside recolor_only() and
#     transform_and_recolor(), both of which already receive the layer as a
#     parameter named `layer` (lv_layer_t *).  max_buf_size() itself takes an
#     `const lv_layer_t *` and reads layer->buf_area / layer->color_format, so
#     the expression is a plain typo for `max_buf_size(layer)`.  Without this
#     fix the TU does not compile and the link then fails on the missing
#     lv_draw_sw_image / lv_draw_sw_layer symbols.
# -----------------------------------------------------------------------------
IMG_SRC="$BUILD_SRC/src/draw/sw/lv_draw_sw_img.c"
if grep -q 'max_buf_size(t->target_layer)' "$IMG_SRC"; then
    sed -i 's/max_buf_size(t->target_layer)/max_buf_size(layer)/g' "$IMG_SRC"
    echo "==> patched lv_draw_sw_img.c (t->target_layer -> layer)"
fi

INCLUDES="-I$BUILD_SRC -I$BUILD_SRC/src"

# -----------------------------------------------------------------------------
# 4. Compile every LVGL translation unit into a static archive.
#    Each file is guarded by #if LV_USE_xxx, so compiling the whole tree is safe
#    and keeps the build independent of the option matrix.
# -----------------------------------------------------------------------------
OBJ_DIR="$WORK/lvgl_obj"
rm -rf "$OBJ_DIR"
mkdir -p "$OBJ_DIR"

find "$BUILD_SRC/src" -name '*.c' -print > "$WORK/lvgl_sources.txt"
echo "==> compiling $(wc -l < "$WORK/lvgl_sources.txt") translation units"

compile_one() {
    src_file="$1"
    obj="$OBJ_DIR/$(echo "$src_file" | sed 's|/|_|g').o"
    err="$obj.log"
    if ! $CC $CFLAGS $INCLUDES -c "$src_file" -o "$obj" >"$err" 2>&1; then
        echo "FAILED: $src_file" >> "$OBJ_DIR/../compile_failures.txt"
        cat "$err" >> "$OBJ_DIR/../compile_failures.txt"
    fi
    rm -f "$err"
}
export -f compile_one
export CC CFLAGS INCLUDES OBJ_DIR

rm -f "$WORK/compile_failures.txt"
xargs -a "$WORK/lvgl_sources.txt" -d '\n' -P "$(nproc)" -I {} bash -c 'compile_one "$@"' _ {}

if [ -s "$WORK/compile_failures.txt" ]; then
    echo "FATAL: translation unit compile failures:" >&2
    head -60 "$WORK/compile_failures.txt" >&2
    exit 1
fi

OBJ_COUNT=$(ls "$OBJ_DIR"/*.o | wc -l)
echo "==> $OBJ_COUNT objects compiled cleanly"
ar rcs "$WORK/liblvgl.a" "$OBJ_DIR"/*.o
echo "==> liblvgl.a: $(stat -c%s "$WORK/liblvgl.a") bytes"

# -----------------------------------------------------------------------------
# 5. Link the fuzz target.
#    $LIB_FUZZING_ENGINE == /src/aflplusplus/libAFLDriver.a supplies main().
#    fuzz_sanitizer_options.c provides __asan_default_options /
#    __ubsan_default_options so both sanitizers abort() (SIGABRT) instead of
#    _exit(1) -- afl-fuzz only records crashes that die from a signal.
# -----------------------------------------------------------------------------
$CC $CFLAGS $INCLUDES \
    "$BUILD_SRC/harness.c" \
    "$BUILD_SRC/fuzz_sanitizer_options.c" \
    "$WORK/liblvgl.a" \
    "$LIB_FUZZING_ENGINE" \
    -lm -o "$OUT/lvgl_binfont_fuzzer"

echo "==> built $OUT/lvgl_binfont_fuzzer"
ls -l "$OUT"
