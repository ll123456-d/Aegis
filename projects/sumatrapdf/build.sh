#!/bin/bash
# oss-fuzz-build.sh — SumatraPDF EngineMupdf fuzz target (AFL++ backend)
# Task: ffe088819ef243cf
# Target: EngineBase* CreateEngineMupdfFromData(Str data, Str nameHint, PasswordUI* pwdUI)
# Builds all dependency static libs with afl-clang-fast instrumentation, then
# compiles the engine sources + harness and links against libAFLDriver.a.
set -euo pipefail

echo "================================================================"
echo " SumatraPDF EngineMupdf AFL++ build"
echo " CC=$CC CXX=$CXX OUT=$OUT"
echo "================================================================"

# ---- 1. AFL++ toolchain environment ----
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# Keep OSS-Fuzz base flags, and append ASAN+UBSAN (no recovery, to facilitate immediate crash localization during fuzzing)
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"

# ---- 2. bun runtime (used to run the project's own Linux dependency build script) ----
if [ ! -x /src/.bun/bin/bun ]; then
  echo "[*] Installing bun (persisted under /src/.bun)..."
  export HOME=/src
  curl -fsSL https://bun.sh/install | bash
fi
export HOME=/src
export PATH=/src/.bun/bin:$PATH
echo "[*] bun: $(bun --version)"

# ---- 3. Make the project build script pick afl-clang-fast ----
mkdir -p /src/aflbin
ln -sf /src/aflplusplus/afl-clang-fast   /src/aflbin/clang
ln -sf /src/aflplusplus/afl-clang-fast++ /src/aflbin/clang++
export PATH=/src/aflbin:$PATH

# ---- 4. Modify cmd/helper/linux-build.ts: build dependencies only, skip the rest ----
python3 - <<'PYEOF'
p = "/src/cmd/helper/linux-build.ts"
s = open(p, encoding="utf-8").read()
if "fuzz-build: skip" not in s:
    for fn in ["buildTestUtil", "compilePortableSources", "buildGtk4KeyboardHelp", "buildTestEngines"]:
        s = s.replace(f"await {fn}(", f"// fuzz-build: skip\n  if (false) await {fn}(")
    open(p, "w", encoding="utf-8").write(s)
    print("[*] linux-build.ts: skipped non-essential steps")
else:
    print("[*] linux-build.ts already patched")
PYEOF

# ---- 5. Build all dependency static libraries (AFL++ instrumentation + ASAN/UBSAN) ----
cd /src
echo "[*] Building dependency libraries (afl-clang-fast + ASAN + UBSAN)..."
bun cmd/build.ts -linux -asan 2>&1 | tail -40
echo "[*] Dependency libraries done:"
ls -la /src/out/linux-asan64/lib/*.a

# ---- 6. Compile engine sources + GlobalPrefs + harness (afl-clang-fast++ instrumentation) ----
OBJDIR=/src/out/linux-asan64/obj/engine_mupdf_fuzzer
mkdir -p "$OBJDIR"

ENGINE_SOURCES=(
  src/base/GuessFileType.cpp
  src/DocProperties.cpp
  src/EbookDoc.cpp
  src/EngineBase.cpp
  src/EngineDjvuDec.cpp
  src/EngineImages.cpp
  src/EngineMupdf.cpp
  src/ImageReader.cpp
  src/ImageReader_posix.cpp
  src/GumboHtmlParser.cpp
  src/GumboHelpers.cpp
  src/MobiDoc.cpp
  src/PalmDbReader.cpp
  src/PdfCadDetect.cpp
  src/PdfCadEnhanceDevice.cpp
  src/PdfDarkModeNoOp.cpp
  src/TreeModel.cpp
  src/GlobalPrefs.cpp
)

# Keep consistent with buildTestEngines / compilePortableSources in linux-build.ts:
#   -O0 -g -DASAN_BUILD -DDEBUG,C++23,-fno-rtti -fno-exceptions.
CPPFLAGS_ENG=(-O0 -g -DASAN_BUILD -DDEBUG \
  -Isrc -Iext/djvudec -Iext/mupdf/include -Iext/mupdf/generated \
  -fsanitize=address -fno-omit-frame-pointer \
  -w -std=c++23 -fno-rtti -fno-exceptions -D__GXX_TYPEINFO_EQUALITY_INLINE=1)

echo "[*] Compiling engine sources with $CXX ..."
for src in "${ENGINE_SOURCES[@]}"; do
  name=$(echo "$src" | tr '/' '_')
  name=${name%.cpp}
  obj="$OBJDIR/$name.o"
  if [ -f "$obj" ]; then continue; fi
  echo "  [engine] $src"
  "$CXX" "${CPPFLAGS_ENG[@]}" -c "$src" -o "$obj"
done

echo "[*] Compiling harness.cpp ..."
"$CXX" "${CPPFLAGS_ENG[@]}" -c /src/harness.cpp -o "$OBJDIR/harness.o"

# ---- 7. Link fuzz target ----
echo "[*] Linking fuzz target..."
LIBDIR=/src/out/linux-asan64/lib
"$CXX" -o "$OUT/engine_mupdf_fuzzer" \
  -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
  "$OBJDIR/harness.o" \
  "$OBJDIR/src_base_GuessFileType.o" \
  "$OBJDIR/src_DocProperties.o" \
  "$OBJDIR/src_EbookDoc.o" \
  "$OBJDIR/src_EngineBase.o" \
  "$OBJDIR/src_EngineDjvuDec.o" \
  "$OBJDIR/src_EngineImages.o" \
  "$OBJDIR/src_EngineMupdf.o" \
  "$OBJDIR/src_ImageReader.o" \
  "$OBJDIR/src_ImageReader_posix.o" \
  "$OBJDIR/src_GumboHtmlParser.o" \
  "$OBJDIR/src_GumboHelpers.o" \
  "$OBJDIR/src_MobiDoc.o" \
  "$OBJDIR/src_PalmDbReader.o" \
  "$OBJDIR/src_PdfCadDetect.o" \
  "$OBJDIR/src_PdfCadEnhanceDevice.o" \
  "$OBJDIR/src_PdfDarkModeNoOp.o" \
  "$OBJDIR/src_TreeModel.o" \
  "$OBJDIR/src_GlobalPrefs.o" \
  -Wl,--start-group \
  "$LIBDIR/libbase.a" \
  "$LIBDIR/libmupdf.a" \
  "$LIBDIR/liba-gumbo.a" \
  "$LIBDIR/libcmark-gfm.a" \
  "$LIBDIR/liba-mujs.a" \
  "$LIBDIR/liba-extract.a" \
  "$LIBDIR/libharfbuzz.a" \
  "$LIBDIR/libfreetype.a" \
  "$LIBDIR/libbrotli.a" \
  "$LIBDIR/liblcms2.a" \
  "$LIBDIR/liba-openjpeg.a" \
  "$LIBDIR/liba-jbig2dec.a" \
  "$LIBDIR/liblibjpeg-turbo.a" \
  "$LIBDIR/libdjvudec.a" \
  "$LIBDIR/liblibarchive.a" \
  "$LIBDIR/liba-zlib.a" \
  -Wl,--end-group \
  -lcrypto -lpthread -ldl -lm \
  /src/aflplusplus/libAFLDriver.a

echo "[*] Verifying fuzz target..."
ls -la "$OUT/engine_mupdf_fuzzer"
set +e
printf '%%PDF-1.4 test' | "$OUT/engine_mupdf_fuzzer" >/dev/null 2>&1
set -e
echo "[*] Build complete: $OUT/engine_mupdf_fuzzer"
