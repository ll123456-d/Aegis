#!/bin/bash
# oss-fuzz-build.sh — MuJoCo (mj_parseXMLString + mj_compile) AFL++ backend build
#
# Goal: compile a fuzz target usable by AFL++ 4.34a.
#   - entire library（libmujoco）compiled with instrumentation using afl-clang-fast / afl-clang-fast++
#   - harness.cpp links against /src/aflplusplus/libAFLDriver.a (AFL driver provides main())
#   - ASAN + UBSAN（-fno-sanitize-recover=all）
#
# Environment：gcr.io/oss-fuzz-base/base-builder:latest（Ubuntu 20.04 / clang 22 / AFL++ 4.34a）
#
# resolved build issues：
#   [Round 1] MuJoCo's CMake forcibly appends `-std=c11/-std=c++20` to the mujoco target
#             (C/CXX_EXTENSIONS=OFF) and `-Werror`. Under strict C11, `asm volatile` is
#             Hard error: `-Werror` makes `-Wgcc-compat`/`-Wlanguage-extension-token` warnings hard errors
#             becomes an error (include/mujoco/mjsan.h). Solution: compiler wrapper at the end of the command line
#             append `-std=gnu11/-std=gnu++20 -Wno-error -Wno-gcc-compat
#             -Wno-language-extension-token`, overriding the strict mode and -Werror appended by CMake.
#   [Round 2] Stale CMake cache locked MUJOCO_BUILD_* to default ON, causing simulate/
#             examples/tests/python subdirectory is pulled in, thus pulling glfw（missing wayland-scanner
#             error）、eigen、absl。Solution：before configure rm -rf build directory。
#   [Round 3] no `file` command in the container causes the final verification step to exit 127（the artifact itself already succeeded）。
#             Remove file, use ls to verify instead.
#   [Round 4] Some MJCF seeds (empty/simple models) in the seed corpus trigger MuJoCo UBSAN trap
#             （Under SIGILL，UBSAN -fno-sanitize-recover=all, does not print; directly ud2）。
#             If seeds are mixed in, afl-fuzz startup dry-run will report crash. Solution: when building, for each
#             Run candidate seeds once with timeout, and filter out files with non-zero exit codes.
set -e
set -u

# ---------- AFL++ environment (version-matched: binary instrumented by AFL++ 4.34a) ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# ---------- Path (OSS-Fuzz convention variables, injected in container) ----------
SRC=${SRC:-/src}
OUT=${OUT:-/out}
WORK=${WORK:-/work}
PROJ=/src/mujoco
HARNESS=/src/task/harness.cpp
TARGET_NAME=mujoco_xml_fuzzer

mkdir -p "$WORK" "$OUT"
echo "[*] AFL_PATH=$AFL_PATH"
echo "[*] LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
ls -la "$LIB_FUZZING_ENGINE"

# ---------- Generate AFL++ compiler wrapper (fix MuJoCo -std strict mode + -Werror) ----------
WRAP_C="$WORK/afl-cc-wrap"
WRAP_CXX="$WORK/afl-cxx-wrap"
for spec in "C:$WRAP_C:/src/aflplusplus/afl-clang-fast" "CXX:$WRAP_CXX:/src/aflplusplus/afl-clang-fast++"; do
  kind="${spec%%:*}"; rest="${spec#*:}"; path="${rest%%:*}"; real="${rest#*:}"
  if [ "$kind" = "CXX" ]; then
    std_opt="-std=gnu++20"
  else
    std_opt="-std=gnu11"
  fi
  cat > "$path" <<EOF
#!/bin/bash
# AFL++ wrapper ($kind): append GNU standard at end of command + disable -Werror (override CMake's strict mode / -Werror)
exec "$real" "\$@" $std_opt -Wno-error -Wno-gcc-compat -Wno-language-extension-token
EOF
  chmod +x "$path"
done
export CC="$WRAP_C"
export CXX="$WRAP_CXX"
echo "[*] CC=$CC  CXX=$CXX"

# ---------- 1. CMake configuration: full-library AFL++ instrumentation + ASAN/UBSAN ----------
cd "$PROJ"
# Clear stale CMake cache: old cache locks MUJOCO_BUILD_* to default ON,
# Causes simulate/examples/tests/python to be pulled in and pulls glfw/eigen/absl.
rm -rf "$WORK/mujoco-build"
echo "[*] CMake configure mujoco (AFL++ instrumented)..."
cmake -S "$PROJ" -B "$WORK/mujoco-build" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_BUILD_TYPE=Release \
  -DMUJOCO_BUILD_EXAMPLES=OFF \
  -DMUJOCO_BUILD_SIMULATE=OFF \
  -DMUJOCO_BUILD_STUDIO=OFF \
  -DMUJOCO_BUILD_TESTS=OFF \
  -DMUJOCO_TEST_PYTHON_UTIL=OFF \
  -DMUJOCO_WITH_USD=OFF \
  -DMUJOCO_ENABLE_LTO=OFF \
  -DMUJOCO_ENABLE_AVX=OFF \
  -DMUJOCO_ENABLE_AVX_INTRINSICS=OFF

# ---------- 2. Build libmujoco ----------
echo "[*] Building libmujoco (AFL++ instrumented)..."
cmake --build "$WORK/mujoco-build" -j"$(nproc)" --target mujoco

# Locate libmujoco shared library
MUJOCO_LIB=$(find "$WORK/mujoco-build" -name 'libmujoco.so*' -type f | head -1)
if [ -z "$MUJOCO_LIB" ]; then
  echo "[!] ERROR: libmujoco.so not found in $WORK/mujoco-build" >&2
  exit 1
fi
echo "[*] Found libmujoco: $MUJOCO_LIB"

# ---------- 3. Compile and link fuzz target ----------
echo "[*] Building fuzz target: $TARGET_NAME ..."
mkdir -p "$OUT/lib"
# Copy libmujoco.so* (including soname symlinks) to OUT/lib, together with -rpath $ORIGIN/lib
for l in "$WORK"/mujoco-build/lib/libmujoco.so*; do
  [ -e "$l" ] && cp -L "$l" "$OUT/lib/" || true
done
ls -la "$OUT/lib/"

"$CXX" $CXXFLAGS -std=gnu++20 -I"$PROJ/include" \
  "$HARNESS" \
  -L"$OUT/lib" -lmujoco \
  -Wl,-rpath,'$ORIGIN/lib' \
  "$LIB_FUZZING_ENGINE" \
  -pthread -ldl -lm \
  -o "$OUT/$TARGET_NAME"

echo "[*] Fuzz target linked: $OUT/$TARGET_NAME"
ls -la "$OUT/$TARGET_NAME"

# ---------- 4. Seed corpus (filter out inputs that trigger UBSAN trap) ----------
SEED_CAND="$WORK/seeds-cand"
SEED_DIR="$WORK/seeds"
rm -rf "$SEED_CAND" "$SEED_DIR"
mkdir -p "$SEED_CAND" "$SEED_DIR"
# Candidate: small MJCF XML from MuJoCo's bundled models
find "$PROJ/model" -name '*.xml' -size -64k 2>/dev/null | head -200 > "$WORK/seedlist.txt"
while read -r f; do
  cp "$f" "$SEED_CAND/$(basename "$f")" 2>/dev/null || true
done < "$WORK/seedlist.txt"
echo "[*] Candidate seeds: $(ls "$SEED_CAND" | wc -l)"
# Run fuzz target for each candidate, keep those with exit code 0 (exclude UBSAN trap / crash inputs)
k=0
for f in "$SEED_CAND"/*; do
  [ -e "$f" ] || continue
  if LD_LIBRARY_PATH="$OUT/lib" timeout 8 "$OUT/$TARGET_NAME" "$f" >/dev/null 2>&1; then
    cp "$f" "$SEED_DIR/$(basename "$f")"
    k=$((k+1))
  fi
done
# fallback：ensure at least one safe seed
if [ "$k" -eq 0 ]; then
  printf '<mujoco><worldbody/></mujoco>\n' > "$SEED_DIR/safe.xml"
  k=1
fi
echo "[*] Clean seeds: $k"
(cd "$SEED_DIR" && zip -q "$OUT/${TARGET_NAME}_seed_corpus.zip" *) 2>/dev/null || \
  python3 -c "import zipfile,glob,os; z=zipfile.ZipFile('$OUT/${TARGET_NAME}_seed_corpus.zip','w'); [z.write(f, os.path.basename(f)) for f in glob.glob('$SEED_DIR/*')]; z.close()"
ls -la "$OUT/${TARGET_NAME}_seed_corpus.zip"

echo "[+] BUILD SUCCESS"
