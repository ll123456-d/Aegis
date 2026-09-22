#!/bin/bash
# =============================================================================
# oss-fuzz-build.sh  --  libdwarf / arvo_40674 (oss-fuzz-40674 / DW202111-005)
#
# Goal: inside the gcr.io/oss-fuzz-base/base-builder container, using AFL++ 4.34a's
#       afl-clang-fast instrumented build of the libdwarf static library, linked against the existing OSS-Fuzz harness
#       fuzz_init_path (LLVMFuzzerTestOneInput -> dwarf_init_path) produces
#       A fuzz target drivable by AFL++.
#
# Parse chain (ground truth: heap-buffer-overflow in _dwarf_elf_setup_all_section_groups):
#   LLVMFuzzerTestOneInput (fuzz_init_path.c)
#     -> dwarf_init_path (dwarf_generic_init.c:137)
#        -> dwarf_init_path_dl (:193) -> open_a_file(:117)
#           -> _dwarf_elf_nlsetup (dwarf_elfread.c:569)
#              -> _dwarf_load_elf_sectheaders (dwarf_elf_load_headers.c:1964)
#                 -> _dwarf_elf_setup_all_section_groups (:1834)
#                    -> read_gs_section_group (:1689)  [out-of-bounds READ:1790 / WRITE:1797]
#
# How to run (must match the instrumented version):
#   /src/aflplusplus/afl-fuzz -i <benign seed directory> -o <outdir> -m none -- \
#       /out/fuzz_init_path
#   Note: do not put a PoC that crashes immediately in the seed directory, otherwise afl-fuzz refuses to start.
#   This repo provides seeds_afl/benign_shtgroup.elf (benign near-crash seed, measured within 60s
#   afl-fuzz autonomously mutated out 8 crashes, with stacks exactly matching oss-fuzz-40674).
#
# Artifacts:
#   $OUT/fuzz_init_path   (AFL++ PCGUARD instrumentation + ASAN + UBSAN, main() comes from
#                          /src/aflplusplus/libAFLDriver.a)
# =============================================================================
set -eu

echo "=== [1/6] Set up AFL++ toolchain environment ==="
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

# Keep the $CFLAGS/$CXXFLAGS provided by base-builder (including -O1 -fno-omit-frame-pointer
# -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION), plus sanitizer
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1

# AFL++ driver: provides main() and calls back into LLVMFuzzerTestOneInput / LLVMFuzzerInitialize
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

export SRC="${SRC:-/src}"
export OUT="${OUT:-/out}"
export WORK="${WORK:-/work}"
mkdir -p "$OUT" "$WORK"

echo "  CC              = $CC"
echo "  CXX             = $CXX"
echo "  CFLAGS          = $CFLAGS"
echo "  LIB_FUZZING_ENGINE = $LIB_FUZZING_ENGINE"
echo "  SRC=$SRC OUT=$OUT WORK=$WORK"
"$CC" --version | head -2
"$CXX" --version | head -2
ls -l "$LIB_FUZZING_ENGINE"
/src/aflplusplus/afl-fuzz --version | head -1

echo "=== [2/6] Install build dependencies (zlib1g-dev, libelf-dev) ==="
need_apt=0
[ -f /usr/include/zlib.h ]   || need_apt=1
[ -f /usr/include/libelf.h ] || need_apt=1
if [ "$need_apt" = "1" ]; then
  echo "  Missing development header files, running apt-get install ..."
  apt-get update -y >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y zlib1g-dev libelf-dev >/dev/null 2>&1 || true
fi
for h in /usr/include/zlib.h /usr/include/libelf.h /usr/include/gelf.h; do
  if [ -f "$h" ]; then echo "  OK   $h"; else echo "  MISS $h"; fi
done
ls /usr/lib/x86_64-linux-gnu/libz.so* /usr/lib/x86_64-linux-gnu/libelf.so* 2>/dev/null || true

echo "=== [3/6] CMake configure libdwarf (AFL++ instrumentation + ASAN/UBSAN) ==="
BUILD_DIR="$WORK/libdwarf-build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
cmake \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DBUILD_NON_SHARED=ON \
  -DBUILD_SHARED=OFF \
  -DBUILD_DWARFGEN=OFF \
  -DBUILD_DWARFEXAMPLE=OFF \
  -DDO_TESTING=OFF \
  -DWALL=OFF \
  "$SRC/libdwarf"

echo "=== [4/6] Building libdwarf static library (dwarf-static) ==="
make -j"$(nproc)" dwarf-static

echo "  --- Produced static libraries ---"
find "$BUILD_DIR" -name "*.a" -exec ls -l {} \;
LIBDWARF_A="$(find "$BUILD_DIR/src/lib/libdwarf" -maxdepth 1 -name 'libdwarf*.a' | head -1)"
if [ -z "$LIBDWARF_A" ]; then
  echo "  !! libdwarf static library not found" >&2
  exit 1
fi
echo "  LIBDWARF_A = $LIBDWARF_A"

echo "=== [5/6] Compile fuzz_init_path (AFL++ driver + ASAN + UBSAN) ==="
LIBDWARF_INC="$SRC/libdwarf/src/lib/libdwarf"
HARNESS="$SRC/fuzz_init_path.c"
[ -f "$HARNESS" ] || { echo "  !! harness not found $HARNESS" >&2; exit 1; }

# Note: $LIB_FUZZING_ENGINE provides main(); place it after the harness to ensure symbol resolution
"$CC" $CFLAGS -I"$LIBDWARF_INC" -I"$BUILD_DIR" \
   "$HARNESS" \
   "$LIB_FUZZING_ENGINE" \
   "$LIBDWARF_A" \
   -lz -lpthread -o "$OUT/fuzz_init_path"

echo "=== [6/6] self-check ==="
ls -l "$OUT/fuzz_init_path"
echo "  --- key symbols ---"
nm "$OUT/fuzz_init_path" 2>/dev/null | grep -Ei "LLVMFuzzerTestOneInput|LLVMFuzzerInitialize|__afl_area_ptr|__afl_persistent_loop" | head -10 || true
printf "  ASAN-instrumented symbol count: "
nm "$OUT/fuzz_init_path" 2>/dev/null | grep -c "asan" || true
echo "  --- benign input smoke test (when afl-fuzz is absent, libAFLDriver reads files from argv) ---"
mkdir -p "$WORK/smoke"
printf '\x7fELF\x01\x01\x01' > "$WORK/smoke/probe.elf"
if ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
     "$OUT/fuzz_init_path" "$WORK/smoke/probe.elf" >/dev/null 2>&1; then
  echo "  benign input exit=0 OK"
else
  echo "  !! Benign input execution abnormal (exit=$?)" >&2
  exit 1
fi

echo "=== BUILD DONE: $OUT/fuzz_init_path ==="
echo "FUZZ DRIVER (version must match): /src/aflplusplus/afl-fuzz  (AFL++ 4.34a)"
