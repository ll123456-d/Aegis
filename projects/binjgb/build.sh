#!/bin/bash
# OSS-Fuzz / AFL++ build script for binjgb (target: emulator_new ROM parser)
set -eu

# ---------------------------------------------------------------------------
# AFL++ toolchain (version-matched with the afl-fuzz used at run time)
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -O1 -g -DNDEBUG -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# The AFL driver (libAFLDriver.a) supplies main() and a persistent-mode loop
# around LLVMFuzzerTestOneInput.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

mkdir -p "$OUT" "$WORK"

# The harness lives in the task workspace but is copied into $SRC by the
# environment agent; fall back to $WORK if it is not there.
if [ -f "$SRC/harness.c" ]; then
  HARNESS="$SRC/harness.c"
else
  HARNESS="$WORK/harness.c"
fi

# Emulation core only (no SDL2 / OpenGL / ImGui dependency):
#   src/memory.c  src/common.c  src/emulator.c  src/joypad.c
# -DNDEBUG removes assert()-only ROM/WRAM bound checks so ASAN can observe
# real out-of-bounds accesses.
TARGET=binjgb_emulator_new_fuzzer

$CC $CFLAGS -I"$SRC/src" \
  "$HARNESS" \
  "$SRC/src/memory.c" \
  "$SRC/src/common.c" \
  "$SRC/src/emulator.c" \
  "$SRC/src/joypad.c" \
  $LIB_FUZZING_ENGINE \
  -o "$OUT/$TARGET"

# Sanity check: target exists and is instrumented.
test -x "$OUT/$TARGET"
echo "Built $OUT/$TARGET"

# Optional seed corpus: a single valid 32 KiB zero-filled ROM. The harness
# pads/aligns to a multiple of 32 KiB, so this is a usable starting point.
SEED_DIR="$WORK/seeds"
mkdir -p "$SEED_DIR"
if command -v python3 >/dev/null 2>&1; then
  python3 - "$SEED_DIR/rom_32k.bin" <<'PY'
import sys
data = bytearray(32768)
data[0x147] = 0x00  # ROM ONLY
data[0x148] = 0x00  # 32 KiB ROM
data[0x149] = 0x00  # no RAM
data[0x14D] = 0x00  # header checksum (left at 0; parser does not require it)
with open(sys.argv[1], 'wb') as f:
    f.write(data)
PY
  if command -v zip >/dev/null 2>&1; then
    (cd "$SEED_DIR" && zip -q "$OUT/${TARGET}_seed_corpus.zip" rom_32k.bin)
  else
    cp "$SEED_DIR/rom_32k.bin" "$OUT/${TARGET}_seed_corpus"
  fi
fi

echo "Build complete (backend=afl++, driver=/src/aflplusplus/afl-fuzz)"
