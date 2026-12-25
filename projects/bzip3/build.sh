#!/bin/bash -eu
# Aegis OSS-Fuzz build script for bzip3 / libbz3 -- AFL++ backend
# =====================================================================
#
# Target under test
# -----------------
#   int bz3_decompress(const uint8_t * in, uint8_t * out,
#                      size_t in_size, size_t * out_size);
#   (declared in include/libbz3.h, defined in src/libbz3.c:936)
#
# bz3_decompress() is the high-level bzip3 frame decoder and the primary
# untrusted-input attack surface: it parses the "BZ3v1" signature, the block
# size and the block count straight out of the attacker-controlled header,
# calls bz3_new(block_size), then feeds every block into bz3_decode_block()
# (-> libsais_unbwt(), lzp_decompress(), mrled()).
#
# Produced artifacts
# ------------------
#   $OUT/bz3_decompress_fuzzer            AFL++ instrumented + ASAN/UBSAN binary
#   $OUT/bz3_decompress_fuzzer_seeds/     small edge-case seed corpus
#   $OUT/bz3_decompress_fuzzer_seeds_large/  valid 1.26 MB frame seed (separate,
#                                        it forces a large max_len -> slow runs)
#
# Toolchain (CRITICAL VERSION MATCH -- the Fuzz Agent MUST run this binary with
# the SAME AFL++ 4.34a driver):
#   compiler  : /src/aflplusplus/afl-clang-fast   (AFL++ 4.34a, LLVM mode)
#   linker    : /src/aflplusplus/afl-clang-fast
#   driver    : /src/aflplusplus/libAFLDriver.a   (provides main(), persistent loop)
#   runner    : /src/aflplusplus/afl-fuzz         (afl-fuzz 4.34a)
#   sanitizers: ASAN + UBSAN, -fno-sanitize-recover=all (first violation aborts)
#
# Build notes
# -----------
# * The whole library is one translation unit: src/libbz3.c. libsais is a
#   header-only amalgamation (include/libsais.h), so no extra objects are
#   needed. examples/fuzz-decompress.c #includes ../src/libbz3.c directly; we
#   do NOT do that -- we compile the library properly and link it, so the
#   harness only sees the public ABI from include/libbz3.h.
# * libbz3.c references the VERSION macro (bz3_version(), line 508), which
#   CMakeLists.txt injects via target_compile_definitions(bz3 PUBLIC
#   VERSION="${PROJECT_VERSION}"). PROJECT_VERSION is 1.5.4, so we pass
#   -DVERSION='"1.5.4"' to match the canonical CMake build.
# * PTHREAD is deliberately NOT defined: bz3_decompress() is present in the
#   public ABI unconditionally, and the pthread code paths only add
#   bz3_decode_blocks(), which this harness does not use.
# * The fuzz input is passed to bz3_decompress() verbatim (entire testcase =
#   bare bzip3 frame, in_size = size); no 4-byte length prefix.

# --- 1. AFL++ toolchain ------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

PROJ="${SRC:-/src}/workspace"
FUZZER=bz3_decompress_fuzzer
VERSION_DEF='-DVERSION="1.5.4"'
LOG="${OUT:-/out}/build_log"

mkdir -p "$LOG"

echo "[+] AFL++ toolchain: $("$CC" -hh 2>&1 | head -1)"
echo "[+] compiler version: $("$CC" --version 2>&1 | head -1)"

# --- 2. Compile the library (AFL++ instrumented, ASAN+UBSAN) -----------------
echo "[+] compiling libbz3.c -> $WORK/libbz3.o"
"$CC" $CFLAGS -I"$PROJ/include" $VERSION_DEF \
      -c "$PROJ/src/libbz3.c" -o "$WORK/libbz3.o" \
      > "$LOG/libbz3_compile.log" 2>&1 || {
        echo "[-] libbz3.c compilation failed (tail):" >&2
        tail -60 "$LOG/libbz3_compile.log" >&2
        exit 1
      }

# --- 3. Compile + link the fuzz harness -------------------------------------
# harness.c is plain C (LLVMFuzzerTestOneInput + LLVMFuzzerInitialize); the
# AFL driver in libAFLDriver.a provides main() and the persistent-mode loop.
echo "[+] building $OUT/$FUZZER"
"$CC" $CFLAGS -I"$PROJ/include" \
      "$PROJ/harness.c" \
      "$WORK/libbz3.o" \
      "$LIB_FUZZING_ENGINE" \
      -lpthread -lm \
      -o "$OUT/$FUZZER" \
      > "$LOG/harness_build.log" 2>&1 || {
        echo "[-] harness link failed (tail):" >&2
        tail -60 "$LOG/harness_build.log" >&2
        exit 1
      }

echo "[+] done: $OUT/$FUZZER"

# --- 4. Seed corpus ----------------------------------------------------------
# bzip3 frame format: "BZ3v1" (5) | u32_le max block size | u32_le block count
#                     then per block: u32_le compressed size | u32_le orig size | data
# The in-tree examples/shakespeare.txt.bz3 is in the CLI *file* format (9-byte
# header, no block count); a frame is produced by inserting a 4-byte LE block
# count at offset 9 (value 2 for shakespeare.txt).
SEEDS="$OUT/${FUZZER}_seeds"
SEEDS_LARGE="$OUT/${FUZZER}_seeds_large"
rm -rf "$SEEDS" "$SEEDS_LARGE"
mkdir -p "$SEEDS" "$SEEDS_LARGE"

python3 - "$PROJ" "$SEEDS" "$SEEDS_LARGE" <<'PYEOF'
import os, struct, sys

proj, seeds, seeds_large = sys.argv[1], sys.argv[2], sys.argv[3]

def w(d, name, data):
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)

def frame(block_size, n_blocks, blocks=b""):
    return b"BZ3v1" + struct.pack("<II", block_size, n_blocks) + blocks

# --- small edge cases (keep max_len small for throughput) -------------------
w(seeds, "empty", b"")
w(seeds, "sig_only", b"BZ3v1")
w(seeds, "header_only_13", frame(65536, 0))
w(seeds, "blocksize_min", frame(65536, 1))
w(seeds, "blocksize_zero", frame(0, 1))
w(seeds, "blocksize_below_min", frame(65535, 1))
w(seeds, "blocksize_above_min_1byte", frame(65537, 1))
w(seeds, "blocksize_16mib", frame(16 * 1024 * 1024, 1))
w(seeds, "blocksize_above_guard", frame(16 * 1024 * 1024 + 1, 1))
w(seeds, "blocksize_max", frame(535822336, 1))
w(seeds, "nblocks_max", frame(65536, 0xFFFFFFFF))
w(seeds, "block_hdr_zero", frame(65536, 1, struct.pack("<II", 0, 0)))
w(seeds, "block_hdr_neg", frame(65536, 1, struct.pack("<ii", -1, -1)))
w(seeds, "block_hdr_big", frame(65536, 1, struct.pack("<II", 0xFFFFFFFF, 0xFFFFFFFF)))
w(seeds, "bad_magic", b"BZ3v2" + struct.pack("<II", 65536, 1))
w(seeds, "block_garbage", frame(65536, 1, struct.pack("<II", 9, 9) + b"\x00" * 9))

# small in-tree standard test files, wrapped in a frame header
for src in ("examples/standard_test_files/63_byte_file.bin",
            "examples/standard_test_files/65_byte_file.bin"):
    p = os.path.join(proj, src)
    if os.path.exists(p):
        with open(p, "rb") as f:
            payload = f.read()
        w(seeds, os.path.basename(src),
          frame(65536, 1, struct.pack("<II", len(payload), len(payload)) + payload))

# --- large, fully valid frame seed (separate dir; forces a large max_len) ---
cli = os.path.join(proj, "examples/shakespeare.txt.bz3")
if os.path.exists(cli):
    with open(cli, "rb") as f:
        blob = f.read()
    # CLI file header: "BZ3v1" + u32 block size, then chunks. Insert block count.
    if len(blob) > 9 and blob[:5] == b"BZ3v1":
        body = blob[9:]
        n_blocks = 0
        off = 0
        while off + 8 <= len(body):
            csize, osize = struct.unpack_from("<II", body, off)
            off += 8 + csize
            n_blocks += 1
            if csize == 0 and osize == 0:
                break
        w(seeds_large, "shakespeare_frame.bz3",
          blob[:9] + struct.pack("<I", n_blocks) + body)
        print("large frame seed: %d blocks" % n_blocks)

print("small seeds: %d files" % len(os.listdir(seeds)))
PYEOF

echo "[+] seeds: $SEEDS ($(ls -1 "$SEEDS" | wc -l) files), large: $SEEDS_LARGE"
echo "[+] build complete"
