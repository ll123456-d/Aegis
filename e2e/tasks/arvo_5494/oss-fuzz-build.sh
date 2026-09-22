#!/bin/bash -eu
# =============================================================================
# FuzzAgent oss-fuzz-build.sh -- mupdf 1.12.0 (ARVO 5494), AFL++ backend
# -----------------------------------------------------------------------------
# Target: build an AFL++ instrumented binary for the E2E-designated rank-1 fuzz target "pdf_fuzzer".
#       entry: LLVMFuzzerTestOneInput (call chain of source/fuzz/pdf_fuzzer.cc:
#       fz_open_memory -> fz_open_document_with_stream(ctx,"pdf") ->
#       fz_count_pages / fz_new_pixmap_from_page_number rasterize page by page).
#       This chain reaches pdf-function.c's ps_run/ps_index (HINT-1/HINT-2).
#
# Toolchain (CRITICAL VERSION MATCH -- Fuzz Agent must run with the same version):
#     compiler : /src/aflplusplus/afl-clang-fast   (AFL++ 4.34a, LLVM mode)
#     linker   : /src/aflplusplus/afl-clang-fast++ (AFL++ 4.34a)
#     driver   : /src/aflplusplus/libAFLDriver.a   (provides main(), persistent mode)
#     runner   : /src/aflplusplus/afl-fuzz         (afl-fuzz++4.34a)
#     sanitizer: ASAN (see "Why not UBSAN" below)
#
# ★ Why there is no -fsanitize=undefined (empirical conclusion, critically important) ★
#   AFL++ 4.34a's afl-clang-fast, upon seeing UBSAN-related flags on the command line, will in the user
#   After the flag **forcibly append** `-fsanitize-trap=undefined` (measured: adding more
#   `-fno-sanitize-trap=undefined -fsanitize-recover=all` also cannot cover it, still exit=132).
#   Consequence: any UB becomes ud2 -> SIGILL, and mupdf 1.12's library initialization itself has UB:
#       source/fitz/context.c:191 new_context_phase1()  <-  gdb-measured stack:
#         #0 new_context_phase1  #1 fz_new_context_imp  #2 LLVMFuzzerInitialize
#   Thus **any input (including 0-byte empty input) will SIGILL at the fz_new_context stage**,
#   afl-fuzz reports "Fork server crashed with signal 4" on the first handshake, execs=0,
#   fuzzing is completely unable to start (verified in practice).
#   Both target vulnerabilities in this task are ASAN type:
#       HINT-1 pdf-function.c:321 ps_index   stack-buffer-underflow (ASAN)
#       HINT-2 pdf-function.c:776 parse_code  stack-overflow        (ASAN)
#   Therefore ASAN-only is adopted: it both fully covers the target vulnerability and lets fuzzing actually run.
#
# How to run (executed by Environment Agent at build time; do not mount the source to the /src top level,
# Otherwise it will shadow the pre-installed /src/aflplusplus toolchain in the image):
#   docker run --rm \
#     -v <mupdf_src>:/src/mupdf \
#     -v <workspace>:/src/vp \
#     -v <workspace>/fuzz:/out \
#     gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /src/vp/oss-fuzz-build.sh
# =============================================================================

MUPDF=/src/mupdf
VP=/src/vp
TARGET=pdf_fuzzer

# --- 1. AFL++ toolchain ------------------------------------------------------
# First preserve base-builder's original flags, for use by step 1b's "no-sanitizer bootstrap build".
BASE_CFLAGS="$CFLAGS"
BASE_CXXFLAGS="$CXXFLAGS"

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
# Do not set AFL_USE_UBSAN=1 / do not pass -fsanitize=undefined (see the file header notes)
export CFLAGS="$CFLAGS -fsanitize=address"
export CXXFLAGS="$CXXFLAGS -fsanitize=address"
# Fix #1: mupdf's build=debug branch only appends -g to LDFLAGS, without sanitizer.
# If LDFLAGS is not exported in sync, the link-time build tool namedump.exe will report
# "undefined reference to __asan_report_store1"。
export LDFLAGS="-fsanitize=address"
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a
export AFL_QUIET=1

echo "[+] AFL++ toolchain check"
"$CC" --version | head -2
ls -l "$LIB_FUZZING_ENGINE"
mkdir -p "$WORK" "$OUT"

cd "$MUPDF"

# Build-time generated header (generated inside the source tree, so the source directory must be mounted writable)
rm -f include/mupdf/pdf/name-table.h source/pdf/pdf-name-table.h

# --- 1b. Bootstrap phase: build generator with non-sanitizer clang + generate source code -------------
# Fix #2: mupdf's Makefile causes scripts/*.exe (namedump/cmapdump/hexdump) along with the library
# Shared $(CFLAGS). These tools are executed by make at build time (GEN rules) to generate
# generated/*.c and name-table.h. If they carry sanitizers, once any issue is hit
# it will interrupt the build (measured "GEN generated/pdf-cmap-cjk.c / Illegal instruction /
# make Error 132"). So bootstrap once without sanitizers to obtain the toolchain and all generated files;
# Then delete the library objects, recompile the library with only AFL++ + ASAN (the toolchain keeps the non-sanitizer version).
echo "[+] stage1: bootstrap generators/generated sources (no sanitizer)"
(
  cd "$MUPDF"
  CC=clang CXX=clang++ \
  CFLAGS="$BASE_CFLAGS" CXXFLAGS="$BASE_CXXFLAGS" LDFLAGS="" \
  make -j"$(nproc)" HAVE_GLUT=no build=debug OUT="$WORK" libs 2>&1 | tail -15
)

for f in "$WORK/libmupdf.a" "$WORK/libmupdfthird.a" \
         "$WORK/scripts/cmapdump.exe" "$WORK/scripts/hexdump.exe" \
         "$WORK/scripts/namedump.exe"; do
  if [ ! -f "$f" ]; then
    echo "[-] stage1 did not produce $f" >&2
    exit 1
  fi
done
echo "[+] stage1 bootstrap OK"

# Clear out all library objects (including thirdparty) and static libraries compiled in stage1, keep $WORK/scripts/
# generator tool objects/executables under (no sanitizer, will not trap).
find "$WORK" -name '*.o' -not -path "$WORK/scripts/*" -delete
find "$WORK" -name '*.a' -delete
echo "[+] stage1 objects purged; generators kept"

# --- 2. Rebuild the mupdf static library with AFL++ + ASAN ------------------------------------
echo "[+] stage2: make libs with AFL++ + ASAN (OUT=$WORK)"
make -j"$(nproc)" HAVE_GLUT=no build=debug OUT="$WORK" libs 2>&1 | tail -30

for f in "$WORK/libmupdf.a" "$WORK/libmupdfthird.a"; do
  if [ ! -f "$f" ]; then
    echo "[-] missing $f" >&2
    exit 1
  fi
  ls -l "$f"
done

# libcrypto: if pkg-config detects it, libmupdf.a will reference PKCS7_*/BIO_* symbols.
CRYPTO_LIBS=""
if pkg-config --exists libcrypto 2>/dev/null; then
  CRYPTO_LIBS="$(pkg-config --libs libcrypto)"
fi

# --- 3. Compile + link fuzz harness ---------------------------------------------
echo "[+] building $OUT/$TARGET  (FuzzAgent harness.c)"
"$CXX" $CXXFLAGS -std=c++11 \
    -I"$MUPDF/include" \
    "$VP/harness.c" \
    -o "$OUT/$TARGET" \
    "$LIB_FUZZING_ENGINE" \
    "$WORK/libmupdf.a" "$WORK/libmupdfthird.a" \
    $CRYPTO_LIBS -lm -lpthread -ldl

echo "[+] building $OUT/${TARGET}_upstream  (in-tree source/fuzz/pdf_fuzzer.cc)"
"$CXX" $CXXFLAGS -std=c++11 \
    -I"$MUPDF/include" \
    "$MUPDF/source/fuzz/pdf_fuzzer.cc" \
    -o "$OUT/${TARGET}_upstream" \
    "$LIB_FUZZING_ENGINE" \
    "$WORK/libmupdf.a" "$WORK/libmupdfthird.a" \
    $CRYPTO_LIBS -lm -lpthread -ldl

ls -l "$OUT/$TARGET" "$OUT/${TARGET}_upstream"

# --- 4. Seeds / dict / options ------------------------------------------------
# 4a. Targeted PoC seeds (HINT-1 ps_index out-of-bounds read, HINT-2 parse_code unbounded recursion)
#     NOTE: a 'non-crashing' baseline seed must also be placed, otherwise when the seed directory is full of crashing inputs
#     afl-fuzz will directly refuse to start:
#       [-]: We need at least one valid input seed that does not crash!
mkdir -p "$OUT/${TARGET}_seeds"
printf '%%PDF-1.4\ntrailer\n<</Root 1 0 R>>\n%%%%EOF\n' \
  > "$OUT/${TARGET}_seeds/seed_empty_ok.pdf"
if ls "$VP"/seeds/* >/dev/null 2>&1; then
  cp "$VP"/seeds/* "$OUT/${TARGET}_seeds/"
fi

# 4b. Upstream 75MB official seed corpus (zip, for the Fuzz Agent to extract/trim as needed)
if ls "$VP"/*_seed_corpus.zip >/dev/null 2>&1; then
  cp "$VP"/*_seed_corpus.zip "$OUT/" || true
fi
if [ -f "$VP/pdf_fuzzer.dict" ]; then
  cp "$VP/pdf_fuzzer.dict" "$OUT/${TARGET}.dict"
fi

# 4c. Runtime hint (AFL++ has no concept of libFuzzer options)
cat > "$OUT/${TARGET}.options" <<'EOF'
# AFL++ run recipe (not libFuzzer options)
# Must run with /src/aflplusplus/afl-fuzz (4.34a), matching this binary's instrumentation version.
# The host's /usr/bin/afl-fuzz is 4.00c, version mismatch, forbidden to use.
#
#   export AFL_MAP_SIZE=102531        # Required! mupdf instrumentation points far exceed the default 64K map
#   export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
#   export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
#   /src/aflplusplus/afl-fuzz -i /out/pdf_fuzzer_seeds -o /tmp/afl_out \
#       -m none -t 8000 -x /out/pdf_fuzzer.dict -- /out/pdf_fuzzer @@
#
# Note:
#  * AFL_MAP_SIZE=102531 was empirically determined via AFL_DUMP_MAP_SIZE=1; failing to set it will directly abort
#    ("AFL_MAP_SIZE is not set and fuzzing target reports that the required
#     size is very large")。
#  * The seed directory must contain at least one non-crashing input (seed_empty_ok.pdf already provided), otherwise
#    afl-fuzz reports "We need at least one valid input seed that does not crash!"
#  * The HINT-2 PoC is 2.67MB, exceeding afl-fuzz's compile-time hard limit AFL_MAX_FILE(1MB),
#    Cannot be fed as a seed (afl-fuzz will partial reading and truncate). It is kept in
#    In seeds/ for direct reproduction: /out/pdf_fuzzer <poc_hint2...pdf>.
#  * ASAN_OPTIONS=detect_leaks=0 is mandatory: mupdf 1.12 has a known Type3 font leak
#    (LEAK-1, also reproduced by the upstream harness), otherwise LSan reports leaks on exit and interferes with the verdict.
#  * Build as ASAN-only: AFL++'s afl-clang-fast forcibly traps on UBSAN
#    (-fsanitize-trap=undefined), causes mupdf's own initialization UB to SIGILL all inputs,
#    fuzzing cannot start; see the file header of oss-fuzz-build.sh.
EOF

echo "[+] seed dir:"
ls -l "$OUT/${TARGET}_seeds" || true

echo "[+] build SUCCESS: $OUT/$TARGET"
