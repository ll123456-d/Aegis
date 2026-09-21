#!/bin/bash -eu
# oss-fuzz-build.sh for miniz 3.1.2 -- AFL++ backend
#
# Compiles the miniz static library and fuzz targets with AFL++ instrumentation
# (afl-clang-fast / afl-clang-fast++) + ASAN + UBSAN inside the OSS-Fuzz
# base-builder container.
#
# Toolchain contract (the Fuzz Agent MUST run the resulting binaries with the
# SAME AFL++ build, see build_report.json):
#   CC    = /src/aflplusplus/afl-clang-fast     (AFL++ 4.34a, clang 22)
#   CXX   = /src/aflplusplus/afl-clang-fast++
#   ENG   = /src/aflplusplus/libAFLDriver.a     (provides main(); supports
#           LLVMFuzzerInitialize + LLVMFuzzerTestOneInput)
#   fuzz  = /src/aflplusplus/afl-fuzz            (version-matched driver)
#
# Sources are the plain, non-amalgamated tree. miniz.h includes miniz_export.h
# which is not shipped in the repo; upstream tests/ossfuzz.sh writes an empty
# one, and we do the same (only generated at build time, never a git file).
#
# The primary rank-1 harness is $SRC/harness.c (fixed wrapping-mode cursor
# version that was smoke-tested by the Harness Agent). The copy under
# tests/tinfl_decompress_fuzzer.c carries an older, known-buggy wrapping cursor
# and is intentionally NOT built.

set -euo pipefail

echo "==================================================================="
echo "miniz 3.1.2 OSS-Fuzz build  [backend=afl++]"
echo "SRC=$SRC  OUT=$OUT  WORK=$WORK"
echo "==================================================================="

cd "$SRC"

# ---------------------------------------------------------------------------
# 1. AFL++ toolchain (must be pre-built at /src/aflplusplus in the container).
# ---------------------------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep the stock OSS-Fuzz flags (debug info, FUZZING_BUILD_MODE_UNSAFE...)
# and append the sanitizers. afl-clang-fast adds its own coverage runtime.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

echo "CC=$CC"
echo "CXX=$CXX"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"
echo "CFLAGS=$CFLAGS"

# Pre-flight checks.
for tool in "$CC" "$CXX" "$LIB_FUZZING_ENGINE" /src/aflplusplus/afl-fuzz; do
    if [ ! -e "$tool" ]; then
        echo "FATAL: required AFL++ component missing: $tool" >&2
        exit 1
    fi
done
"$CC" --version 2>&1 | head -1
/src/aflplusplus/afl-fuzz -h 2>&1 | head -1 || true

# ---------------------------------------------------------------------------
# 2. miniz_export.h -- same empty export header upstream ossfuzz.sh creates.
# ---------------------------------------------------------------------------
if [ ! -f miniz_export.h ]; then
    cat > miniz_export.h <<'EOF'
#ifndef MINIZ_EXPORT
#define MINIZ_EXPORT
#endif
EOF
    echo "Created $SRC/miniz_export.h (empty export macros)"
fi

# ---------------------------------------------------------------------------
# 3. Build the AFL-instrumented static library from the 4 core TUs.
# ---------------------------------------------------------------------------
mkdir -p "$WORK"
LIB="$WORK/libminiz_afl.a"
rm -f "$LIB"
for s in miniz.c miniz_tinfl.c miniz_tdef.c miniz_zip.c; do
    echo "  [CC]  $s"
    "$CC" $CFLAGS -I"$SRC" -c "$SRC/$s" -o "$WORK/${s%.c}.o"
done
ar rcs "$LIB" "$WORK"/miniz.o "$WORK"/miniz_tinfl.o "$WORK"/miniz_tdef.o "$WORK"/miniz_zip.o
echo "Static library: $LIB"
ls -la "$LIB"

# ---------------------------------------------------------------------------
# 4. Build fuzz targets.
#    C harnesses are compiled as C then linked with $CXX so libAFLDriver.a's
#    C++ runtime dependencies are satisfied; everything is AFL+ASAN+UBSAN.
# ---------------------------------------------------------------------------
build_c_fuzzer() {
    local src="$1"
    local name="$2"
    echo ">> [fuzzer:C ] $name  <- $src"
    "$CC" $CFLAGS -I"$SRC" -c "$src" -o "$WORK/$name.o"
    "$CXX" $CXXFLAGS -I"$SRC" "$WORK/$name.o" \
        "$LIB_FUZZING_ENGINE" "$LIB" -o "$OUT/$name"
    rm -f "$WORK/$name.o"
    # Return non-zero if the link step actually failed (so callers can skip
    # gracefully instead of misreporting a built binary).
    test -f "$OUT/$name"
}

build_cxx_fuzzer() {
    local src="$1"
    local name="$2"
    echo ">> [fuzzer:C++] $name  <- $src"
    "$CXX" $CXXFLAGS -I"$SRC" -c "$src" -o "$WORK/$name.o" || return 1
    "$CXX" $CXXFLAGS -I"$SRC" "$WORK/$name.o" \
        "$LIB_FUZZING_ENGINE" "$LIB" -o "$OUT/$name" || return 1
    rm -f "$WORK/$name.o"
    test -f "$OUT/$name"
}

# -- rank-1 target: tinfl_decompress harness (FIXED version) ----------------
build_c_fuzzer "$SRC/harness.c" tinfl_decompress_fuzzer

# -- repo C fuzzers (official OSS-Fuzz set). The old-buggy copy under
#    tests/tinfl_decompress_fuzzer.c is excluded (replaced by harness.c above).
for f in checksum compress uncompress uncompress2 small large flush zip \
         add_in_place; do
    if [ -f "$SRC/tests/${f}_fuzzer.c" ]; then
        build_c_fuzzer "$SRC/tests/${f}_fuzzer.c" "${f}_fuzzer"
    fi
done

# -- repo C++ fuzzers: best-effort. miniz_tdefl_fuzzer.cc and
#    miniz_zip_writer_fuzzer.cc reference symbols that do not exist in the
#    3.1.2 headers (tdefl_compress_level / MZ_ZIP_LDH_BIT_OFFS_SHL etc.), so a
#    failure is expected and tolerated for those two.
for f in miniz_zip_validate miniz_tdefl miniz_zip_writer; do
    if [ -f "$SRC/tests/${f}_fuzzer.cc" ]; then
        if build_cxx_fuzzer "$SRC/tests/${f}_fuzzer.cc" "${f}_fuzzer"; then
            echo "  built ${f}_fuzzer"
        else
            echo "WARN: skipping ${f}_fuzzer (does not compile against miniz 3.1.2 headers)" >&2
        fi
    fi
done

# ---------------------------------------------------------------------------
# 5. Seed corpora (AFL consumes directories, not .zip bundles).
# ---------------------------------------------------------------------------
if [ -d "$SRC/fuzz_seeds" ] && [ -n "$(ls -A "$SRC/fuzz_seeds")" ]; then
    # Per-target seed dir: fuzz_seeds holds valid zlib/raw-deflate streams --
    # ideal for the inflate-based harnesses.
    mkdir -p "$OUT/tinfl_decompress_fuzzer_seed_corpus"
    cp -f "$SRC"/fuzz_seeds/* "$OUT/tinfl_decompress_fuzzer_seed_corpus/" 2>/dev/null || true
    # Shared corpus for the remaining zlib/uncompress/compress fuzzers.
    for n in uncompress_fuzzer uncompress2_fuzzer compress_fuzzer small_fuzzer \
             large_fuzzer flush_fuzzer checksum_fuzzer miniz_zip_validate_fuzzer; do
        mkdir -p "$OUT/${n}_seed_corpus"
        cp -f "$SRC"/fuzz_seeds/* "$OUT/${n}_seed_corpus/" 2>/dev/null || true
    done
fi

# zip_fuzzer needs a real ZIP archive as a seed. Build one from repo files so
# mz_zip_reader_init_mem has a valid central directory to chew on.
if command -v zip >/dev/null 2>&1; then
    mkdir -p "$OUT/zip_fuzzer_seed_corpus"
    cp -f "$SRC"/fuzz_seeds/* "$OUT/zip_fuzzer_seed_corpus/" 2>/dev/null || true
    (cd "$SRC" && zip -q -j "$OUT/zip_fuzzer_seed_corpus/miniz.zip" \
        miniz.c miniz.h miniz_tinfl.c miniz_tdef.c miniz_zip.c readme.md ChangeLog.md 2>/dev/null || true)
    # nested valid zip member for the "file inside zip" path
    (cd "$SRC" && zip -q -j "$OUT/zip_fuzzer_seed_corpus/nested.zip" "$OUT/zip_fuzzer_seed_corpus/miniz.zip" 2>/dev/null || true)
fi

# add_in_place_fuzzer creates /tmp/miniz-fuzzer-test.zip at run time; give it
# a directory with one valid zip seed too.
if command -v zip >/dev/null 2>&1 && [ -d "$OUT/zip_fuzzer_seed_corpus" ]; then
    mkdir -p "$OUT/add_in_place_fuzzer_seed_corpus"
    cp -f "$OUT"/zip_fuzzer_seed_corpus/* "$OUT/add_in_place_fuzzer_seed_corpus/" 2>/dev/null || true
fi

# zip dictionary (from the repo) for the archive target.
if [ -f "$SRC/tests/zip.dict" ]; then
    mkdir -p "$OUT"
    cp "$SRC/tests/zip.dict" "$OUT/zip_fuzzer.dict"
    echo "Dictionary: $OUT/zip_fuzzer.dict"
fi

# ---------------------------------------------------------------------------
# 6. Report.
# ---------------------------------------------------------------------------
echo "==================================================================="
echo "Build complete. Fuzz targets in $OUT:"
ls -la "$OUT"
echo "==================================================================="
