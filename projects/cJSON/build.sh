#!/bin/bash -eu
# ============================================================================
# OSS-Fuzz build script for cJSON 1.7.19 (<system> Environment Adaptation Agent)
#
# Compile strategy:
#   - Directly compile cJSON.c + cJSON_Utils.c into object files, and pack them into a static library with ar
#     (Avoid cmake overhead; cJSON_Utils defaults to OFF in CMake and must be explicitly compiled)
#   - Generate two fuzz targets:
#       * cjson_fuzzer         -> <system> harness (covers rank1-5:
#                                 ParseWithLengthOpts / Minify / GetPointer /
#                                 ApplyPatches / MergePatch)
#       * cjson_read_fuzzer    -> official OSS-Fuzz target (retained, bundled with official corpus)
#   - Includes seed corpus and JSON dictionary
#
# Environment adaptation:
#   - The current base-builder does not have $LIB_FUZZING_ENGINE (/usr/lib/libFuzzingEngine.a) preinstalled,
#     bootstrap this file from the clang resource dir's libclang_rt.fuzzer.a,
#     keeping the link command with standard OSS-Fuzz semantics; if bootstrap fails, fall back to -fsanitize=fuzzer.
#   - The current $CFLAGS/$CXXFLAGS do not include sanitizer and libFuzzer coverage instrumentation,
#     Append ASAN+UBSAN and -fsanitize-coverage instrumentation as required by the task,
#     otherwise libFuzzer cannot collect coverage (target will report no interesting inputs).
#
# Directory conventions:
#   $SRC/cjson     -> cJSON source workspace (mounted)
#   $SRC/task      -> task workspace (harness.c, seeds/)
# ============================================================================

SRC_CJSON="$SRC/cjson"
SRC_TASK="$SRC/task"

mkdir -p "$WORK" "$OUT"

# --- 0. Environment adaptation: fuzz engine and sanitizer/coverage flags -----------------------

# (a) Ensure $LIB_FUZZING_ENGINE points to a library that actually exists
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    RT_DIR="$("$CC" -print-resource-dir 2>/dev/null || true)"
    FUZZER_RT=""
    if [ -n "$RT_DIR" ]; then
        FUZZER_RT="$(find "$RT_DIR/lib" -name 'libclang_rt.fuzzer.a' 2>/dev/null | head -1 || true)"
    fi
    if [ -z "$FUZZER_RT" ]; then
        FUZZER_RT="$(find /usr/local/lib/clang -name 'libclang_rt.fuzzer.a' 2>/dev/null | head -1 || true)"
    fi
    if [ -n "$FUZZER_RT" ]; then
        cp "$FUZZER_RT" "$LIB_FUZZING_ENGINE"
        echo "[*] bootstrapped $LIB_FUZZING_ENGINE from $FUZZER_RT"
    else
        echo "[!] $LIB_FUZZING_ENGINE unavailable and no libclang_rt.fuzzer.a found; falling back to -fsanitize=fuzzer"
    fi
fi

# (b) Append ASAN + UBSAN + libFuzzer coverage instrumentation (if not provided by the environment)
NEED_SAN=1
if [[ "$CFLAGS" == *"-fsanitize=address"* ]]; then
    NEED_SAN=0
fi
NEED_COV=1
if [[ "$CFLAGS" == *"-fsanitize-coverage"* ]]; then
    NEED_COV=0
fi
EXTRA_FLAGS=""
if [ "$NEED_SAN" -eq 1 ]; then
    EXTRA_FLAGS="$EXTRA_FLAGS -fsanitize=address,undefined"
fi
if [ "$NEED_COV" -eq 1 ]; then
    EXTRA_FLAGS="$EXTRA_FLAGS -fsanitize-coverage=inline-8bit-counters,pc-table,trace-cmp"
fi
if [ -n "$EXTRA_FLAGS" ]; then
    export CFLAGS="$CFLAGS $EXTRA_FLAGS"
    export CXXFLAGS="$CXXFLAGS $EXTRA_FLAGS"
    echo "[*] appended:$EXTRA_FLAGS"
fi

# (c) Determine the fuzz engine linking arguments
FUZZER_LINK="$LIB_FUZZING_ENGINE"
if [ ! -f "$LIB_FUZZING_ENGINE" ]; then
    FUZZER_LINK="-fsanitize=fuzzer"
fi
echo "[*] FUZZER_LINK=$FUZZER_LINK"

# --- 1. Compile core library cJSON and helper library cJSON_Utils as static libraries ----------------------
echo "[*] compiling cJSON.c ..."
$CC $CFLAGS -I"$SRC_CJSON" -c "$SRC_CJSON/cJSON.c" -o "$WORK/cJSON.o"

echo "[*] compiling cJSON_Utils.c ..."
$CC $CFLAGS -I"$SRC_CJSON" -c "$SRC_CJSON/cJSON_Utils.c" -o "$WORK/cJSON_Utils.o"

ar rcs "$WORK/libcjson_fuzz.a" "$WORK/cJSON.o" "$WORK/cJSON_Utils.o"
echo "[*] static lib built: $WORK/libcjson_fuzz.a"

# --- 2. Compile <system> harness -> cjson_fuzzer -------------------------------
# note: harness.c is a pure C file, compile with $CC; link with $CXX (libFuzzingEngine.a is a C++ library)
echo "[*] building cjson_fuzzer (<system> harness, rank1-5) ..."
$CC $CFLAGS -I"$SRC_CJSON" -c "$SRC_TASK/harness.c" -o "$WORK/harness.o"
$CXX $CXXFLAGS "$WORK/harness.o" "$WORK/libcjson_fuzz.a" \
    -o "$OUT/cjson_fuzzer" \
    $FUZZER_LINK -lm

# --- 3. Compile official cjson_read_fuzzer --------------------------------------------
echo "[*] building cjson_read_fuzzer (official target) ..."
$CC $CFLAGS -I"$SRC_CJSON" -c "$SRC_CJSON/fuzzing/cjson_read_fuzzer.c" -o "$WORK/cjson_read_fuzzer.o"
$CXX $CXXFLAGS "$WORK/cjson_read_fuzzer.o" "$WORK/libcjson_fuzz.a" \
    -o "$OUT/cjson_read_fuzzer" \
    $FUZZER_LINK -lm

# --- 4. seed corpus and dictionary -----------------------------------------------------
# cjson_fuzzer input format: data[0]=flags + JSON payload; seeds/ is the corpus generated during the harness phase
echo "[*] packing seed corpora ..."
if [ -d "$SRC_TASK/seeds" ]; then
    (cd "$SRC_TASK/seeds" && zip -rq "$OUT/cjson_fuzzer_seed_corpus.zip" .)
fi
# Official fuzzing/inputs doubles as harness input (first char is treated as flags, remainder as JSON)
if [ -d "$SRC_CJSON/fuzzing/inputs" ]; then
    (cd "$SRC_CJSON/fuzzing/inputs" && zip -rq "$OUT/cjson_read_fuzzer_seed_corpus.zip" .)
    if [ -f "$OUT/cjson_fuzzer_seed_corpus.zip" ]; then
        (cd "$SRC_CJSON/fuzzing/inputs" && zip -rq -g "$OUT/cjson_fuzzer_seed_corpus.zip" .)
    else
        (cd "$SRC_CJSON/fuzzing/inputs" && zip -rq "$OUT/cjson_fuzzer_seed_corpus.zip" .)
    fi
fi

if [ -f "$SRC_CJSON/fuzzing/json.dict" ]; then
    cp "$SRC_CJSON/fuzzing/json.dict" "$OUT/cjson_fuzzer.dict"
    cp "$SRC_CJSON/fuzzing/json.dict" "$OUT/cjson_read_fuzzer.dict"
fi

echo "[*] build done. Outputs:"
ls -la "$OUT"
