#!/bin/bash
# ============================================================================
# OSS-Fuzz build script for Gravity (marcobambini/gravity)
# Fuzz engine: libFuzzer (clang -fsanitize=fuzzer) + ASAN + UBSAN
#
# Fuzz targets (LLVMFuzzerTestOneInput harnesses):
#   gravity_compiler_fuzzer -> gravity_compiler_run   (rank 1)
#   fuzz_compiler           -> gravity_compiler_run   (rank 1, duplicate)
#   fuzz_loadbuffer         -> gravity_vm_loadbuffer  (rank 2)
#   fuzz_json               -> json_parse             (rank 3)
#   fuzz_vm                 -> gravity_vm_runmain     (rank 4)
#
# Engine selection:
#   * Every TU is compiled with `-fsanitize=fuzzer-no-link` which adds
#     libFuzzer's trace-pc-guard coverage + sanitizers but no main().
#   * Fuzz targets are linked with `-fsanitize=fuzzer` (libFuzzer runtime
#     provides main). If $LIB_FUZZING_ENGINE points at an existing archive
#     it is used instead.
#   * The seed-generating CLI binary is linked with `-fsanitize=fuzzer-no-link`
#     (provides coverage callbacks but keeps its own main()).
# ============================================================================

set -e

# ---------------------------------------------------------------------------
# 1) libFuzzer engine configuration
# ---------------------------------------------------------------------------
export CC="${CC:-clang}"
export CXX="${CXX:-clang++}"

# Instrument every TU with libFuzzer coverage + sanitizers (no fuzzer main yet).
export CFLAGS="$CFLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"

echo "[*] libFuzzer build for Gravity"
echo "    CC       = $CC"
echo "    CXX      = $CXX"
echo "    CFLAGS   = $CFLAGS"
$CC --version 2>/dev/null | head -1 || true

# ---------------------------------------------------------------------------
# 2) Source layout
#    Auto-detect the Gravity source root so the script is robust whether
#    $SRC points at the project dir (/src/gravity), at /src itself, or is
#    unset (base-builder default SRC=/src with project mounted at /src/gravity).
# ---------------------------------------------------------------------------
if   [ -d "$SRC/src/compiler" ];          then SRC_ROOT="$SRC"
elif [ -d "$SRC/gravity/src/compiler" ];  then SRC_ROOT="$SRC/gravity"
elif [ -d "/src/gravity/src/compiler" ];  then SRC_ROOT="/src/gravity"
elif [ -d "/src/src/compiler" ];          then SRC_ROOT="/src"
else echo "[!] FATAL: cannot locate Gravity source root (looked in \$SRC, \$SRC/gravity, /src/gravity, /src)" >&2; exit 1
fi
echo "[*] source root = $SRC_ROOT"
INC=""
for d in compiler runtime shared utils optionals; do
  INC="$INC -I$SRC_ROOT/src/$d"
done
GRAVITY_CFLAGS="-std=gnu99 -fgnu89-inline -fPIC -DBUILD_GRAVITY_API"

# ---------------------------------------------------------------------------
# 3) Build all Gravity core sources into a static archive
#    (all sources instrumented with clang + fuzzer-no-link + ASAN/UBSAN)
# ---------------------------------------------------------------------------
OBJ_DIR="$WORK/gravity_obj"
rm -rf "$OBJ_DIR"
mkdir -p "$OBJ_DIR"

GRAVITY_SRCS=$(find "$SRC_ROOT/src/compiler" "$SRC_ROOT/src/runtime" \
                    "$SRC_ROOT/src/shared"   "$SRC_ROOT/src/utils" \
                    "$SRC_ROOT/src/optionals" -name '*.c' | sort)

for f in $GRAVITY_SRCS; do
  obj="$OBJ_DIR/$(basename "$f").o"
  echo "[*] compiling $(basename "$f")"
  $CC $CFLAGS $GRAVITY_CFLAGS $INC -c "$f" -o "$obj"
done

echo "[*] archiving libgravity.a"
ar rcs "$WORK/libgravity.a" "$OBJ_DIR"/*.o
ls -la "$WORK/libgravity.a"

# ---------------------------------------------------------------------------
# 4) Build the fuzz targets (link with libFuzzer runtime)
# ---------------------------------------------------------------------------
if [ -n "$LIB_FUZZING_ENGINE" ] && [ -f "$LIB_FUZZING_ENGINE" ]; then
  FUZZER_LINK="$LIB_FUZZING_ENGINE"
else
  FUZZER_LINK="-fsanitize=fuzzer"
fi
echo "[*] fuzzer link flags: $FUZZER_LINK"

LINK_SAN="-O1 -fno-omit-frame-pointer -gline-tables-only -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all"

HARNESS_DIR="$SRC_ROOT/fuzz"
FUZZERS="gravity_compiler_fuzzer fuzz_compiler fuzz_json fuzz_loadbuffer fuzz_vm"

for h in $FUZZERS; do
  echo "[*] building $h"
  $CC $CFLAGS $GRAVITY_CFLAGS $INC -c "$HARNESS_DIR/$h.c" -o "$WORK/$h.o"
  if [ "$FUZZER_LINK" = "-fsanitize=fuzzer" ]; then
    $CXX $LINK_SAN "$WORK/$h.o" "$WORK/libgravity.a" -lm -o "$OUT/$h"
  else
    $CXX $LINK_SAN "$WORK/$h.o" "$WORK/libgravity.a" \
         "$FUZZER_LINK" -lm -o "$OUT/$h"
  fi
  ls -la "$OUT/$h" | awk '{print "    ->", $NF, "("$5" bytes)"}'
done

# ---------------------------------------------------------------------------
# 5) Seed corpora
# ---------------------------------------------------------------------------
# 5a) source-code corpus (existing .gravity tests) -> compiler/json/vm
mkdir -p "$WORK/corpus_src"
find "$SRC_ROOT/test/fuzzy" "$SRC_ROOT/test/unittest" \
     "$SRC_ROOT/test/infiniteloop" -name '*.gravity' -exec cp {} "$WORK/corpus_src/" \; 2>/dev/null || true
ls "$WORK/corpus_src" | wc -l

# a few hand-written valid JSON seeds for the JSON parser
printf '{"a":1,"b":[1,2,3],"c":"str"}\n'  > "$WORK/corpus_src/valid.json"
printf '[1,2,3,{"k":[true,false,null]}]'  >> "$WORK/corpus_src/valid.json"

# 5b) bytecode corpus (JSON serialized closures) -> loadbuffer
#     build the gravity CLI just for seed generation (fuzzer-no-link keeps main)
mkdir -p "$WORK/bc_corpus"
$CC $CFLAGS $GRAVITY_CFLAGS $INC -c "$SRC_ROOT/src/cli/gravity.c" -o "$WORK/gravity_cli.o"
$CXX -O1 -fno-omit-frame-pointer -gline-tables-only -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all \
     "$WORK/gravity_cli.o" "$WORK/libgravity.a" -lm -o "$WORK/gravity_cli"

i=0
for f in $(find "$SRC_ROOT/test/unittest" -name '*.gravity' | sort | head -60); do
  i=$((i+1))
  "$WORK/gravity_cli" -c "$f" -o "$WORK/bc_corpus/seed_$i.json" >/dev/null 2>&1 || true
done
ls "$WORK/bc_corpus" | wc -l

# 5c) package into $OUT (zip + raw dir; libFuzzer accepts both)
mkdir -p "$OUT/seeds"
for pair in "gravity_compiler_fuzzer:corpus_src" "fuzz_compiler:corpus_src" \
            "fuzz_json:corpus_src" "fuzz_vm:corpus_src" "fuzz_loadbuffer:bc_corpus"; do
  tgt="${pair%%:*}"
  src="${pair##*:}"
  ( cd "$WORK/$src" && zip -q -r "$OUT/${tgt}_seed_corpus.zip" . ) || true
  cp -r "$WORK/$src" "$OUT/seeds/$tgt"
done

echo "[*] OUT contents:"
ls -la "$OUT"
echo "[*] Build done."
