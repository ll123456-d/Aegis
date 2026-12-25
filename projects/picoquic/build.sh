#!/bin/bash
set -eux
###############################################################################
# Aegis / OSS-Fuzz build script for picoquic
#
#   Target : picoquic_incoming_packet()   (picoquic/packet.c:2476)
#   Harness: harness.c  ->  LLVMFuzzerTestOneInput
#
# Fuzz backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanitizers   : ASAN + UBSAN
#
# The Fuzz Agent MUST run the produced binaries with
#   /src/aflplusplus/afl-fuzz        (AFL++ 4.34a -- same version as the
#                                     instrumentation pass below)
# and with these runtime options (AFL++ itself demands the ASAN ones):
#   ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0
#   UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:print_stacktrace=1
#   AFL_MAP_SIZE=<value printed by this script>
# (The UBSAN ones are also compiled in as defaults -- see sanitizer_defaults.c --
#  so UBSAN findings abort with SIGABRT even if UBSAN_OPTIONS is not exported.)
#
# Layout expected inside the base-builder container
# ------------------------------------------------
#   /src/aflplusplus            AFL++ toolchain shipped in the image
#                               (NOT shadowed: the picoquic source is mounted
#                                at /src/picoquic, never at /src)
#   /src/picoquic               picoquic source root   (bind mount)
#   /src/aegis              this script + harness.c (bind mount)
#   /work                       scratch / dependency builds (bind mount)
#   /out                        fuzz binaries
#
# picotls is NOT vendored in the picoquic tree (.gitmodules is empty and there
# is no picotls/ directory).  It is therefore fetched here as a *build
# dependency*, pinned to the exact tag that picoquic's CMakeLists.txt uses for
# its own FetchContent path (PICOQUIC_FETCH_PTLS_DEFAULT_TAG).
###############################################################################

# --------------------------------------------------------------------------- #
# 0. Toolchain: AFL++ (must stay in front of the image's plain clang)
# --------------------------------------------------------------------------- #
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++

export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"

export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# IMPORTANT: without AFL_UBSAN_VERBOSE, AFL++'s afl-cc replaces UBSAN reporting
# with "-fsanitize-trap=undefined", i.e. every UBSAN finding becomes a bare
# `ud2`/SIGILL with NO diagnostic output.  With it, afl-cc injects
# "-fno-sanitize-recover=undefined" instead and UBSAN prints a normal
# "runtime error: ..." report with a source location and stack trace.
export AFL_UBSAN_VERBOSE=1

# The AFL driver (libAFLDriver.a) supplies main(); the harness supplies
# LLVMFuzzerInitialize()/LLVMFuzzerTestOneInput().
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep the compiler wrapper quiet but keep its errors visible.
export AFL_QUIET=1
# Do not let AFL++ drop the optimisation level forced by the project's CMake.
export AFL_DONT_OPTIMIZE=1
# Instrumentation passes / plugins live next to the afl-cc binaries.
export AFL_LLVM_INSTRUMENT="${AFL_LLVM_INSTRUMENT:-PCGUARD}"

# --------------------------------------------------------------------------- #
# 0b. pkg-config shim
#     picotls' CMakeLists.txt calls FIND_PACKAGE(PkgConfig REQUIRED) but never
#     actually queries a package through it.  The base-builder image ships no
#     pkg-config binary, so provide a minimal one (avoids an apt-get round trip
#     and keeps the build network-light).
# --------------------------------------------------------------------------- #
if ! command -v pkg-config >/dev/null 2>&1; then
    cat > /usr/local/bin/pkg-config <<'PKGCONFIG_STUB'
#!/bin/sh
# Minimal pkg-config stand-in: satisfies FIND_PACKAGE(PkgConfig REQUIRED).
case "$1" in
    --version)                  echo "0.29.2"; exit 0 ;;
    --atleast-pkgconfig-version) exit 0 ;;
    --exists|--print-errors)    exit 1 ;;
    --modversion|--variable=*)  echo ""; exit 1 ;;
    --cflags|--libs|--libs-only-l|--libs-only-L|--cflags-only-I|--cflags-only-other) exit 0 ;;
    *)                          exit 1 ;;
esac
PKGCONFIG_STUB
    chmod +x /usr/local/bin/pkg-config
fi

# --------------------------------------------------------------------------- #
# 1. Locate the pieces
# --------------------------------------------------------------------------- #
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Source root: prefer the dedicated /src/picoquic mount (it keeps /src/aflplusplus
# visible); fall back to /src if the source was mounted there directly.
if [ -z "${PICOQUIC_SRC:-}" ]; then
    if [ -f /src/picoquic/picoquic/picoquic.h ]; then
        PICOQUIC_SRC=/src/picoquic
    elif [ -f /src/picoquic/picoquic.h ]; then
        PICOQUIC_SRC=/src
    else
        PICOQUIC_SRC=/src/picoquic
    fi
fi

HARNESS="${HARNESS:-$SCRIPT_DIR/harness.c}"
SANITIZER_DEFAULTS="${SANITIZER_DEFAULTS:-$SCRIPT_DIR/sanitizer_defaults.c}"
if [ ! -f "$HARNESS" ]; then
    if [ -f "$PICOQUIC_SRC/../aegis/harness.c" ]; then
        HARNESS="$PICOQUIC_SRC/../aegis/harness.c"
        SANITIZER_DEFAULTS="$PICOQUIC_SRC/../aegis/sanitizer_defaults.c"
    fi
fi

OUT="${OUT:-/out}"
WORK="${WORK:-/work}"
BUILD_DIR="$WORK/picoquic-build"
PTLS_SRC="$WORK/deps/picotls"
DEPS_DIR="$WORK/deps"

# picotls revision pinned by picoquic's own CMakeLists.txt
# (PICOQUIC_FETCH_PTLS_DEFAULT_TAG).
PTLS_TAG="${PTLS_TAG:-f06553b877ada93c860dd1db9002eabf7365292d}"

mkdir -p "$OUT" "$WORK" "$DEPS_DIR"

test -f "$PICOQUIC_SRC/CMakeLists.txt"
test -f "$HARNESS"
test -f "$LIB_FUZZING_ENGINE"
test -x "$CC"

echo "=== picoquic src : $PICOQUIC_SRC"
echo "=== harness      : $HARNESS"
echo "=== CC           : $CC"
"$CC" --version | head -1 || true
echo "=== afl-fuzz     : $(/src/aflplusplus/afl-fuzz --version 2>&1 | head -1)"

# --------------------------------------------------------------------------- #
# 2. Fetch the picotls dependency
#    (build dependency only -- it is not part of the target project's tree)
# --------------------------------------------------------------------------- #
if [ ! -f "$PTLS_SRC/include/picotls.h" ]; then
    rm -rf "$PTLS_SRC"
    mkdir -p "$PTLS_SRC"
    (
        cd "$PTLS_SRC"
        git init -q .
        git remote add origin https://github.com/h2o/picotls.git
        # Fetch exactly the pinned revision (GitHub allows fetching by SHA).
        git fetch -q --depth 1 origin "$PTLS_TAG"
        git checkout -q FETCH_HEAD
        # deps/cifra and deps/micro-ecc are vendored in the picotls tree at this
        # revision; only deps/picotest is a submodule (tests only, optional).
        git submodule update --init --recursive --depth 1 || true
    )
fi

test -f "$PTLS_SRC/include/picotls.h"
echo "=== picotls at: $(cd "$PTLS_SRC" && git rev-parse HEAD)"

# --------------------------------------------------------------------------- #
# 3. Configure picoquic with CMake
#    - PICOQUIC_FETCH_PTLS=ON  -> uses picoquic's own supported picotls path
#    - FETCHCONTENT_SOURCE_DIR_PICOTLS -> reuse the checkout made above
#    - only picoquic-core is built (no tests / demo / http / bench)
# --------------------------------------------------------------------------- #
rm -rf "$BUILD_DIR"
cmake -S "$PICOQUIC_SRC" -B "$BUILD_DIR" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_C_FLAGS="$CFLAGS" \
    -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
    -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DBUILD_SHARED_LIBS=OFF \
    -DPICOQUIC_FETCH_PTLS=ON \
    -DPICOQUIC_FETCH_PTLS_TAG="$PTLS_TAG" \
    -DFETCHCONTENT_SOURCE_DIR_PICOTLS="$PTLS_SRC" \
    -DPTLS_WITH_FUSION=OFF \
    -DWITH_AEGIS=OFF \
    -DWITH_MBEDTLS=OFF \
    -DWITH_IO_URING=OFF \
    -DBUILD_TESTING=OFF \
    -Dpicoquic_BUILD_TESTS=OFF \
    -DBUILD_PICO_SIM=OFF \
    -DBUILD_DEMO=OFF \
    -DBUILD_HTTP=OFF \
    -DBUILD_PQBENCH=OFF \
    -DBUILD_LOGLIB=OFF \
    -DBUILD_LOGREADER=OFF

# --------------------------------------------------------------------------- #
# 4. Build picoquic-core (pulls in picotls-core/openssl/minicrypto)
# --------------------------------------------------------------------------- #
cmake --build "$BUILD_DIR" --target picoquic-core -j "$(nproc)"

# --------------------------------------------------------------------------- #
# 5. Collect the static archives (order-independent via --start-group)
# --------------------------------------------------------------------------- #
LIBS="$(find "$BUILD_DIR" -name '*.a' | sort | tr '\n' ' ')"
echo "=== archives: $LIBS"
test -n "$LIBS"

# --------------------------------------------------------------------------- #
# 6. Build the fuzz target
# --------------------------------------------------------------------------- #
TARGET="$OUT/picoquic_incoming_packet_fuzzer"

"$CC" $CFLAGS \
    -I"$PICOQUIC_SRC/picoquic" \
    -I"$PTLS_SRC/include" \
    "$HARNESS" \
    "$SANITIZER_DEFAULTS" \
    -o "$TARGET" \
    -Wl,--start-group $LIBS -Wl,--end-group \
    "$LIB_FUZZING_ENGINE" \
    -lssl -lcrypto -lpthread -lm -ldl -lstdc++

test -x "$TARGET"

# --------------------------------------------------------------------------- #
# 7. Ship the test certificate pair next to the binary.
#    The harness builds a *server-side* QUIC context from certs/cert.pem +
#    certs/key.pem (a client-only context short-circuits the Initial-packet
#    handler before header protection / AEAD run).  It searches, in order:
#    $PICOQUIC_FUZZ_CERT_DIR, $PICOQUIC_SRC, picoquic_solution_dir, ".", "..",
#    ... so running the fuzzer with CWD=$OUT finds ./certs/cert.pem.
# --------------------------------------------------------------------------- #
if [ -d "$PICOQUIC_SRC/certs" ]; then
    mkdir -p "$OUT/certs"
    cp -f "$PICOQUIC_SRC"/certs/*.pem "$OUT/certs/" 2>/dev/null || true
fi

# --------------------------------------------------------------------------- #
# 8. Verify: instrumentation present + binary actually runs
# --------------------------------------------------------------------------- #
echo "=== instrumentation symbols ==="
nm "$TARGET" 2>/dev/null | grep -c "__afl" || true

# AFL map size (AFL++ PCGUARD over picoquic+picotls+OpenSSL needs a map larger
# than the 64 KiB default; afl-fuzz refuses to start without AFL_MAP_SIZE).
MAP_SIZE="$(cd "$OUT" && AFL_DUMP_MAP_SIZE=1 ./picoquic_incoming_packet_fuzzer 2>/dev/null | tail -1 || true)"
echo "=== AFL_MAP_SIZE=$MAP_SIZE ==="

SMOKE_DIR="$WORK/smoke"
mkdir -p "$SMOKE_DIR"
python3 - "$SMOKE_DIR/seed.bin" <<'PY'
import sys
# 1200 zero bytes: >= PICOQUIC_ENFORCED_INITIAL_MTU and >= the harness floor (17)
open(sys.argv[1], "wb").write(b"\x00" * 1200)
PY

set +e
( cd "$OUT" && ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0 \
    UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:print_stacktrace=1 \
    "$TARGET" "$SMOKE_DIR/seed.bin" > "$SMOKE_DIR/run.log" 2>&1 )
SMOKE_RC=$?
set -e
echo "=== smoke test rc=$SMOKE_RC ==="
tail -20 "$SMOKE_DIR/run.log" || true
test "$SMOKE_RC" -eq 0

echo "=== BUILD OK: $TARGET ==="
ls -l "$OUT"
