#!/bin/bash
# =============================================================================
# <system> oss-fuzz-build.sh
#   Project : ldns 1.9.3 (NLnet Labs) -- autotools (hand-written Makefile.in, not automake)
#   Target : ldns_wire2pkt() [wire2host.c:406]  DNS wire packet parsing main entry point
#   backend: AFL++ 4.34a  (afl-clang-fast + libAFLDriver.a + ASAN + UBSAN)
#   Run : docker run --rm \
#            -v <source tree>:/src/ldns:ro -v <task workspace>:/src/task -v <fuzz output dir>:/out \
#            gcr.io/oss-fuzz-base/base-builder:latest /bin/bash /src/task/oss-fuzz-build.sh
#
# Design notes (including pitfall fix log):
#   1) Mount source at /src/ldns (subdirectory), never at the /src top level -- otherwise it shadows the image's
#      pre-installed /src/aflplusplus toolchain.
#   2) The host source tree is a git checkout and is missing install-sh from the upstream tarball (.gitignore:155
#      explicitly ignore /install-sh), while configure.ac's COPY_HEADER_FILES macro needs to call
#      `sh $srcdir/install-sh`, in-tree builds will also hit "same file" when source=target.
#      → fix: copy drill/install-sh from the repository into the source copy root, and switch to
#        upstream's native out-of-tree (VPATH) build support (Makefile.in references via $(srcdir)/
#        source file, lines 138-142), source and target are different files, install-sh works normally.
#   3) The source copy excludes host gcc build artifacts (*.o/.libs/config.status/generated header ldns/config.h
#      etc.), ensuring libldns.a is 100% re-instrumented by afl-clang-fast (the host's leftover uninstrumented
#      .libs/libldns.a will zero out AFL coverage, already empirically verified historically).
# =============================================================================
set -euo pipefail

# ---------- 1. AFL++ toolchain environment ----------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="$CFLAGS"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# AFL++ fuzzing engine: AFLDriver provides main(), compatible with libFuzzer-style harness
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# sanitizer runtime behavior: build-time (configure's link/run tests) matches Fuzz Agent runtime
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:allocator_may_return_null=1:symbolize=0"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

SRC_ROOT="${SRC_ROOT:-/src/ldns}"        # read-only source tree (mounted, never written)
HARNESS_DIR="${HARNESS_DIR:-/src/task}"  # directory containing harness.c (mounted)
OUT="${OUT:-/out}"                       # fuzz artifact output directory (mounted)
LOG_DIR="${LOG_DIR:-/src/task/build}"    # build log (mounted, still inspectable after container teardown)
SRC_COPY=/tmp/ldns-src                   # in-container source copy (writable)
BUILD_DIR=/tmp/ldns-build                # out-of-tree build directory
JOBS="$(nproc)"

mkdir -p "$LOG_DIR" "$OUT"

echo "=== [0/7] environment self-check ==="
echo "CC                 = $CC"
echo "AFL_PATH           = $AFL_PATH"
echo "LIB_FUZZING_ENGINE = $LIB_FUZZING_ENGINE"
echo "CFLAGS             = $CFLAGS"
echo "JOBS               = $JOBS"
"$CC" --version | head -1
"$AFL_PATH/afl-fuzz" --version
test -f "$LIB_FUZZING_ENGINE" || { echo "FATAL: $LIB_FUZZING_ENGINE does not exist"; exit 1; }
test -f "$SRC_ROOT/configure" || { echo "FATAL: $SRC_ROOT/configure does not exist"; exit 1; }
test -f "$HARNESS_DIR/harness.c" || { echo "FATAL: $HARNESS_DIR/harness.c does not exist"; exit 1; }
test -f "$SRC_ROOT/drill/install-sh" || { echo "FATAL: drill/install-sh not found in repo, cannot backfill aux files"; exit 1; }

# ---------- 2. Clean source copy (exclude host gcc build artifacts and configure-generated files) ----------
echo "=== [1/7] copy source to $SRC_COPY (excluding build residue) ==="
rm -rf "$SRC_COPY" "$BUILD_DIR"
mkdir -p "$SRC_COPY"
tar -C "$SRC_ROOT" \
    --exclude='./.git' \
    --exclude='*.o' --exclude='*.lo' --exclude='*.la' --exclude='*.a' \
    --exclude='./.libs' --exclude='autom4te.cache' \
    --exclude='./config.cache' --exclude='./config.log' --exclude='./config.status' \
    --exclude='./Makefile' --exclude='./config.h' \
    --exclude='./ldns/config.h' --exclude='./ldns/common.h' \
    --exclude='./ldns/net.h' --exclude='./ldns/util.h' \
    -cf - . | tar -C "$SRC_COPY" -xf -
echo "Source copy size: $(du -sh "$SRC_COPY" | cut -f1)"

# Fix 2): fill in aux files. install-sh is ignored by .gitignore, but is present in the upstream tarball,
# not in the git tree; the repo's bundled drill/install-sh is the same automake script.
cp -p "$SRC_COPY/drill/install-sh" "$SRC_COPY/install-sh"
chmod +x "$SRC_COPY/install-sh"
ls -la "$SRC_COPY/install-sh"

# ---------- 3. configure(out-of-tree / VPATH) ----------
# configure and acx_nlnetlabs.m4 are pre-generated, no autoreconf needed (the image also lacks autotools).
# SSL detection is pure directory traversal + AC_LINK_IFELSE, does not depend on pkg-config (no pkg-config in the image).
# Disable drill/examples/pyldns/perl bindings, build only the library itself.
echo "=== [2/7] configure (VPATH: srcdir=$SRC_COPY, builddir=$BUILD_DIR) ==="
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
if ! "$SRC_COPY/configure" \
        --without-drill --without-examples \
        --without-pyldns --without-pyldnsx --without-p5-dns-ldns \
        > "$LOG_DIR/configure.log" 2>&1; then
    echo "!!! configure failed, tail of log (see $LOG_DIR/configure.log for full log) !!!"
    tail -50 "$LOG_DIR/configure.log"
    exit 1
fi
echo "SSL-related checks:"
grep -iE "ssl|sha256|crypto" "$LOG_DIR/configure.log" | head -6 || true
echo "Header copy result (builddir/ldns): $(ls "$BUILD_DIR/ldns/*.h" 2>/dev/null | wc -l) files"
echo "configure tail:"; tail -4 "$LOG_DIR/configure.log"

# ---------- 4. Build static library (full re-instrumented rebuild) ----------
# Build only libldns.la: produces .libs/libldns.a (static) + .so; link the static version to ensure all instrumentation goes into the binary.
echo "=== [3/7] make libldns.la (afl-clang-fast instrumentation) ==="
if ! make -j"$JOBS" libldns.la > "$LOG_DIR/make.log" 2>&1; then
    echo "!!! make failed, tail of log (see $LOG_DIR/make.log for full log) !!!"
    tail -50 "$LOG_DIR/make.log"
    exit 1
fi
echo "Compile command count: $(grep -cE 'afl-clang-fast|afl-cc' "$LOG_DIR/make.log" || true)"
tail -3 "$LOG_DIR/make.log"
ls -la "$BUILD_DIR/.libs/libldns.a"
# Confirm the static library is actually instrumented by AFL (__afl_* symbols present)
if nm "$BUILD_DIR/.libs/libldns.a" 2>/dev/null | grep -q "__afl_area_ptr\|__afl_persistent_loop"; then
    echo "AFL instrumentation check: libldns.a contains __afl_* runtime symbols ✓"
else
    echo "Warning: libldns.a has no __afl_* symbols, coverage may be ineffective"
fi

# ---------- 5. Compile fuzz target ----------
echo "=== [4/7] compile fuzz target: ldns_wire2pkt_fuzzer ==="
# $CFLAGS is intentionally unquoted (word splitting needed). Harness includes <ldns/ldns.h>,
# -I provides both builddir (generated ldns/config.h + copied pure headers) and srcdir (as a fallback).
# Link order: harness.c -> libldns.a -> libAFLDriver.a(provides main) -> -lssl -lcrypto,
# Make libldns.a's undefined symbols against OpenSSL resolve at the later -lcrypto.
"$CC" $CFLAGS \
    -I"$BUILD_DIR" -I"$SRC_COPY" \
    "$HARNESS_DIR/harness.c" \
    "$BUILD_DIR/.libs/libldns.a" \
    $LIB_FUZZING_ENGINE \
    -lssl -lcrypto \
    -o "$OUT/ldns_wire2pkt_fuzzer"

test -x "$OUT/ldns_wire2pkt_fuzzer" || { echo "FATAL: fuzz target was not generated"; exit 1; }
ls -la "$OUT/ldns_wire2pkt_fuzzer"
if nm "$OUT/ldns_wire2pkt_fuzzer" 2>/dev/null | grep -q "__afl_area_ptr"; then
    echo "AFL instrumentation check: fuzz target contains __afl_* symbols ✓"
else
    echo "Warning: fuzz target has no __afl_* symbols"
fi
nm "$OUT/ldns_wire2pkt_fuzzer" 2>/dev/null | grep -q " T main" && echo "AFLDriver main() confirmed ✓"

# ---------- 6. Generate basic DNS seed corpus ----------
# ldns repo has no ready-made binary wire corpus (test messages exist as C arrays); here we construct structurally valid
# DNS packet seed, so the Fuzz Agent's coverage-guided run starts from a valid packet.
echo "=== [5/7] generate base DNS seed corpus ==="
SEED_DIR="$OUT/ldns_wire2pkt_fuzzer_seed_corpus"
rm -rf "$SEED_DIR"
mkdir -p "$SEED_DIR"
SEED_DIR="$SEED_DIR" python3 - <<'PY'
import os, struct, zipfile

d = os.environ["SEED_DIR"]

def hdr(pid, flags, qd, an, ns, ar):
    return struct.pack(">HHHHHH", pid, flags, qd, an, ns, ar)

def name(*labels):
    return b"".join(bytes([len(l)]) + l for l in labels) + b"\x00"

A, IN, MX, TXT, AAAA, OPT, CNAME = (struct.pack(">H", t) for t in (1, 1, 15, 16, 48, 41, 5))

seeds = {}
# 1) Standard query: example.com A IN
seeds["q_a.bin"] = hdr(0x1234, 0x0100, 1, 0, 0, 0) + name(b"example", b"com") + A + IN
# 2) Valid response: qd=1 an=1, answer name points back to the question name via the 0xC00C compression pointer
seeds["resp_a.bin"] = (hdr(0xBEEF, 0x8180, 1, 1, 0, 0)
                       + name(b"example", b"com") + A + IN
                       + b"\xc0\x0c" + A + IN + struct.pack(">IH", 300, 4)
                       + bytes([93, 184, 216, 34]))
# 3) MX query + EDNS0 OPT additional (arcount=1, empty rdata)
seeds["mx_edns.bin"] = (hdr(0x0001, 0x0100, 1, 0, 0, 1)
                        + name(b"example", b"com") + MX + IN
                        + b"\x00" + OPT + struct.pack(">IH", 4096, 0))
# 4) CNAME + AAAA chained answers (multiple answers + compression pointers)
seeds["cname_aaaa.bin"] = (hdr(0x0002, 0x8180, 1, 2, 0, 0)
                           + name(b"www", b"example", b"com") + A + IN
                           + b"\xc0\x0c" + CNAME + IN + struct.pack(">IH", 60, 8)
                           + name(b"host", b"example", b"com")
                           + b"\xc0\x29" + AAAA + IN + struct.pack(">IH", 60, 16)
                           + bytes.fromhex("20010db8000000000000000000000001"))
# 5) TXT query (character-string length field path)
seeds["q_txt.bin"] = hdr(0x0003, 0x0100, 1, 0, 0, 0) + name(b"_dmarc", b"example", b"com") + TXT + IN
# 6) Header-only (qd/an/ns/ar all 0) — shortest valid message boundary
seeds["hdr_only.bin"] = hdr(0x0004, 0x0100, 0, 0, 0, 0)
# 7) Root zone NS query (single-label root name)
seeds["q_root_ns.bin"] = hdr(0x0005, 0x0100, 1, 0, 0, 0) + b"\x00" + struct.pack(">H", 2) + IN

for fn, data in seeds.items():
    with open(os.path.join(d, fn), "wb") as f:
        f.write(data)
    print("%-16s %3d bytes" % (fn, len(data)))

zpath = os.path.join(os.path.dirname(d), "ldns_wire2pkt_fuzzer_seed_corpus.zip")
with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
    for fn in seeds:
        z.write(os.path.join(d, fn), fn)
print("zip ->", zpath)
PY
ls "$SEED_DIR"

# ---------- 7. Smoke test ----------
# AFLDriver is not libFuzzer, does not accept -runs=N; drive a single run with a single-file argument.
echo "=== [6/7] smoke test (AFLDriver single-file mode) ==="
smoke_ok=0
total=0
for f in "$SEED_DIR"/*.bin; do
    total=$((total + 1))
    if "$OUT/ldns_wire2pkt_fuzzer" "$f" > "$LOG_DIR/smoke.log" 2>&1; then
        smoke_ok=$((smoke_ok + 1))
    else
        echo "Note: $(basename "$f") non-zero exit:"; tail -15 "$LOG_DIR/smoke.log"
    fi
done
echo "Smoke test passed $smoke_ok / $total valid seeds"

echo "=== [7/7] quick coverage instrumentation verification (afl-showmap) ==="
if "$AFL_PATH/afl-showmap" -q -o "$LOG_DIR/map.out" -- \
        "$OUT/ldns_wire2pkt_fuzzer" "$SEED_DIR/resp_a.bin" 2>"$LOG_DIR/showmap.err"; then
    echo "afl-showmap hit $(wc -l < "$LOG_DIR/map.out") edges (>0 means instrumentation works)"
else
    echo "afl-showmap error (does not affect build result):"; tail -5 "$LOG_DIR/showmap.err"
fi

echo "=== build complete ==="
echo "fuzz target : $OUT/ldns_wire2pkt_fuzzer"
echo "Seed corpus : $SEED_DIR (+ ldns_wire2pkt_fuzzer_seed_corpus.zip)"
echo "Build logs  : $LOG_DIR/{configure.log,make.log}"
echo "Fuzz Agent must use same-version driver: $AFL_PATH/afl-fuzz  (AFL++ 4.34a)"
