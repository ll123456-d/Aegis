#!/bin/bash -eu
###############################################################################
# Aegis / OSS-Fuzz build script -- baresip 4.12.0  (AFL++ backend)
#
# Target   : sdp_decode_multipart()   (src/sdp.c:103, declared in src/core.h)
# Harness  : $SRC/harness.c           (LLVMFuzzerTestOneInput + LLVMFuzzerInitialize)
# Backend  : AFL++ 4.34a  ->  afl-clang-fast + libAFLDriver.a + ASAN + UBSAN
#
# Container layout (base-builder):
#   /src                 baresip source tree (this file lives here)
#   /src/aflplusplus     AFL++ 4.34a toolchain (bundled with the image)
#   /src/libre           libre 4.12.0 sources (baresip's only hard dependency)
#   /out                 fuzz binaries
#   /work                scratch
###############################################################################

# NOTE: the shebang flags are dropped when the script is invoked as
# `bash /src/oss-fuzz-build.sh`, so the strict flags are repeated here.
set -eu
set -o pipefail

# ----------------------------------------------------------------- toolchain
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
export CFLAGS="${CFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export CXXFLAGS="${CXXFLAGS:-} -fsanitize=address,undefined -fno-sanitize-recover=all"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Keep the AFL++ runtime quiet so the build log stays readable.
export AFL_QUIET=1

# --------------------------------------------------------------------- paths
APP_SRC=$SRC                 # baresip tree (mounted at /src)
LIBRE_SRC=/src/libre         # libre sources (dependency)
LIBRE_BLD="$WORK/libre-build"

mkdir -p "$WORK" "$OUT"

echo "=== [aegis] toolchain ==="
"$CC" --version | head -1
echo "AFL_PATH=$AFL_PATH"
echo "LIB_FUZZING_ENGINE=$LIB_FUZZING_ENGINE"

# =========================================================================
# 1. libre (re) -- static, AFL-instrumented, ASAN+UBSAN
#
#    NOTE: -DRELEASE is deliberately NOT defined.  libre's MBUF_DEBUG is
#    gated on it (include/re_mbuf.h:11) and MBUF_CHECK_POS -> RE_BREAKPOINT
#    is what turns an mbuf pos/end invariant violation into a hard SIGTRAP,
#    which is how the verified PoC (verify/crash-nul-boundary.bin) is
#    observed.  See build_report.json -> "known_crash_reproducer".
# =========================================================================
echo "=== [aegis] configuring libre ==="
cmake -S "$LIBRE_SRC" -B "$LIBRE_BLD" \
	-DCMAKE_C_COMPILER="$CC" \
	-DCMAKE_C_FLAGS="$CFLAGS -g -fno-omit-frame-pointer" \
	-DCMAKE_BUILD_TYPE=RelWithDebInfo \
	-DLIBRE_BUILD_SHARED=OFF \
	-DLIBRE_BUILD_STATIC=ON \
	-DUSE_REM=OFF \
	-DUSE_RTMP=OFF \
	-DUSE_BFCP=OFF \
	-DUSE_PCP=OFF \
	> "$WORK/libre-cmake.log" 2>&1 || {
		echo "--- libre cmake failed ---"; tail -40 "$WORK/libre-cmake.log"; exit 1;
	}

echo "=== [aegis] building libre ==="
cmake --build "$LIBRE_BLD" -j"$(nproc)" \
	> "$WORK/libre-make.log" 2>&1 || {
		echo "--- libre build failed ---"; tail -60 "$WORK/libre-make.log"; exit 1;
	}

LIBRE_A="$LIBRE_BLD/libre.a"
[ -f "$LIBRE_A" ] || { echo "libre.a not produced"; ls -la "$LIBRE_BLD"; exit 1; }
echo "libre.a -> $(ls -la "$LIBRE_A")"

# =========================================================================
# 2. baresip objects needed by the harness
#
#    src/sdp.c holds sdp_decode_multipart() and sdp_fingerprint_decode();
#    every external symbol it references (re_regex, re_snprintf, pl_set_mbuf,
#    pl_strstr, mbuf_advance, ch_hex, sdp_media_rformat, sdp_media_rport)
#    comes from libre, so no other baresip translation unit is required.
#    src/core.h must be on the include path: sdp_decode_multipart() is
#    declared there, not in the public include/baresip.h.
# =========================================================================
INC="-I$APP_SRC/include -I$APP_SRC/src -I$LIBRE_SRC/include"

echo "=== [aegis] compiling baresip src/sdp.c ==="
$CC $CFLAGS -std=c11 -g $INC -c "$APP_SRC/src/sdp.c" -o "$WORK/sdp.o"

echo "=== [aegis] compiling harness.c ==="
$CC $CFLAGS -std=c11 -g $INC -c "$APP_SRC/harness.c" -o "$WORK/harness.o"

# =========================================================================
# 3. link the fuzz target
#    libAFLDriver.a supplies main() (it reads @@/stdin and calls
#    LLVMFuzzerTestOneInput).  afl-clang-fast++ is used as the link driver so
#    that libstdc++ (needed by libAFLDriver) and the AFL runtime are added.
# =========================================================================
echo "=== [aegis] linking fuzz targets ==="
$CXX $CXXFLAGS "$WORK/harness.o" "$WORK/sdp.o" \
	"$LIB_FUZZING_ENGINE" "$LIBRE_A" \
	-lssl -lcrypto -lpthread -lm \
	-o "$OUT/sdp_decode_multipart_fuzzer"

# =========================================================================
# 4. optional second harness -- sdp_fingerprint_decode()
#    Same translation unit, same libre; a pure-string target, so it costs
#    one extra link.  Built only if the extra harness file is present.
# =========================================================================
if [ -f "$APP_SRC/harness_fingerprint.c" ]; then
	echo "=== [aegis] compiling harness_fingerprint.c ==="
	$CC $CFLAGS -std=c11 -g $INC -c "$APP_SRC/harness_fingerprint.c" \
		-o "$WORK/harness_fingerprint.o"
	$CXX $CXXFLAGS "$WORK/harness_fingerprint.o" "$WORK/sdp.o" \
		"$LIB_FUZZING_ENGINE" "$LIBRE_A" \
		-lssl -lcrypto -lpthread -lm \
		-o "$OUT/sdp_fingerprint_decode_fuzzer"
fi

# =========================================================================
# 5. optional third harness -- netstring_read() (ctrl_tcp control channel)
# =========================================================================
if [ -f "$APP_SRC/harness_netstring.c" ]; then
	echo "=== [aegis] compiling harness_netstring.c ==="
	NS_INC="-I$APP_SRC/modules/ctrl_tcp/netstring -I$LIBRE_SRC/include"
	$CC $CFLAGS -std=c11 -g $NS_INC \
		-c "$APP_SRC/harness_netstring.c" -o "$WORK/harness_netstring.o"
	$CC $CFLAGS -std=c11 -g $NS_INC \
		-c "$APP_SRC/modules/ctrl_tcp/netstring/netstring.c" \
		-o "$WORK/netstring.o"
	# netstring.c also references _re_snprintf() (netstring_num_len /
	# netstring_buffer_size), so libre is pulled in here as well.
	$CXX $CXXFLAGS "$WORK/harness_netstring.o" "$WORK/netstring.o" \
		"$LIB_FUZZING_ENGINE" "$LIBRE_A" \
		-lssl -lcrypto -lpthread -lm \
		-o "$OUT/netstring_read_fuzzer"
fi

# =========================================================================
# 6. optional fourth harness -- stunuri_decode()
#    Needs src/stunuri.c plus src/log.c (baresip's _warning() is what
#    stunuri.c logs through); both resolve entirely against libre.
# =========================================================================
if [ -f "$APP_SRC/harness_stunuri.c" ]; then
	echo "=== [aegis] compiling harness_stunuri.c ==="
	$CC $CFLAGS -std=c11 -g $INC -c "$APP_SRC/harness_stunuri.c" \
		-o "$WORK/harness_stunuri.o"
	$CC $CFLAGS -std=c11 -g $INC -c "$APP_SRC/src/stunuri.c" \
		-o "$WORK/stunuri.o"
	$CC $CFLAGS -std=c11 -g $INC -c "$APP_SRC/src/log.c" \
		-o "$WORK/log.o"
	$CXX $CXXFLAGS "$WORK/harness_stunuri.o" "$WORK/stunuri.o" "$WORK/log.o" \
		"$LIB_FUZZING_ENGINE" "$LIBRE_A" \
		-lssl -lcrypto -lpthread -lm \
		-o "$OUT/stunuri_decode_fuzzer"
fi

echo "=== [aegis] build finished, targets in $OUT ==="
ls -la "$OUT"
