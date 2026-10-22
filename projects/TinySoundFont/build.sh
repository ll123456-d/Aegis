#!/bin/bash -eu
# =============================================================================
# Aegis OSS-Fuzz build script
#
# Project : TinySoundFont  (tsf.h)  +  TinyMidiLoader (tml.h)
#           Both are single-header, C99, header-only libraries at the root of
#           the source tree.  There is no .c file and no build system: each fuzz
#           target compiles the library into its own translation unit via the
#           TSF_IMPLEMENTATION / TML_IMPLEMENTATION guard.
#
# Backend : AFL++ 4.34a  (afl-clang-fast / afl-clang-fast++ + libAFLDriver.a)
# Sanit.  : ASAN + UBSAN, -fno-sanitize-recover=all  (first violation aborts)
#
# -----------------------------------------------------------------------------
# CRITICAL VERSION MATCH
#   Every binary written to $OUT is instrumented by the AFL++ 4.34a toolchain
#   bundled at /src/aflplusplus inside gcr.io/oss-fuzz-base/base-builder.
#   The Fuzz Agent MUST run these binaries with the SAME version:
#       /src/aflplusplus/afl-fuzz        (afl-fuzz++4.34a)
#   Do not substitute a distro afl-fuzz or a libFuzzer binary.
# -----------------------------------------------------------------------------
# Layout inside the build container:
#   /src/workspace  <- project source (tsf.h, tml.h, examples/)
#   /src/task       <- this script + harness.c + harness_tml.c + seeds/
#   /src/aflplusplus<- bundled AFL++ 4.34a toolchain (do NOT shadow it)
#   $OUT            <- fuzz binaries + seed corpora
#   $WORK           <- scratch
# =============================================================================

# --- 1. AFL++ toolchain ------------------------------------------------------
export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
# -fno-sanitize=function : tsf.h:487 / tml.h:393 call the static helpers
#   tsf_stream_memory_read() / tml_stream_memory_read() through the
#   `int (*read)(void*, void*, unsigned int)` stream callback pointer.  Their
#   real first parameter is `struct tsf_stream_memory*`, so clang >= 17 (here
#   clang 22) flags the call under -fsanitize=function, which is part of
#   -fsanitize=undefined.  It fires on EVERY single parse -- including the
#   known-good 484-byte seed -- so with -fno-sanitize-recover=all the very first
#   input would abort and the fuzzer would report one identical "crash" for
#   every testcase.  It is an idiomatic-C pointer cast, not a memory-safety
#   defect, so only that one check is disabled; ASAN and every other UBSan
#   check (bounds, alignment, signed overflow, null, ...) stay enabled.
export CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function"
export CXXFLAGS="$CXXFLAGS -fsanitize=address,undefined -fno-sanitize-recover=all -fno-sanitize=function"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# Keep UBSan reports readable: without this afl-cc injects
# -fsanitize-trap=undefined (SIGILL with no diagnostic).  With it we get
# -fno-sanitize-recover=undefined, i.e. a printed report followed by abort().
export AFL_UBSAN_VERBOSE=1
# main() for every LLVMFuzzerTestOneInput target (persistent-mode driver)
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

SRCROOT="${SRCROOT:-/src/workspace}"
TASKDIR="${TASKDIR:-/src/task}"
OUT="${OUT:-/out}"
WORK="${WORK:-/work}"

# Harnesses normally live in the task dir, but fall back to the source tree so
# the script keeps working when only the source workspace is mounted.
if [ ! -f "$TASKDIR/harness.c" ] && [ -f "$SRCROOT/harness.c" ]; then
	TASKDIR="$SRCROOT"
fi

mkdir -p "$OUT" "$WORK"
LOG="$OUT/build_log"
rm -rf "$LOG"
mkdir -p "$LOG"

echo "[+] toolchain check"
"$CC" --version | head -1
"$AFL_PATH/afl-fuzz" --version | head -1
ls -l "$LIB_FUZZING_ENGINE"

# --- 2. Fuzz targets ---------------------------------------------------------
# Each target = one self-contained translation unit (harness + header-only lib).
#   -I"$SRCROOT" : tsf.h / tml.h
#   -I"$TASKDIR" : harness includes resolved relative to the task dir
#   -lm          : tsf.h uses pow/exp/sin/cos/log/floor
build_target() {
	local name="$1" harness="$2"
	echo "[+] building $OUT/$name   <- $harness"
	"$CC" $CFLAGS -I"$SRCROOT" -I"$TASKDIR" \
		"$TASKDIR/$harness" \
		"$LIB_FUZZING_ENGINE" \
		-lm \
		-o "$OUT/$name" > "$LOG/$name.build.log" 2>&1 || {
			echo "[-] BUILD FAILED for $name (tail of $LOG/$name.build.log):" >&2
			tail -60 "$LOG/$name.build.log" >&2
			return 1
		}
	ls -l "$OUT/$name"
	file "$OUT/$name" 2>/dev/null || true
}

# rank 1 : SoundFont2 in-memory parser (tsf_load_memory)
build_target tsf_load_memory_fuzzer harness.c
# rank 2 : Standard MIDI File in-memory parser (tml_load_memory)
build_target tml_load_memory_fuzzer harness_tml.c

# --- 3. Smoke tests (non fatal: a crash here is a *finding*, not a build bug) -
smoke() {
	local bin="$1"; shift
	echo "[+] smoke test: $bin $*"
	ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
	UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
		"$OUT/$bin" "$@" > "$LOG/$bin.smoke.log" 2>&1 \
		&& echo "[+] smoke OK: $bin" \
		|| echo "[!] smoke returned non-zero for $bin -- inspect $LOG/$bin.smoke.log"
	echo "    UBSan reports: $(grep -c 'runtime error' "$LOG/$bin.smoke.log" || true)"
	tail -4 "$LOG/$bin.smoke.log" || true
}

smoke tsf_load_memory_fuzzer "$TASKDIR/seeds/minimal_sf2.sf2"
smoke tsf_load_memory_fuzzer "$SRCROOT/examples/florestan-subset.sf2"
smoke tml_load_memory_fuzzer "$SRCROOT/examples/venture.mid"

# --- 4. Seed corpora (used directly as the afl-fuzz -i input directory) ---
make_seeds() {
	local bin="$1"; shift
	local dst="$OUT/${bin}_seeds"
	mkdir -p "$dst"
	local n=0
	for f in "$@"; do
		if [ -f "$f" ]; then cp "$f" "$dst/"; n=$((n + 1)); fi
	done
	echo "[+] seed corpus: $dst ($n files, $(du -sh "$dst" | cut -f1))"
}

make_seeds tsf_load_memory_fuzzer \
	"$TASKDIR/seeds/minimal_sf2.sf2" \
	"$SRCROOT/examples/florestan-subset.sf2"
make_seeds tml_load_memory_fuzzer \
	"$SRCROOT/examples/venture.mid"

# --- 5. Instrumentation self-check (afl-showmap tuple count) ------------------
# NOTE: the trailing '-' is required.  libAFLDriver only reads the testcase from
# stdin when it is told to ('-'); without it the driver waits for AFL's shared
# memory fuzzing buffer, which afl-showmap does not fill, and the run times out
# with 0 tuples.
showmap_check() {
	local bin="$1" seed="$2"
	echo "[+] afl-showmap check: $bin  (seed: $seed)"
	AFL_QUIET=1 "$AFL_PATH/afl-showmap" -m none -o "$LOG/$bin.map" \
		-- "$OUT/$bin" - < "$seed" > "$LOG/$bin.showmap.log" 2>&1 || true
	local tuples
	tuples=$(wc -l < "$LOG/$bin.map" 2>/dev/null || echo 0)
	if [ "${tuples:-0}" -gt 100 ]; then
		echo "[+] $bin instrumented: $tuples tuples"
	else
		echo "[!] $bin: only ${tuples:-0} tuples -- check instrumentation"
	fi
}

showmap_check tsf_load_memory_fuzzer "$TASKDIR/seeds/minimal_sf2.sf2"
showmap_check tml_load_memory_fuzzer "$SRCROOT/examples/venture.mid"

# --- 6. End-to-end afl-fuzz check (bounded, non fatal) -----------------------
# Proves the persistent-mode / deferred-forkserver handshake between
# libAFLDriver and afl-fuzz 4.34a actually works before the Fuzz Agent starts.
# NOTE: use a FIXED -t (not "5000+").  With the "+" suffix afl-fuzz auto-tunes
# the timeout from the calibration timings of the *small* seed and lands on
# ~5 ms, which then produces false timeouts on the 519 kB florestan seed.
echo "[+] afl-fuzz end-to-end check (bounded run)"
AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
AFL_IGNORE_PROBLEMS=1 AFL_NO_AFFINITY=1 \
	timeout 120 "$AFL_PATH/afl-fuzz" -V 25 -m none -t 1000 \
	-i "$OUT/tsf_load_memory_fuzzer_seeds" \
	-o "$WORK/afl_check" \
	-- "$OUT/tsf_load_memory_fuzzer" > "$LOG/afl-fuzz.check.log" 2>&1 || true
grep -E "execs_done|execs_per_sec|corpus_count|saved_crashes|\[!\]|\[-+\]" "$LOG/afl-fuzz.check.log" \
	| tail -12 || true
tail -3 "$LOG/afl-fuzz.check.log" || true

# --- 7. Post-build verification summary --------------------------------------
echo "[+] --- verification ------------------------------------------------"
for bin in tsf_load_memory_fuzzer tml_load_memory_fuzzer; do
	printf '%-28s ASAN syms=%s  UBSAN syms=%s  AFL markers=%s\n' "$bin" \
		"$(nm -C "$OUT/$bin" 2>/dev/null | grep -c -i '__asan_' || true)" \
		"$(nm -C "$OUT/$bin" 2>/dev/null | grep -c -i '__ubsan' || true)" \
		"$(strings "$OUT/$bin" 2>/dev/null | grep -c 'SIG_AFL' || true)"
done
ls -la "$OUT"

echo "[+] build SUCCESS"
