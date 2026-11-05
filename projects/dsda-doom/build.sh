#!/bin/bash
#
# oss-fuzz-build.sh for dsda-doom UDMF TEXTMAP parser (dsda_ParseUDMF)
#
# Backend: AFL++ 4.34a (afl-clang-fast / afl-clang-fast++) + libAFLDriver.a
# Sanitizers: ASAN + UBSAN (no-recover)
#
# Expected container: gcr.io/oss-fuzz-base/base-builder:latest with
#   /src/aflplusplus        - AFL++ 4.34a toolchain bundled in the image
#   source tree             - /src/project, /src/dsda-doom or $SRC (auto-detected)
#   harness                 - /src/task/harness.cpp, /src/harness.cpp or $SRC/harness.cpp
#   /out                    - fuzz binary output directory
#   /work                   - scratch directory
#
set -euxo pipefail

export AFL_PATH=/src/aflplusplus
export PATH=/src/aflplusplus:$PATH
export CC=/src/aflplusplus/afl-clang-fast
export CXX=/src/aflplusplus/afl-clang-fast++
# CMake normally supplies -Dstricmp=strcasecmp for non-Windows platforms
# (DsdaConfigHeader.cmake); the direct compile needs the same shims.
export CFLAGS="$CFLAGS -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Dstricmp=strcasecmp -Dstrnicmp=strncasecmp"
export CXXFLAGS="$CXXFLAGS -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Dstricmp=strcasecmp -Dstrnicmp=strncasecmp"
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
# AFL++ driver provides main() and feeds inputs through the persistent loop.
export LIB_FUZZING_ENGINE=/src/aflplusplus/libAFLDriver.a

# Locate the dsda-doom source tree (contains prboom2/src).
if [ -d /src/project/prboom2/src ]; then
  SRCROOT=/src/project
elif [ -d /src/dsda-doom/prboom2/src ]; then
  SRCROOT=/src/dsda-doom
elif [ -d "$SRC/dsda-doom/prboom2/src" ]; then
  SRCROOT="$SRC/dsda-doom"
else
  SRCROOT="$SRC"
fi
SRCDIR="$SRCROOT/prboom2/src"

# Locate the harness.
HARNESS=""
for candidate in /src/task/harness.cpp /src/harness.cpp "$SRC/harness.cpp" "$SRC/task/harness.cpp"; do
  if [ -f "$candidate" ]; then
    HARNESS="$candidate"
    break
  fi
done
if [ -z "$HARNESS" ]; then
  echo "ERROR: harness.cpp not found" >&2
  exit 1
fi

mkdir -p "$WORK/stubs" "$OUT"

# ---------------------------------------------------------------------------
# Config header: the engine normally generates config.h via CMake
# (prboom2/cmake/config.h.cin), but doomdata.h includes "config.h"
# unconditionally, so the build needs one even without HAVE_CONFIG_H.
# ---------------------------------------------------------------------------
cat > "$WORK/stubs/config.h" <<'EOF'
#ifndef DSDA_FUZZ_CONFIG_H
#define DSDA_FUZZ_CONFIG_H
#define PROJECT_NAME "dsda-doom"
#define PROJECT_TARNAME "dsda-doom"
#define WAD_DATA "dsda-doom.wad"
#define PROJECT_VERSION "0.30.1"
#define PROJECT_STRING "dsda-doom 0.30.1"
#define HAVE_UNISTD_H
#define HAVE_STRICMP 0
#define HAVE_STRNICMP 0
#endif
EOF

# ---------------------------------------------------------------------------
# Stub headers: z_zone.c pulls in v_video.h -> SDL.h / SDL_opengl.h, but the
# zone allocator itself only needs the SDL_Color / GLuint types.  The
# base-builder image has no SDL2 development headers, so provide the minimal
# declarations here.
# ---------------------------------------------------------------------------
cat > "$WORK/stubs/SDL.h" <<'EOF'
#ifndef DSDA_FUZZ_STUB_SDL_H
#define DSDA_FUZZ_STUB_SDL_H
typedef struct SDL_Color { unsigned char r, g, b, a; } SDL_Color;
#endif
EOF

cat > "$WORK/stubs/SDL_opengl.h" <<'EOF'
#ifndef DSDA_FUZZ_STUB_SDL_OPENGL_H
#define DSDA_FUZZ_STUB_SDL_OPENGL_H
/* Only the type used by gl_struct.h is needed to parse z_zone.c's include
   chain; no OpenGL entry point is called by the UDMF parser build. */
typedef unsigned int GLuint;
#define GLOBAL
#endif
EOF

# ---------------------------------------------------------------------------
# Support translation unit.
#  * I_Error: z_zone.c references it on allocation/free failure. The full game
#    provides it in i_system.c; the harness only needs a terminating definition.
#  * raven / heretic / hexen: game-mode flags declared in doomdef.h and read by
#    the UDMF namespace selection. The full game sets them from the IWAD; the
#    UDMF parser harness runs the Doom namespace, so they stay zero.
# ---------------------------------------------------------------------------
cat > "$WORK/z_err.c" <<'EOF'
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "doomtype.h"

dboolean raven = 0;
dboolean heretic = 0;
dboolean hexen = 0;

__attribute__((noreturn, format(printf, 1, 2)))
void I_Error(const char *error, ...)
{
  va_list ap;
  va_start(ap, error);
  vfprintf(stderr, error, ap);
  va_end(ap);
  fputc('\n', stderr);
  fflush(stderr);
  abort();
}
EOF

# ---------------------------------------------------------------------------
# Compile translation units
# ---------------------------------------------------------------------------
# Real zone allocator from the engine (level-tagged allocations used by the
# UDMF parser for strings).
$CC $CFLAGS -I"$WORK/stubs" -I"$SRCDIR" -c "$SRCDIR/z_zone.c" -o "$WORK/z_zone.o"
$CC $CFLAGS -I"$WORK/stubs" -I"$SRCDIR" -c "$WORK/z_err.c" -o "$WORK/z_err.o"

# UDMF parser and its C++ tokenizer (exceptions stay enabled: the harness
# error callback throws to unwind the Scanner on malformed input).
$CXX $CXXFLAGS -std=c++17 -I"$SRCDIR" -c "$SRCDIR/dsda/udmf.cpp" -o "$WORK/udmf.o"
$CXX $CXXFLAGS -std=c++17 -I"$SRCDIR" -c "$SRCDIR/scanner.cpp" -o "$WORK/scanner.o"

# Harness + AFL++ driver (main() + persistent loop live in libAFLDriver.a)
$CXX $CXXFLAGS -std=c++17 -I"$SRCDIR" \
  "$HARNESS" \
  "$WORK/udmf.o" "$WORK/scanner.o" "$WORK/z_zone.o" "$WORK/z_err.o" \
  "$LIB_FUZZING_ENGINE" \
  -o "$OUT/dsda_udmf_fuzzer"

# Sanity check: the binary must exist and be AFL++ instrumented.
test -x "$OUT/dsda_udmf_fuzzer"
AFL_SYMBOLS=$(nm "$OUT/dsda_udmf_fuzzer" | grep -c '__afl_area_ptr' || true)
if [ "$AFL_SYMBOLS" -lt 1 ]; then
  echo "ERROR: $OUT/dsda_udmf_fuzzer is not AFL++ instrumented" >&2
  exit 1
fi
ls -l "$OUT/dsda_udmf_fuzzer"
echo "OK: built $OUT/dsda_udmf_fuzzer with $("$AFL_PATH/afl-fuzz" --version 2>&1 | head -1) + libAFLDriver + ASAN/UBSAN"
