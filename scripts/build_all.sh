#!/bin/bash
# Build every fuzz target. Requires an oss-fuzz base-builder environment
# (clang + AFL++ + ASan/UBSan) with $SRC/$OUT set, or an equivalent toolchain.
set -u
for d in projects/*/; do
  [ -f "$d/build.sh" ] || continue
  echo "=== building $(basename $d) ==="
  ( cd "$d" && bash build.sh ) || echo "  (build failed; see $d/build.sh)"
done
