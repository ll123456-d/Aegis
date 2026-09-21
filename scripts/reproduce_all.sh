#!/bin/bash
# Replay every provided crashing input through its project's fuzzer.
set -u
for d in projects/*/; do
  [ -d "$d/poc" ] || continue
  fz=$(ls "$d"/*fuzzer* "$d"/*_fuzz 2>/dev/null | head -1)
  [ -n "$fz" ] || continue
  for f in "$d"/poc/*; do
    [ -f "$f" ] || continue
    echo "=== $(basename $d): $f ==="
    timeout 60 "$fz" "$f" >/dev/null 2>&1; echo "exit=$?"
  done
done
