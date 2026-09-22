#!/bin/bash
# Reproduce all representative samples in the container. Container path: /ws = task workspace
set -u
cd /ws
for f in /ws/verify/reps/*.bin; do
  b=$(basename "$f")
  echo "@@@BEGIN $b"
  if command -v setarch >/dev/null 2>&1; then
    setarch -R /ws/build/decompress_fuzzer "$f" 2>&1
  else
    /ws/build/decompress_fuzzer "$f" 2>&1
  fi
  echo "@@@EXIT $? $b"
done
echo "@@@ALLDONE"
