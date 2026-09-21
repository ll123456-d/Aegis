# Fuzzing artifact: end-to-end vulnerability discovery on real-world C/C++ repositories

This artifact contains, for each project below, the fuzzing harness, an oss-fuzz-style
build script, the seed corpus / dictionary, and (where available) a structured
vulnerability report with a root-cause analysis and a reproducer.
Issue identifiers are withheld for double-blind review.

**43 projects, 121 reported root causes.**

## Layout

```
projects/<name>/
  project.yaml        # upstream metadata
  build.sh            # oss-fuzz-style build (AFL++ + ASan + UBSan)
  harness.c/.cpp      # LLVMFuzzerTestOneInput harness
  dictionary.dict     # AFL++ dictionary
  seeds/              # seed corpus
  poc/                # crashing inputs (if any)
  REPORT.md           # root cause / impact / remediation / reproducer
```

## Projects

| Project | Root causes | Weakness | Files |
|---|---|---|---|
| `assimp` | 12 | CWE-125, CWE-617, CWE-787, CWE-789, CWE-843 | 97 |
| `recastnavigation` | 11 | CWE-125, CWE-190, CWE-466, CWE-476, CWE-681, CWE-787 | 80 |
| `mruby` | 10 | CWE-122, CWE-125, CWE-476, CWE-758 | 86 |
| `quickjs` | 8 | CWE-125, CWE-125 / CWE-787, CWE-125 (presumed indirect consequence of an out-of-bounds read/write corrupting a reference count), CWE-476, CWE-787 / CWE-125 | 72 |
| `yara` | 7 | CWE-125 (Out-of-bounds Read), CWE-125 (Out-of-bounds Read) + CWE-190 (integer wraparound in table_offset advance), CWE-125 (Out-of-bounds Read) + CWE-20 (improper input validation), CWE-125 (Out-of-bounds Read) + CWE-805 (buffer access with incorrect length value), CWE-125 (Out-of-bounds Read); root enabler CWE-190 (integer wraparound in table offset advance) + CWE-20 (improper input validation), CWE-125 (Out-of-bounds Read); root enabler CWE-190 (integer wraparound) + CWE-20 (improper input validation) | 95 |
| `openexr` | 5 | CWE-125, CWE-758 | 131 |
| `fontforge` | 4 | CWE-122, CWE-190, CWE-400 | 40 |
| `gravity` | 4 | CWE-369, CWE-476, CWE-823 | 44 |
| `jerryscript` | 4 | CWE-125, CWE-681 | 85 |
| `libsndfile` | 4 | CWE-190 | 21 |
| `libtiff` | 4 | CWE-125, CWE-188, CWE-476, CWE-770 | 122 |
| `Bento4` | 3 | CWE-122, CWE-476 | 50 |
| `Espruino` | 3 | CWE-121, CWE-476, CWE-787 | 92 |
| `hiredis` | 3 | CWE-125 / CWE-134, CWE-134 / CWE-125, CWE-789 / CWE-134 | 96 |
| `nanosvg` | 3 | CWE-125, CWE-190, CWE-681 | 59 |
| `cgltf` | 2 | CWE-188, CWE-789 | 84 |
| `flatcc` | 2 | CWE-125 | 22 |
| `libass` | 2 | CWE-190, CWE-681 | 73 |
| `libical` | 2 | CWE-121 (Stack-based Buffer Overflow); equivalent CWE-787, CWE-758 (Reliance on Undefined, Unspecified, or Implementation-Defined Behavior) | 124 |
| `libming` | 2 | CWE-770, CWE-787 | 51 |
| `libwebsockets` | 2 | CWE-125, CWE-787 | 95 |
| `libxls` | 2 | CWE-125 | 65 |
| `mp4v2` | 2 | CWE-476, CWE-789 | 11 |
| `simdjson` | 2 | CWE-125 | 77 |
| `sqlcipher` | 2 | CWE-125 | 136 |
| `yaml-cpp` | 2 | - | 81 |
| `cJSON` | 1 | CWE-400 | 159 |
| `gpac` | 1 | CWE-476 | 32 |
| `htslib` | 1 | CWE-190 (Integer Overflow or Wraparound) -> CWE-787 (Out-of-bounds Write) | 68 |
| `jsmn` | 1 | CWE-121 | 68 |
| `ldns` | 1 | CWE-401 | 72 |
| `libjpeg-turbo` | 1 | CWE-369 | 76 |
| `libmdbx` | 1 | CWE-125 (Out-of-bounds Read) / CWE-1285 | 103 |
| `libsamplerate` | 1 | CWE-125 | 56 |
| `libvips` | 1 | CWE-843 | 91 |
| `lz4` | 1 | CWE-125 | 103 |
| `miniz` | 1 | CWE-190 (Integer Overflow) / CWE-682 (Incorrect Calculation) -> CWE-786 (Access of Memory Location Before Start of Buffer) | 52 |
| `mxml` | 1 | CWE-401 | 59 |
| `nDPI` | 1 | CWE-704 | 62 |
| `sumatrapdf` | 1 | CWE-190 | 69 |
| `OpenJPEG` | 0 | - | 42 |
| `libconfini` | 0 | - | 154 |
| `libucl` | 0 | - | 4 |

## Reproduce

```bash
cd projects/<name>
bash build.sh
for f in poc/*; do ./<fuzzer> "$f"; done   # if poc/ is present
```
