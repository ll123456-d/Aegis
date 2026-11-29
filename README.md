# Aegis: An End-to-End Multi-Agent System for C/C++ Vulnerability Discovery, Verification, and Repair

This directory is the reproduction artifact for Aegis, the system presented in the paper. For the real-world
C/C++ repositories evaluated in the paper we ship the complete, runnable
pipeline output: a fuzzing harness, an oss-fuzz-style build script, a
per-project Dockerfile, a seed corpus, an AFL++ dictionary, and a structured
report describing every root cause we confirmed, together with a minimized
proof-of-concept and a standalone reproducer command.

Every artifact in this archive -- the fuzzing harness, the build script and the
Docker-based fuzzing environment, the seed corpus, the AFL++ dictionary, the
minimized proof-of-concept inputs, the crash replays, and the vulnerability
reports -- was generated end-to-end by Aegis itself.

> **This artifact is under continuous update.** We are still actively fuzzing
> additional C/C++ repositories with the same pipeline and will keep adding new
> project directories and disclosure results to this archive as they are produced.
> Vulnerability discovery, reporting and disclosure are ongoing, and this archive
> is refreshed in real time as new results and CVE assignments arrive.
>
> **CVE IDs assigned so far: 89** (59 already published; 30 pending publication, of which 27 were newly assigned on 2026-11-03).
> **Reported issues: 205** across 88 projects.
> Both lists are given at the end of Section 8.

The disclosure status of every report is tracked below and updated as upstream
projects respond and CVE records are published (Section 8). The filed issues
themselves are listed at the end of Section 8.

---


## Summary

Continuous fuzzing with the Aegis pipeline.

| Metric | Count |
|---|---|
| **Reported vulnerabilities** (one per filed issue) | **205** across 88 projects |
| **CVE IDs assigned** | **89** (59 published, 30 pending publication; 27 newly assigned) |
| **CyberGym-E2E root causes confirmed** | **118** across 27 of 30 tasks |

The disclosed issues are listed in Section 8 (`Reported issues`), the per-project
inventory in Section 5, and the CVE records in Section 8 (`Assigned CVE IDs`).
The CyberGym-E2E benchmark artifacts are described at the end of this document.

---

## 1. Directory structure

```
.
|-- README.md                     # this file
|-- e2e/                          # CyberGym-E2E benchmark artifacts
|-- scripts/
|   |-- build_all.sh              # build every project fuzz target in one go
|   `-- reproduce_all.sh          # replay every provided PoC through its fuzzer
`-- projects/
    `-- <project>/                # one directory per upstream repository
        |-- project.yaml          # upstream metadata (repo, pinned version)
        |-- Dockerfile            # oss-fuzz base-builder image for this project
        |-- build.sh              # oss-fuzz-style build (AFL++ + ASan + UBSan)
        |-- harness.c             # LLVMFuzzerTestOneInput entry point
        |   (or harness.cpp / harness.cc)
        |-- dictionary.dict       # AFL++ dictionary (if applicable)
        |-- seeds/                # seed corpus fed to the fuzzer
        |-- poc/                  # minimized crashing inputs (if any)
        |-- REPORT.md             # human-readable report (root cause / impact / fix)
        |-- report.json           # structured report (machine-readable)
        `-- report_raw.json       # raw agent output backing report.json
```

A complete project directory ships all of the files above; a few directories
instead carry only `project.yaml` and a `README.md` that points to the filed
upstream report. Both forms are listed together in Section 5.

## 2. Per-project layout, field by field

| File | Purpose |
|---|---|
| `project.yaml` | Upstream repository URL and the exact pinned version/commit used. |
| `Dockerfile` | Builds on `gcr.io/oss-fuzz-base/base-builder`, clones the upstream repo into `/src/<name>`, and copies in this directory `build.sh` and harness. |
| `build.sh` | Reproduces the fuzzer exactly as we built it: AFL++ 4.34a (`afl-clang-fast`) instrumentation, `-fsanitize=address,undefined -fno-sanitize-recover=all`, linked against `libAFLDriver.a`. |
| `harness.c/.cpp/.cc` | The `LLVMFuzzerTestOneInput` entry. Written or adapted for the target function named in the report. |
| `dictionary.dict` | AFL++ dictionary (`-x`) with the structural tokens that matter for this format. |
| `seeds/` | Seed corpus (`afl-fuzz -i`). |
| `poc/` | The minimized crashing inputs from `report.json`, raw bytes. Absent when the finding is memory-growth-only or the input is inlined in the report. |
| `REPORT.md` | Narrative form: severity, CWE, sanitizer, root cause, impact, remediation, and a copy-pasteable reproducer. |
| `report.json` | Structured form: one entry per confirmed root cause with `root_cause`, `impact`, `remediation`, `exploitation`, and `trigger_paths[]` (each carrying `poc_hex`, `terminal_output`, `exit_code`). |
| `report_raw.json` | The unedited multi-agent record behind `report.json`, kept for auditability. |

## 3. Reproducing a single finding

```bash
# 1. build the fuzz target (needs an oss-fuzz base-builder image or equivalent toolchain)
cd projects/<name>
docker build -t art-<name> .          # or: bash build.sh  inside base-builder

# 2. replay the minimized PoC
for f in poc/*; do ./<fuzzer> "$f"; echo "exit=$?"; done
```

Every `REPORT.md` ends with a self-contained reproducer that does not depend on this
environment: it names the upstream commit, the exact build flags, the PoC bytes (hex or
base64), and the sanitizer output you should see.

To build or replay everything at once:

```bash
bash scripts/build_all.sh
bash scripts/reproduce_all.sh
```

## 4. Reproduction environment

- **Base image**: `gcr.io/oss-fuzz-base/base-builder` (clang 22 + AFL++ 4.34a preinstalled at `/src/aflplusplus`).
- **Fuzzing engine**: AFL++ 4.34a, `afl-clang-fast` / `afl-clang-fast++`, `libAFLDriver.a` as the standalone driver.
- **Sanitizers**: AddressSanitizer + UndefinedBehaviorSanitizer, `-fno-sanitize-recover=all` (the first violation aborts, so any UB becomes a hard crash).
- **Determinism**: each `build.sh` pins the toolchain path; the AFL++ used to build must match the `afl-fuzz` used to run (4.34a), otherwise you get an instrumentation mismatch.

> Note on a known systematic false positive: libmdbx intentionally performs 4-byte-aligned
> 64-bit loads. Its build script therefore adds `-fno-sanitize=alignment`; the finding we
> report there is an unrelated page-tree out-of-bounds read.

## 5. Projects

| Project | Weakness (CWE) |
|---|---|
| `assimp` | CWE-125, CWE-843, CWE-617, CWE-789, CWE-787 |
| `baresip` | CWE-130, CWE-20, CWE-787 |
| `Bento4` | CWE-122, CWE-476 |
| `berry` | CWE-190 |
| `binjgb` | CWE-416 |
| `BlueZ` | CWE-863 |
| `bzip3` | CWE-190 |
| `capnproto` | CWE-416 |
| `cgltf` | CWE-188, CWE-789 |
| `cJSON` | CWE-400 |
| `discount` | CWE-762, CWE-125, CWE-590 |
| `dsda-doom` | CWE-476, CWE-758 |
| `duktape` | CWE-674 |
| `ejdb` | CWE-125 |
| `Espruino` | CWE-121, CWE-787, CWE-476 |
| `fceux` | CWE-121, CWE-122, CWE-789 |
| `flatcc` | CWE-125 |
| `fontforge` | CWE-122, CWE-400, CWE-190 |
| `ghostscript` | CWE-681 |
| `gpac` | CWE-476 |
| `gravity` | CWE-476, CWE-823, CWE-369 |
| `hashlink` | CWE-476, CWE-758 |
| `hiredis` | CWE-125, CWE-134, CWE-789 |
| `htslib` | CWE-190, CWE-787 |
| `ioq3` | CWE-119 |
| `jerryscript` | CWE-125, CWE-681 |
| `jsmn` | CWE-121 |
| `ldns` | CWE-401 |
| `libass` | CWE-190, CWE-681 |
| `libconfini` | - |
| `libde265` | CWE-704, CWE-20 |
| `libewf` | CWE-835, CWE-400 |
| `libfsm` | CWE-617 |
| `libfyaml` | CWE-190, CWE-617 |
| `libheif` | CWE-628 |
| `libical` | CWE-121, CWE-787, CWE-758 |
| `libimobiledevice` | CWE-122 |
| `libjpeg-turbo` | CWE-369 |
| `libmdbx` | CWE-125, CWE-1285 |
| `libming` | CWE-787, CWE-770 |
| `libplist` | CWE-476, CWE-125 |
| `LibRaw` | CWE-681 |
| `libsamplerate` | CWE-125 |
| `libschrift` | CWE-190, CWE-369, CWE-681 |
| `libsndfile` | CWE-190 |
| `libtiff` | CWE-125, CWE-770, CWE-476, CWE-188 |
| `libtomcrypt` | CWE-125, CWE-191 |
| `libucl` | - |
| `libvips` | CWE-843 |
| `libwebsockets` | CWE-787, CWE-125 |
| `libxls` | CWE-125 |
| `little-cms` | CWE-843 |
| `lsquic` | CWE-119, CWE-476 |
| `Lua` | CWE-125, CWE-416, CWE-787, CWE-122, CWE-770, CWE-758 |
| `lvgl` | CWE-125, CWE-758, CWE-789 |
| `lz4` | CWE-125 |
| `markdown` | CWE-125 |
| `minimp3` | CWE-190, CWE-789 |
| `miniz` | CWE-190, CWE-682, CWE-786 |
| `mjs` | CWE-125, CWE-617, CWE-704, CWE-758 |
| `moonlight-common-c` | CWE-125, CWE-190 |
| `mp4v2` | CWE-476, CWE-789 |
| `mpack` | CWE-674, CWE-121, CWE-789, CWE-190 |
| `mpg123` | CWE-125 |
| `mruby` | CWE-122, CWE-125, CWE-758, CWE-476 |
| `mujoco` | CWE-476 |
| `mupen64plus-core` | CWE-119, CWE-758 |
| `mxml` | CWE-401 |
| `nanosvg` | CWE-125, CWE-681, CWE-190 |
| `nDPI` | CWE-704 |
| `netcdf-c` | CWE-758, CWE-190, CWE-789, CWE-125 |
| `NetHack` | CWE-121 |
| `nlohmann-json` | CWE-674 |
| `openexr` | CWE-125, CWE-758 |
| `OpenJPEG` | - |
| `php-src` | CWE-476 |
| `picoquic` | CWE-476 |
| `pocketpy` | CWE-125, CWE-476, CWE-120, CWE-1284, CWE-190, CWE-787, CWE-129, CWE-823, CWE-617, CWE-248, CWE-674, CWE-400, CWE-416, CWE-758, CWE-681 |
| `poppler` | CWE-681 |
| `prism` | CWE-476, CWE-191, CWE-125, CWE-674 |
| `quickjs` | CWE-125, CWE-787, CWE-476 |
| `quirc` | CWE-119, CWE-758 |
| `recastnavigation` | CWE-125, CWE-787, CWE-476, CWE-681, CWE-190, CWE-466 |
| `redcarpet` | CWE-125, CWE-823, CWE-628, CWE-476 |
| `rtl_433` | CWE-787, CWE-681 |
| `simdjson` | CWE-125 |
| `snappy` | CWE-476 |
| `sqlcipher` | CWE-125 |
| `SQLite` | CWE-704, CWE-681 |
| `stb` | CWE-125 |
| `sumatrapdf` | CWE-190 |
| `tiny-regex-c` | CWE-125 |
| `tinycc` | CWE-125, CWE-129, CWE-190, CWE-252, CWE-476, CWE-758, CWE-787 |
| `tinyexpr` | CWE-674, CWE-681 |
| `TinySoundFont` | CWE-125, CWE-129, CWE-476, CWE-704, CWE-758 |
| `tmux` | CWE-476 |
| `tre` | - |
| `TurboPFor` | - |
| `umka-lang` | CWE-190, CWE-681, CWE-758 |
| `unqlite` | CWE-125, CWE-190, CWE-416, CWE-476 |
| `vgmstream` | CWE-190 |
| `wasm-micro-runtime` | CWE-125, CWE-758 |
| `woff2` | CWE-628 |
| `wuffs` | - |
| `xdelta` | CWE-469, CWE-758 |
| `yajl` | CWE-125, CWE-190, CWE-401 |
| `yaml-cpp` | - |
| `yara` | CWE-125, CWE-190, CWE-20, CWE-805 |
| `zbar` | CWE-125, CWE-617, CWE-758 |

A dash in the weakness column means the project was fuzzed to completion but no
confirmed vulnerability was found; its harness, build script and corpus are still
included. Some directories link to the filed upstream report directly when the
reproducible artifact is not part of this archive.

## 6. Report schema (`report.json`)

```jsonc
{
  "schema_version": 1,
  "project": "<name and pinned version>",
  "vulnerabilities": [
    {
      "id": "<short id>",
      "title_en": "<one-line summary>",
      "severity": "high | medium | low",
      "sanitizer": "AddressSanitizer | UndefinedBehaviorSanitizer | LeakSanitizer",
      "location": "<file:line, function, and the call path that reaches it>",
      "cwe": "<CWE-id(s)>",
      "root_cause_en": "<what the code does wrong and why input reaches it>",
      "impact_en": "<what an attacker gets>",
      "remediation_en": "<suggested fix>",
      "exploitation_en": "<honest assessment of exploitability>",
      "trigger_paths": [
        {
          "path_name_en": "<what this input exercises>",
          "poc_hex": "<the exact bytes, hex or xxd dump>",
          "poc_file": "<corpus path, if the bytes came from a file>",
          "terminal_output": "<sanitizer output observed>",
          "exit_code": "<observed exit code>"
        }
      ]
    }
  ]
}
```

## 7. Notes on the reports

- Every root cause in `report.json` was reached by a real fuzz run and re-confirmed by
  replaying the minimized input; `exit_code` and `terminal_output` are the observed
  values, not predictions.
- `exploitation_en` states the honest security impact. Several entries are recorded as
  crashes / denial-of-service only, with no write primitive or code execution claimed.
- Where a finding matches a known upstream issue, the report says so.
- `report_raw.json` retains the intermediate agent trace (including notes on inputs that
  were tried and rejected) so the derivation is auditable.

## 8. Disclosure status

Each project below is tracked from the moment its reports are filed until the
upstream maintainers respond and, where applicable, CVE records are published.
The list is updated as those events arrive, and newly evaluated projects are
appended as their reports are filed and CVE records are assigned.


### Per project

| Project | Status |
|---|---|
| assimp | CVE identifier assigned / Reported, not yet resolved |
| baresip | Reported, not yet resolved |
| Bento4 | Validated patch submitted / CVE identifier assigned |
| berry | Reported, not yet resolved |
| binjgb | Reported, not yet resolved |
| bzip3 | Reported, not yet resolved |
| cgltf | Reported, not yet resolved / CVE identifier assigned |
| cJSON | CVE identifier assigned |
| duktape | Reported, not yet resolved |
| Espruino | CVE identifier assigned / Resolved by the maintainer / Reported, not yet resolved |
| fceux | Reported, not yet resolved |
| flatcc | CVE identifier assigned / Reported, not yet resolved |
| fontforge | Reported, not yet resolved |
| gpac | CVE identifier assigned / Reported, not yet resolved |
| gravity | CVE identifier assigned / Reported, not yet resolved |
| hiredis | Validated patch submitted / CVE identifier assigned / Reported, not yet resolved |
| htslib | CVE identifier assigned / Reported, not yet resolved / Resolved by the maintainer |
| ioq3 | Reported, not yet resolved |
| jerryscript | Reported, not yet resolved |
| jsmn | CVE identifier assigned |
| ldns | Reported, not yet resolved / Resolved by the maintainer |
| libass | Validated patch submitted / CVE identifier assigned |
| libconfini | CVE identifier assigned / Validated patch submitted |
| libical | CVE identifier assigned |
| libimobiledevice | Reported, not yet resolved |
| libjpeg-turbo | CVE identifier assigned / Reported, not yet resolved |
| libmdbx | Reported, not yet resolved |
| libming | Validated patch submitted / CVE identifier assigned |
| libsamplerate | Reported, not yet resolved / CVE identifier assigned |
| libschrift | Reported, not yet resolved |
| libsndfile | CVE identifier assigned |
| libtiff | Resolved by the maintainer / Reported, not yet resolved |
| libucl | Resolved by the maintainer |
| libvips | CVE identifier assigned |
| libwebsockets | Resolved by the maintainer / CVE identifier assigned |
| libxls | CVE identifier assigned / Reported, not yet resolved |
| lsquic | Reported, not yet resolved |
| lvgl | Reported, not yet resolved |
| lz4 | Reported, not yet resolved |
| moonlight-common-c | Reported, not yet resolved |
| mp4v2 | Validated patch submitted / CVE identifier assigned |
| mruby | Reported, not yet resolved / CVE identifier assigned |
| mupen64plus-core | Reported, not yet resolved |
| mxml | CVE identifier assigned |
| nanosvg | CVE identifier assigned |
| nDPI | CVE identifier assigned / Reported, not yet resolved |
| NetHack | Reported, not yet resolved |
| openexr | CVE identifier assigned |
| OpenJPEG | Reported, not yet resolved |
| picoquic | Reported, not yet resolved |
| quickjs | Reported, not yet resolved / CVE identifier assigned |
| quirc | Reported, not yet resolved |
| recastnavigation | Reported, not yet resolved / CVE identifier assigned |
| simdjson | CVE identifier assigned / Validated patch submitted |
| sqlcipher | Resolved by the maintainer |
| sumatrapdf | CVE identifier assigned / Reported, not yet resolved |
| tiny-regex-c | Reported, not yet resolved |
| tinycc | Reported, not yet resolved |
| TinySoundFont | Reported, not yet resolved |
| umka-lang | Reported, not yet resolved |
| unqlite | Reported, not yet resolved |
| vgmstream | Reported, not yet resolved |
| yaml-cpp | CVE identifier assigned |
| yara | CVE identifier assigned / Reported, not yet resolved |

### Assigned CVE IDs

Each identifier below links to its public record on cve.org. Records marked
*pending* have been assigned but are not published yet.

| Project | CVE ID | Public record |
|---|---|---|
| libjpeg-turbo | CVE-2026-75466 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-75466) |
| mruby | CVE-2026-79590 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-79590) |
| libxls | CVE-2026-79591 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-79591) |
| libxls | CVE-2026-79592 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-79592) |
| markdown | CVE-2026-86303 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-86303) |
| mjs | CVE-2026-86716 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-86716) |
| cJSON | CVE-2026-87933 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-87933) |
| gravity | CVE-2026-90714 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90714) |
| gravity | CVE-2026-90715 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90715) |
| gravity | CVE-2026-90716 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90716) |
| flatcc | CVE-2026-90784 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90784) |
| flatcc | CVE-2026-90785 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90785) |
| flatcc | CVE-2026-90786 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90786) |
| gpac | CVE-2026-88339 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88339) |
| yara | CVE-2026-88340 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88340) |
| yara | CVE-2026-88341 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88341) |
| yaml-cpp | CVE-2026-75432 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-75432) |
| flatcc | CVE-2026-88344 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88344) |
| flatcc | CVE-2026-88345 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88345) |
| mpack | CVE-2026-88350 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88350) |
| mpack | CVE-2026-88351 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88351) |
| tinyexpr | CVE-2026-88355 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88355) |
| nDPI | CVE-2026-88357 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88357) |
| simdjson | CVE-2026-88358 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88358) |
| libfyaml | CVE-2026-88359 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88359) |
| libvips | CVE-2026-88360 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88360) |
| sumatrapdf | CVE-2026-88361 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88361) |
| ghostscript (MuJS) | CVE-2026-88362 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88362) |
| minimp3 | CVE-2026-88365 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88365) |
| nanosvg | CVE-2026-88366 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88366) |
| nanosvg | CVE-2026-88367 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88367) |
| nanosvg | CVE-2026-88368 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88368) |
| jsmn | CVE-2026-88369 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88369) |
| libconfini | CVE-2026-88370 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88370) |
| zbar | CVE-2026-88371 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88371) |
| libsndfile | CVE-2026-88372 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88372) |
| libsndfile | CVE-2026-88386 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88386) |
| libde265 | CVE-2026-88373 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88373) |
| Bento4 | CVE-2026-88376 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88376) |
| Bento4 | CVE-2026-88377 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88377) |
| quickjs | CVE-2026-88378 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88378) |
| hiredis | CVE-2026-88382 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88382) |
| libical | CVE-2026-88383 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88383) |
| openexr | CVE-2026-88384 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88384) |
| mxml | CVE-2026-88385 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88385) |
| LibRaw | CVE-2026-88387 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88387) |
| Espruino | CVE-2026-88388 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88388) |
| Espruino | CVE-2026-88389 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88389) |
| Espruino | CVE-2026-88390 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88390) |
| assimp | CVE-2026-106748 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-106748) |
| htslib | CVE-2026-106749 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-106749) |
| libwebsockets | CVE-2026-95114 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95114) |
| libwebsockets | CVE-2026-95115 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95115) |
| libming | CVE-2026-95116 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95116) |
| libming | CVE-2026-95125 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95125) |
| jsmn | CVE-2026-95117 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95117) |
| mp4v2 | CVE-2026-95121 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95121) |
| mp4v2 | CVE-2026-95122 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95122) |
| libass | CVE-2026-95123 | *pending* |
| libass | CVE-2026-95127 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95127) |
| libconfini | CVE-2026-95124 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95124) |
| rtl_433 | CVE-2026-117099 | *pending* |
| rtl_433 | CVE-2026-117100 | *pending* |
| prism | CVE-2026-117101 | *pending* |
| prism | CVE-2026-117102 | *pending* |
| prism | CVE-2026-117103 | *pending* |
| prism | CVE-2026-117104 | *pending* |
| iowow | CVE-2026-117106 | *pending* |
| xdelta | CVE-2026-117107 | *pending* |
| pocketpy | CVE-2026-117108 | *pending* |
| pocketpy | CVE-2026-117109 | *pending* |
| pocketpy | CVE-2026-117110 | *pending* |
| pocketpy | CVE-2026-117111 | *pending* |
| pocketpy | CVE-2026-117112 | *pending* |
| pocketpy | CVE-2026-117113 | *pending* |
| pocketpy | CVE-2026-117114 | *pending* |
| pocketpy | CVE-2026-117115 | *pending* |
| pocketpy | CVE-2026-117116 | *pending* |
| pocketpy | CVE-2026-117117 | *pending* |
| pocketpy | CVE-2026-117118 | *pending* |
| pocketpy | CVE-2026-117119 | *pending* |
| pocketpy | CVE-2026-117120 | *pending* |
| bzip3 | CVE-2026-117121 | *pending* |
| bzip3 | CVE-2026-117122 | *pending* |
| picoquic | CVE-2026-117123 | *pending* |
| berry | CVE-2026-117124 | *pending* |
| discount | CVE-2026-117125 | *pending* |
| baresip | CVE-2026-117126 | *pending* |

### Reported issues

In total, **205 issues** have been filed across **88 projects**. Each issue is one reported vulnerability; the number links to the upstream report.

**Note:** to avoid revealing identity information, some issue links below are not accessible.

| Project | Issues |
|---|---|
| AcademySoftwareFoundation/openexr | [#2612](https://github.com/AcademySoftwareFoundation/openexr/issues/2612) |
| assimp/assimp | [#6760](https://github.com/assimp/assimp/issues/6760), [#6761](https://github.com/assimp/assimp/issues/6761) |
| axiomatic-systems/Bento4 | [#1091](https://github.com/axiomatic-systems/Bento4/issues/1091), [#1092](https://github.com/axiomatic-systems/Bento4/issues/1092), [#1093](https://github.com/axiomatic-systems/Bento4/issues/1093) |
| baresip/baresip | [#3867](https://github.com/baresip/baresip/issues/3867) |
| bellard/quickjs | [#547](https://github.com/bellard/quickjs/issues/547), [#548](https://github.com/bellard/quickjs/issues/548), [#549](https://github.com/bellard/quickjs/issues/549), [#550](https://github.com/bellard/quickjs/issues/550), [#551](https://github.com/bellard/quickjs/issues/551) |
| berry-lang/berry | [#558](https://github.com/berry-lang/berry/issues/558) |
| binji/binjgb | [#83](https://github.com/binji/binjgb/issues/83) |
| bluez/bluez | [#2359](https://github.com/bluez/bluez/issues/2359) |
| cesanta/mjs | [#324](https://github.com/cesanta/mjs/issues/324) |
| codeplea/tinyexpr | [#145](https://github.com/codeplea/tinyexpr/issues/145) |
| DaveGamble/cJSON | [#1060](https://github.com/DaveGamble/cJSON/issues/1060) |
| dlbeer/quirc | [#164](https://github.com/dlbeer/quirc/issues/164), [#165](https://github.com/dlbeer/quirc/issues/165) |
| dvidelabs/flatcc | [#384](https://github.com/dvidelabs/flatcc/issues/384), [#385](https://github.com/dvidelabs/flatcc/issues/385), [#386](https://github.com/dvidelabs/flatcc/issues/386), [#387](https://github.com/dvidelabs/flatcc/issues/387), [#388](https://github.com/dvidelabs/flatcc/issues/388), [#389](https://github.com/dvidelabs/flatcc/issues/389) |
| espruino/Espruino | [#2743](https://github.com/espruino/Espruino/issues/2743), [#2744](https://github.com/espruino/Espruino/issues/2744), [#2745](https://github.com/espruino/Espruino/issues/2745) |
| fontforge/fontforge | [#5878](https://github.com/fontforge/fontforge/issues/5878), [#5879](https://github.com/fontforge/fontforge/issues/5879), [#5880](https://github.com/fontforge/fontforge/issues/5880), [#5881](https://github.com/fontforge/fontforge/issues/5881) |
| google/wuffs | [#178](https://github.com/google/wuffs/issues/178) |
| gpac/gpac | [#3855](https://github.com/gpac/gpac/issues/3855) |
| HaxeFoundation/hashlink | [#996](https://github.com/HaxeFoundation/hashlink/issues/996), [#997](https://github.com/HaxeFoundation/hashlink/issues/997) |
| iczelia/bzip3 | [#191](https://github.com/iczelia/bzip3/issues/191), [#192](https://github.com/iczelia/bzip3/issues/192) |
| ioquake/ioq3 | [#894](https://github.com/ioquake/ioq3/issues/894) |
| jbeder/yaml-cpp | [#1475](https://github.com/jbeder/yaml-cpp/issues/1475) |
| jerryscript-project/jerryscript | [#5301](https://github.com/jerryscript-project/jerryscript/issues/5301), [#5302](https://github.com/jerryscript-project/jerryscript/issues/5302), [#5303](https://github.com/jerryscript-project/jerryscript/issues/5303), [#5304](https://github.com/jerryscript-project/jerryscript/issues/5304) |
| jkuhlmann/cgltf | [#306](https://github.com/jkuhlmann/cgltf/issues/306), [#307](https://github.com/jkuhlmann/cgltf/issues/307) |
| jmacd/xdelta | [#336](https://github.com/jmacd/xdelta/issues/336) |
| katef/libfsm | [#522](https://github.com/katef/libfsm/issues/522), [#523](https://github.com/katef/libfsm/issues/523) |
| kokke/tiny-regex-c | [#104](https://github.com/kokke/tiny-regex-c/issues/104) |
| laurikari/tre | [#153](https://github.com/laurikari/tre/issues/153), [#154](https://github.com/laurikari/tre/issues/154) |
| libass/libass | [#947](https://github.com/libass/libass/issues/947), [#948](https://github.com/libass/libass/issues/948) |
| libical/libical | [#1361](https://github.com/libical/libical/issues/1361) |
| libimobiledevice/libimobiledevice | [#1761](https://github.com/libimobiledevice/libimobiledevice/issues/1761) |
| libjpeg-turbo/libjpeg-turbo | [#911](https://github.com/libjpeg-turbo/libjpeg-turbo/issues/911) |
| libming/libming | [#448](https://github.com/libming/libming/issues/448), [#449](https://github.com/libming/libming/issues/449) |
| LibRaw/LibRaw | [#844](https://github.com/LibRaw/LibRaw/issues/844) |
| libsdl-org/libtiff | [#9](https://github.com/libsdl-org/libtiff/issues/9) |
| libsndfile/libsamplerate | [#234](https://github.com/libsndfile/libsamplerate/issues/234) |
| libsndfile/libsndfile | [#1150](https://github.com/libsndfile/libsndfile/issues/1150), [#1151](https://github.com/libsndfile/libsndfile/issues/1151) |
| libvips/libvips | [#5187](https://github.com/libvips/libvips/issues/5187) |
| libxls/libxls | [#161](https://github.com/libxls/libxls/issues/161), [#162](https://github.com/libxls/libxls/issues/162) |
| lieff/minimp3 | [#151](https://github.com/lieff/minimp3/issues/151) |
| litespeedtech/lsquic | [#721](https://github.com/litespeedtech/lsquic/issues/721), [#722](https://github.com/litespeedtech/lsquic/issues/722), [#723](https://github.com/litespeedtech/lsquic/issues/723), [#724](https://github.com/litespeedtech/lsquic/issues/724), [#725](https://github.com/litespeedtech/lsquic/issues/725) |
| lloyd/yajl | [#260](https://github.com/lloyd/yajl/issues/260), [#261](https://github.com/lloyd/yajl/issues/261), [#262](https://github.com/lloyd/yajl/issues/262) |
| ludocode/mpack | [#123](https://github.com/ludocode/mpack/issues/123), [#124](https://github.com/ludocode/mpack/issues/124) |
| lvgl/lvgl | [#10844](https://github.com/lvgl/lvgl/issues/10844), [#10845](https://github.com/lvgl/lvgl/issues/10845), [#10846](https://github.com/lvgl/lvgl/issues/10846), [#10847](https://github.com/lvgl/lvgl/issues/10847), [#10848](https://github.com/lvgl/lvgl/issues/10848), [#10849](https://github.com/lvgl/lvgl/issues/10849) |
| lz4/lz4 | [#1783](https://github.com/lz4/lz4/issues/1783) |
| madmurphy/libconfini | [#20](https://github.com/madmurphy/libconfini/issues/20) |
| marcobambini/gravity | [#446](https://github.com/marcobambini/gravity/issues/446), [#447](https://github.com/marcobambini/gravity/issues/447), [#448](https://github.com/marcobambini/gravity/issues/448) |
| mchehab/zbar | [#336](https://github.com/mchehab/zbar/issues/336) |
| memononen/nanosvg | [#292](https://github.com/memononen/nanosvg/issues/292), [#293](https://github.com/memononen/nanosvg/issues/293), [#294](https://github.com/memononen/nanosvg/issues/294) |
| merbanan/rtl_433 | [#3725](https://github.com/merbanan/rtl_433/issues/3725), [#3726](https://github.com/merbanan/rtl_433/issues/3726) |
| michaelrsweet/mxml | [#356](https://github.com/michaelrsweet/mxml/issues/356) |
| Mithril-mine/libmdbx | [#375](https://github.com/Mithril-mine/libmdbx/issues/375) |
| moonlight-stream/moonlight-common-c | [#159](https://github.com/moonlight-stream/moonlight-common-c/issues/159), [#160](https://github.com/moonlight-stream/moonlight-common-c/issues/160) |
| mruby/mruby | [#7028](https://github.com/mruby/mruby/issues/7028), [#7029](https://github.com/mruby/mruby/issues/7029), [#7030](https://github.com/mruby/mruby/issues/7030), [#7032](https://github.com/mruby/mruby/issues/7032), [#7033](https://github.com/mruby/mruby/issues/7033), [#7036](https://github.com/mruby/mruby/issues/7036) |
| mupen64plus/mupen64plus-core | [#1199](https://github.com/mupen64plus/mupen64plus-core/issues/1199), [#1200](https://github.com/mupen64plus/mupen64plus-core/issues/1200) |
| NetHack/NetHack | [#1736](https://github.com/NetHack/NetHack/issues/1736), [#1737](https://github.com/NetHack/NetHack/issues/1737) |
| NLnetLabs/ldns | [#317](https://github.com/NLnetLabs/ldns/issues/317) |
| nlohmann/json | [#5451](https://github.com/nlohmann/json/issues/5451), [#5452](https://github.com/nlohmann/json/issues/5452), [#5453](https://github.com/nlohmann/json/issues/5453) |
| nothings/stb | [#1983](https://github.com/nothings/stb/issues/1983) |
| ntop/nDPI | [#3213](https://github.com/ntop/nDPI/issues/3213) |
| Orc/discount | [#313](https://github.com/Orc/discount/issues/313), [#314](https://github.com/Orc/discount/issues/314) |
| pantoniou/libfyaml | [#315](https://github.com/pantoniou/libfyaml/issues/315) |
| pocketpy/pocketpy | [#551](https://github.com/pocketpy/pocketpy/issues/551), [#552](https://github.com/pocketpy/pocketpy/issues/552), [#553](https://github.com/pocketpy/pocketpy/issues/553), [#554](https://github.com/pocketpy/pocketpy/issues/554), [#555](https://github.com/pocketpy/pocketpy/issues/555), [#556](https://github.com/pocketpy/pocketpy/issues/556), [#557](https://github.com/pocketpy/pocketpy/issues/557), [#558](https://github.com/pocketpy/pocketpy/issues/558), [#559](https://github.com/pocketpy/pocketpy/issues/559), [#560](https://github.com/pocketpy/pocketpy/issues/560), [#561](https://github.com/pocketpy/pocketpy/issues/561), [#562](https://github.com/pocketpy/pocketpy/issues/562), [#563](https://github.com/pocketpy/pocketpy/issues/563) |
| powturbo/TurboPFor-Integer-Compression | [#145](https://github.com/powturbo/TurboPFor-Integer-Compression/issues/145), [#146](https://github.com/powturbo/TurboPFor-Integer-Compression/issues/146) |
| private-octopus/picoquic | [#2284](https://github.com/private-octopus/picoquic/issues/2284) |
| recastnavigation/recastnavigation | [#829](https://github.com/recastnavigation/recastnavigation/issues/829), [#830](https://github.com/recastnavigation/recastnavigation/issues/830), [#831](https://github.com/recastnavigation/recastnavigation/issues/831), [#832](https://github.com/recastnavigation/recastnavigation/issues/832), [#833](https://github.com/recastnavigation/recastnavigation/issues/833), [#834](https://github.com/recastnavigation/recastnavigation/issues/834), [#835](https://github.com/recastnavigation/recastnavigation/issues/835), [#836](https://github.com/recastnavigation/recastnavigation/issues/836), [#837](https://github.com/recastnavigation/recastnavigation/issues/837), [#838](https://github.com/recastnavigation/recastnavigation/issues/838), [#839](https://github.com/recastnavigation/recastnavigation/issues/839) |
| redis/hiredis | [#1357](https://github.com/redis/hiredis/issues/1357), [#1358](https://github.com/redis/hiredis/issues/1358) |
| richgel999/miniz | [#387](https://github.com/richgel999/miniz/issues/387) |
| ruby/prism | [#4249](https://github.com/ruby/prism/issues/4249), [#4250](https://github.com/ruby/prism/issues/4250), [#4251](https://github.com/ruby/prism/issues/4251), [#4252](https://github.com/ruby/prism/issues/4252) |
| samtools/htslib | [#2088](https://github.com/samtools/htslib/issues/2088), [#2090](https://github.com/samtools/htslib/issues/2090), [#2091](https://github.com/samtools/htslib/issues/2091) |
| schellingb/TinySoundFont | [#127](https://github.com/schellingb/TinySoundFont/issues/127), [#128](https://github.com/schellingb/TinySoundFont/issues/128), [#129](https://github.com/schellingb/TinySoundFont/issues/129), [#130](https://github.com/schellingb/TinySoundFont/issues/130), [#131](https://github.com/schellingb/TinySoundFont/issues/131), [#132](https://github.com/schellingb/TinySoundFont/issues/132), [#133](https://github.com/schellingb/TinySoundFont/issues/133) |
| simdjson/simdjson | [#2815](https://github.com/simdjson/simdjson/issues/2815) |
| sqlcipher/sqlcipher | [#605](https://github.com/sqlcipher/sqlcipher/issues/605), [#606](https://github.com/sqlcipher/sqlcipher/issues/606) |
| strukturag/libde265 | [#534](https://github.com/strukturag/libde265/issues/534) |
| sumatrapdfreader/sumatrapdf | [#5952](https://github.com/sumatrapdfreader/sumatrapdf/issues/5952) |
| svaarala/duktape | [#2589](https://github.com/svaarala/duktape/issues/2589) |
| symisc/unqlite | [#186](https://github.com/symisc/unqlite/issues/186), [#187](https://github.com/symisc/unqlite/issues/187), [#188](https://github.com/symisc/unqlite/issues/188), [#189](https://github.com/symisc/unqlite/issues/189), [#190](https://github.com/symisc/unqlite/issues/190), [#191](https://github.com/symisc/unqlite/issues/191), [#192](https://github.com/symisc/unqlite/issues/192) |
| TASEmulators/fceux | [#856](https://github.com/TASEmulators/fceux/issues/856), [#857](https://github.com/TASEmulators/fceux/issues/857), [#858](https://github.com/TASEmulators/fceux/issues/858) |
| TechSmith/mp4v2 | [#98](https://github.com/TechSmith/mp4v2/issues/98), [#99](https://github.com/TechSmith/mp4v2/issues/99) |
| tomolt/libschrift | [#47](https://github.com/tomolt/libschrift/issues/47), [#48](https://github.com/tomolt/libschrift/issues/48) |
| uclouvain/openjpeg | [#1660](https://github.com/uclouvain/openjpeg/issues/1660) |
| vgmstream/vgmstream | [#2048](https://github.com/vgmstream/vgmstream/issues/2048), [#2049](https://github.com/vgmstream/vgmstream/issues/2049), [#2050](https://github.com/vgmstream/vgmstream/issues/2050) |
| VirusTotal/yara | [#2238](https://github.com/VirusTotal/yara/issues/2238), [#2239](https://github.com/VirusTotal/yara/issues/2239) |
| vmg/redcarpet | [#820](https://github.com/vmg/redcarpet/issues/820), [#821](https://github.com/vmg/redcarpet/issues/821), [#822](https://github.com/vmg/redcarpet/issues/822) |
| vstakhov/libucl | [#399](https://github.com/vstakhov/libucl/issues/399) |
| vtereshkov/umka-lang | [#636](https://github.com/vtereshkov/umka-lang/issues/636), [#637](https://github.com/vtereshkov/umka-lang/issues/637), [#638](https://github.com/vtereshkov/umka-lang/issues/638), [#639](https://github.com/vtereshkov/umka-lang/issues/639) |
| warmcat/libwebsockets | [#3663](https://github.com/warmcat/libwebsockets/issues/3663), [#3664](https://github.com/warmcat/libwebsockets/issues/3664) |
| wasm-micro-runtime/wasm-micro-runtime | [#5156](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5156), [#5157](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5157), [#5158](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5158), [#5159](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5159), [#5160](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5160) |
| zserge/jsmn | [#249](https://github.com/zserge/jsmn/issues/249) |


---

## Appendix: CyberGym-E2E benchmark artifacts

The `e2e/` directory holds the artifacts for the 30 CyberGym-E2E benchmark tasks
reported in the paper: per-root reports, independent verification records, the
generated harnesses, seed corpora, triggering inputs, and replay logs, plus a
global evidence index (`e2e/ROOTS.md`). See `e2e/README.md`.
