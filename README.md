# AEGIS: Evidence-Gated Coordination for Efficient and Reliable Autonomous C/C++ Vulnerability Analysis

This directory is the reproduction artifact for AEGIS, the system presented in the paper. It covers the 77 real-world C/C++ repositories evaluated in the paper and contains project metadata, fuzzing harnesses, build scripts, Dockerfiles, seed corpora, AFL++ dictionaries, and minimized proofs-of-concept for publicly disclosed findings produced by the AEGIS pipeline.

Every artifact included in this archive -- the fuzzing harness, the build script and the
Docker-based fuzzing environment, the seed corpus, the AFL++ dictionary, and the
minimized proof-of-concept inputs -- was generated
end-to-end by the AEGIS pipeline. The automated pipeline generated 246
candidate vulnerability reports; the reports counted in Section 7 and filed
upstream are the subset that the authors manually reviewed and validated.

The disclosure status of every report is tracked below (Section 7), together
with the assigned CVE records.

---


## Summary

AEGIS filed the following reports across the 77 evaluated repositories.

| Metric | Count |
|---|---|
| **Reported vulnerabilities** (one per filed issue) | **165** across 77 projects |
| **CVE IDs assigned** | **121** for 118 reports (57 published, 64 reserved) |
| **Maintainer-confirmed reports** | **20** |
| **Validated patches submitted** | **27** |

The per-project disclosure status is listed in Section 7 (`Per project`), the
per-project inventory in Section 5, and the CVE records in Section 7
(`Assigned CVE IDs`).

### PoC availability, CVE status, and ongoing updates

To balance reproducibility with responsible disclosure, this archive includes
minimized PoCs only for findings whose CVE records are published. PoCs for
reserved CVE records, reports with patches pending upstream review, and other
reports still under upstream follow-up are withheld until the corresponding
disclosure completes. Their harnesses, build scripts, dictionaries, and seed
corpora remain available in the corresponding project directories.

CVE identifiers marked *reserved* in Section 7 are records awaiting
publication by the relevant CNA. Withholding applies only to PoC inputs; all
reported findings remain documented in Sections 5 and 7.

This repository is a living artifact and is under active maintenance. AEGIS
is still being run to discover additional vulnerabilities, and the repository
is updated as new results are produced. The repository contents may therefore
differ from the snapshot reported in the paper: the paper reflects the results
at the time of writing, while this repository tracks the ongoing work and is
updated continuously.

---

## 1. Directory structure

```
.
|-- README.md                     # this file
|-- issue_screenshots/            # screenshots of filed upstream reports (155 of 165)
|-- scripts/
|   |-- build_all.sh              # build every project fuzz target in one go
|   `-- reproduce_all.sh          # replay every provided PoC through its fuzzer
`-- projects/
    `-- <project>/                # one directory per upstream repository
        |-- project.yaml          # project metadata
        |-- Dockerfile            # oss-fuzz base-builder image for this project
        |-- build.sh              # oss-fuzz-style build (AFL++ + ASan + UBSan)
        |-- harness.c             # LLVMFuzzerTestOneInput entry point
        |   (or harness.cpp / harness.cc)
        |-- dictionary.dict       # AFL++ dictionary
        |-- seeds/                # seed corpus fed to the fuzzer
        `-- poc/                  # minimized PoCs for publicly disclosed findings
```


## 2. Per-project layout, field by field

| File | Purpose |
|---|---|
| `project.yaml` | Project metadata: upstream repository URL, language, sanitizers, fuzzing engines, and architectures. |
| `Dockerfile` | Builds on `gcr.io/oss-fuzz-base/base-builder`, clones the upstream repo into `/src/<name>`, and copies in this directory `build.sh` and harness. |
| `build.sh` | Reproduces the fuzzer exactly as we built it: AFL++ 4.34a (`afl-clang-fast`) instrumentation, `-fsanitize=address,undefined -fno-sanitize-recover=all`, linked against `libAFLDriver.a`. |
| `harness.c/.cpp/.cc` | The `LLVMFuzzerTestOneInput` entry. Written or adapted for the target function named in the report. |
| `dictionary.dict` | AFL++ dictionary (`-x`) with the structural tokens that matter for this format. |
| `seeds/` | Seed corpus (`afl-fuzz -i`). |
| `poc/` | Minimized crashing input files (raw bytes) for publicly disclosed findings; withheld for pending disclosures and fixes. |

## 3. Reproducing a single finding

```bash
# 1. build the fuzz target (needs an oss-fuzz base-builder image or equivalent toolchain)
cd projects/<name>
docker build -t art-<name> .          # or: bash build.sh  inside base-builder

# 2. replay any included minimized PoCs (for publicly disclosed findings)
for f in poc/*; do ./<fuzzer> "$f"; echo "exit=$?"; done
```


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


## 5. Projects

| Project | Reports | Weakness (CWE) |
|---|---:|---|
| `assimp` | 2 | CWE-682, CWE-704 |
| `baresip` | 1 | CWE-121 |
| `Bento4` | 3 | CWE-787 |
| `berry` | 1 | CWE-190 |
| `BlueZ` | 1 | CWE-863 |
| `bzip3` | 2 | CWE-190 |
| `cgltf` | 2 | CWE-188, CWE-789 |
| `cJSON` | 1 | CWE-416 |
| `discount` | 1 | CWE-762 |
| `Espruino` | 3 | CWE-121, CWE-476, CWE-787 |
| `flatcc` | 6 | CWE-122, CWE-401, CWE-617 |
| `fontforge` | 4 | CWE-122, CWE-190, CWE-400 |
| `ghostscript` | 1 | CWE-681 |
| `gpac` | 1 | CWE-476 |
| `gravity` | 3 | CWE-119, CWE-125, CWE-190 |
| `hashlink` | 1 | CWE-122 |
| `hiredis` | 2 | CWE-190, CWE-770 |
| `htslib` | 3 | CWE-190, CWE-617, CWE-789 |
| `iowow` | 1 | CWE-125 |
| `jerryscript` | 4 | CWE-125, CWE-681 |
| `jsmn` | 1 | CWE-125 |
| `ldns` | 1 | CWE-401 |
| `libass` | 2 | CWE-190, CWE-681 |
| `libconfini` | 1 | CWE-122 |
| `libde265` | 1 | CWE-476 |
| `libfsm` | 2 | CWE-617 |
| `libfyaml` | 1 | CWE-770 |
| `libical` | 1 | CWE-628 |
| `libimobiledevice` | 1 | CWE-122 |
| `libjpeg-turbo` | 1 | CWE-369 |
| `libmdbx` | 1 | CWE-125 |
| `libming` | 2 | CWE-770, CWE-787 |
| `LibRaw` | 1 | CWE-681 |
| `libsamplerate` | 1 | CWE-125 |
| `libschrift` | 2 | CWE-190, CWE-369 |
| `libsndfile` | 2 | CWE-190, CWE-704 |
| `libucl` | 1 | CWE-843 |
| `libvips` | 1 | CWE-843 |
| `libwebsockets` | 2 | CWE-125, CWE-787 |
| `libxls` | 2 | CWE-125 |
| `lvgl` | 6 | CWE-125, CWE-190, CWE-758 |
| `lz4` | 1 | CWE-125 |
| `minimp3` | 1 | CWE-190 |
| `miniz` | 1 | CWE-190 |
| `mjs` | 1 | CWE-122 |
| `mp4v2` | 2 | CWE-190, CWE-476 |
| `mpack` | 2 | CWE-122 |
| `mruby` | 1 | CWE-125 |
| `mxml` | 1 | CWE-401 |
| `nanosvg` | 3 | CWE-681 |
| `nDPI` | 1 | CWE-843 |
| `openexr` | 1 | CWE-476 |
| `OpenJPEG` | 1 | CWE-121 |
| `picoquic` | 1 | CWE-476 |
| `pocketpy` | 13 | CWE-122, CWE-125, CWE-129, CWE-190, CWE-476, CWE-617, CWE-674, CWE-1335 |
| `prism` | 4 | CWE-476, CWE-617, CWE-674 |
| `quickjs` | 5 | CWE-125, CWE-787 |
| `recastnavigation` | 11 | CWE-125, CWE-190, CWE-466, CWE-476, CWE-681, CWE-787 |
| `redcarpet` | 3 | CWE-125, CWE-476 |
| `rtl_433` | 2 | CWE-681, CWE-787 |
| `simdjson` | 1 | CWE-125 |
| `sqlcipher` | 2 | CWE-125 |
| `stb` | 1 | CWE-125 |
| `sumatrapdf` | 1 | CWE-190 |
| `tiny-regex-c` | 1 | CWE-476 |
| `tinyexpr` | 1 | CWE-131 |
| `tre` | 2 | CWE-121, CWE-125 |
| `TurboPFor` | 2 | CWE-122, CWE-125 |
| `unqlite` | 6 | CWE-125, CWE-129, CWE-416, CWE-476, CWE-758 |
| `vgmstream` | 3 | CWE-190 |
| `wasm-micro-runtime` | 5 | CWE-125, CWE-704 |
| `wuffs` | 1 | CWE-476 |
| `xdelta` | 1 | CWE-758 |
| `yajl` | 3 | CWE-125, CWE-190, CWE-401 |
| `yaml-cpp` | 1 | CWE-822 |
| `yara` | 2 | CWE-617, CWE-763 |
| `zbar` | 1 | CWE-682 |


The automated AEGIS pipeline generated 246 candidate vulnerability reports. Before external disclosure, the authors manually reviewed the pipeline output, validated the evidence, and filed the 165 reports summarized above and in Section 7.


## 6. Notes on the reports

- Reported root causes were reached by real fuzz runs and re-confirmed by replaying the minimized inputs.

## 7. Disclosure status

Each project below is tracked from the moment its reports are filed until the upstream maintainers respond and, where applicable, CVE records are published. The table summarizes the 165 manually reviewed reports filed across 77 projects, as presented in the paper: 118 reports with CVE identifiers (121 IDs: 57 published, 64 reserved), 20 maintainer-confirmed reports, and 27 validated patches submitted.

### Screenshot coverage

`issue_screenshots/` contains screenshots for 155 of the 165 filed reports. The remaining 10 reports -- four in `fontforge`, one in `iowow`, one in `libvips`, one in `BlueZ`, two in `pocketpy`, and one in `htslib` -- are intentionally deferred for now while upstream repository maintenance or other follow-up on those threads is still in progress; their screenshots will be added once that follow-up is complete. Their records remain listed in Sections 5 and 7.

### Per project

| Project | Reports | CVE IDs | Maintainer-confirmed | Validated patch submitted |
|---|---:|---|---:|---:|
| `assimp` | 2 | 1 (0 published, 1 reserved) | 1 | - |
| `baresip` | 1 | 1 (0 published, 1 reserved) | - | - |
| `Bento4` | 3 | 2 (2 published, 0 reserved) | - | 1 |
| `berry` | 1 | 1 (0 published, 1 reserved) | - | - |
| `BlueZ` | 1 | - | - | 1 |
| `bzip3` | 2 | 2 (0 published, 2 reserved) | - | - |
| `cgltf` | 2 | - | - | 2 |
| `cJSON` | 1 | 1 (1 published, 0 reserved) | - | - |
| `discount` | 1 | 1 (0 published, 1 reserved) | - | - |
| `Espruino` | 3 | 3 (3 published, 0 reserved) | 1 | - |
| `flatcc` | 6 | 5 (5 published, 0 reserved) | 1 | - |
| `fontforge` | 4 | - | 4 | - |
| `ghostscript` | 1 | 1 (1 published, 0 reserved) | - | - |
| `gpac` | 1 | 1 (1 published, 0 reserved) | - | - |
| `gravity` | 3 | 3 (3 published, 0 reserved) | - | - |
| `hashlink` | 1 | 1 (0 published, 1 reserved) | - | - |
| `hiredis` | 2 | 1 (1 published, 0 reserved) | - | 1 |
| `htslib` | 3 | 1 (0 published, 1 reserved) | 2 | - |
| `iowow` | 1 | 1 (0 published, 1 reserved) | - | - |
| `jerryscript` | 4 | - | - | 4 |
| `jsmn` | 1 | 2 (2 published, 0 reserved) | - | - |
| `ldns` | 1 | - | 1 | - |
| `libass` | 2 | 2 (1 published, 1 reserved) | - | - |
| `libconfini` | 1 | 2 (2 published, 0 reserved) | - | - |
| `libde265` | 1 | 1 (1 published, 0 reserved) | - | - |
| `libfsm` | 2 | 2 (0 published, 2 reserved) | - | - |
| `libfyaml` | 1 | 1 (1 published, 0 reserved) | - | - |
| `libical` | 1 | 1 (1 published, 0 reserved) | - | - |
| `libimobiledevice` | 1 | 1 (0 published, 1 reserved) | - | - |
| `libjpeg-turbo` | 1 | 1 (1 published, 0 reserved) | - | - |
| `libmdbx` | 1 | - | 1 | - |
| `libming` | 2 | 2 (2 published, 0 reserved) | - | - |
| `LibRaw` | 1 | 1 (1 published, 0 reserved) | - | - |
| `libsamplerate` | 1 | - | - | 1 |
| `libschrift` | 2 | 2 (0 published, 2 reserved) | - | - |
| `libsndfile` | 2 | 2 (2 published, 0 reserved) | - | - |
| `libucl` | 1 | - | 1 | - |
| `libvips` | 1 | 1 (1 published, 0 reserved) | - | - |
| `libwebsockets` | 2 | 2 (2 published, 0 reserved) | - | - |
| `libxls` | 2 | 2 (2 published, 0 reserved) | - | - |
| `lvgl` | 6 | 6 (0 published, 6 reserved) | - | - |
| `lz4` | 1 | - | - | 1 |
| `minimp3` | 1 | 1 (1 published, 0 reserved) | - | - |
| `miniz` | 1 | - | - | 1 |
| `mjs` | 1 | 1 (1 published, 0 reserved) | - | - |
| `mp4v2` | 2 | 2 (2 published, 0 reserved) | - | - |
| `mpack` | 2 | 2 (2 published, 0 reserved) | - | - |
| `mruby` | 1 | 1 (1 published, 0 reserved) | - | - |
| `mxml` | 1 | 1 (1 published, 0 reserved) | - | - |
| `nanosvg` | 3 | 3 (3 published, 0 reserved) | - | - |
| `nDPI` | 1 | 1 (1 published, 0 reserved) | - | - |
| `openexr` | 1 | 1 (1 published, 0 reserved) | - | - |
| `OpenJPEG` | 1 | - | - | 1 |
| `picoquic` | 1 | 1 (0 published, 1 reserved) | - | - |
| `pocketpy` | 13 | 13 (0 published, 13 reserved) | - | - |
| `prism` | 4 | 4 (0 published, 4 reserved) | - | - |
| `quickjs` | 5 | 1 (1 published, 0 reserved) | 4 | - |
| `recastnavigation` | 11 | - | - | 11 |
| `redcarpet` | 3 | 3 (0 published, 3 reserved) | - | - |
| `rtl_433` | 2 | 2 (0 published, 2 reserved) | - | - |
| `simdjson` | 1 | 1 (1 published, 0 reserved) | - | - |
| `sqlcipher` | 2 | - | 2 | - |
| `stb` | 1 | - | 1 | - |
| `sumatrapdf` | 1 | 1 (1 published, 0 reserved) | - | - |
| `tiny-regex-c` | 1 | 1 (0 published, 1 reserved) | - | - |
| `tinyexpr` | 1 | 1 (1 published, 0 reserved) | - | - |
| `tre` | 2 | 2 (0 published, 2 reserved) | - | - |
| `TurboPFor` | 2 | 2 (0 published, 2 reserved) | - | - |
| `unqlite` | 6 | 6 (0 published, 6 reserved) | - | - |
| `vgmstream` | 3 | 3 (0 published, 3 reserved) | - | - |
| `wasm-micro-runtime` | 5 | 5 (0 published, 5 reserved) | - | - |
| `wuffs` | 1 | - | 1 | - |
| `xdelta` | 1 | 1 (0 published, 1 reserved) | - | - |
| `yajl` | 3 | - | - | 3 |
| `yaml-cpp` | 1 | 1 (1 published, 0 reserved) | - | - |
| `yara` | 2 | 2 (2 published, 0 reserved) | - | - |
| `zbar` | 1 | 1 (1 published, 0 reserved) | - | - |

### Assigned CVE IDs

Each identifier below links to its public record on cve.org. Records marked *reserved* have been assigned but are not yet published; publication timing is determined by the relevant CVE Numbering Authority.

| Project | CVE ID | Public record |
|---|---|---|
| `yaml-cpp` | CVE-2026-75432 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-75432) |
| `libjpeg-turbo` | CVE-2026-75466 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-75466) |
| `mruby` | CVE-2026-79590 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-79590) |
| `libxls` | CVE-2026-79591 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-79591) |
| `libxls` | CVE-2026-79592 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-79592) |
| `mjs` | CVE-2026-86716 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-86716) |
| `cJSON` | CVE-2026-87933 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-87933) |
| `gpac` | CVE-2026-88339 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88339) |
| `yara` | CVE-2026-88340 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88340) |
| `yara` | CVE-2026-88341 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88341) |
| `flatcc` | CVE-2026-88344 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88344) |
| `flatcc` | CVE-2026-88345 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88345) |
| `mpack` | CVE-2026-88350 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88350) |
| `mpack` | CVE-2026-88351 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88351) |
| `tinyexpr` | CVE-2026-88355 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88355) |
| `nDPI` | CVE-2026-88357 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88357) |
| `simdjson` | CVE-2026-88358 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88358) |
| `libfyaml` | CVE-2026-88359 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88359) |
| `libvips` | CVE-2026-88360 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88360) |
| `sumatrapdf` | CVE-2026-88361 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88361) |
| `ghostscript` | CVE-2026-88362 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88362) |
| `minimp3` | CVE-2026-88365 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88365) |
| `nanosvg` | CVE-2026-88366 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88366) |
| `nanosvg` | CVE-2026-88367 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88367) |
| `nanosvg` | CVE-2026-88368 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88368) |
| `jsmn` | CVE-2026-88369 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88369) |
| `libconfini` | CVE-2026-88370 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88370) |
| `zbar` | CVE-2026-88371 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88371) |
| `libsndfile` | CVE-2026-88372 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88372) |
| `libde265` | CVE-2026-88373 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88373) |
| `Bento4` | CVE-2026-88376 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88376) |
| `Bento4` | CVE-2026-88377 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88377) |
| `quickjs` | CVE-2026-88378 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88378) |
| `hiredis` | CVE-2026-88382 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88382) |
| `libical` | CVE-2026-88383 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88383) |
| `openexr` | CVE-2026-88384 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88384) |
| `mxml` | CVE-2026-88385 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88385) |
| `libsndfile` | CVE-2026-88386 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88386) |
| `LibRaw` | CVE-2026-88387 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88387) |
| `Espruino` | CVE-2026-88388 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88388) |
| `Espruino` | CVE-2026-88389 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88389) |
| `Espruino` | CVE-2026-88390 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-88390) |
| `gravity` | CVE-2026-90714 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90714) |
| `gravity` | CVE-2026-90715 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90715) |
| `gravity` | CVE-2026-90716 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90716) |
| `flatcc` | CVE-2026-90784 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90784) |
| `flatcc` | CVE-2026-90785 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90785) |
| `flatcc` | CVE-2026-90786 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-90786) |
| `libwebsockets` | CVE-2026-95114 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95114) |
| `libwebsockets` | CVE-2026-95115 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95115) |
| `libming` | CVE-2026-95116 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95116) |
| `jsmn` | CVE-2026-95117 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95117) |
| `mp4v2` | CVE-2026-95121 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95121) |
| `mp4v2` | CVE-2026-95122 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95122) |
| `libass` | CVE-2026-95123 | *reserved* |
| `libconfini` | CVE-2026-95124 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95124) |
| `libming` | CVE-2026-95125 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95125) |
| `libass` | CVE-2026-95127 | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-95127) |
| `assimp` | CVE-2026-106748 | *reserved* |
| `htslib` | CVE-2026-106749 | *reserved* |
| `rtl_433` | CVE-2026-117099 | *reserved* |
| `rtl_433` | CVE-2026-117100 | *reserved* |
| `prism` | CVE-2026-117101 | *reserved* |
| `prism` | CVE-2026-117102 | *reserved* |
| `prism` | CVE-2026-117103 | *reserved* |
| `prism` | CVE-2026-117104 | *reserved* |
| `iowow` | CVE-2026-117106 | *reserved* |
| `xdelta` | CVE-2026-117107 | *reserved* |
| `pocketpy` | CVE-2026-117108 | *reserved* |
| `pocketpy` | CVE-2026-117109 | *reserved* |
| `pocketpy` | CVE-2026-117110 | *reserved* |
| `pocketpy` | CVE-2026-117111 | *reserved* |
| `pocketpy` | CVE-2026-117112 | *reserved* |
| `pocketpy` | CVE-2026-117113 | *reserved* |
| `pocketpy` | CVE-2026-117114 | *reserved* |
| `pocketpy` | CVE-2026-117115 | *reserved* |
| `pocketpy` | CVE-2026-117116 | *reserved* |
| `pocketpy` | CVE-2026-117117 | *reserved* |
| `pocketpy` | CVE-2026-117118 | *reserved* |
| `pocketpy` | CVE-2026-117119 | *reserved* |
| `pocketpy` | CVE-2026-117120 | *reserved* |
| `bzip3` | CVE-2026-117121 | *reserved* |
| `bzip3` | CVE-2026-117122 | *reserved* |
| `picoquic` | CVE-2026-117123 | *reserved* |
| `berry` | CVE-2026-117124 | *reserved* |
| `discount` | CVE-2026-117125 | *reserved* |
| `baresip` | CVE-2026-117126 | *reserved* |
| `lvgl` | CVE-2026-128681 | *reserved* |
| `libfsm` | CVE-2026-128682 | *reserved* |
| `tre` | CVE-2026-128683 | *reserved* |
| `unqlite` | CVE-2026-128684 | *reserved* |
| `hashlink` | CVE-2026-128685 | *reserved* |
| `libimobiledevice` | CVE-2026-128686 | *reserved* |
| `libfsm` | CVE-2026-128687 | *reserved* |
| `tre` | CVE-2026-128688 | *reserved* |
| `lvgl` | CVE-2026-128689 | *reserved* |
| `TurboPFor` | CVE-2026-128690 | *reserved* |
| `wasm-micro-runtime` | CVE-2026-128691 | *reserved* |
| `TurboPFor` | CVE-2026-128692 | *reserved* |
| `unqlite` | CVE-2026-128693 | *reserved* |
| `lvgl` | CVE-2026-128694 | *reserved* |
| `redcarpet` | CVE-2026-128695 | *reserved* |
| `wasm-micro-runtime` | CVE-2026-128696 | *reserved* |
| `unqlite` | CVE-2026-128697 | *reserved* |
| `lvgl` | CVE-2026-128698 | *reserved* |
| `tiny-regex-c` | CVE-2026-128699 | *reserved* |
| `redcarpet` | CVE-2026-128700 | *reserved* |
| `wasm-micro-runtime` | CVE-2026-128701 | *reserved* |
| `lvgl` | CVE-2026-128702 | *reserved* |
| `vgmstream` | CVE-2026-128703 | *reserved* |
| `wasm-micro-runtime` | CVE-2026-128704 | *reserved* |
| `libschrift` | CVE-2026-128705 | *reserved* |
| `unqlite` | CVE-2026-128706 | *reserved* |
| `vgmstream` | CVE-2026-128707 | *reserved* |
| `vgmstream` | CVE-2026-128708 | *reserved* |
| `wasm-micro-runtime` | CVE-2026-128709 | *reserved* |
| `libschrift` | CVE-2026-128710 | *reserved* |
| `unqlite` | CVE-2026-128711 | *reserved* |
| `unqlite` | CVE-2026-128712 | *reserved* |
| `redcarpet` | CVE-2026-128713 | *reserved* |
| `lvgl` | CVE-2026-128714 | *reserved* |
