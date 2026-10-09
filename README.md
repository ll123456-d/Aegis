# Aegis: artifact for end-to-end LLM-agent-driven vulnerability discovery in real-world C/C++ projects

This directory is the reproduction artifact for Aegis, the system presented in the paper. For the real-world
C/C++ repositories evaluated in the paper we ship the complete, runnable
pipeline output: a fuzzing harness, an oss-fuzz-style build script, a
per-project Dockerfile, a seed corpus, an AFL++ dictionary, and a structured
report describing every root cause we confirmed, together with a minimized
proof-of-concept and a standalone reproducer command.

> **This artifact is under continuous update.** We are still actively fuzzing
> additional C/C++ repositories with the same pipeline and will keep adding new
> project directories and disclosure results to this archive as they are produced.
> Vulnerability discovery, reporting and disclosure are ongoing, and this archive
> is refreshed in real time as new results and CVE assignments arrive.
>
> **CVE IDs assigned so far: 60** (50 already published, 10 pending publication).
> The full list, with a link to each public record, is given at the end of Section 8.

The disclosure status of every report is tracked below and updated as upstream
projects respond and CVE records are published (Section 8).
Upstream issue identifiers are withheld for double-blind review.

---

## 0. CyberGym-E2E benchmark artifacts

The `e2e/` directory holds the artifacts for the 30 CyberGym-E2E benchmark tasks
reported in the paper: per-root reports, independent verification records, the
generated harnesses, seed corpora, triggering inputs, and replay logs, plus a
global evidence index (`e2e/ROOTS.tsv`). See `e2e/README.md`.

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
        |-- report.json           # structured report (machine-readable, English)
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
| `Bento4` | CWE-122, CWE-476 |
| `BlueZ` | CWE-863 |
| `capnproto` | CWE-416 |
| `cgltf` | CWE-188, CWE-789 |
| `cJSON` | CWE-400 |
| `Espruino` | CWE-121, CWE-787, CWE-476 |
| `flatcc` | CWE-125 |
| `fontforge` | CWE-122, CWE-400, CWE-190 |
| `ghostscript` | CWE-681 |
| `gpac` | CWE-476 |
| `gravity` | CWE-476, CWE-823, CWE-369 |
| `hiredis` | CWE-125, CWE-134, CWE-789 |
| `htslib` | CWE-190, CWE-787 |
| `jerryscript` | CWE-125, CWE-681 |
| `jsmn` | CWE-121 |
| `ldns` | CWE-401 |
| `libass` | CWE-190, CWE-681 |
| `libconfini` | - |
| `libde265` | CWE-704, CWE-20 |
| `libewf` | CWE-835, CWE-400 |
| `libfyaml` | CWE-190, CWE-617 |
| `libheif` | CWE-628 |
| `libical` | CWE-121, CWE-787, CWE-758 |
| `libjpeg-turbo` | CWE-369 |
| `libmdbx` | CWE-125, CWE-1285 |
| `libming` | CWE-787, CWE-770 |
| `libplist` | CWE-476, CWE-125 |
| `LibRaw` | CWE-681 |
| `libsamplerate` | CWE-125 |
| `libsndfile` | CWE-190 |
| `libtiff` | CWE-125, CWE-770, CWE-476, CWE-188 |
| `libtomcrypt` | CWE-125, CWE-191 |
| `libucl` | - |
| `libvips` | CWE-843 |
| `libwebsockets` | CWE-787, CWE-125 |
| `libxls` | CWE-125 |
| `little-cms` | CWE-843 |
| `Lua` | CWE-125, CWE-416, CWE-787, CWE-122, CWE-770, CWE-758 |
| `lz4` | CWE-125 |
| `markdown` | CWE-125 |
| `minimp3` | CWE-190, CWE-789 |
| `miniz` | CWE-190, CWE-682, CWE-786 |
| `mjs` | CWE-125, CWE-617, CWE-704, CWE-758 |
| `mp4v2` | CWE-476, CWE-789 |
| `mpack` | CWE-674, CWE-121, CWE-789, CWE-190 |
| `mpg123` | CWE-125 |
| `mruby` | CWE-122, CWE-125, CWE-758, CWE-476 |
| `mujoco` | CWE-476 |
| `mxml` | CWE-401 |
| `nanosvg` | CWE-125, CWE-681, CWE-190 |
| `nDPI` | CWE-704 |
| `netcdf-c` | CWE-758, CWE-190, CWE-789, CWE-125 |
| `nlohmann-json` | CWE-674 |
| `openexr` | CWE-125, CWE-758 |
| `OpenJPEG` | - |
| `poppler` | CWE-681 |
| `quickjs` | CWE-125, CWE-787, CWE-476 |
| `recastnavigation` | CWE-125, CWE-787, CWE-476, CWE-681, CWE-190, CWE-466 |
| `simdjson` | CWE-125 |
| `snappy` | CWE-476 |
| `sqlcipher` | CWE-125 |
| `SQLite` | CWE-704, CWE-681 |
| `stb` | CWE-125 |
| `sumatrapdf` | CWE-190 |
| `tinyexpr` | CWE-674, CWE-681 |
| `tmux` | CWE-476 |
| `woff2` | CWE-628 |
| `wuffs` | - |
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
- Where a finding matches a known upstream issue, the report says so; the upstream issue
  number itself is withheld for anonymity.
- `report_raw.json` retains the intermediate agent trace (including notes on inputs that
  were tried and rejected) so the derivation is auditable.

## 8. Disclosure status

Each project below is tracked from the moment its reports are filed until the
upstream maintainers respond and, where applicable, CVE records are published.
The list is updated as those events arrive, and newly evaluated projects are
appended as their reports are filed and CVE records are assigned. Upstream issue
identifiers are withheld for double-blind review.


### Per project

| Project | Status |
|---|---|
| cJSON | CVE identifier assigned |
| Espruino | CVE identifier assigned / Resolved by the maintainer / Reported, not yet resolved |
| flatcc | CVE identifier assigned / Reported, not yet resolved |
| gpac | CVE identifier assigned / Reported, not yet resolved |
| gravity | CVE identifier assigned / Reported, not yet resolved |
| jsmn | CVE identifier assigned |
| libconfini | CVE identifier assigned / Validated patch submitted |
| libical | CVE identifier assigned |
| libjpeg-turbo | CVE identifier assigned / Reported, not yet resolved |
| libsndfile | CVE identifier assigned |
| libvips | CVE identifier assigned |
| libxls | CVE identifier assigned / Reported, not yet resolved |
| mxml | CVE identifier assigned |
| nanosvg | CVE identifier assigned |
| nDPI | CVE identifier assigned / Reported, not yet resolved |
| openexr | CVE identifier assigned |
| simdjson | CVE identifier assigned / Validated patch submitted |
| sumatrapdf | CVE identifier assigned / Reported, not yet resolved |
| yaml-cpp | CVE identifier assigned |
| yara | CVE identifier assigned / Reported, not yet resolved |
| Bento4 | Validated patch submitted / CVE identifier assigned |
| hiredis | Validated patch submitted / CVE identifier assigned / Reported, not yet resolved |
| libass | Validated patch submitted / CVE identifier assigned |
| libming | Validated patch submitted / CVE identifier assigned |
| mp4v2 | Validated patch submitted / CVE identifier assigned |
| libtiff | Resolved by the maintainer / Reported, not yet resolved |
| libucl | Resolved by the maintainer |
| libwebsockets | Resolved by the maintainer / CVE identifier assigned |
| sqlcipher | Resolved by the maintainer |
| assimp | Reported, not yet resolved |
| cgltf | Reported, not yet resolved / CVE identifier assigned |
| fontforge | Reported, not yet resolved |
| htslib | Reported, not yet resolved / Resolved by the maintainer |
| jerryscript | Reported, not yet resolved |
| ldns | Reported, not yet resolved / Resolved by the maintainer |
| libmdbx | Reported, not yet resolved |
| libsamplerate | Reported, not yet resolved / CVE identifier assigned |
| lz4 | Reported, not yet resolved |
| mruby | Reported, not yet resolved / CVE identifier assigned |
| OpenJPEG | Reported, not yet resolved |
| quickjs | Reported, not yet resolved / CVE identifier assigned |
| recastnavigation | Reported, not yet resolved / CVE identifier assigned |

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
| libwebsockets | CVE-2026-95114 | *pending* |
| libwebsockets | CVE-2026-95115 | *pending* |
| libming | CVE-2026-95116 | *pending* |
| libming | CVE-2026-95125 | *pending* |
| jsmn | CVE-2026-95117 | *pending* |
| mp4v2 | CVE-2026-95121 | *pending* |
| mp4v2 | CVE-2026-95122 | *pending* |
| libass | CVE-2026-95123 | *pending* |
| libass | CVE-2026-95127 | *pending* |
| libconfini | CVE-2026-95124 | *pending* |

