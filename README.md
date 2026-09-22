# Artifact: LLM-agent-driven end-to-end vulnerability discovery in real-world C/C++ projects

This directory is the reproduction artifact for the paper. For each of **43** real-world
C/C++ repositories we ship the complete, runnable pipeline output: a fuzzing harness,
an oss-fuzz-style build script, a per-project Dockerfile, a seed corpus, an AFL++
dictionary, and a structured report describing every root cause we confirmed, together
with a minimized proof-of-concept and a standalone reproducer command.

**43 projects | 121 confirmed root causes | 3377 files.**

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

| Project | Root causes | Weakness (CWE) | Files |
|---|---:|---|---:|
| `assimp` | 12 | CWE-125, CWE-843, CWE-617, CWE-789, CWE-787 | 99 |
| `recastnavigation` | 11 | CWE-125, CWE-787, CWE-476, CWE-681, CWE-190, CWE-466 | 82 |
| `mruby` | 10 | CWE-122, CWE-125, CWE-758, CWE-476 | 88 |
| `quickjs` | 8 | CWE-125, CWE-787, CWE-476 | 74 |
| `yara` | 7 | CWE-125, CWE-190, CWE-20, CWE-805 | 97 |
| `openexr` | 5 | CWE-125, CWE-758 | 133 |
| `fontforge` | 4 | CWE-122, CWE-400, CWE-190 | 43 |
| `gravity` | 4 | CWE-476, CWE-823, CWE-369 | 46 |
| `jerryscript` | 4 | CWE-125, CWE-681 | 87 |
| `libsndfile` | 4 | CWE-190 | 41 |
| `libtiff` | 4 | CWE-125, CWE-770, CWE-476, CWE-188 | 124 |
| `Bento4` | 3 | CWE-122, CWE-476 | 52 |
| `Espruino` | 3 | CWE-121, CWE-787, CWE-476 | 94 |
| `hiredis` | 3 | CWE-125, CWE-134, CWE-789 | 98 |
| `nanosvg` | 3 | CWE-125, CWE-681, CWE-190 | 61 |
| `cgltf` | 2 | CWE-188, CWE-789 | 86 |
| `flatcc` | 2 | CWE-125 | 24 |
| `libass` | 2 | CWE-190, CWE-681 | 75 |
| `libical` | 2 | CWE-121, CWE-787, CWE-758 | 126 |
| `libming` | 2 | CWE-787, CWE-770 | 58 |
| `libwebsockets` | 2 | CWE-787, CWE-125 | 97 |
| `libxls` | 2 | CWE-125 | 67 |
| `mp4v2` | 2 | CWE-476, CWE-789 | 13 |
| `simdjson` | 2 | CWE-125 | 79 |
| `sqlcipher` | 2 | CWE-125 | 138 |
| `yaml-cpp` | 2 | - | 83 |
| `cJSON` | 1 | CWE-400 | 161 |
| `gpac` | 1 | CWE-476 | 34 |
| `htslib` | 1 | CWE-190, CWE-787 | 70 |
| `jsmn` | 1 | CWE-121 | 70 |
| `ldns` | 1 | CWE-401 | 79 |
| `libjpeg-turbo` | 1 | CWE-369 | 78 |
| `libmdbx` | 1 | CWE-125, CWE-1285 | 105 |
| `libsamplerate` | 1 | CWE-125 | 60 |
| `libvips` | 1 | CWE-843 | 94 |
| `lz4` | 1 | CWE-125 | 105 |
| `miniz` | 1 | CWE-190, CWE-682, CWE-786 | 54 |
| `mxml` | 1 | CWE-401 | 62 |
| `nDPI` | 1 | CWE-704 | 65 |
| `sumatrapdf` | 1 | CWE-190 | 71 |
| `libconfini` | 0 | - | 155 |
| `libucl` | 0 | - | 5 |
| `OpenJPEG` | 0 | - | 44 |

Projects listed with **0 root causes** were fuzzed to completion but produced no
confirmed vulnerability; their harness, build script and corpus are included for
completeness.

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

Each confirmed root cause below is tracked from the moment it is reported until
the upstream project responds and, where applicable, a CVE record is published.
This table is updated as those events arrive. Upstream issue identifiers are
withheld for double-blind review.

| Status | Reports |
|---|---:|
| CVE identifier assigned | 35 |
| Validated patch submitted | 8 |
| Resolved by the maintainer | 7 |
| Reported, not yet resolved | 34 |
| **Total** | **84** |

### Per project

| Project | Reports | Status |
|---|---:|---|
| cJSON | 1 | CVE identifier assigned |
| Espruino | 3 | CVE identifier assigned / Resolved by the maintainer / Reported, not yet resolved |
| flatcc | 2 | CVE identifier assigned / Reported, not yet resolved |
| gpac | 2 | CVE identifier assigned / Reported, not yet resolved |
| gravity | 6 | CVE identifier assigned / Reported, not yet resolved |
| jsmn | 1 | CVE identifier assigned |
| libconfini | 2 | CVE identifier assigned / Validated patch submitted |
| libical | 1 | CVE identifier assigned |
| libjpeg-turbo | 2 | CVE identifier assigned / Reported, not yet resolved |
| libsndfile | 1 | CVE identifier assigned |
| libvips | 1 | CVE identifier assigned |
| libxls | 4 | CVE identifier assigned / Reported, not yet resolved |
| mxml | 1 | CVE identifier assigned |
| nanosvg | 1 | CVE identifier assigned |
| nDPI | 2 | CVE identifier assigned / Reported, not yet resolved |
| openexr | 1 | CVE identifier assigned |
| simdjson | 2 | CVE identifier assigned / Validated patch submitted |
| sumatrapdf | 2 | CVE identifier assigned / Reported, not yet resolved |
| yaml-cpp | 1 | CVE identifier assigned |
| yara | 3 | CVE identifier assigned / Reported, not yet resolved |
| Bento4 | 2 | Validated patch submitted / CVE identifier assigned |
| hiredis | 3 | Validated patch submitted / CVE identifier assigned / Reported, not yet resolved |
| libass | 1 | Validated patch submitted |
| libming | 4 | Validated patch submitted / CVE identifier assigned |
| mp4v2 | 1 | Validated patch submitted |
| libtiff | 2 | Resolved by the maintainer / Reported, not yet resolved |
| libucl | 1 | Resolved by the maintainer |
| libwebsockets | 1 | Resolved by the maintainer |
| sqlcipher | 1 | Resolved by the maintainer |
| assimp | 1 | Reported, not yet resolved |
| cgltf | 3 | Reported, not yet resolved / CVE identifier assigned |
| fontforge | 1 | Reported, not yet resolved |
| htslib | 3 | Reported, not yet resolved / Resolved by the maintainer |
| jerryscript | 1 | Reported, not yet resolved |
| ldns | 2 | Reported, not yet resolved / Resolved by the maintainer |
| libmdbx | 1 | Reported, not yet resolved |
| libsamplerate | 2 | Reported, not yet resolved / CVE identifier assigned |
| lz4 | 1 | Reported, not yet resolved |
| mruby | 5 | Reported, not yet resolved / CVE identifier assigned |
| OpenJPEG | 1 | Reported, not yet resolved |
| quickjs | 3 | Reported, not yet resolved / CVE identifier assigned |
| recastnavigation | 5 | Reported, not yet resolved / CVE identifier assigned |
