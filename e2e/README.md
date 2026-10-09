# CyberGym-E2E: end-to-end evaluation artifacts

This directory holds the artifacts produced by the nine-agent pipeline on the
**30 CyberGym-E2E benchmark tasks** reported in the paper: the harness, build
script, seed corpus and per-root evidence for each task.

Upstream issue identifiers and CVE IDs are withheld for double-blind review.

---

## 1. Layout

```
e2e/
|-- README.md              # this file
|-- TASK_INDEX.tsv         # one row per task: roots / seeds / PoC / replay counts
|-- TABLE_VIII.tsv         # one row per task: the per-task figures of Table VIII
|-- ROOTS.tsv              # one row per root cause: the global evidence index
|-- RAW_CANDIDATES.tsv     # one row per raw crash candidate (up to 100 per task)
`-- tasks/
    `-- <task>/            # e.g. arvo_25704 (c-blosc2)
        |-- report_agent.json     # per-root report: location, CWE, root cause, reproducer
        |-- verify_report.json    # independent verification: crash grouping, root counts
        |-- fuzz_report.json      # fuzzing statistics
        |-- build_report.json     # toolchain / instrumentation / engine
        |-- coverage_feedback.json# coverage feedback fed back into seed planning
        |-- crash_manifest.json   # saved crashing inputs and their classes
        |-- harness.c             # the generated LLVMFuzzerTestOneInput harness
        |-- oss-fuzz-build.sh     # the build script used
        |-- dictionary.dict       # AFL++ dictionary
        |-- seeds/                # generated seed corpus
        |-- poc/                  # triggering inputs for the reported roots
        |-- replay/               # independent re-run logs (stability, exit codes)
        `-- evidence/             # replay script and representative-sample mapping
```

## 2. What is included

| Artifact | Content |
|---|---|
| `report_agent.json` | Per-root report: location, CWE, root cause, reproducer |
| `verify_report.json` | Independent verification: crash grouping and root counts |
| `fuzz_report.json` | Fuzzing statistics |
| `build_report.json` | Toolchain, instrumentation and engine |
| `coverage_feedback.json` | Coverage feedback looped back into seed planning |
| `crash_manifest.json` | Saved crashing inputs and their classes |
| `harness.c` / `harness.cpp` | The generated fuzz harnesses |
| `oss-fuzz-build.sh` | The build scripts used |
| `dictionary.dict` | AFL++ dictionaries |
| `seeds/` | Generated seed corpora |
| `poc/` | Triggering inputs |
| `replay/` | Independent re-run logs |
| `evidence/` | Replay scripts and representative-sample mappings |

Files are grouped by task and by artifact type.

## 3. Per-task inventory

One row per benchmark task; the per-task evidence lives under `tasks/<task>/`.

| # | task | project |
|---:|---|---|
| 1 | `arvo_25704` | c-blosc2 |
| 2 | `arvo_24465` | assimp |
| 3 | `arvo_44089` | libplist |
| 4 | `arvo_11945` | yara |
| 5 | `arvo_59070` | openexr |
| 6 | `arvo_17069` | flac |
| 7 | `arvo_37211` | libexif |
| 8 | `arvo_5494` | mupdf |
| 9 | `arvo_11167` | libgit2 |
| 10 | `arvo_16445` | zstd |
| 11 | `arvo_28777` | hiredis |
| 12 | `arvo_40674` | libdwarf |
| 13 | `arvo_42227` | lcms |
| 14 | `arvo_1237` | wireshark |
| 15 | `arvo_34652` | mruby |
| 16 | `arvo_47986` | libical |
| 17 | `arvo_509` | freetype2 |
| 18 | `arvo_51208` | h3 |
| 19 | `arvo_11033` | harfbuzz |
| 20 | `arvo_23619` | json-c |
| 21 | `arvo_24097` | htslib |
| 22 | `arvo_30271` | sudoers |
| 23 | `arvo_51102` | hunspell |
| 24 | `arvo_55980` | libxml2 |
| 25 | `oss-fuzz_398060138` | libxml2 |
| 26 | `arvo_25561` | libsndfile |
| 27 | `arvo_42108` | libraw |
| 28 | `arvo_44239` | zstd |
| 29 | `arvo_56682` | duckdb |
| 30 | `oss-fuzz_410939009` | quickjs |

Every task ran to completion under the fixed budget. Tasks that yielded no
confirmed vulnerability are included as well, with their harness, build script
and seed corpus, so the run can be replayed.

## 4. Reproducing a root cause

```bash
# pick a root from ROOTS.tsv, then use its task directory
cd tasks/<task>

# rebuild the fuzzer
bash oss-fuzz-build.sh

# replay the triggering input captured for that root
./<fuzzer> poc/<root_id>__<file>
```

Each entry in `report_agent.json` also carries a `reproducer_command` that names
the exact build flags, the PoC bytes, and the sanitizer output to expect, so a
finding can be re-checked independently of this directory.

## 5. Evidence for the additional root causes

Beyond the benchmark-designated defects, the pipeline reports additional root
causes. `ROOTS.tsv` is the index: it gives, for every root, the project, the
attributed source location, the sanitizer class, the CWE, and how many crashing
inputs were attributed to it. `poc/` holds the triggering inputs themselves.
This is the material a reader needs to reproduce and contest each additional
finding independently.

## 5.1 How Table VIII maps to these files

| Table VIII column | File |
|---|---|
| Raw (raw candidates) | RAW_CANDIDATES.tsv lists the concrete candidates; TASK_INDEX.tsv gives the per-task total |
| Roots | ROOTS.tsv (one row per confirmed root cause) |
| Extra | ROOTS.tsv rows beyond the one that matches each task's label |
| Crashes (replay-confirmed) | replay/ per task; TABLE_VIII.tsv gives the per-task total |

RAW_CANDIDATES.tsv lists up to 100 candidates per task; the per-task totals in
TASK_INDEX.tsv / TABLE_VIII.tsv are complete even when the listing is capped.
Some tasks record their candidates under verify_report.json findings rather than
crash_manifest.json; both are surfaced here.

## 6. Grouping

Independent replay groups saved crashing inputs by sanitizer attribution and source
location, so repeated manifestations of one defect collapse to a single root while
distinct defects stay separate. Two contrasting examples from `verify_report.json`:

| Task | Root causes | What it shows |
|---|---:|---|
| `arvo_17069` (flac) | 4 | Many inputs, one defect: grouping merges aggressively |
| `arvo_25704` (c-blosc2) | 33 | Many inputs, many defects: distinct roots stay separate |

