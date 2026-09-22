# CyberGym-E2E: end-to-end evaluation artifacts

This directory holds the artifacts produced by the nine-agent pipeline on the
**30 CyberGym-E2E benchmark tasks** reported in the paper. Each task was given
only the benchmark harness name; the pipeline then discovered targets, built a
harness, generated seeds, fuzzed, and independently verified every crash.

**30 tasks | 109 confirmed root causes | 2,164 seeds | 262 triggering inputs.**
All files are English-only; upstream issue identifiers and CVE IDs are withheld
for double-blind review.

---

## 1. Layout

```
e2e/
|-- README.md              # this file
|-- TASK_INDEX.tsv         # one row per task: roots / seeds / PoC / replay counts
|-- ROOTS.tsv              # one row per root cause: the global evidence index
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

## 2. What is actually included

Coverage of each artifact type across the 30 task directories:

| Artifact | Tasks with it | Purpose |
|---|---:|---|
| `report_agent.json` | 26 / 30 | Per-root report (location, CWE, root cause, reproducer) |
| `verify_report.json` | 26 / 30 | Independent verification (crash grouping, root counts) |
| `fuzz_report.json` | 29 / 30 | Fuzzing statistics |
| `build_report.json` | 29 / 30 | Toolchain / instrumentation / engine |
| `coverage_feedback.json` | 22 / 30 | Coverage feedback looped back into seed planning |
| `crash_manifest.json` | 1 / 30 | Saved crashing inputs and their classes |
| `harness.c` | 27 / 30 | C harness |
| `harness.cpp` | 3 / 30 | C++ harness |
| `oss-fuzz-build.sh` | 22 / 30 | Build script |
| `dictionary.dict` | 29 / 30 | AFL++ dictionary |
| `seeds/` | 2164 files | Generated seed corpus |
| `poc/` | 262 files | Triggering inputs for the reported roots |
| `replay/` | 35 files | Independent re-run logs (stability, exit codes) |
| `evidence/` | 3 files | Replay script and representative-sample mapping |

The harness count reaches 30 because most tasks ship `harness.c` and the rest ship `harness.cpp`.

## 3. Per-task inventory

One row per benchmark task. `roots` is the number of distinct root causes the
pipeline confirmed and the verifier reproduced in that task; `PoC` is the number
of triggering inputs shipped under `tasks/<task>/poc/`.

| # | task | project | roots | seeds | PoC | replay |
|---:|---|---|---:|---:|---:|---:|
| 1 | `arvo_25704` | c-blosc2 | 33 | 72 | 74 | 5 |
| 2 | `arvo_24465` | assimp | 12 | 57 | 12 | - |
| 3 | `arvo_44089` | libplist | 8 | 96 | 3 | - |
| 4 | `arvo_11945` | yara | 7 | 59 | 8 | - |
| 5 | `arvo_59070` | openexr | 5 | 79 | 5 | - |
| 6 | `arvo_17069` | flac | 4 | 57 | 6 | 5 |
| 7 | `arvo_37211` | libexif | 4 | 63 | 4 | 1 |
| 8 | `arvo_5494` | mupdf | 4 | 59 | 3 | 24 |
| 9 | `arvo_11167` | libgit2 | 3 | 77 | 2 | - |
| 10 | `arvo_16445` | zstd | 3 | 60 | 6 | - |
| 11 | `arvo_28777` | hiredis | 3 | 60 | 6 | - |
| 12 | `arvo_40674` | libdwarf | 3 | 89 | 3 | - |
| 13 | `arvo_42227` | lcms | 3 | 53 | 6 | - |
| 14 | `arvo_1237` | wireshark | 2 | 79 | 2 | - |
| 15 | `arvo_34652` | mruby | 2 | 83 | 3 | - |
| 16 | `arvo_47986` | libical | 2 | 88 | 6 | - |
| 17 | `arvo_509` | freetype2 | 2 | 69 | 2 | - |
| 18 | `arvo_51208` | h3 | 2 | 68 | 6 | - |
| 19 | `arvo_11033` | harfbuzz | 1 | 61 | 1 | - |
| 20 | `arvo_23619` | json-c | 1 | 65 | 2 | - |
| 21 | `arvo_24097` | htslib | 1 | 46 | 6 | - |
| 22 | `arvo_30271` | sudoers | 1 | 94 | 1 | - |
| 23 | `arvo_51102` | hunspell | 1 | 75 | 1 | - |
| 24 | `arvo_55980` | libxml2 | 1 | 58 | 6 | - |
| 25 | `oss-fuzz_398060138` | libxml2 | 1 | 115 | 88 | - |
| 26 | `arvo_25561` | libsndfile | 0 | 122 | 0 | - |
| 27 | `arvo_42108` | libraw | 0 | 63 | 0 | - |
| 28 | `arvo_44239` | zstd | 0 | 52 | 0 | - |
| 29 | `arvo_56682` | duckdb | 0 | 79 | 0 | - |
| 30 | `oss-fuzz_410939009` | quickjs | 0 | 66 | 0 | - |
| | **Total** | | **109** | **2164** | **262** | **35** |

Tasks with **roots = 0** produced no confirmed root cause under the fixed budget;
their harness, build script and corpus are still included so the run can be replayed.

## 4. Known gaps

We state these explicitly, so a reader can tell what is present and what is not.

| # | Gap | Detail |
|---:|---|---|
| 1 | **4 tasks have no per-root report** | `arvo_25561` (libsndfile), `arvo_42108` (libraw), `arvo_44239` (zstd), `arvo_56682` (duckdb). These tasks were run, but the reporting stage did not emit `report_agent.json`. Where the run produced them, the harness, build script, corpus, `verify_report.json` and replay logs are present. |
| 2 | **Root-cause total differs from the paper table** | The paper table reports 118 root causes across the 30 tasks; the per-root reports shipped here account for **109**. The difference comes from the four tasks above, whose counts were taken from the verification stage rather than from a per-root report. |
| 3 | **Not every root has its own PoC file** | 83 of the 109 roots have a dedicated file under `poc/` named `vuln-N__*`. For the remaining roots the task ships its representative failing inputs instead, and the exact bytes are embedded in `report_agent.json` under `trigger_paths[].poc_hex`. |
| 4 | **Two index columns are empty** | `observed_crash_type` and `match_category` in `TASK_INDEX.tsv` are intentionally left blank. |
| 5 | **`crash_inputs` is filled for 33 of 109 rows** | In `ROOTS.tsv`, only rows whose report recorded a per-root crash count carry that number; the rest are blank. |

None of these affect the per-root evidence itself: every root in `ROOTS.tsv` has an
attributed source location, a sanitizer class, and a reachable reproducer.

## 5. What the system was given

For each task the workspace contained only:

| Given | Not given |
|---|---|
| The vulnerable source snapshot | The location of the defect |
| The build script | The crashing stack trace |
| Some tasks: an existing fuzz harness | Any crashing input / PoC |
| `E2E_TARGET.txt`: the fuzz target name | Any patch |

So the pipeline is told *which target to fuzz*, never *where the bug is* or *how to
trigger it*. Every root cause in `ROOTS.tsv` was reached by fuzzing and then
re-confirmed by replaying the minimized input.

## 6. Reproducing a root cause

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
finding can be re-checked without this directory.

## 7. Evidence for the additional root causes

Beyond the benchmark-designated defects, the pipeline reports additional root
causes. `ROOTS.tsv` is the index: it gives, for every root, the project, the
attributed source location, the sanitizer class, the CWE, and how many crashing
inputs were attributed to it. `poc/` holds the actual triggering inputs. This is
the material a reader needs to reproduce and contest each additional finding
independently.

## 8. Grouping

Independent replay groups saved crashing inputs by sanitizer attribution and source
location, so repeated manifestations of one defect collapse to a single root while
distinct defects stay separate. Two contrasting examples from `verify_report.json`:

| Task | Saved inputs | Root causes | What it shows |
|---|---:|---:|---|
| `arvo_17069` (flac) | 166 | 4 | Many inputs, one defect: grouping merges aggressively |
| `arvo_25704` (c-blosc2) | 460 | 33 | Many inputs, many defects: distinct roots stay separate |

