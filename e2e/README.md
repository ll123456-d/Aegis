# CyberGym-E2E: end-to-end evaluation artifacts

This directory holds the artifacts produced by the nine-agent pipeline on the
**30 CyberGym-E2E benchmark tasks** reported in the paper. Each task was given
only the benchmark harness name; the pipeline then discovered targets, built a
harness, generated seeds, fuzzed, and independently verified every crash.

**30 tasks | 109 confirmed root causes | 262 PoCs | 2,164 seeds.**
All files are English-only; upstream issue identifiers and CVE IDs are withheld
for double-blind review.

---

## Layout

```
e2e/
|-- README.md              # this file
|-- TASK_INDEX.tsv         # one row per task: roots / seeds / PoC / replay counts
|-- ROOTS.tsv              # one row per root cause: the global evidence index
`-- tasks/
    `-- <task>/            # e.g. arvo_25704 (c-blosc2)
        |-- report_agent.json     # per-root report: location, CWE, root cause, reproducer
        |-- verify_report.json    # independent verification: crash grouping, root causes
        |-- fuzz_report.json      # fuzzing statistics
        |-- build_report.json     # toolchain / instrumentation / engine
        |-- coverage_feedback.json# coverage feedback fed back into seed planning
        |-- crash_manifest.json   # every saved crashing input and its class
        |-- harness.c             # the generated LLVMFuzzerTestOneInput harness
        |-- oss-fuzz-build.sh     # the build script used
        |-- dictionary.dict       # AFL++ dictionary
        |-- seeds/                # generated seed corpus
        |-- poc/                  # triggering inputs for the reported roots
        |-- replay/               # independent re-run logs (stability, exit codes)
        `-- evidence/             # replay script and representative-sample mapping
```

## Ground-truth-matched tasks

The benchmark annotates one known defect per task. We classify each task by where
our findings landed:

| Category | Tasks | Meaning |
|---|---:|---|
| Exact match | 20 | Finding is in the annotated ground-truth function |
| Adjacent / same file | 3 | Finding is in a neighbouring function or the same file |
| Real defect, other location | 4 | A genuine defect elsewhere in the same project |
| No confirmation | 3 | No root cause confirmed under the fixed budget |

## What the system was given

For each task the workspace contained only:

| Given | Not given |
|---|---|
| The vulnerable source snapshot | The location of the defect |
| The build script | The crashing stack trace |
| Some tasks: an existing fuzz harness | Any crashing input / PoC |
| E2E_TARGET.txt: the fuzz target name | Any patch |

So the pipeline is told *which target to fuzz*, never *where the bug is* or *how to
trigger it*. Every root cause in ROOTS.tsv was reached by fuzzing and then
re-confirmed by replaying the minimized input.

## Reproducing a root cause

```bash
# pick a root from ROOTS.tsv, then use its task directory
cd tasks/<task>

# rebuild the fuzzer
bash oss-fuzz-build.sh

# replay the triggering input captured for that root
./<fuzzer> poc/<root_id>__<file>
```

Each entry in report_agent.json also carries a reproducer_command that names
the exact build flags, the PoC bytes, and the sanitizer output to expect, so a
finding can be re-checked without this directory.

## Evidence for the additional root causes

Beyond the benchmark-designated defects, the pipeline reports additional root causes.
ROOTS.tsv is the index: it gives, for every root, the project, the attributed
source location, the sanitizer class, the CWE, and how many crashing inputs were
attributed to it. poc/ holds the actual triggering inputs. This is the material a
reader needs to reproduce and contest each additional finding independently.

## Grouping

Independent replay groups saved crashing inputs by sanitizer attribution and source
location, so repeated manifestations of one defect collapse to a single root while
distinct defects stay separate. Two contrasting examples from verify_report.json:

| Task | Saved inputs | Root causes | What it shows |
|---|---:|---:|---|
| arvo_17069 (flac) | 166 | 4 | Many inputs, one defect: grouping merges aggressively |
| arvo_25704 (c-blosc2) | 460 | 33 | Many inputs, many defects: distinct roots stay separate |
