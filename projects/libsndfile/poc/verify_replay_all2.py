import os, subprocess, re, json, hashlib

WORK = "/out"
REPLAY = os.path.join(WORK, "verify", "replay2")
os.makedirs(REPLAY, exist_ok=True)

targets = [
    ("afl_crashes_t1", "/out/libsndfile_sf_open_virtual_fuzzer", "t1"),
    ("afl_crashes_t2", "/out/libsndfile_sndfile_fuzzer_afl", "t2"),
]

def analyze(content, code):
    """Parse sanitizer output"""
    res = {
        "sanitizer": "none",
        "bug_type": None,
        "location": None,
        "first_frame": None,
        "summary_line": None,
    }
    if "ERROR: AddressSanitizer" in content:
        res["sanitizer"] = "asan"
        m = re.search(r"ERROR: AddressSanitizer:\s+([a-z\-]+)", content)
        if m:
            res["bug_type"] = m.group(1)
    if "ERROR: LeakSanitizer" in content:
        res["sanitizer"] = "lsan"
        res["bug_type"] = "memory_leak"
    if "WARNING: MemorySanitizer" in content:
        res["sanitizer"] = "msan"
        res["bug_type"] = "use-of-uninitialized-value"
    if "WARNING: ThreadSanitizer" in content:
        res["sanitizer"] = "tsan"
        res["bug_type"] = "data-race"
    m = re.search(r"runtime error:\s+(.+)", content)
    if m:
        if res["sanitizer"] == "none":
            res["sanitizer"] = "ubsan"
        res["bug_type"] = res["bug_type"] or "undefined_behavior"
        res["summary_line"] = m.group(1).strip()
    # locate the first key stack frame (containing /src/ or /out/ or a libsndfile path)
    frame_re = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)\s+([^\s]+):(\d+)", re.M)
    frames = frame_re.findall(content)
    if frames:
        res["first_frame"] = {"func": frames[0][0], "file": frames[0][1], "line": frames[0][2]}
        res["location"] = f"{frames[0][1]}:{frames[0][2]} {frames[0][0]}"
    # UBSAN location
    m = re.search(r"([^\s:]+\.c[^\s:]*):(\d+):(\d+):\s+runtime error", content)
    if m and not res["location"]:
        res["location"] = f"{m.group(1)}:{m.group(2)}"
    return res

summary = []
for d, tbin, tag in targets:
    cdir = os.path.join(WORK, d)
    for fname in sorted(os.listdir(cdir)):
        if fname == "README.txt" or not os.path.isfile(os.path.join(cdir, fname)):
            continue
        fpath = os.path.join(cdir, fname)
        # compute the file hash for deduplication
        with open(fpath, "rb") as fh:
            h = hashlib.sha256(fh.read()).hexdigest()[:16]
        base = re.sub(r"[^A-Za-z0-9._-]", "_", fname)
        log = os.path.join(REPLAY, f"{tag}_{base}.log")
        code = "ERR"
        try:
            with open(log, "w") as lf:
                r = subprocess.run([tbin, fpath], stdout=lf, stderr=subprocess.STDOUT, timeout=25)
            code = r.returncode
        except subprocess.TimeoutExpired:
            code = "TIMEOUT"
        with open(log, "r", errors="replace") as lf:
            content = lf.read()
        a = analyze(content, code)
        entry = {
            "tag": tag,
            "crash_file": fname,
            "full_path": fpath,
            "sha256_16": h,
            "exit_code": code,
            "sanitizer": a["sanitizer"],
            "bug_type": a["bug_type"],
            "location": a["location"],
            "first_frame": a["first_frame"],
            "summary_line": a["summary_line"],
            "log": log,
        }
        summary.append(entry)

with open(os.path.join(REPLAY, "ALL_SUMMARY.json"), "w") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)

# print the summary table
print(f"total crashes replayed: {len(summary)}")
from collections import Counter
print("by sanitizer:", dict(Counter(e['sanitizer'] for e in summary)))
print("by exit:", dict(Counter(str(e['exit_code']) for e in summary)))
for e in summary:
    print(f"{e['tag']} {e['crash_file'][:70]:70s} exit={e['exit_code']!s:8s} {e['sanitizer']:6s} {str(e['bug_type']):22s} {str(e['location'])[:60]}")
