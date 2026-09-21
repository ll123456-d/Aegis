import os, subprocess

WORK = "/work"
REPLAY = "/work/verify/replay"
os.makedirs(REPLAY, exist_ok=True)

targets = [
    ("afl_crashes_t1", "/work/libsndfile_sf_open_virtual_fuzzer"),
    ("afl_crashes_t2", "/work/libsndfile_sndfile_fuzzer_afl"),
]

summary = []
for d, tbin in targets:
    for fname in sorted(os.listdir(os.path.join(WORK, d))):
        fpath = os.path.join(WORK, d, fname)
        tag = "t1" if "t1" in d else "t2"
        base = fname.replace(":", "_").replace(",", "_").replace("/", "_")
        out = os.path.join(REPLAY, f"{tag}_{base}")
        code = "ERR"
        try:
            with open(out + ".log", "w") as lf:
                r = subprocess.run([tbin, fpath], stdout=lf, stderr=subprocess.STDOUT, timeout=30)
            code = r.returncode
        except subprocess.TimeoutExpired:
            code = "TIMEOUT"
        with open(out + ".log", "r", errors="replace") as lf:
            content = lf.read()
        asan = "AddressSanitizer" in content
        ub = "runtime error:" in content
        msan = "MemorySanitizer" in content
        leak = "LeakSanitizer" in content
        segv = ("Segmentation fault" in content) or ("SEGV" in content)
        abrt = "Aborted" in content or "Aborted" in content
        summary.append((tag, fname, code, asan, ub, msan, leak, segv))
        with open(out + ".summary", "w") as f:
            f.write(f"{tag}\t{fname}\texit={code}\tasan={asan}\tub={ub}\tmsan={msan}\tleak={leak}\tsegv={segv}\n")

with open(os.path.join(REPLAY, "ALL_SUMMARY.tsv"), "w") as f:
    f.write("target\tfile\texit\tasan\tub\tmsan\tleak\tsegv\n")
    for s in summary:
        f.write("\t".join(str(x) for x in s) + "\n")
print("done, total =", len(summary))
