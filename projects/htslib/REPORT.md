# htslib

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190, CWE-789, CWE-617
**Upstream report**: [#2088](https://github.com/samtools/htslib/issues/2088), [#2090](https://github.com/samtools/htslib/issues/2090), [#2091](https://github.com/samtools/htslib/issues/2091)
**Evidence type**: UBSAN, ASAN

---


## Finding 1: htslib vcf_parse_format integer wraparound (CWE-190) leading to out-of-bounds heap write (CWE-787) -- oss-fuzz 24097

- **Severity**: high
- **CWE**: CWE-190 (Integer Overflow or Wraparound) -> CWE-787 (Out-of-bounds Write)
- **Sanitizer**: AddressSanitizer
- **Location**: `vcf.c:2437:69 in vcf_parse_format  (root cause: vcf.c:2357 f->offset = mem->l + vcf.c:2362 the upper-bound check did not accumulate mem->l)`

**Root cause.** In vcf_parse_format() (vcf.c), the per-field offset of every FORMAT column is stored in fmt_aux_t::offset, which is an int, while the accumulated byte count mem->l is a size_t. At vcf.c:2357 `f->offset = mem->l;` truncates and stores mem->l BEFORE the sanity check, and the check at vcf.c:2362 (`v->n_sample * (uint64_t)f->size > INT_MAX`) only bounds the size of the CURRENT single FORMAT field -- it never adds the already-consumed mem->l. As a result, a single VCF row carrying several FORMAT fields whose individual sizes are all under INT_MAX but whose sum exceeds INT_MAX (~2GiB) overflows mem->l, so f->offset wraps to a negative int. The later `fmt[j].buf = mem->s + fmt[j].offset` (vcf.c:2375) then points about 2GiB BEFORE the heap buffer, and the String back-fill loop `x[l++] = *t` (vcf.c:2437) performs an out-of-bounds write and crashes with SEGV.

**Impact.** Every application that parses VCF/BCF with htslib (bcftools, htslib's own tools, and the large ecosystem of genomics pipelines, variant-annotation back-ends and cloud variant-browsing services built on htslib) will perform a write to an illegal address (about 2GiB before the heap buffer) and crash with a deterministic SIGSEGV when it reads a crafted VCF file. The result is a reliable denial of service. Because the destination address lies outside the heap buffer and its offset is attacker-controlled, this is a memory-corruption class defect that can cause non-deterministic heap corruption in non-ASAN production builds. The trigger is a syntactically valid VCF text file: no special flags or environment are needed.

**Remediation.** Apply the upstream fix (commit dcd4b7304941a8832fba2d0fc4c1e716e7a4e72c): (1) move `f->offset = mem->l;` to AFTER the limit check and the ks_resize call so the offset is only recorded once validated; (2) change the per-field check into an accumulating one: `if ((uint64_t)mem->l + v->n_sample * (uint64_t)f->size > INT_MAX)`; (3) ideally widen fmt_aux_t::offset / size to size_t (or ptrdiff_t) so the size_t -> int truncation cannot happen at all. An explicit per-record total-memory cap (e.g. 2GiB) checked before allocation is also recommended.

**Reproduction.**

- PoC file: `seed_012_vcf_fmt_overflow_accum.vcf (original crash file: afl_crashes/seed_012_vcf_fmt_overflow_accum.vcf)`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
AddressSanitizer:DEADLYSIGNAL
=================================================================
==1112543==ERROR: AddressSanitizer: SEGV on unknown address 0x7be048824800 (pc 0x55fc9edcd7ec bp 0x7fff904318f0 sp 0x7fff90431780 T0)
==1112543==The signal is caused by a WRITE memory access.
    #0 0x55fc9edcd7ec in vcf_parse_format /src/htslib/vcf.c:2437:69
    #1 0x55fc9edc87a8 in vcf_parse /src/htslib/vcf.c:2899:20
    #2 0x55fc9ec82f87 in view_vcf /src/app/harness.c:119:12
    #3 0x55fc9ec82f87 in LLVMFuzzerTestOneInput /src/app/harness.c:163:13
    #4 0x55fc9ec83ab9 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #5 0x55fc9ec838b9 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #6 0x55fc9ec8345b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #7 0x7fe24cfe6d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #8 0x7fe24cfe6e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #9 0x55fc9eb9b79d in _start (/work

==1112543==Register values:
rax = 0x0000000000000000  rbx = 0x00007fff90431780  rcx = 0x0000000000000043  rdx = 0x00007be048824800  
rdi = 0x00007be24b9d00f0  rsi = 0x0000000000000000  rbp = 0x00007fff904318f0  rsp = 0x00007fff90431780  
 r8 = 0x000055fc9f9e2f70   r9 = 0x00007be24856c99b  r10 = 0x00007be048824800  r11 = 0x000055fc9f053ff0  
r12 = 0x000055fc9f037d00  r13 = 0x00007be24b9d0090  r14 = 0x0000000000000001  r15 = 0x00007be24b9d00e8  
AddressSanitizer can not provide additional info.
SUMMARY: AddressSanitizer: SEGV /src/htslib/vcf.c:2437:69 in vcf_parse_format
==1112543==ABORTING

```

**Reproducer command.**

```bash
# ============================================================
# standalone reproduction of oss-fuzz-24097 (run on any Linux machine; no path of this server needed)
# requirement: git, clang/clang++ (>=10), autoconf, zlib dev headers, >=4GB available memory
# ============================================================

# ---- step 1: restore the trigger input with the poc_gen.py embedded in this report (295586 B, md5 9c36338c90b2283272846cb665de3a54) ----
#   save the poc_gen.py text in the report poc field as poc_gen.py, then:
python3 poc_gen.py poc_24097.vcf
md5sum poc_24097.vcf   # must output 9c36338c90b2283272846cb665de3a54

# ---- step 2: get the vulnerable htslib version and build the static library ----
git clone https://github.com/samtools/htslib.git && cd htslib
git checkout df31e599a3d3778804b6a7fda9bb5fdc683ee34c      # htslib 1.10.2-dev (2020-07-10)
autoconf && autoheader
./configure --host=$(./config.guess) --disable-bz2 --disable-lzma --disable-libcurl \
            --disable-gcs --disable-s3 --disable-plugins
make -j$(nproc) libhts.a

# ---- step 3: compile the fuzz target with the harness_code embedded in this report ----
#   save the report harness_code field verbatim as harness.c (placing it in the same directory as the htslib source root is fine)
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
      -fno-sanitize=function,alignment \
      -I. -Ihtslib harness.c libhts.a -lz -lm -lpthread -o hts_open_fuzzer

# ---- step 4: reproduce the crash (the command actually used) ----
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1 ./hts_open_fuzzer poc_24097.vcf
echo "EXIT=$?"     # expected EXIT=134

# expected output (real, actually measured):
#   AddressSanitizer:DEADLYSIGNAL
#   ==PID==ERROR: AddressSanitizer: SEGV on unknown address 0x... (pc 0x...) T0
#   ==PID==The signal is caused by a WRITE memory access.
#       #0 ... in vcf_parse_format /.../vcf.c:2437:69
#       #1 ... in vcf_parse /.../vcf.c:2899:20
#   SUMMARY: AddressSanitizer: SEGV vcf.c:2437:69 in vcf_parse_format
#   ==PID==ABORTING

# ---- optional: reproduce with a real command-line tool (same code path) ----
#   in the same htslib source tree run make bcftools, or use a system bcftools (built against the same htslib version):
#   ASAN_OPTIONS=detect_leaks=0 ./bcftools view poc_24097.vcf

# ---- optional: memory requirement note ----
#   triggering requires a single record to cumulatively allocate more than INT_MAX; peak RSS is about 2.15 GiB,
#   please ensure the machine has >=4GB available memory (tested passing on a 7GB machine with no swap).

# ---- optional: AFL++ path (exactly matching this fuzz run) ----
#   export AFL_PATH=/path/to/AFLplusplus; export PATH=$AFL_PATH:$PATH
#   export AFL_MAP_SIZE=131072; export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1
#   ./hts_open_fuzzer poc_24097.vcf        # libAFLDriver replay mode, passes the file directly as argv[1]

```

---
