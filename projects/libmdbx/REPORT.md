# libmdbx

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: [#375](https://github.com/Mithril-mine/libmdbx/issues/375)
**Evidence type**: ASAN

---


## Finding 1: libmdbx mdbx_env_chk page-tree walk out-of-bounds read (use-after-poison / past mmap EOF)

- **Severity**: high
- **CWE**: CWE-125 (Out-of-bounds Read) / CWE-1285
- **Sanitizer**: AddressSanitizer
- **Location**: `src/mdbx.c:2489 in page_node  (poison source: src/mdbx.c:20371 dxb_sanitize_tail; caller: src/mdbx.c:33451 page_check)`

**Root cause.** When parsing a malformed .mdbx file, mdbx_env_chk walks the whole page tree and validates every page. In page_check(), the N_DUP "short sub-page" (nested sub-page, mdbx.c:33401) branch derives the item count directly from untrusted on-disk page-header fields (page_numkeys(sp), i.e. sp->lower/upper) and uses it as the loop bound for page_node(sp, ii) (mdbx.c:33451). page_node() immediately loads sp->entries[ii] (an indx_t, 2 bytes) with no prior validation that the entries[] array stays inside the sub-page, the page, or the mmap'ed file. The only bound check (ptr_disp(sub_node, NODESIZE) > end_of_subpage) happens AFTER page_node() returns (mdbx.c:33453), i.e. too late. By contrast the dupfix sibling branch (mdbx.c:33428) computes the pointer and checks the boundary before dereferencing; the non-dupfix branch is missing that guard. Bumping the offending header bytes of one sub-page record makes ii run past the entire mmap region; under ASAN libmdbx itself has already poisoned the mmap tail beyond EOF via dxb_sanitize_tail (mdbx.c:20371), so the OOB read lands in poisoned memory -> use-after-poison.

**Impact.** Any process that opens an untrusted .mdbx file can be crashed by a malformed database file. The trigger is a pure read-only validation path (mdbx_env_open + mdbx_env_chk, exactly what the upstream mdbx_chk tool does by default), so the practical impact is denial of service: under ASAN/debug builds the process aborts on use-after-poison (SIGABRT, exit 134); in a normal production build there is no ASAN poisoning, so the same OOB read hits an mmap page with no file backing and the kernel raises SIGBUS, killing the process with a signal that no application-level error handling can recover from. The bug performs no writes and gives no heap-layout control, so it is NOT remote code execution; the 2 bytes read OOB are only used in internal validation and are not echoed back, so information-leak risk is low.

**Remediation.** In the non-dupfix N_DUP branch of page_check(), move the bound check before the dereference: before calling page_node(), validate that the entries[] array itself lies within end_of_subpage, i.e. check `(char *)&sp->entries[ii] + sizeof(indx_t) <= end_of_subpage` per index, or validate the whole array once with `PAGEHDRSZ + (size_t)(nsubkeys + 1) * sizeof(indx_t) <= (size_t)(end_of_subpage - (const char *)sp)`, and clamp nsubkeys against page_room(sp)/v_clc so an untrusted header cannot drive the loop count. Better still, make the branch symmetric with the dupfix branch: compute sub_node, check the boundary, and only then touch fields (today the check exists but runs after the read). Add this input to the regression corpus.

**Reproduction.**

- PoC file: `afl_crashes/id:000000,sig:06,src:000881,time:146651,execs:353905,op:flip4,pos:46878`
- Exit code: `134`

```
Running LLVMFuzzerInitialize ...
continue...
=================================================================
==8==ERROR: AddressSanitizer: use-after-poison on address 0x7bb251adc000 at pc 0x558feba5ad5d bp 0x7ffd2dcecd50 sp 0x7ffd2dcecd48
READ of size 2 at 0x7bb251adc000 thread T0
    #0 0x558feba5ad5c in page_node /src/src/mdbx.c:2489:10
    #1 0x558feba5ad5c in page_check /src/src/mdbx.c:33451:46
    #2 0x558feba53fc9 in check_page_complete /src/src/mdbx.c:33541:13
    #3 0x558feba70488 in page_get /src/src/mdbx.c:3819:15
    #4 0x558feba70488 in walk_pgno /src/src/mdbx.c:42276:13
    #5 0x558feba73793 in walk_pgno /src/src/mdbx.c:42406:12
    #6 0x558feba700f3 in walk_tbl /src/src/mdbx.c:42555:8
    #7 0x558feba72594 in walk_pgno /src/src/mdbx.c:42447:14
    #8 0x558feba700f3 in walk_tbl /src/src/mdbx.c:42555:8
    #9 0x558feba6c3ae in walk_pages /src/src/mdbx.c:42572:10
    #10 0x558feba6240e in chk_tree /src/src/mdbx.c:13033:13
    #11 0x558feba432e6 in env_chk /src/src/mdbx.c:13765:13
    #12 0x558feba3fed0 in mdbx_env_chk /src/src/mdbx.c:13970:10
    #13 0x558febbefcb7 in LLVMFuzzerTestOneInput /src/harness/harness.c:160:11
    #14 0x558febcee889 in ExecuteFilesOnyByOne /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:267:7
    #15 0x558febcee689 in LLVMFuzzerRunDriver /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c
    #16 0x558febcee22b in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:323:10
    #17 0x7fb25a3e9d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #18 0x7fb25a3e9e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: 22ca0a83a4004122e30a69b597be96e134068616)
    #19 0x558febb07e5d in _start (/w/build/mdbx_fuzz+0x148e5d)

Address 0x7bb251adc000 is a wild pointer inside of access range of size 0x000000000002.
SUMMARY: AddressSanitizer: use-after-poison /src/src/mdbx.c:2489:10 in page_node
Shadow bytes around the buggy address:
  0x7bb251adbd80: 00 00 00 00 0
```

**Reproducer command.**

```bash
##############################################################################
# standalone reproduction command -- runnable on any Linux + clang/ASAN machine, not depending on this server
# target: libmdbx v0.14.3-54-gb29502a1 / mdbx_env_chk page-tree traversal out-of-bounds read
##############################################################################

# ---- Step 1. rebuild the trigger input (the POC content is fully embedded in this report trigger_paths[*].poc field,
#     format is base64(zlib(<full binary file>)); below uses path A as example, expected sha256 = b23237cca0c6a37da87d87730163d036f7dae2990ee9270a474a25afccdd4891) ----
POC_B64='<paste the entire base64 string of the trigger_paths[0].poc field here>'
python3 -c "import base64,zlib,sys;open('poc.bin','wb').write(zlib.decompress(base64.b64decode(sys.argv[1])))" "$POC_B64"
sha256sum poc.bin   # must equal b23237cca0c6a37da87d87730163d036f7dae2990ee9270a474a25afccdd4891
ls -l poc.bin       # 131072 bytes

# ---- Step 2. prepare the source and harness ----
git clone https://github.com/Mithril-mine/libmdbx.git libmdbx
cd libmdbx && git checkout b29502a1eb2c0b87c028e921de7de0d0e793c132
# save the content of this report harness_source field as harness.c (same directory),
# save the content of the repro_main_source field as repro_main.c (same directory)

# ---- Step 3. build the ASAN reproducer (-fno-sanitize=alignment is necessary: libmdbx
#      unaligned_peek_u64 deliberately performs 4-byte-aligned access; the UBSAN alignment check systematically false-positives) ----
clang -g -O1 -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all \
      -DMDBX_BUILD_FLAGS='"repro"' -I. harness.c mdbx.c repro_main.c -lpthread -o mdbx_repro

# ---- Step 4. trigger (the harness needs a writable /dev/shm or /tmp to carry the input) ----
./mdbx_repro poc.bin
# expected output (exit code 134 / SIGABRT):
#   ==N==ERROR: AddressSanitizer: use-after-poison on address 0x....c000
#   READ of size 2 at 0x....c000 thread T0
#       #0 page_node /src/src/mdbx.c:2489:10
#       #1 page_check /src/src/mdbx.c:33451:46
#       #2 check_page_complete /src/src/mdbx.c:33541:13
#       #3 page_get /src/src/mdbx.c:3819:15 ... #12 mdbx_env_chk /src/src/mdbx.c:13970:10
#   SUMMARY: AddressSanitizer: use-after-poison /src/src/mdbx.c:2489:10 in page_node

# ---- optional: reproduce with the upstream mdbx_chk tool (equivalent path, no self-written harness needed) ----
#   cmake -S . -B build -DMDBX_BUILD_TOOLS=ON -DCMAKE_C_FLAGS='-fsanitize=address' && cmake --build build
#   ./build/mdbx_chk poc.bin

# ---- optional: verify the SIGBUS behavior under a non-ASAN production build (requires a build/cmplog-style build without ASAN) ----
#   ./mdbx_repro_noasan poc.bin ; echo $?   # expected 135 (128+7, SIGBUS)

```

---
