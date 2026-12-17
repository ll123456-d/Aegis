# mxml

**Reproduced from**: oss-fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-401
**Upstream report**: [#356](https://github.com/michaelrsweet/mxml/issues/356)
**Evidence type**: LSAN

---


## Finding 1: Memory leak of unlinked text nodes in mxml_load_data error path (resource exhaustion / DoS)

- **Severity**: medium
- **CWE**: CWE-401
- **Sanitizer**: LeakSanitizer (AddressSanitizer leak detection)
- **Location**: `mxml-file.c:888 in mxml_load_data (mxmlNewText) -> mxml-node.c:692/695 (mxmlNewText) -> mxml-node.c:931 (mxml_new calloc)`

**Root cause.** The mxml_load_data main loop (mxml-file.c) calls mxmlNewText(parent, whitespace, buffer) at line 888 after accumulating text content. mxmlNewText allocates an 88-byte mxml_node_t via calloc (mxml_new at mxml-node.c:931) and strdup's the text via _mxml_strcopy (mxml-node.c:695). For malformed XML such as `<xml verser=21.0"=2rser=21.0"'/>tmei ` (the attribute syntax `verser=21.0"=2rser=21.0"'/>` is invalid), parsing fails before the node is linked into the returned tree and control jumps to the error: label (mxml-file.c:1438). That cleanup path only runs mxmlDelete(node), mxmlDelete(first) and free(buffer); it cannot reclaim text nodes that were allocated but never linked into the `first` chain. Each parse leaks 93 bytes (88B node + 5B text) per entry point; mxmlLoadIO (mxml-file.c:202) and mxmlLoadString (mxml-file.c:239) each trigger it once — 186 bytes per process. The leak is entirely inside the library (the harness correctly mxmlDelete()s every non-NULL returned tree). This is the same area as Issue #354 ("memory leak when loading bad XML") that v4.0.5 claims to have fixed; a leak of the same class remains after the fix.

**Impact.** Mini-XML v4.0.5 is widely embedded as an XML parser (CUPS printing stack, config/data tooling, etc.). Any process that accepts untrusted XML and parses it in a loop leaks a stable 93 bytes per parse of this 37-byte malformed input (186 bytes/request for apps using both entry points) and can repeat it unboundedly (appending different suffixes bypasses request caches/dedup). Sustained or concurrent attacks grow resident memory monotonically until the OOM-killer terminates the process — a deterministic DoS. Because it is a pure leak (no OOB access) it cannot be escalated to remote code execution, but for long-running/multi-tenant services each request permanently consumes memory, amplifying into resource-exhaustion attacks.

**Remediation.** 1) Core fix: the error: cleanup path in mxml_load_data must reclaim nodes created during parsing but not linked into the returned tree — keep a temp allocation list, or link each node into the `first` tree immediately after creation and walk it with mxmlDelete on error.
2) Handle parent==NULL orphans explicitly: nodes created by mxmlNewText etc. with a NULL parent are not referenced by any tree and must be freed by the error path.
3) Regression test: add this POC to the CI corpus, build with -fsanitize=address and run with leak detection enabled (detect_leaks=1) so leak reports stay at zero; in oss-fuzz add a dedicated leak-detection job separate from the main detect_leaks=0 fuzz job.
4) Upstream should follow the fix pattern used for Issue #354 in the same area, freeing all temporary nodes uniformly at the error label, and add malformed-XML regression corpus.

**Reproduction.**

- PoC file: `leak-mxml_load_data-24b952b36eff5cf077e6e804003338a40bd81262.xml`
- Exit code: `1`

```
=================================================================
==3360605==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 88 byte(s) in 1 object(s) allocated from:
    #0 0x7f05ce38ea57 in __interceptor_calloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:154
    #1 0x55f8bc841292 in mxml_new mxml-node.c:931
    #2 0x55f8bc8421a7 in mxmlNewText mxml-node.c:692
    #3 0x55f8bc83b66f in mxml_load_data mxml-file.c:888
    #4 0x55f8bc83ece6 in mxmlLoadString mxml-file.c:239
    #5 0x55f8bc837986 in main min_repro.c:31
    #6 0x7f05cdff3d8f in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58

Direct leak of 88 byte(s) in 1 object(s) allocated from:
    #0 0x7f05ce38ea57 in __interceptor_calloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:154
    #1 0x55f8bc841292 in mxml_new mxml-node.c:931
    #2 0x55f8bc8421a7 in mxmlNewText mxml-node.c:692
    #3 0x55f8bc83b66f in mxml_load_data mxml-file.c:888
    #4 0x55f8bc83eba0 in mxmlLoadIO mxml-file.c:202
    #5 0x55f8bc83796e in main min_repro.c:27
    #6 0x7f05cdff3d8f in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58

Indirect leak of 5 byte(s) in 1 object(s) allocated from:
    #0 0x7f05ce3359a7 in __interceptor_strdup ../../../../src/libsanitizer/asan/asan_interceptors.cpp:454
    #1 0x55f8bc8433df in _mxml_strcopy mxml-private.c:99
    #2 0x55f8bc8421d3 in mxmlNewText mxml-node.c:695
    #3 0x55f8bc83b66f in mxml_load_data mxml-file.c:888
    #4 0x55f8bc83ece6 in mxmlLoadString mxml-file.c:239
    #5 0x55f8bc837986 in main min_repro.c:31
    #6 0x7f05cdff3d8f in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58

Indirect leak of 5 byte(s) in 1 object(s) allocated from:
    #0 0x7f05ce3359a7 in __interceptor_strdup ../../../../src/libsanitizer/asan/asan_interceptors.cpp:454
    #1 0x55f8bc8433df in _mxml_strcopy mxml-private.c:99
    #2 0x55f8bc8421d3 in mxmlNewText mxml-node.c:695
    #3 0x55f8bc83b66f in mxml_load_data mxml-file.c:888
  
```

**Reproducer command.**

```bash
# =============================================================================
# standalone reproduction script (gcc/clang + ASAN already tested in a similar environment: exit code 1,
# output "SUMMARY: AddressSanitizer: 186 byte(s) leaked in 4 allocation(s).")
# only dependency: Mini-XML v4.0.5 source + a C compiler
# =============================================================================

# 0) get the Mini-XML v4.0.5 source and generate config.h (skip if already extracted locally)
#    wget https://github.com/michaelrsweet/mxml/releases/download/v4.0.5/mxml-4.0.5.tar.gz
git clone --depth 1 --branch v4.0.5 https://github.com/michaelrsweet/mxml.git mxml
cd mxml && ./configure >/dev/null && cd ..

# 1) save the minimal reproduction driver (the POC is the input string in the source, identical to trigger_paths.poc below)
cat > min_repro.c <<'MINREPRO_EOF'
/* minimal self-contained reproduction driver: mxml_load_data leaks unlinked text nodes when parsing fails */
#include <stdio.h>
#include <stdlib.h>
#include "mxml.h"

static size_t io_cb(void *cbdata, void *buffer, size_t bytes)
{
  const unsigned char **src = (const unsigned char **)cbdata;
  const unsigned char  *s = src[0];
  size_t n = 0;
  while (n < bytes && s[n]) { ((unsigned char *)buffer)[n] = s[n]; n++; }
  src[0] = s + n;
  return n;
}

int main(int argc, char **argv)
{
  mxml_node_t    *tree;
  mxml_options_t *options;
  const char     *input = "<xml verser=21.0\"=2rser=21.0\"'/>tmei ";
  const unsigned char *p;

  options = mxmlOptionsNew();

  /* path 1: mxmlLoadIO streaming parse */
  p = (const unsigned char *)input;
  tree = mxmlLoadIO(NULL, options, io_cb, &p);
  mxmlDelete(tree);

  /* path 2: mxmlLoadString in-memory parse */
  tree = mxmlLoadString(NULL, options, input);
  mxmlDelete(tree);

  mxmlOptionsDelete(options);
  return 0;
}
MINREPRO_EOF

# 2) compile (-fsanitize=address automatically enables LeakSanitizer)
gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer \
  -D_THREAD_SAFE -D_REENTRANT -D__USE_MISC -D_GNU_SOURCE \
  -Imxml min_repro.c \
  mxml/mxml-attr.c mxml/mxml-file.c mxml/mxml-get.c mxml/mxml-index.c \
  mxml/mxml-node.c mxml/mxml-options.c mxml/mxml-private.c \
  mxml/mxml-search.c mxml/mxml-set.c \
  -lpthread -lm -o min_repro

# 3) run -- expected exit code 1 + the above LSan summary
./min_repro
echo "exit=$?"
```

---
