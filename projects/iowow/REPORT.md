# EJDB2

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: [PR #61](https://github.com/Softmotions/iowow/pull/61)
**Evidence type**: AddressSanitizer

---

## Finding 1: Heap-buffer-overflow (OOB read) in iowow _jbl_ptr_pool via a JQL ORDER BY path ending in '~'

- **Severity**: medium
- **CWE**: CWE-125
- **Location**: `iowow src/json/iwjson.c:1116:14 in _jbl_ptr_pool (faulting frame); reached from src/jql/inc/jqpx.c:961:12 in _jqp_finish -> generated parser yy_6_QUERY (src/jql/jqp.leg:86) -> yyparse/jqp_parse (src/jql/inc/jqpx.c:1052) -> jql_create2 (src/jql/jql.c:459) -> LLVMFuzzerTestOneInput (harness.c:87)`

**Root cause.** _jqp_finish() in the EJDB2 JQL parser (src/jql/inc/jqpx.c:947-961) builds one JSON-pointer path per ORDER BY clause by concatenating a '/' separator with the clause's path expression into an iwxstr buffer, then hands that string to jbl_ptr_alloc_pool() -> _jbl_ptr_pool() in the iowow JSON engine (iowow src/json/iwjson.c). Inside _jbl_ptr_pool's inner element scan loop (iwjson.c:1115-1131) the '~' reverse-marker branch at iwjson.c:1121 does an extra ++i (line 1127) on top of the loop-header ++i (line 1115). When the path string ENDS with '~' - i.e. the '~' is immediately followed only by the NUL terminator - the extra ++i consumes the NUL, the loop-header ++i then advances the index one byte PAST the terminator, and the loop-body bounds check '!path[i] || (path[i] == '/')' at iwjson.c:1116 dereferences an address one byte beyond the end of the heap buffer. The scan then keeps advancing over uninitialised heap fill until it steps outside the allocation, so AddressSanitizer reports READ of size 1 past the end of a 16/32/64/128-byte iwxstr region. The path text comes verbatim from the attacker-supplied JQL query, so both the presence of the trailing '~' and the total path length are fully attacker-controlled.

**Impact.** An unauthenticated attacker who can supply a JQL query string to any EJDB2 consumer (the JB_HTTP REST/WebSocket endpoint /db/<collection>?q=..., the ejdb2 CLI, or any application embedding the library) can force an out-of-bounds heap read inside the JSON-pointer builder by appending a trailing '~' to an ORDER BY path. Under AddressSanitizer this is a hard abort (denial of service: exit 134 / SIGABRT). In a production (non-sanitizer) build the scan runs off the end of the iwxstr buffer until it happens to meet a NUL or '/' byte, reading whatever heap bytes follow (information leak into the built JSON-pointer / program logic) and, because the same loop writes each scanned byte back through '*(jp->n[cnt] + k) = ...', writing increasingly far past the end of the pool-allocated jbl_ptr record - a latent out-of-bounds heap WRITE into the iowpool slab. Worst case this corrupts adjacent heap metadata/objects and can crash or destabilise the process; the primitive is memory disclosure plus heap corruption, not a direct control-flow hijack.

**Remediation.** Fix in iowow _jbl_ptr_pool() (src/json/iwjson.c): the '~' branch must not let the index run past the NUL terminator. Concretely, only consume the escape when a character actually follows it, e.g. replace
    if (path[i] == '~') { if (path[i+1]=='0') ...; else if (path[i+1]=='1') ...; ++i; }
with a bounds-aware form such as
    if (path[i] == '~') {
        if (path[i+1] == '0') { *(jp->n[cnt]+k) = '~'; ++i; }
        else if (path[i+1] == '1') { *(jp->n[cnt]+k) = '/'; ++i; }
        else { *(jp->n[cnt]+k) = '~'; }   /* lone trailing '~' is copied literally, index NOT advanced */
    }
i.e. advance i only when a valid two-character escape ('~0'/'~1') was actually recognised, and never consume the NUL terminator. As defence in depth, EJDB2's _jqp_finish() should also reject/strip an ORDER BY path whose final segment is a bare '~' before calling jbl_ptr_alloc_pool(), and the library should treat out-of-range JSON-pointer escapes as invalid input (return IW_ERROR_INVALID_JSON rather than scanning). Add a regression test with the query '/** | asc /~'.

**Exploitation.** Real-world attack path:
1) Attacker controls a JQL query string. In the common deployment this is the JB_HTTP REST endpoint, e.g. GET /db/mycoll?q=<url-encoded query>, reachable by any client that can reach the HTTP port; the same string also reaches the parser through the ejdb2 CLI (-q), the C API jql_create2()/jql_execute(), and the Node/Java/Dart bindings. No authentication is required for the parser itself - it runs before any collection/ACL check.
2) Attacker sends an ORDER BY clause whose path ends in the '~' reverse marker, minimally:
       /** | asc /~
   The '~' is a legitimate JQL/iowow JSON-pointer metacharacter (reverse-array marker / escape prefix), so the    query passes the grammar and reaches _jqp_finish(), which builds the string "/~" and calls jbl_ptr_alloc_pool("/~").
3) In _jbl_ptr_pool the trailing '~' pushes the scan index past the NUL terminator; the loop reads and writes one byte at a time past the end of the 16-byte iwxstr buffer.
4) Impact: with ASan/UBSan instrumentation the process aborts immediately - a one-request remote DoS. Without instrumentation the loop walks forward through adjacent heap memory until it meets a NUL/'/' byte; every byte it reads is copied into the JSON-pointer record and every byte index is also written into the pool-allocated jbl_ptr record at jp->n[cnt] + k, so an attacker who can shape the adjacent heap (e.g. by first storing attacker-chosen JSON documents/keys in the same collection, which EJDB2 allocates in the same iowpool) can drive an out-of-bounds heap WRITE and influence the bytes that the order-by path resolves to. That is a heap disclosure + heap-corruption primitive; on its own it is not a reliable control-flow hijack (no direct overwrite of a saved return address or function pointer is demonstrated), so the honest worst case is remote DoS plus heap corruption / memory disclosure, with possible further escalation if a suitable heap layout is achieved.
5) Minimal PoC that reproduces the crash with the shipped ASan build:
       printf '/** | asc /~' > poc.bin
       ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 ./fuzz_jql_create2 poc.bin   # -> heap-buffer-overflow, exit 134
   Longer deterministic variants that also crash: '/* | asc /~' and '/a/** | asc /a~'.
Detection: run the target under ASan (or a hardened allocator) - the faulting frame is always _jbl_ptr_pool at src/json/iwjson.c:1116.

---
