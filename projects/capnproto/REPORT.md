# Cap'n Proto

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-416
**Upstream report**: (withheld for double-blind review)
**Evidence type**: AddressSanitizer

---

## Finding 1: heap-use-after-free in HTTP duplicate-header merge reading a dangling StringPtr (global-singleton reuse in harness violates HttpHeaders lifetime contract)

- **Severity**: medium
- **CWE**: CWE-416
- **Location**: `c++/src/kj/compat/http.c++:793 in kj::HttpHeaders::addNoCheck (reached via harness.cpp:158 fuzzHttp)`

**Root cause.** The fuzz harness function fuzzHttp (harness.cpp:152-159) creates a local kj::Array<char> buffer per call, copies the input into it, and passes it to the global singleton kj::HttpHeaders g_headers via tryParseRequest(). tryParseRequest→parseHeaders(http.c++:1142)→addNoCheck(http.c++:776) stores a non-owning StringPtr pointing into that local buffer into indexedHeaders[id.id] the first time it sees a header name (e.g. Host). After the function returns the local buffer is destroyed; under AFL++ persistent mode the same g_headers is reused by the next input, and when a duplicate header name appears again, the else branch of addNoCheck (http.c++:793) runs kj::str(indexedHeaders[id.id], ", ", value), reading the already-freed StringPtr → ASAN heap-use-after-free. http.h:442-444 explicitly requires the caller to keep content valid until the HttpHeaders is destroyed or to call takeOwnership(); the harness violates this contract.

**Impact.** In persistent/reuse scenarios that violate the HttpHeaders lifetime contract (the fuzz harness, or any HTTP server implementation that reuses one HttpHeaders object across requests without takeOwnership), an attacker can cause the process to read already-freed heap memory and crash (SIGABRT / DoS) by sending HTTP requests with duplicate header names. In contract-compliant applications (fresh HttpHeaders per request, or clear()/takeOwnership() before reuse) the UAF is unreachable, so the practical attack surface against the capnp/kj library itself is limited. Full code execution is not realistic: the fault is a 1-byte read (READ of size 1) with no write primitive.

**Remediation.** Fix the harness: fuzzHttp should use a freshly-constructed kj::HttpHeaders per parse (lifetime matched to the input buffer), or call clear() before reuse, or call takeOwnership() on heap-backed dynamic values. If defense-in-depth on the library side is desired, addNoCheck could copy the first-seen value into ownedStrings when merging duplicate headers (as the concat branch already does), trading off against HttpHeaders' zero-copy design.

**Exploitation.** Attacker-controlled surface: HTTP request headers (all bytes after selector=3 in the fuzz input); header names and values can be freely crafted.

Exploitation chain (against contract-violating persistent/reused HTTP processors):
1. After process start the g_headers global singleton lives across inputs (AFL++ persistent mode; equivalent to a real server reusing one HttpHeaders object for many requests).
2. Send/inject request A containing a header name such as 'Host: x': addNoCheck first-sees the name and stores a non-owning StringPtr pointing into request A's buffer at indexedHeaders[Host].
3. Request A finishes and its buffer is freed, leaving the StringPtr dangling.
4. Send/inject request B (or the same input in a second persistent iteration) that again contains that header name: addNoCheck takes the merge branch and kj::str(indexedHeaders[Host], ", ", value) reads freed memory → ASAN READ of size 1 → process SIGABRT.

Minimal POC (two requests, or two persistent-mode iterations of one input) crashes reliably; see trigger_paths.

Impact grading:
- DoS: confirmed and stable (exit=134). An attacker only needs two controlled HTTP header sequences to crash the target process.
- Information disclosure: low likelihood. On non-ASAN builds the read hits recycled heap; with heap feng-shui an attacker might influence the concatenated header value parsed by later logic (e.g. header-injection / request-smuggling semantics confusion), but there is no direct channel to exfiltrate memory.
- RCE: not realistic. The fault is a UAF read (1 byte) with no write primitive over function pointers / return addresses / saved state, and it is unreachable under correct capnp usage.

Exploit code: the POC input IS the exploit — feed any crash file (hex embedded in trigger_paths) to the persistent driver twice, or in a real server send two HTTP requests that each carry the same header name (Host).

---
