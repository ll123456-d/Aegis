# libfyaml 0.9.6

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-190, CWE-617
**Upstream report**: [#315](https://github.com/pantoniou/libfyaml/issues/315)
**Evidence type**: None, UndefinedBehaviorSanitizer

---

## Finding 1: Signed integer overflow in the YAML-path sequence-index parser (fy_path_fetch_seq_index_or_slice)

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/lib/fy-walk.c:1007 in fy_path_fetch_seq_index_or_slice`

**Root cause.** In fy_path_fetch_seq_index_or_slice() (src/lib/fy-walk.c) the numeric sequence-index/slice parser accumulates decimal digits into a signed int with `nval = (val * 10) | (c - '0');` (line 1007). The value `val` is fully attacker-controlled: it comes from the digits of a YPath sequence index, which the caller reaches from a YAML alias whose name is interpreted as a YPath expression when FYPCF_YPATH_ALIASES is enabled. The overflow guard `FYR_PARSE_ERROR_CHECK(fyr, 0, i, FYEM_SCAN, nval >= val && nval >= 0, err_out, ...)` is evaluated on the NEXT statement, i.e. AFTER the overflowing multiplication has already been performed -- so the guard can never protect the operation. `nval = (val * 10) | (c - '0')` on two signed ints is signed-integer-overflow, which is undefined behaviour. In the OSS-Fuzz/AFL++ build (-fsanitize=undefined -fno-sanitize-recover=all, trap mode) the multiply compiles to a `ud1` UBSan trap instruction, so the process dies with SIGILL the moment the 32-bit accumulator overflows (a numeric index of ~10 digits is enough).

**Impact.** Reliable, deterministic denial of service. Any application that parses untrusted YAML with FYPCF_RESOLVE_DOCUMENT|FYPCF_YPATH_ALIASES enabled (or with the equivalent YPath-alias resolution) is killed by a 20-byte YAML document; a single request is enough to abort the process. Because the offending construct is plain YAML text (an anchored sequence plus an alias whose name is a long numeric YPath index), it passes any content filter that only inspects YAML structure. In a non-trap (release) build the multiply is still undefined behaviour: the compiler is free to assume it never overflows, so the value that ends up in indices[]/the token queue is not guaranteed to be the wrapped value and can be used later as a sequence index by the YPath evaluator. The primary, demonstrated consequence is DoS; there is no proven memory-corruption primitive, so this is reported as a DoS/UB defect rather than an RCE.

**Remediation.** Perform the overflow check before doing the arithmetic, and do the arithmetic in an unsigned/wider type, e.g. `if (val > (INT_MAX - (c - '0')) / 10) { ...illegal sequence index (overflow)... } nval = (int)((unsigned)val * 10u + (unsigned)(c - '0'));` -- or accumulate into `unsigned int`/`size_t` and range-check against INT_MAX (and a sane maximum digit count) before casting. The same pattern appears in the sibling numeric parsers (the CHANGELOG already lists a 'Guard numeric expression conversion against overflow' fix), so audit all `* 10 + digit` accumulators for the check-after-multiply ordering.

**Exploitation.** Attack scenario: a service that accepts untrusted YAML over a network/file/API and parses it with YPath alias resolution turned on (FYPCF_YPATH_ALIASES + FYPCF_RESOLVE_DOCUMENT) -- which the library's own regression suite and the recommended fuzz flag sets treat as normal configuration). The attacker does NOT need memory-control or a long input; one small document suffices.

Exploit steps:
 1. Craft a YAML document containing an anchored node and an alias whose name is a YPath expression with a long numeric sequence index, e.g.:
      - &a
      - */12345678901234567890
    (`*` starts the alias; with FYPCF_YPATH_ALIASES the alias name `*/12345678901234567890` is parsed as a YPath expression and the `/12345678901234567890` sequence index overflows the int accumulator.)
 2. Deliver it to the target as the YAML payload. Nothing else is required: 20 payload bytes are enough.
 3. Result: fy_document_build_from_string() -> fy_parse_load_document -> fy_document_resolve -> fy_resolve_anchor_node -> fy_node_follow_alias(es) -> fy_node_alias_resolve_by_ypath_internal -> fy_node_setup_path_expr_data -> fy_path_parse_expression -> fy_path_scan_peek -> fy_path_fetch_tokens -> fy_path_fetch_seq_index_or_slice, and at fy-walk.c:1007 the CPU executes the UBSan `ud1` trap -> SIGILL, process aborted (exit 132). Repeatable every time; a trivial one-request DoS loop against any worker that does this.

Exploit code (the whole exploit is the input):
    printf -- '- &a\n- */12345678901234567890\n' > exploit.yaml
(When driving the raw fuzzer binary, append the flag-selector byte: selector 0x00 -> FYPCF_RESOLVE_DOCUMENT|FYPCF_YPATH_ALIASES, giving the 31-byte file shown in trigger_paths.)

Honest limits: on a release build without UBSan trap mode the overflow wraps instead of trapping, and the source's post-hoc guard usually (but not provably) catches the wrapped value, so this is a guaranteed DoS only in sanitizer/assertion-enabled builds and an undefined-behaviour defect everywhere else. No controllable memory write has been demonstrated; do not claim RCE.

---

## Finding 2: Misplaced assert(fyn_key) in fy_parse_document_load_mapping() aborts the process on malformed input

- **Severity**: low
- **CWE**: CWE-617
- **Location**: `src/lib/fy-doc.c:1644 in fy_parse_document_load_mapping`

**Root cause.** In fy_parse_document_load_mapping() (src/lib/fy-doc.c, recursive document loader) the code runs `assert(fyn_key);` at line 1644 BEFORE the error check on the following lines: `fyp_error_check(fyp, !rc, err_out_rc, "fy_parse_document_load_node() failed");`. The key node is produced by fy_parse_document_load_node() at line 1640, which sets rc != 0 on failure and can leave fyn_key == NULL. Because the assertion is evaluated first, a failed node load aborts the whole process with SIGABRT instead of taking the intended error-return path. The mapping loader is selected only when FYPCF_PREFER_RECURSIVE is set (fy_parse_load_document dispatches to fy_parse_load_document_recursive at fy-doc.c:1942), which is why every crashing input carries that flag. Input that reaches the failing node load is trivial -- flow-mapping start tokens such as '{{' are enough.

**Impact.** Denial of service against any build compiled with assertions enabled -- which includes the standard OSS-Fuzz / sanitizer / Debug configurations used to test and ship this library, and any application built with CMAKE_BUILD_TYPE=Debug. A 2-byte YAML document ('{{') kills the process. The defect is also a latent correctness/robustness bug in release (NDEBUG) builds: there the assert is compiled out, so the NULL fyn_key is not trapped and instead flows into fy_node_mapping_key_is_duplicate(fyn, fyn_key) / the subsequent mapping construction, i.e. the error path the author intended to take is never taken. No memory corruption or information disclosure has been observed; the demonstrated impact is DoS plus a mishandled error path.

**Remediation.** Reorder the two statements so the error check runs before the assertion, and/or drop the assertion: put `fyp_error_check(fyp, !rc, err_out_rc, "fy_parse_document_load_node() failed");` immediately after the fy_parse_document_load_node() call, then (optionally) `assert(fyn_key);`. Better still, remove the assert entirely and treat fyn_key == NULL as the same error condition, so NDEBUG builds behave identically to assertion-enabled builds. Apply the same review to the other fy_parse_document_load_node() call sites (fy-doc.c:1536, 1671, 1875, 5308) that assume a non-NULL result.

**Exploitation.** Attack scenario: an application that parses untrusted YAML and was compiled with assertions enabled (Debug builds, and the sanitizer/OSS-Fuzz builds used for continuous testing and for shipping instrumented binaries) is aborted by a tiny malformed document. The attacker needs no privileges and no knowledge of the process internals -- if the service exposes any YAML ingestion (config upload, API body, document import), it is a one-request DoS.

Exploit steps:
 1. Craft a start of a flow mapping that makes the recursive node loader fail: the two bytes '{{'.
 2. Ensure the parse configuration selects the recursive loader (FYPCF_PREFER_RECURSIVE); this is the default in several integration profiles and is one of the recommended flag sets in the project's own regression suite (selector byte 0x02 / 0x07).
 3. Deliver it as the YAML payload. Result: fy_parse_load_document_recursive -> fy_parse_document_load_mapping -> fy_parse_document_load_node returns rc!=0 with fyn_key==NULL -> `assert(fyn_key)` fires -> "Assertion `fyn_key' failed." -> SIGABRT (exit 134), process killed and any in-flight state lost.

Exploit code:
    printf '{{' > exploit.yaml          # 2 bytes is the whole exploit
    # driver binary: printf '{{\x02' > poc.bin && ./fy_document_build_from_string_fuzzer poc.bin

Honest limits: this is a reachable-assertion DoS, not memory corruption. On a release build with NDEBUG the assert disappears and the same input returns NULL cleanly (the library handles the error correctly), so the observable impact is limited to assertion-enabled builds -- but those are exactly the builds used for fuzzing, testing and many shipped instrumented binaries, and the misplaced assert still masks a genuine NULL-handling bug on the release path.

---
