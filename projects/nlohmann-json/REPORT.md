# nlohmann/json

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-674
**Upstream report**: (withheld for double-blind review)
**Evidence type**: AddressSanitizer

---

## Finding 1: CBOR parser has no nesting-depth limit on arrays → deep nesting causes stack overflow / DoS

- **Severity**: medium
- **CWE**: CWE-674
- **Location**: `single_include/nlohmann/json.hpp — detail::binary_reader::parse_cbor_internal <-> get_cbor_array（compile line 11841/11850；ASAN SUMMARY points to json.hpp:9903 json_sax_dom_parser::handle_value）`

**Root cause.** nlohmann/json 3.12.0's CBOR parser binary_reader::parse_cbor_internal recursively calls get_cbor_array for array elements, which recursively calls parse_cbor_internal again — a mutual recursion with no maximum nesting-depth guard (binary_reader.hpp:1216/1228; merged single_include json.hpp:11841/11850). An attacker need only supply a run of 0x9F (indefinite-length array start) or 0x91 (definite array(1)) bytes; the parser recurses one level per byte and 8192~16384 levels exhaust the process stack (ASAN stack-overflow). 0x91 is also MessagePack fixarray(1); because the harness runs from_cbor first, the msgpack-named seeds actually crash through the CBOR path.

**Impact.** Any program that feeds untrusted bytes to json::from_cbor (network services parsing requests, file parsers, config loaders, etc.) is crashed by a ~4KB~64KB deeply-nested input — a reliable denial of service. The payload is tiny (1 byte per nesting level), platform-independent and remotely triggerable without authentication.

**Remediation.** Add a maximum nesting-depth limit to the recursive binary_reader parsers (CBOR/MsgPack/UBJSON/BSON), consistent with the text JSON parser: maintain a depth counter (increment on parse_cbor_internal entry, decrement on exit) and throw json::parse_error (e.g. parse_error 114) once a threshold such as 512 is exceeded, or rewrite the parsers iteratively with an explicit SAX stack.

**Exploitation.** The attacker controls the raw byte stream passed to from_cbor (e.g. HTTP request bodies, uploaded files, queue messages). Attack chain: build a 16384-level CBOR indefinite-length array → deliver the bytes to the target → from_cbor recurses one level per 0x9F byte → recursion exceeds the stack capacity → the process aborts with SIGABRT (exit 134 under ASAN). Because this is stack exhaustion rather than a buffer overflow, no return address is overwritten, so direct arbitrary code execution is not realistic; the real impact is denial of service: worker threads/processes of multi-threaded/multi-process servers are killed, and a crash while holding a parser lock can cascade. PoC generation: python3 -c "open('poc_cbor.bin','wb').write(b'\x9f'*16384 + b'\x01' + b'\xff'*16384)". Alternatively b'\x91'*16384 + b'\x01' (0x91 is both MsgPack fixarray(1) and CBOR array(1)).

---

## Finding 2: UBJSON parser has no nesting-depth limit on arrays → deep nesting causes stack overflow / DoS

- **Severity**: medium
- **CWE**: CWE-674
- **Location**: `single_include/nlohmann/json.hpp — detail::binary_reader::parse_ubjson_internal <-> get_ubjson_array <-> get_ubjson_value（json.hpp:12568/13248/13364；ASAN SUMMARY points to json.hpp:13265 get_ubjson_array）`

**Root cause.** The UBJSON parser binary_reader::parse_ubjson_internal calls get_ubjson_array for '[' unbounded arrays, get_ubjson_array calls get_ubjson_value per element, and get_ubjson_value calls back into parse_ubjson_internal for nested containers — a 3-way mutual recursion with no maximum-depth guard (json.hpp:12568/13248/13364). One '[' (0x5B) byte is enough per level; 8192~16384 levels exhaust the process stack. Same class as historical CVE-2020-28912.

**Impact.** Any program feeding untrusted bytes to json::from_ubjson is crashed by a ~16KB~32KB run of nested '[' — reliable DoS. The input is tiny, platform-independent, remotely triggerable, and requires no authentication.

**Remediation.** Same as CBOR: add a nesting-depth limit to parse_ubjson_internal (throw parse_error once exceeded), or parse iteratively with an explicit stack.

**Exploitation.** The attacker controls the byte stream fed to from_ubjson. Attack chain: build 16384 '[' bytes (optionally with an innermost i\x01 int8 and matching ']' closers so the input is semantically valid and reaches the deepest recursion) → deliver to the target → the parser recurses until the stack is exhausted → SIGABRT (exit 134). Again stack-exhaustion DoS with no realistic path to RCE; however, in servers that spawn a process/thread per request, tiny requests can keep killing worker units to make the service unavailable. PoC generation: python3 -c "open('poc_ubj.bin','wb').write(b'['*16384 + b'i\x01' + b']'*16384)". Note '[' is also the JSON array opener, so cross-format inputs can also hit the JSON path (iterative in 3.12.0, OOM risk only).

---

## Finding 3: BSON parser has no nesting-depth limit on documents → deep nesting causes stack overflow / DoS

- **Severity**: medium
- **CWE**: CWE-674
- **Location**: `single_include/nlohmann/json.hpp — detail::binary_reader::parse_bson_internal -> parse_bson_element_list -> parse_bson_element_internal（json.hpp:10832/11043/10954；ASAN SUMMARY points to json.hpp:9727 json_sax_dom_parser::key）`

**Root cause.** The BSON parser parse_bson_internal parses an element list (parse_bson_element_list); on a 0x03 (embedded-document) element it calls parse_bson_element_internal, which recursively parses the inner document and calls back into parse_bson_internal. The document_size field is attacker-controlled and only size-consistency-checked; there is no nesting-depth limit (json.hpp:10832/10954/11043). 8192 nested documents (~8 bytes per level, ~64KB file) exhaust the process stack. Same class as issues #1419/#537.

**Impact.** Any program feeding untrusted bytes to json::from_bson is crashed by a ~64KB nested document — reliable DoS. Because the document_size fields are exact, the input is fully valid (not malformed) and can bypass naive input validation.

**Remediation.** Add a nesting-depth limit to parse_bson_internal (throw parse_error once exceeded) or make it iterative; also consider hoisting document_size validation and checking bounds at the recursion entry.

**Exploitation.** The attacker controls the byte stream fed to from_bson. Attack chain: script-generate 8192 levels of nested documents with exact document_size fields (one 0x03 embedded-document element 'k' per level, innermost int32 42) → deliver to the target → parse_bson_internal recurses level by level building a nested JSON object (a map node is allocated per level in json_sax_dom_parser::key) → stack exhaustion → SIGABRT (exit 134). Stack-exhaustion DoS with no realistic path to RCE. Because the input is semantically valid (all document_size fields exact), it can hide inside normal BSON business data. PoC generation code is given in this vulnerability's trigger_path poc field (bson_nested(8192)).

---
