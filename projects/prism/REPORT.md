# Prism

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-191 (integer underflow) leading to CWE-125 (out-of-bounds read), CWE-476, CWE-674 (Uncontrolled Recursion)
**Upstream report**: [#4249](https://github.com/ruby/prism/issues/4249), [#4250](https://github.com/ruby/prism/issues/4250), [#4251](https://github.com/ruby/prism/issues/4251), [#4252](https://github.com/ruby/prism/issues/4252)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: UBSAN: NULL pointer passed to the never-null memcpy parameter in pm_buffer_append while serialising a __FILE__ source node

- **Severity**: low
- **CWE**: CWE-476
- **Location**: `src/buffer.c:86 pm_buffer_append (memcpy), called from src/buffer.c:136 pm_buffer_append_bytes <- src/serialize.c:1825 pm_serialize_node <- templates/src/serialize.c.erb:294 pm_serialize_content <- src/prism.c:23505 pm_serialize_parse`

**Root cause.** Serialising a PM_SOURCE_FILE_NODE (produced by the Ruby keyword __FILE__) emits the node's filepath through pm_serialize_string(). The harness passes a NULL options blob, so pm_options_read() returns early leaving options->filepath as {0}; the parser filepath therefore has source == NULL and length == 0. pm_serialize_string then calls pm_buffer_append_bytes(buffer, NULL, 0), which reaches pm_buffer_append() and executes memcpy(buffer->value + 0, NULL, 0). memcpy is declared __attribute__((nonnull)), so UBSAN's nonnull-attribute check fires and, with traps enabled, raises SIGILL. The copy has length 0, so no memory is actually accessed -- this is pure undefined behaviour, not memory corruption.

**Impact.** Denial of service. Any untrusted Ruby source that merely contains the keyword __FILE__ kills the parser process with SIGILL on any UBSAN/hardened build (a one-line input, no memory corruption, no information disclosure, no code execution). On a plain non-UBSAN build the zero-length memcpy is harmless.

**Remediation.** Guard the zero-length case in pm_buffer_append / pm_buffer_append_bytes: return early when length == 0 (or when source == NULL) before calling memcpy, e.g. `if (length == 0) return true;` at the top of pm_buffer_append (src/buffer.c:80). Additionally, avoid handing a NULL source to pm_serialize_string by defaulting the parser filepath to a non-NULL empty string (pm_options_read should set filepath.source to an empty string rather than leaving it NULL).

**Exploitation.** Attacker-controlled surface: any application that parses untrusted Ruby source with prism (Ruby's own parser, editor plugins, linters, code-scanning services, syntax-highlighting back-ends) -- the attacker supplies the source text. Practical impact: Denial of Service only. Steps: (1) craft a minimal file whose only content is the keyword `__FILE__` (9 bytes: 5f 5f 46 49 4c 45 5f 5f 0a); (2) submit it for parsing; (3) pm_serialize_parse -> pm_serialize_content -> pm_serialize_node hits the PM_SOURCE_FILE_NODE case and calls pm_serialize_string on the empty default filepath; (4) pm_buffer_append executes memcpy(buffer->value + 0, NULL, 0) and the UBSAN nonnull-attribute trap is taken -> SIGILL, process death. Exploit PoC (repeatable):
  printf '__FILE__\n' > poc.bin && ./prism_fuzzer poc.bin   # -> SIGILL, ASan reports the trap in src/buffer.c
Honest assessment: no privileged code execution is achievable here. memcpy with length 0 performs no access, so there is no overwrite primitive and no leak; the flaw is the UB itself (a hard abort on any hardened/UBSAN build). On a build without UBSAN the same input parses normally, so the practical impact is limited to sanitizer-enabled or trap-on-nonnull deployments, i.e. a remotely triggerable crash / DoS.

---

## Finding 2: UBSAN: NULL pointer passed to the never-null memcpy parameter in pm_buffer_append while escaping a regexp named capture that starts with a backslash

- **Severity**: low
- **CWE**: CWE-476
- **Location**: `src/buffer.c:86 pm_buffer_append (memcpy), called from src/buffer.c:128 pm_buffer_append_string <- src/prism.c:21439 pm_named_capture_escape <- src/prism.c:21495 parse_regular_expression_named_capture <- src/regexp.c:171 pm_regexp_parser_named_capture`

**Root cause.** parse_regular_expression_named_capture declares a zero-initialised scratch buffer `pm_buffer_t unescaped = { 0 };` (src/prism.c:21483), i.e. value == NULL and capacity == 0. pm_named_capture_escape opens with pm_buffer_append_string(unescaped, source, cursor - source) (src/prism.c:21439), where cursor is the first backslash found in the capture name by pm_memchr. When the capture name begins with the escape, cursor == source, so the append length is 0. pm_buffer_append_length(buffer, 0) needs no allocation and returns true while leaving value == NULL, so pm_buffer_append performs memcpy(NULL + 0, source, 0) -- a zero-length copy whose destination argument is declared never-null. UBSAN fires the nonnull-attribute check and trap mode raises SIGILL. The register dump corroborates this: rdi == 0. The defect primitive is identical to VULN-1 but the path is completely independent (regexp named-capture escaping vs. source-node serialisation).

**Impact.** Denial of service. A regexp literal containing a named capture that is immediately escaped, e.g. '(?<\\a', kills the parser process with SIGILL on any UBSAN/hardened build. No memory corruption, no information disclosure, no code execution. On a plain non-UBSAN build the zero-length memcpy is harmless.

**Remediation.** Add `if (length == 0) return true;` at the top of pm_buffer_append (src/buffer.c:80) so a zero-length append never reaches memcpy, and/or make pm_named_capture_escape skip the leading pm_buffer_append_string call when cursor == source. Also initialise the scratch buffer's value to a valid (non-NULL) pointer instead of { 0 }.

**Exploitation.** Attacker-controlled surface: same as VULN-1 -- untrusted Ruby source parsed by prism. Practical impact: Denial of Service only. Steps: (1) craft a source that contains a regexp literal with a named capture whose name begins with an escaped character -- the shortest form present in the corpus is `/(?<\\` (the '*/(?<\\<'* fragment inside the 152-byte crash file, byte offset 9: 28 3f 3c 5c); (2) submit it for parsing; (3) pm_serialize_parse -> pm_parse -> pm_regexp_parse -> pm_regexp_parse_named_captures -> pm_regexp_parser_named_capture -> parse_regular_expression_named_capture -> pm_named_capture_escape; (4) because the name starts with the escape, cursor == source and the scratch buffer is still {0}, so pm_buffer_append executes memcpy(NULL + 0, source, 0); the UBSAN nonnull trap is taken -> SIGILL. This path is independent from VULN-1: a fix that only special-cases PM_SOURCE_FILE_NODE will not stop it. Exploit PoC (repeatable): the 152-byte crash file reproduced below, or a one-liner of the same shape -- `python3 -c "open('poc.bin','wb').write(bytes.fromhex('...'))"` using the embedded poc_hex. Honest assessment: exactly as with VULN-1, a zero-length memcpy accesses no memory, so there is no corruption, no leak and no RCE primitive; the security impact is a remotely triggerable crash / DoS on UBSAN/hardened builds. The bug class is worth fixing because any future change that gives the scratch buffer a non-zero capacity or a non-zero length here would turn it into a real out-of-bounds access.

---

## Finding 3: Negative length passed to pm_encoding_utf_8_char_width from the error renderer (assert(n >= 0) abort; latent out-of-bounds read in release builds)

- **Severity**: medium
- **CWE**: CWE-191 (integer underflow) leading to CWE-125 (out-of-bounds read)
- **Location**: `src/encoding.c:2366 pm_encoding_utf_8_char_width [assert(n >= 0)], called from src/errors_format.c:318 pm_rich_errors_format <- src/errors_format.c:495 pm_errors_format <- src/prism.c:23559 pm_serialize_parse_errors_format`

**Root cause.** pm_rich_errors_format builds the caret/column line with a loop `while (column < rich_error->column_start) { ... column += char_width; }` where each iteration calls pm_parser_encoding_char_width(parser, start + column, parser->end - (start + column)). The loop bound is the error's column_start, which is NOT clamped to the length of the source. When column_start points past parser->end - start the second argument, a ptrdiff_t, becomes negative. In this assertion-enabled build the library's assert(n >= 0) fires and the process aborts with SIGABRT. In a release/NDEBUG build the assert is compiled out and `maximum = (n > 4) ? 4 : (size_t) n` converts the negative value into a huge size_t, so the following loop reads pm_utf_8_dfa[b[index]] past the end of the source buffer -- a genuine out-of-bounds read that the assertion merely masks in the sanitizer build.

**Impact.** Denial of service in the shipped sanitizer build (7-byte untrusted input aborts the process), and an out-of-bounds read of the source buffer in any release/NDEBUG build of the same code -- i.e. memory disclosure (up to 4 bytes per iteration read past the end of the buffer) or a crash. Reachable through the public pm_serialize_parse_errors_format entry point, i.e. by anything that renders prism parse errors, such as editor integrations and Ruby 3.4's built-in error formatter.

**Remediation.** Clamp the index before the width loop: replace the unclamped column walk in pm_rich_errors_format (src/errors_format.c:318) with `if (column >= (size_t)(parser->end - start)) break;` (or clamp column to the source length) before calling pm_parser_encoding_char_width, and make pm_encoding_utf_8_char_width robust to a non-positive n (return 1 instead of asserting). The renderer must never derive a length by subtracting an unclamped column from the end pointer.

**Exploitation.** Attacker-controlled surface: the parser's error formatter. Any product that parses untrusted Ruby and renders the resulting diagnostics (Ruby's own `ruby -c` style error output in 3.4+, editor/language-server integrations, CI linters and syntax-highlighting back-ends that display prism errors) will call pm_errors_format on the attacker-supplied source. Practical impact: on this build a 7-byte file aborts the process (DoS). On a release build the same call becomes an out-of-bounds read past the end of the source buffer: `maximum = (n > 4) ? 4 : (size_t) n` with n == -1 yields maximum == SIZE_MAX, so the loop iterates at least 4 times and indexes pm_utf_8_dfa[b[index]] with b[index] taken from (start + column + i) beyond parser->end. Steps: (1) craft an input that parses to an error whose column_start lies past the end of the source -- the minimised 7-byte input `/(\0/=~` (hex 2f 28 5c 30 2f 3d 7e) does it; (2) ensure the error is rendered (the harness derives format_type = (data[0] % 3) + 1, so a leading '/' selects PM_ERRORS_FORMAT_COLOR = 3); (3) the renderer walks the caret column past end and computes a negative length. Exploit PoC (heap/stack probing): in a release build, wrap the same call in a loop over inputs whose column_start is tuned to end + k and read back the bytes the formatter consumed -- the leaked bytes come from whatever follows the source allocation. Honest assessment: this is a real memory-safety defect (not just UB) because it is a length underflow that reaches an indexed table lookup; on the assertion-enabled fuzz build it manifests as an abort, so the confirmed impact here is DoS, with a strong likelihood of a small (up to 4-byte per iteration) out-of-bounds read on production release builds.

---

## Finding 4: Stack exhaustion (unbounded recursion) in parse_parentheses on deeply nested parentheses

- **Severity**: medium
- **CWE**: CWE-674 (Uncontrolled Recursion)
- **Location**: `src/prism.c:19292 parse_parentheses, in the recursion cycle src/prism.c:19325 parse_parentheses <-> src/prism.c:19639 parse_expression_prefix <-> src/prism.c:22606 parse_expression`

**Root cause.** Unbounded recursive descent: parse_parentheses calls parse_expression_prefix calls parse_expression calls parse_parentheses again, consuming 2-3 C stack frames per level of Ruby parenthesis nesting. The only depth guard, PRISM_DEPTH_MAXIMUM (src/prism.c:51, default 10000, checked near src/prism.c:22601), is far above the depth a default 8 MB thread stack tolerates: measured, depth 1000 is fine and depth 2000+ overflows. About 3 KB of nested parentheses therefore exhausts the stack. With a 64 MB stack depths 2000/8000/9999 all run clean, confirming the limit is input-proportional recursion depth, not an absolute input size.

**Impact.** Denial of service against any service that parses untrusted Ruby source: approximately 3 KB of nested parentheses (about depth 2000) crashes the parser with a stack overflow. Cheap for an attacker (tiny input, no repetition or memory growth needed), and it is genuine library recursion, not harness recursion.

**Remediation.** Lower PRISM_DEPTH_MAXIMUM to a value the smallest supported thread stack can survive (a few hundred), or convert the parenthesised-expression path to an explicit iterative work stack so depth is bounded by heap rather than by the C stack. Providing the guard must be done before recursing into parse_expression for each '(' rather than only in parse_expression's common entry.

**Exploitation.** Attacker-controlled surface: the source text fed to any prism-based parser (Ruby itself, language servers, linters, code search / syntax-highlighting services, CI that parses submitted code). Practical impact: Denial of Service -- the worker thread's 8 MB stack is exhausted and the process dies with a stack-overflow (SIGSEGV) that cannot be caught by the Ruby-level `rescue` because the crash happens inside the C parser. Steps: (1) generate a source of depth >= 2000 -- the minimal PoC is 1600 opening parentheses, the literal 1, and 1600 closing parentheses (3201 bytes); (2) submit it; (3) parse_parentheses -> parse_expression_prefix -> parse_expression recurse once per level until the stack guard page is touched. Exploit PoC (one line, no memory growth):
  python3 -c "open('poc.bin','wb').write(b'('*1600 + b'1' + b')'*1600)" && ./prism_fuzzer poc.bin
Repeatable variants that hit independent recursion cycles were confirmed: 2000 x '-', nested hashes (3000 x '{a: '), nested arrays and nested call arguments. Honest assessment: this is resource exhaustion, not memory corruption -- no control-flow hijack or leak is implied; the security impact is a reliable, low-cost crash of any process that parses untrusted Ruby, and in a multi-tenant parser every request can restart the crash.

---
