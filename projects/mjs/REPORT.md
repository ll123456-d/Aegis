# mJS 1.26

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-617, CWE-704, CWE-758
**Upstream report**: [#324](https://github.com/cesanta/mjs/issues/324)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer, none

---

## Finding 1: Heap-buffer-overflow (1-byte out-of-bounds read) in frozen's JSON string tokenizer get_escape_len(), reachable through JSON.parse() and mjs_json_parse()

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `mjs.c:5846:11 in get_escape_len, called from parse_string (mjs.c:5906:9); buffer allocated at mjs.c:12004:18 in mjs_json_parse — original source frozen/frozen.c`

**Root cause.** mjs_json_parse() copies the caller-supplied JSON text into a heap buffer of exactly the caller-supplied length and never appends a NUL terminator (`char *stmp = malloc(len); memcpy(stmp, str, len); json_walk(stmp, len, frozen_cb, ctx);` at mjs.c:12004-12006). frozen's parse_string() calls get_escape_len(f->cur + 1, left(f)) as soon as it sees a backslash, and get_escape_len() dereferences the first byte of its argument unconditionally (mjs.c:5846) without first checking that any bytes actually remain in the walk window. When the JSON text ends with a lone backslash (an escape sequence truncated at the very end of the buffer) the pointer handed to get_escape_len() is one past the end of the malloc(len) region, so the read is one byte out of bounds.

**Impact.** Any host that lets untrusted input reach the JSON parser — a script calling JSON.parse(), or an embedder using the length-aware mjs_json_parse() API — can force a one-byte heap over-read. Under ASan or any page-guarded/hardened allocator this is an immediate, deterministic crash (remote denial of service). In a plain production build the byte read is silent: it only feeds get_escape_len()'s switch, so the practical impact there is a wrong escape-length decision (parser desynchronisation) plus the over-read itself. It is a genuine memory-safety defect but not, on its own, a corruption or code-execution primitive.

**Remediation.** Terminate the copy: allocate `len + 1` bytes in mjs_json_parse() and write `stmp[len] = '\0'`. Defence in depth in the vendored frozen code: make get_escape_len() return 0 when `left == 0` before dereferencing `*s`, and have parse_string() verify `p + 1 < end` before calling get_escape_len(p + 1, end - (p + 1)).

**Exploitation.** Attacker control: the attacker supplies the JSON text (directly through mjs_json_parse, or indirectly as the argument/string literal of JSON.parse in a script the host evaluates).

Steps to trigger (JS path, 15 bytes):
  1. Deliver the script `JSON.parse('"\\')` to mjs_exec(). The JS string literal evaluates to the two characters '"' and '\', so the JSON text handed to the parser is a double-quote followed by a backslash.
  2. parse_string() consumes the opening quote, sees '\' as the last byte and calls get_escape_len(f->cur + 1, 0) — the pointer is one past the malloc(2) region.
  3. get_escape_len() reads *s; ASan reports 'READ of size 1 ... 0 bytes after a 2-byte region' and aborts. Verified: exit 134.

Steps to trigger (direct API path, 2 bytes): pass the raw bytes 22 5c (a double-quote and a backslash) to mjs_json_parse(mjs, buf, 2, &res). Verified: exit 134.

Honest assessment: this is a 1-byte out-of-bounds READ, not a write. There is no direct path from it to memory corruption or remote code execution: the leaked byte only selects an escape length constant. Its security value is (a) reliable remote DoS against ASan/hardened builds and (b) parser desynchronisation in non-instrumented builds. Escalating it to an information leak or control-flow effect would require a second, separate bug; none was found in this campaign, so the reported impact is DoS + parser desync, not RCE.

---

## Finding 2: Unbounded LEB128 decode: cs_varint_decode_unsafe() passes buf_size = ~0 and reads past the end of the input buffer

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `mjs.c:4888:22 in cs_varint_decode (source common/cs_varint.c:32), reached via cs_varint_decode_unsafe (mjs.c:4906 / common/cs_varint.c:58) which forwards buf_size = ~0`

**Root cause.** cs_varint_decode(buf, buf_size, ...) is a self-contained LEB128/varint reader whose loop is bounded only by the caller-supplied buf_size (`while (i < buf_size) { c = buf[i]; ... }`). The convenience wrapper cs_varint_decode_unsafe(buf, &llen) forwards buf_size = ~0 (SIZE_MAX), so the `i < buf_size` guard can never fail. Decoding a truncated varint whose continuation bit (0x80) is set — for example the single byte 0xC5 — therefore keeps walking the continuation chain past the end of the buffer and reads poisoned/unmapped memory.

**Impact.** This is not only a harness artefact: the mjs bytecode interpreter uses the unchecked variant for OP_PUSH_FUNC / OP_PUSH_STR / OP_PUSH_DBL / OP_JMP (static_analysis.json site H2), so a bytecode stream ending in a truncated varint drives the same unbounded read inside the engine. The consequence is an out-of-bounds heap read whose leaked byte value is then used as a length/offset — i.e. follow-on out-of-bounds access driven by leaked data, plus a hard crash (DoS) on any hardened/instrumented deployment.

**Remediation.** Stop inventing the bound. Either (a) remove cs_varint_decode_unsafe() and thread the real remaining byte count (the interpreter knows the bytecode length) into cs_varint_decode(), or (b) cap the loop inside cs_varint_decode() at the maximum number of bytes a valid varint can occupy (a 64-bit LEB128 is at most 10 bytes) so an all-ones continuation chain terminates — e.g. `if (i >= 9) return false;`. A single check inside cs_varint_decode() fixes every caller.

**Exploitation.** Attacker control: the attacker controls the decoder input. Exposure routes are (1) the bytecode stream consumed by mjs_execute (OP_PUSH_STR / OP_PUSH_FUNC / OP_JMP ...), i.e. anything letting the attacker supply or influence a .jsc/bytecode blob, and (2) any embedder that calls the exported cs_varint_decode_unsafe() helper directly.

Steps to trigger (1 byte):
  1. Feed the single byte 0xC5 (0b1100_0101: continuation bit set, payload 0x45) as the whole input.
  2. cs_varint_decode_unsafe() calls cs_varint_decode(buf, ~0, ...).
  3. The first iteration consumes 0xC5 and sets the continuation flag, i reaches 1; the guard `i < buf_size` is `1 < SIZE_MAX`, still true, so buf[1] — one byte past the 1-byte input — is read. ASan reports 'READ of size 1 ... use-after-poison'. Verified: exit 134.

Minimal exploit input (1 byte, hex): c5

Honest assessment: the demonstrated impact is a deterministic out-of-bounds read / crash (denial of service). Because the leaked byte feeds the decoded length and the interpreter trusts that length when materialising an OP_PUSH_STR string, a sufficiently skewed read could in principle be turned into a controlled out-of-bounds string construction. That escalation was not demonstrated in this campaign, so it is reported as an OOB read with potential follow-on corruption rather than as proven RCE.

---

## Finding 3: Reachable assertion abort (denial of service) in frozen_cb(): `ctx->frame == NULL` fails on crafted JSON nesting

- **Severity**: medium
- **CWE**: CWE-617
- **Location**: `mjs.c:11962 in frozen_cb (JSON parse callback), Assertion `ctx->frame == NULL' failed`

**Root cause.** frozen_cb() is the json_walk() callback that builds an mJS value from a JSON document. It keeps a stack of currently-open containers in ctx->frame and, when it is handed a root value, asserts that the stack is empty (`assert(ctx->frame == NULL)` at mjs.c:11962). On a crafted document — deep array nesting followed by a stray '{' object start — json_walk() delivers a root-level value while the frame stack is still non-NULL, so the assertion fires and the process aborts. The engine has no recoverable error path for this state; it is reachable purely from the input bytes.

**Impact.** Deterministic denial of service: under 100 bytes of JSON (or a script that JSON.parse()s them) aborts the whole process. Every stack frame is inside mjs.c/frozen, so this is a library defect, not a harness artefact, and it reproduces on every run. Any host that parses untrusted JSON in-process loses its worker to a single crafted document.

**Remediation.** Replace the assertion with a recoverable error path: if a root value arrives while ctx->frame is non-NULL, set an error flag and let json_walk() unwind (abort the parse) instead of calling abort(). As defence in depth, reset ctx->frame to NULL when the outermost container is closed inside frozen_cb() so the invariant is re-established rather than merely asserted.

**Exploitation.** Attacker control: the attacker supplies the JSON document (or the script string passed to JSON.parse()).

Steps to trigger (87-byte minimal POC):
  1. Craft the byte string '[' x85 followed by '{Z' — 85 nested array opens and then a stray object start.
  2. parse_array() recurses 85 levels deep, pushing one open frame per level; the trailing '{' begins an object while the array stack is still open.
  3. json_walk() delivers the token to frozen_cb() while ctx->frame is non-NULL; `assert(ctx->frame == NULL)` at mjs.c:11962 fires and the process aborts with `Assertion 'ctx->frame == NULL' failed.` Verified: exit 134.

Minimal exploit input: 85 x '[' then '{Z' (87 bytes total; verified — 84 brackets do not fire it, 85 is the exact threshold).

Honest assessment: a pure availability bug. Note that under NDEBUG the assert compiles out; the same input then leaves the parser in a corrupted container state (the unbalanced frame stack is reused by later callbacks) instead of aborting — that is the more concerning NDEBUG behaviour, though no memory corruption, info leak or code execution was observed in either build. Reported impact: reliable remote DoS against assert-enabled builds, undefined parser state against NDEBUG builds.

---

## Finding 4: Undefined behaviour: out-of-range double-to-int64 cast on a numeric literal in the bytecode emitter (mjs.c:12782)

- **Severity**: medium
- **CWE**: CWE-704
- **Location**: `mjs.c:12782:21 in parse_literal (literal emitter), reached from mjs_parse via mjs_exec_internal (mjs.c:9716)`

**Root cause.** parse_literal() decides a numeric literal is an integer by testing `modf(d, &iv) == 0` and then emits it with `emit_int(p, (int64_t) d)`. That test holds for any integral-valued double, including values far outside the range of int64_t such as 1e308 (and also +/-inf). Converting such a double to int64_t is undefined behaviour in C, so UBSAN halts with '1e+308 is outside the range of representable values of type long'.

**Impact.** Reachable from an ordinary numeric literal in untrusted script text — no special API or input shape is required. On the current x86-64 build the hardware conversion yields INT64_MIN (0x8000000000000000), so the integer constant actually emitted silently differs from the source value; on other compilers/architectures, or under aggressive optimisation, the result is wholly unconstrained. Practical impact today: a correctness/robustness defect, a hard failure on UBSAN-hardened builds, and a latent portability hazard.

**Remediation.** Guard the conversion with the range test the code is trying to express, e.g. `if (modf(d, &iv) == 0 && isfinite(d) && d >= -9223372036854775808.0 && d < 9223372036854775808.0) emit_int(p, (int64_t) d); else emit_double(p, d);`. Apply the same guard everywhere an integral-valued double is cast to an integer.

**Exploitation.** Attacker control: the numeric literal — any bytes the attacker can get parsed as JavaScript.

Steps to trigger (6 bytes):
  1. Submit the script `1e308;` to mjs_exec().
  2. parse_literal() sees modf(1e308, &iv) == 0 and evaluates (int64_t) 1e308.
  3. UBSAN reports 'mjs.c:12782:21: runtime error: 1e+308 is outside the range of representable values of type long' and aborts. Verified: exit 134.

Minimal exploit input: 1e308;

Honest assessment: undefined behaviour, not demonstrated memory corruption. The concrete consequence on this platform is that a huge literal is silently rewritten to INT64_MIN when emitted as bytecode — a semantic divergence an attacker could leverage to make a script behave differently from its source text. It is not a code-execution primitive; it is reported because UB reachable from attacker input is a real defect and a hard failure under UBSAN-hardened builds.

---

## Finding 5: Undefined behaviour: bitwise NOT (~) casts a NaN double to int64 (mjs.c:9012)

- **Severity**: medium
- **CWE**: CWE-704
- **Location**: `mjs.c:9012:51 in exec_expr (TOK_TILDA), reached from mjs_execute (mjs.c:9604)`

**Root cause.** The interpreter's TOK_TILDA handler implements JavaScript's bitwise NOT as `(double)(~(int64_t) a)`. ECMAScript requires the operand to be converted with ToInt32 first (where NaN maps to 0); the engine instead casts the double straight to int64_t. When `a` is NaN (the fuzzer reached it via a string operand, e.g. ~""), or +/-inf, or any out-of-range double, (int64_t) a is undefined behaviour and UBSAN halts with '-nan is outside the range of representable values of type long'.

**Impact.** Reachable from a two-character operator applied to any value expression — no special input shape is needed, so ordinary code that applies ~ to a non-numeric value hits it. Consequences: a deterministic abort on UBSAN-hardened builds, and a silently wrong (implementation-defined) result elsewhere — a semantic divergence between mjs and real JS engines that an attacker can use to make a script behave differently than a JavaScript auditor would predict.

**Remediation.** Implement ToInt32 as specified instead of casting the double: e.g. reduce the operand with fmod(trunc(a), 4294967296.0) and map NaN/infinity to 0 before applying `~`. Add the same isfinite/NaN guard to every other bitwise operator handler that casts a double to an integer.

**Exploitation.** Attacker control: the operand of the ~ operator, i.e. any value expression in untrusted script.

Steps to trigger (5 bytes):
  1. Submit the script `~"";` (bitwise NOT of a string, which converts to NaN).
  2. The emitter compiles TOK_TILDA; the interpreter evaluates (int64_t) NaN.
  3. UBSAN reports 'mjs.c:9012:51: runtime error: -nan is outside the range of representable values of type long' and aborts. Verified: exit 134.

Minimal exploit input: ~"";

Honest assessment: as with the other UB findings, this is not a memory-corruption primitive. Realistic exploit value is limited to engine fingerprinting / behaviour divergence (a hardened target aborts where a normal one silently computes a different value) and DoS against UBSAN-hardened builds. Reported because UB reached from untrusted input is a genuine defect.

---

## Finding 6: Undefined behaviour: negative double converted to unsigned int in the unsigned right shift (mjs.c:8885)

- **Severity**: low
- **CWE**: CWE-704
- **Location**: `mjs.c:8885:40 and mjs.c:8885:54 in do_arith_op (TOK_URSHIFT), reached from do_op (mjs.c:8924) -> op_assign (mjs.c:8949) -> mjs_execute (mjs.c:9604)`

**Root cause.** do_arith_op() implements JavaScript's unsigned right shift as `(double)((uint32_t) da >> (uint32_t) db)`. ECMAScript specifies ToUint32 (a modulo-2^32 reduction) for both operands; the engine instead converts the doubles to uint32_t with a plain C cast. Converting a negative or out-of-range double (e.g. -1) to an unsigned integer type is undefined behaviour, so UBSAN reports '-1 is outside the range of representable values of type unsigned int'.

**Impact.** Reachable from the ordinary JavaScript expression `x >>>= y` with a negative value. Impact: a deterministic abort on UBSAN-hardened builds and a silently implementation-defined result elsewhere (a divergence from ECMAScript semantics). Low severity — no memory corruption, and no crash without UBSAN — but it is real UB on attacker-supplied input, so any build that traps UB will fail on it.

**Remediation.** Perform the ToUint32 reduction explicitly before the shift: reduce the operand modulo 2^32 with fmod(), handle NaN (map to 0) and infinities, then shift on an unsigned 32-bit type — do not cast the double directly to uint32_t. Apply the same treatment to both operands of every bitwise operator.

**Exploitation.** Attacker control: both operands of the >>> operator.

Steps to trigger (16 bytes):
  1. Submit `let x=-1;x>>>=2;` to mjs_exec().
  2. op_assign() -> do_op() -> do_arith_op() evaluates (uint32_t)(-1.0).
  3. UBSAN reports 'mjs.c:8885:40: runtime error: -1 is outside the range of representable values of type unsigned int' and aborts. Verified: exit 134.

Minimal exploit input: let x=-1;x>>>=2;

Honest assessment: the lowest impact tier — an implementation-defined computation with no memory-safety consequence. Its only operational effect is a guaranteed crash of UBSAN/trap-on-UB builds and a behavioural difference from real JS engines; no exploit chain is realistic.

---

## Finding 7: Undefined behaviour: left shift of a negative value (and negative shift exponent) in do_arith_op (mjs.c:8883)

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `mjs.c:8883:53 and mjs.c:8884:53 in do_arith_op (TOK_LSHIFT), reached from do_op (mjs.c:8924) -> op_assign (mjs.c:8949) -> mjs_execute (mjs.c:9604)`

**Root cause.** do_arith_op() implements JavaScript's left shift as `(double)((int64_t) da << (int64_t) db)` with both operands attacker-controlled doubles. C leaves this undefined when the left operand is negative ('left shift of negative value -3') and when the shift exponent is negative or >= the width of the type ('shift exponent -3 is negative'). JavaScript, by contrast, fully defines `<<` (a 32-bit ToInt32/ToUint32 view with the count masked to 5 bits); the engine relies on the C compiler's undefined behaviour instead of implementing the specified arithmetic.

**Impact.** Reachable from `x<<=y` / `x<<y` with a negative value or negative shift count — ordinary JavaScript. Impact: a deterministic abort on UBSAN-hardened builds, and a compiler/architecture-dependent result otherwise (the optimiser may assume the operands are non-negative and modest, propagating that assumption into surrounding computations). Low severity: no memory corruption observed, but it is real UB on untrusted input.

**Remediation.** Implement the ECMAScript shift semantics explicitly: mask the shift count to 5 bits (`db & 31`) and perform the shift on an unsigned 32-bit type obtained through a NaN/infinity-safe conversion — the actual UB is shifting a negative signed value. Never use C `<<` on signed types. The same fix applies to TOK_RSHIFT and TOK_URSHIFT.

**Exploitation.** Attacker control: both the value and the shift count of a << expression.

Steps to trigger (12 bytes):
  1. Submit `let x=-3;x<<=2;` to mjs_exec().
  2. op_assign() -> do_op() -> do_arith_op() evaluates (int64_t)(-3) << 2.
  3. UBSAN reports 'mjs.c:8883:53: runtime error: left shift of negative value -3' and aborts. Verified: exit 134. A negative shift count trips the same line — `let x=3;x<<=-1;` yields 'shift exponent -1 is negative'. Verified: exit 134.

Minimal exploit inputs: `let x=-3;x<<=2;` and `let x=3;x<<=-1;`

Honest assessment: low impact — UB with no demonstrated memory-safety consequence. The realistic value is DoS of trap-on-UB builds and divergence from ECMAScript semantics.

---

## Finding 8: Undefined behaviour: number formatting casts an out-of-range double to int64 in mjs_jprintf (mjs.c:14530)

- **Severity**: low
- **CWE**: CWE-704
- **Location**: `mjs.c:14530:39 in mjs_jprintf, reached via mjs_to_string (mjs.c:8200) -> to_json_or_debug (mjs.c:11708) -> mjs_json_stringify (mjs.c:11823) -> mjs_op_json_stringify (mjs.c:12050) -> mjs_execute (mjs.c:9569)`

**Root cause.** mjs_jprintf(), the engine's number formatter, decides a double is an integer with `modf(d, &iv) == 0` and then formats it with `json_printf(out, "%" INT64_FMT, (int64_t) d)`. For an integral-valued double outside the int64 range — e.g. a value computed at runtime such as 1e18*10 = 1e19, or +/-inf — the cast (int64_t) d is undefined behaviour, so UBSAN reports '1e+19 is outside the range of representable values of type long'.

**Impact.** Reachable whenever an out-of-range number is stringified — JSON.stringify() output, printing, or any host that renders an mjs value. Impact: a deterministic abort on UBSAN-hardened builds, and on this platform a wrong integer rendering (INT64_MIN) in normal builds — i.e. silently corrupted serialised output that a downstream consumer would trust. That matters whenever the JSON output crosses a trust boundary.

**Remediation.** Test for finiteness and range before casting: guard the integer branch of mjs_jprintf() with `isfinite(d) && d >= -9223372036854775808.0 && d < 9223372036854775808.0`, and fall back to the floating-point formatting path (`%g` / `%.17g`) otherwise.

**Exploitation.** Attacker control: the number that gets stringified (here produced by an arithmetic expression the attacker writes).

Steps to trigger (21 bytes):
  1. Submit `JSON.stringify(1e18*10)` to mjs_exec(). The multiplication is evaluated at runtime, so the literal parser (a separate UB site, vuln-4) is not the first thing hit.
  2. mjs_to_string() -> mjs_jprintf() sees modf(1e19, &iv) == 0 and evaluates (int64_t) 1e19.
  3. UBSAN reports 'mjs.c:14530:39: runtime error: 1e+19 is outside the range of representable values of type long' and aborts. Verified: exit 134.

Minimal exploit input: JSON.stringify(1e18*10)

Honest assessment: no memory-safety impact. The interesting real-world consequence is corrupt serialised output (a huge number rendered as INT64_MIN) that could mislead a downstream parser, plus DoS of trap-on-UB builds. No RCE path exists from this site.

---
