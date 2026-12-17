# pocketpy

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125 (Out-of-bounds Read), CWE-125 (Out-of-bounds Read), CWE-476 (NULL Pointer Dereference), CWE-120, CWE-1284 (Improper Validation of Specified Quantity in Input), CWE-190, CWE-787, CWE-190 (Integer Overflow or Wraparound), CWE-190 (Integer Overflow or Wraparound), CWE-758, CWE-190 (Integer Overflow), CWE-787 (Out-of-bounds Write), CWE-416 (Use After Free), CWE-125, CWE-617 (Reachable Assertion), CWE-248, CWE-674 (Uncontrolled Recursion), CWE-400, CWE-681 (Incorrect Conversion between Numeric Types), CWE-476, CWE-787 (Out-of-bounds Write), CWE-787 (Out-of-bounds Write), CWE-129 (Improper Validation of Array Index), CWE-823
**Upstream report**: [#551](https://github.com/pocketpy/pocketpy/issues/551), [#552](https://github.com/pocketpy/pocketpy/issues/552), [#553](https://github.com/pocketpy/pocketpy/issues/553), [#554](https://github.com/pocketpy/pocketpy/issues/554), [#555](https://github.com/pocketpy/pocketpy/issues/555), [#556](https://github.com/pocketpy/pocketpy/issues/556), [#557](https://github.com/pocketpy/pocketpy/issues/557), [#558](https://github.com/pocketpy/pocketpy/issues/558), [#559](https://github.com/pocketpy/pocketpy/issues/559), [#560](https://github.com/pocketpy/pocketpy/issues/560), [#561](https://github.com/pocketpy/pocketpy/issues/561), [#562](https://github.com/pocketpy/pocketpy/issues/562), [#563](https://github.com/pocketpy/pocketpy/issues/563)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Unbounded strchr scan of the attacker-supplied pickle header: out-of-bounds read and NULL+1 pointer arithmetic (pickle.loads)

- **Severity**: high
- **CWE**: CWE-125 (Out-of-bounds Read), CWE-476 (NULL Pointer Dereference), CWE-120
- **Location**: `src/modules/pickle.c:491 pkl__header_read_sv(), called from py_pickle_loads() src/modules/pickle.c:494`

**Root cause.** py_pickle_loads() treats the raw byte buffer as a NUL-terminated C string. pkl__header_read_sv() does `p_end = strchr(text.data, sep)` and then `text.size = p_end - text.data; *p = p_end + 1;`. The only protection is `assert(p_end != NULL)`, and every assert is compiled out in release builds (-DNDEBUG, which is what the project's own build.sh uses). The scan is never bounded by the `size` argument, so a buffer that contains no separator/NUL makes strchr run past the end of the allocation; when it returns NULL, *p becomes NULL+1 and the very next header read calls strchr() on address 0x1.

**Impact.** Any program that calls pickle.loads() on untrusted bytes (and the exported C API py_pickle_loads()) crashes the whole interpreter. In the worst case the unbounded scan walks attacker-chosen memory until it finds the separator, leaking nothing directly but producing a reliable, remotely reachable denial of service; the NULL+1 dereference is an immediate SIGSEGV/ASAN fault.

**Remediation.** Bound every header read by the remaining buffer size: replace `strchr(text.data, sep)` with `memchr(text.data, sep, size - (text.data - data))` and return an explicit error (ValueError: truncated pickle header) when the separator is absent, instead of relying on assert(). Propagate the `size` argument down into pkl__header_read_sv/read_int.

**Exploitation.** Attacker controls the bytes passed to pickle.loads() (e.g. a network service that deserialises a client blob, or any pocketpy script that does pickle.loads(data) on untrusted data). Step 1: send the two bytes 'PK' plus a header that never contains the expected '(' / ')' / '\n' separators. Step 2: pkl__header_read_sv() calls strchr() on a non-terminated buffer; the scan reads past the heap allocation. Step 3: strchr returns NULL, *p = NULL+1, and the next iteration dereferences 0x1 -> SIGSEGV.
Minimal exploit (3 lines of pocketpy/Python, 33 bytes):
  import pickle
  pickle.loads(b'PK')
Verified locally: SIGILL/UBSAN trap at pickle.c:494; the same input also produces 'AddressSanitizer: SEGV on unknown address 0x000000000001' in strchr and 'applying non-zero offset 1 to null pointer' from UBSAN. Practical impact is DoS (process abort), not code execution: the value written is the constant NULL+1 and the read is a linear scan, so no attacker-controlled address is dereferenced.

---

## Finding 2: Attacker-controlled memo_length from the pickle header is used unchecked as an object size -> huge allocation / wild memory access

- **Severity**: high
- **CWE**: CWE-1284 (Improper Validation of Specified Quantity in Input), CWE-190, CWE-787
- **Location**: `src/modules/pickle.c:548 py_newtuple(py_pushtmp(), memo_length) in py_pickle_loads_body(); fault in src/interpreter/objectpool.c:77 Pool__alloc`

**Root cause.** After the header, py_pickle_loads() reads an integer `memo_length` from the stream with pkl__header_read_int() and hands it straight to `py_newtuple(py_pushtmp(), memo_length)` (pickle.c:548). Nothing validates it against the buffer size or a sane maximum. The tuple size is then multiplied by the element size inside ManagedHeap__gcnew(), which overflows int and produces a bogus byte count that is passed to MultiPool__alloc(), whose internal size-class index (`Pool__alloc` objectpool.c:77) is computed from the negative size and read out of bounds -> SEGV. A moderately large (but non-overflowing) memo_length instead triggers an unbounded allocation.

**Impact.** A ~80-byte input makes the interpreter abort with a wild memory access; with a slightly different value it becomes an unbounded allocation (memory exhaustion). Both are remote denial of service reachable from any pickle.loads() on untrusted data; the corrupt size reaches the allocator, so a field-wise attacker can also steer a write out of bounds (memory-corruption class).

**Remediation.** Validate memo_length immediately after reading it: reject values < 0 or > (size - (p - data)) / sizeof(py_TValue) (or a hard cap such as 1<<20) with ValueError('invalid pickle: bad memo length'). Do the same for every length read by the opcode interpreter (PKL_FILL_LIST/FILL_DICT/FILL_OBJECT/PKL_STRING/PKL_BYTES).

**Exploitation.** Attack scenario: a service deserialises a client-supplied pickle blob. Step 1: craft 'PK' + newline section + a decimal memo_length of 111111111 (9 digits). Step 2: py_pickle_loads_body() allocates a tuple of that length. Step 3: ManagedHeap__gcnew() computes 111111111 * sizeof(py_TValue) which overflows int; the resulting negative size drives Pool__alloc()'s size-class lookup out of range and the process dies with SEGV.
Reproducer source:
  import pickle
  raw = b'PK\x0a111111111\x0a\x06\x0F\x15\xDf/'
  pickle.loads(raw)
With a memo_length that does not overflow (e.g. 200000000) the same code instead requests a multi-GB allocation -> OOM/DoS. Practical impact is DoS and allocator corruption; converting this into controlled code execution would require grooming the heap so the mis-computed size class lands on an attacker-chosen pool, which is plausible but not demonstrated here.

---

## Finding 3: Pickle opcode operands (stack/memo/length) are used as indices without bounds checking -> wild pointers into the interpreter (memory corruption)

- **Severity**: critical
- **CWE**: CWE-787 (Out-of-bounds Write), CWE-129 (Improper Validation of Array Index), CWE-823
- **Location**: `src/modules/pickle.c:629 (PKL_MEMO_GET/SET), :653 (PKL_FILL_LIST), :679 (PKL_FILL_DICT), :759 (PKL_FILL_OBJECT) in py_pickle_loads_body()`

**Root cause.** The pickle opcode interpreter never validates its operands. PKL_MEMO_GET/PKL_MEMO_SET do `int index = pkl__read_int(&p); py_Ref val = &p_memo[index];` with a fully attacker-controlled index that is not bounded by memo_length (the guarding assert is compiled out under -NDEBUG). The container-fill opcodes are worse: `py_StackRef self = py_peek(-1) - length;` computes a stack pointer from an attacker-chosen `length`, and the loop then writes through it with py_list_append()/py_dict_setitem()/NameDict__set(). The result is that interpreter APIs receive arbitrary pointer values (observed: self = 0xffffffffffffffff, self->_obj = 0xbebebebe00746e69, a stack pointer 16 bytes before a 2048-byte region) and write through them.

**Impact.** This is genuine memory corruption, not just a crash: py_dict_setitem(), py_list_append() and NameDict__set() write an attacker-influenced value to an attacker-influenced address. In the observed crashes the write lands on poisoned/unmapped memory and the process dies, but with heap grooming the same primitive is a strong candidate for controlled out-of-bounds write (RCE potential in a long-running process that handles untrusted pickles).

**Remediation.** Bounds-check every operand: memo index must satisfy 0 <= index < memo_length; FILL_* lengths must satisfy 0 <= length <= (py_peek(0) - p0); and the opcode loop must stop when p reaches data + size. Raise ValueError instead of writing through an out-of-range py_StackRef.

**Exploitation.** Attack scenario: an application calls pickle.loads() on a blob received from a client. Step 1: emit PKL_NEW_DICT (pocketpy opcode) to push a dict. Step 2: emit a PKL_FILL_DICT opcode whose length field is a large/negative integer. Step 3: the interpreter computes `self = py_peek(-1) - 2*length`, which points far outside the VM stack, and calls py_dict_setitem(self, k, k+1) -> the write is performed against a wild pointer. Observed result: SIGILL/SIGSEGV inside PyObject__userdata/pk_typeinfo with self = 0xffffffffffffffff (i.e. -1) and 0xbebebebe00746e69 (uninitialised-pattern poison).
Equivalent memcpy wild-write via PKL_FILL_LIST + py_list_append:
  import pickle
  raw = b'PK\x0a1\x0a!\x06\x07"\x16\x0K\x05/'   # stack/list/dict opcodes with attacker-set lengths
  pickle.loads(raw)
Impact chain: control the length field -> control the destination pointer -> have the interpreter write the top-of-stack value there. This is a classical OOB-write primitive; turning it into code execution requires knowing the heap layout, which is not attempted here, but even without that it is memory corruption (and a trivially reliable DoS).

---

## Finding 4: Pickle deserialiser aborts the process on malformed input (pkl__read_int invalid-opcode abort)

- **Severity**: medium
- **CWE**: CWE-617 (Reachable Assertion), CWE-248
- **Location**: `src/modules/pickle.c:147 pkl__read_int() -> c11__abort("pkl__read_int(): invalid op: %d")`

**Root cause.** pkl__read_int() decodes the size-tag byte of an integer and, on any unrecognised tag, calls c11__abort() — the release build aborts the process instead of returning an error. The opcode stream is fully attacker-controlled, so simply placing an invalid integer tag where the parser expects one terminates the interpreter (91 of the 297 SIGABRT crashes in the campaign have exactly this stack).

**Impact.** Remote denial of service: a ~65-byte input aborts any process that runs pickle.loads() on untrusted data.

**Remediation.** Never abort on invalid input: make pkl__read_int() return an error status (or a sentinel) and have py_pickle_loads_body() return ValueError('invalid pickle opcode') — the same policy already used by the PKL_EOF handler.

**Exploitation.** Attack scenario: any endpoint that unpickles client data. A single malformed integer tag in the pickle body reaches pkl__read_int()'s default branch, which calls c11__abort(); the process dies with SIGABRT (exit code 134) and the ASAN report `AddressSanitizer: ABRT`. No further exploitation is possible from this specific path (it is a clean abort), so the practical impact is denial of service — but it is trivially reachable and requires no privileges.

---

## Finding 5: Integer overflow in str * int and int negation leaves a negative string length -> heap-buffer-overflow WRITE / wild write

- **Severity**: high
- **CWE**: CWE-190 (Integer Overflow), CWE-787 (Out-of-bounds Write)
- **Location**: `src/bindings/py_str.c:179-181 str__mul__(); reached from src/interpreter/ceval.c:1411/1423 pk_stack_binaryop(); crash in src/common/str.c:43 c11_string__ctor3()`

**Root cause.** str__mul__ computes the result length as `size * count` in a signed int with no overflow check. For large counts this wraps to a small or negative value; py_newstrn() is still called with the wrapped size and c11_string__ctor3()/the following memcpy() then operate on a length that no longer matches the allocation, writing outside the buffer (ASAN: 'heap-buffer-overflow WRITE of size 8', or a SEGV writing to address 0x55e512386285 inside c11_string__ctor3).

**Impact.** An attacker who can make the interpreter evaluate `'A' * HUGE` (any script-evaluation surface, e.g. a plugin or an HTTP template) gets an out-of-bounds heap write with attacker-chosen contents (the repeated string) and attacker-chosen length. This is a memory-corruption primitive with realistic RCE potential, not merely a crash.

**Remediation.** Check for overflow before allocating: if count != 0 && size > (INT_MAX / count) raise OverflowError; clamp/compute the result size in size_t and reject negative sizes in py_newstrn(). Apply the same check to bytes * int.

**Exploitation.** Attack scenario: a pocketpy-based service evaluates user-supplied expressions (or unpickles a blob that constructs a large string). Step 1: evaluate a string repetition whose length overflows int, e.g. `'A' * 3333333333` (or the fuzz input's `... *332 !=*332 != 4**33333`). Step 2: str__mul__ wraps the size. Step 3: py_newstrn() allocates the wrapped size and memcpy() writes the full (unwrapped) number of bytes -> heap corruption.
Observed: `str__mul__ py_str.c:181 -> __asan_memcpy` writing 8 bytes past a 121366221-byte region, and a second variant where c11_string__ctor3 receives size = -1010412203 and writes to an arbitrary address. Because both the contents (the repeated pattern) and the offset are attacker-influenced, this is a realistic stepping stone toward code execution.

---

## Finding 6: Heap-buffer-overflow while lexing an identifier/UTF-8 sequence past the end of the source buffer (eat_name / c11__u8_value)

- **Severity**: medium
- **CWE**: CWE-125 (Out-of-bounds Read)
- **Location**: `src/compiler/lexer.c:205 and :216 eat_name(); read past end in src/common/str.c:378 c11__u8_value()`

**Root cause.** eat_name() walks an identifier one byte at a time and decodes multi-byte UTF-8 with c11__u8_value(). The loop is bounded by the length of the source buffer, but the decoding of a multi-byte sequence reads continuation bytes without verifying that they are inside the buffer, so a source file that ends in the middle of a UTF-8 sequence (or with a lone 0xNN lead byte) makes the lexer read one to three bytes past the end of the SourceData buffer allocated in SourceData__ctor().

**Impact.** Out-of-bounds read of 1-3 heap bytes during compilation (before the program even runs). The leaked bytes are not returned to the attacker directly, so the practical impact is a crash under ASAN and a low-severity information-disclosure risk in non-instrumented builds; it is not directly exploitable for code execution.

**Remediation.** Before decoding, verify the remaining length: pass the end pointer into eat_name()/c11__u8_value() and return a lexer error ('unexpected end of file inside a multi-byte character') instead of reading continuation bytes unconditionally.

**Exploitation.** Attack scenario: a service compiles user-supplied Python source (playground/IDE/plugin sandbox). Step 1: submit source that ends in the middle of a multi-byte UTF-8 character, e.g. `x = (((...1))` / `a = 1 + 2 - 3 ...` with a trailing 0xE8/0xFA lead byte (see the embedded POC). Step 2: the lexer's name/number scanner decodes the sequence and reads past the allocation. Step 3: ASAN reports heap-buffer-overflow READ; without ASAN the process may read adjacent heap bytes and, depending on the following byte values, continue parsing. Impact is a compile-time DoS and potential minor information disclosure — no control over the read address, so RCE is not achievable from this path alone.

---

## Finding 7: Invalid UTF-8 in a string aborts the interpreter (c11__u8_header -> c11__abort)

- **Severity**: medium
- **CWE**: CWE-617 (Reachable Assertion), CWE-248
- **Location**: `src/common/str.c:369 c11__u8_header(), reached from c11_sv__u8_getitem() src/common/str.c:99 via str__getitem__ src/bindings/py_str.c:241`

**Root cause.** c11__u8_header() validates the leading byte of a UTF-8 character and, for a byte that is not a valid lead byte, calls c11__abort() ('invalid utf8 char'). Any string that contains a raw byte >= 0x80 (easy to build with bytes literals or by slicing a bytes object) aborts the whole process as soon as it is indexed or sliced as text. 192 of the 297 SIGABRT crashes in the campaign have this exact stack.

**Impact.** Denial of service: text indexing on non-UTF-8 data terminates the interpreter process instead of raising UnicodeDecodeError. Reachable from ordinary pocketpy code, so any host that lets untrusted scripts or untrusted data reach string indexing is affected.

**Remediation.** Replace the abort with a proper exception path: c11__u8_header() should report failure to the caller and the binding should raise UnicodeDecodeError (the signature already carries a `suppress` flag, so the machinery exists).

**Exploitation.** Attack scenario: the application slices or indexes a string built from untrusted bytes. Step 1: build a string with an invalid byte, e.g. `s = 'abc\xec ef'` (the fuzz input uses a raw 0xEC). Step 2: index/slice it, `print(s[1::2])`. Step 3: c11__u8_header() sees 0xEC without the expected continuation bytes and calls c11__abort() -> SIGABRT. Reproducer:
  s = 'abc\xec' + 'ef'
  print(s[1::2], s[::-1])
The crash message is 'invalid utf8 char' on stderr followed by the ASAN ABRT report. Pure DoS (clean abort), no memory corruption.

---

## Finding 8: Heap-buffer-overflow WRITE while serialising an object with pickle.dumps (pkl__write_object)

- **Severity**: high
- **CWE**: CWE-787 (Out-of-bounds Write)
- **Location**: `src/modules/pickle.c:401 pkl__write_object(), called from pkl__write_array() src/modules/pickle.c:175`

**Root cause.** The PickleObject output buffer is written byte-by-byte through a cached pointer that is grown by reallocation. In the nested array/object paths the cached write cursor is not refreshed after the buffer is reallocated, so pkl__write_object() keeps writing through a stale pointer: ASAN reports a WRITE 235 bytes past a 98-byte region allocated by PickleObject__ctor().

**Impact.** Serialising a nested container (here a tuple containing a set and a dict) corrupts the heap: the write goes to freed/stale memory. Both the value written and the offset depend on the object being serialised, so this is a memory-corruption primitive in any application that pickles attacker-influenced structures.

**Remediation.** Always re-derive the destination pointer from the buffer after any growth (single emit helper), or reserve the exact final size up front; never cache a raw pointer across a realloc.

**Exploitation.** Attack scenario: the application pickles a structure derived from user input (logs, caches, RPC payloads). Step 1: build a nested container, e.g. `obj = (3, {1, 2.0})` (the fuzz input uses a tuple holding a set and a dict). Step 2: call pickle.dumps(obj). Step 3: the buffer grows during the nested write and the stale cursor turns the write into a heap overflow (ASAN: 'heap-buffer-overflow WRITE of size 1', 235 bytes after a 98-byte region). Because the overflowing bytes are the attacker's data, this can corrupt adjacent heap metadata — a realistic corruption primitive, though a full exploit would require stable heap grooming.

---

## Finding 9: Unbounded recursion in container repr() causes stack exhaustion (list containing itself)

- **Severity**: medium
- **CWE**: CWE-674 (Uncontrolled Recursion), CWE-400
- **Location**: `src/public/PyList.c:248 list__repr() (self-recursive), fault reported at src/bindings/py_number.c:350 int__repr__`

**Root cause.** list__repr()/dict repr call repr() on their elements without a recursion-depth guard or a cycle check. A self-referential container (`a = [1,2]; a.append(a)`) therefore recurses until the stack is exhausted; ASAN reports 'stack-overflow' after hundreds of identical list__repr__ frames. CPython handles this with a recursion guard (and Py_ReprEnter) that pocketpy lacks.

**Impact.** Denial of service: a 114-byte script kills the interpreter with a stack overflow; trivially reachable wherever untrusted code runs.

**Remediation.** Add the standard recursion guard around container repr (a depth counter, and/or a 'currently being repr'd' set) and emit '[...]' / '{...}' for objects already on the stack, exactly like CPython's Py_ReprEnter.

**Exploitation.** Attack scenario: the host prints, formats or logs an object built from untrusted data. Step 1: build a cycle (`a = [1, 2]; a.append(a); b = {'k': a}`). Step 2: print/log it, which calls repr(). Step 3: repr() recurses until the stack is exhausted -> SIGSEGV/stack-overflow. Reproducer:
  a = [1, 2]
  a.append(a)
  b = {'k': a}
  raw = pickle.dumps(b)
  print(pickle.loads(raw)['k'])
Impact is denial of service only (no memory corruption): the recursion writes only stack frames.

---

## Finding 10: Use-after-free / stale type pointers in dict hashing (pk_typeinfo, py_hash, Dict__probe)

- **Severity**: high
- **CWE**: CWE-416 (Use After Free), CWE-125
- **Location**: `src/interpreter/typeinfo.c:30 pk_typeinfo(); src/public/PythonOps.c:122 py_hash(); src/public/PyDict.c:157 Dict__probe(); src/objects/object.c:11 PyObject__dict(); src/public/DictSlots.c:11 py_getdict()`

**Root cause.** During dictionary insertion pocketpy hashes the key by dereferencing its type descriptor: pk_typeinfo() indexes the global type table with the value's `type` field and dereferences the result. Values that reach the dict from a deserialised/nested path can carry a stale or attacker-shaped type index, and — as one ASAN trace shows — the type-info array can have been freed and reallocated (NameDict__rehash_2x -> free), so the hash dereferences freed memory (heap-use-after-free, 768 bytes inside a freed 2048-byte region). Other inputs drive py_getdict()/PyObject__dict() with a poisoned pointer (0xbebebebe00746e69).

**Impact.** Memory corruption of the interpreter's own type system: a controlled/stale 8-byte read feeds the dict hash, and the same mechanism is reachable for values that are later stored, giving a use-after-free with attacker-influenced content. Realistic impact ranges from crashes to type-confusion, which is a well-known path to code execution.

**Remediation.** Validate type indices before use (0 <= type < py_NUM_TYPES), never keep agent-visible type descriptors alive across container mutations, and keep a strong reference to type info while hashing (the same discipline CPython applies to type objects).

**Exploitation.** Attack scenario: untrusted data (a pickle or a script) is used as a dict key. Step 1: feed a value whose type index is out of range or points at a freed type descriptor. Step 2: insert it into a dict — Dict__set -> Dict__probe -> py_hash -> pk_typeinfo dereferences the stale pointer. Step 3: ASAN reports either 'heap-use-after-free' (Read of size 8, 768 bytes inside a 2048-byte region freed by NameDict__rehash_2x) or SEGV in pk_typeinfo. The freed region is reused by an attacker-influenced allocation, so the hash value (and therefore dict behaviour) can be steered — the classic precursor to type confusion and, with further grooming, code execution.

---

## Finding 11: Signed integer overflow while lexing an over-long integer literal (c11__parse_uint)

- **Severity**: low
- **CWE**: CWE-190 (Integer Overflow or Wraparound)
- **Location**: `src/common/str.c:460 c11__parse_uint(), reached from eat_number() src/compiler/lexer.c:410`

**Root cause.** The digit-accumulation loop `*out = (*out * 10) + (c - '0')` runs over the whole token and only afterwards is `if(text.size > 19) return IntParsing_OVERFLOW;` evaluated. The multiplication therefore overflows py_i64 (signed) before the length guard can reject the literal — undefined behaviour that the UBSAN build turns into a SIGILL trap. 414 of the campaign's SIGILL crashes have this exact stack, making it the single most frequent finding.

**Impact.** Undefined behaviour during compilation of any untrusted source containing a >19-digit integer literal: in a UBSAN build the process aborts (DoS); in an optimising build without UBSAN the compiler may assume the overflow cannot happen and mis-optimise the surrounding code. No memory-safety effect was observed, so the practical impact is limited to DoS/miscompilation.

**Remediation.** Check the length before accumulating (or accumulate in uint64_t and test for overflow per digit), then return IntParsing_OVERFLOW without touching *out.

**Exploitation.** Attack scenario: any service that compiles untrusted pocketpy source. Step 1: send a script containing an integer literal with more than 19 digits (the embedded POC uses forty-four 9s). Step 2: eat_number() -> c11__parse_uint() starts accumulating and the multiplication overflows. Step 3: with UBSAN the process traps (SIGILL, exit 132); without UBSAN the value silently wraps (a correctness bug) and the optimiser is free to miscompile. No pointer is affected, so this is a DoS/correctness issue rather than an exploitable memory-safety bug.

---

## Finding 12: Signed integer overflow and invalid shift amounts in the bytecode VM arithmetic operators

- **Severity**: low
- **CWE**: CWE-190 (Integer Overflow or Wraparound), CWE-758
- **Location**: `src/interpreter/ceval.c:740 (int multiply) and the shift path in VM__run_top_frame(); also PyDict.c:161 (divide/remainder overflow) reached from pickle.c`

**Root cause.** The VM evaluates integer binary operators directly on py_i64 without overflow checks: `*`, `<<` and related operators wrap or shift by amounts >= the operand width. UBSAN traps on 'Integer multiplication overflowed', 'Shift exponent is too large for the type' and 'Integer divide or remainder overflowed' at ceval.c:740 / the shift handler / PyDict.c:161. 270 of the campaign's SIGILL crashes hit the ceval.c multiply site alone.

**Impact.** Undefined behaviour on untrusted expressions: UBSAN builds abort (DoS, trivially reachable with `-3**33333*3333333**2`); non-UBSAN builds silently wrap, and the optimiser may miscompile the operator dispatch. No memory-safety effect observed in these frames.

**Remediation.** Perform integer arithmetic with explicit overflow checks (__builtin_mul_overflow / add_overflow) and raise OverflowError or promote to a big integer; mask/validate shift counts to 0..63. The same discipline should be applied in py_hash/Dict__probe.

**Exploitation.** Attack scenario: the host evaluates untrusted pocketpy expressions. Step 1: send `-3**33333*3333333**2` (or `0>>-10//1`). Step 2: VM__run_top_frame() multiplies two py_i64 values that overflow. Step 3: UBSAN traps (SIGILL, exit 132). Because no pointer or allocation size is derived from the overflowing value in these paths, the observable security impact is DoS (UBSAN builds) plus miscompilation risk (optimised builds) — it is reported as an undefined-behaviour issue, not as demonstrated memory corruption.

---

## Finding 13: Further undefined behaviour: out-of-range float->int conversion, invalid-value truthiness test, and NULL argument to bytes slicing

- **Severity**: low
- **CWE**: CWE-681 (Incorrect Conversion between Numeric Types), CWE-476
- **Location**: `src/bindings/py_number.c:402-405 int__new__(); src/public/ValueCast.c:45 py_tobool(); src/bindings/py_str.c:751-766 bytes__getitem__()`

**Root cause.** Several bindings trust their input invariants. int(float) converts a double to an integer without checking the range (`Floating-point to integer conversion overflowed`, py_number.c:402). py_tobool() calls into ValueCast.c:45 on a value that is not a valid TValue (`Loaded an invalid or uninitialized value for the type`). bytes__getitem__() passes a NULL pointer to a libc routine (`Passing null pointer as an argument which is declared to never be null`, py_str.c:751). All three are UBSAN traps on well-formed-looking pocketpy source.

**Impact.** Undefined behaviour reachable from ordinary source text ((`int(3**3333...)`, comparison of an invalid value, slicing bytes). UBSAN builds abort with a trap (DoS); non-UBSAN builds get platform-defined values. No memory corruption was demonstrated in these frames, but the invalid-TValue path in particular signals missing validation that could be escalated elsewhere.

**Remediation.** Check ranges before converting (raise OverflowError for out-of-range int(float)), validate that a value is a live TValue before py_tobool(), and guard the NULL pointer in bytes__getitem__ by raising IndexError/TypeError.

**Exploitation.** Attack scenario: any host evaluating untrusted expressions. Step 1: send `a = 1 + 2 ---------.53333**-3333%3333333**...` followed by `int(a)`, or index an empty bytes object. Step 2: int__new__()/py_tobool()/bytes__getitem__() hit an invalid precondition. Step 3: UBSAN traps with the trap messages listed above (SIGILL, exit 132). Impact is a reproducible DoS (and a correctness hazard in un-instrumented builds); these are reported as undefined-behaviour issues, not as demonstrated memory corruption.

---
