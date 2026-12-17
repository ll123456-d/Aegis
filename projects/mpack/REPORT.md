# MPack 1.1.1

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-674 (Uncontrolled Recursion); CWE-121 (Stack-based Buffer Overflow), CWE-789 (Memory Allocation with Excessive Size Value); CWE-190 (Integer Overflow or Wraparound)
**Upstream report**: [#123](https://github.com/ludocode/mpack/issues/123), [#124](https://github.com/ludocode/mpack/issues/124)
**Evidence type**: AddressSanitizer

---

## Finding 1: Unbounded recursion in the MessagePack pretty-printer (mpack_print_element) leads to stack exhaustion / DoS

- **Severity**: high
- **CWE**: CWE-674 (Uncontrolled Recursion); CWE-121 (Stack-based Buffer Overflow)
- **Location**: `src/mpack/mpack-reader.c:1102 in mpack_print_element (recursive array call at src/mpack/mpack-reader.c:1136 and recursive map call at src/mpack/mpack-reader.c:1154, neither bounded by the 'depth' argument); reached via mpack_print_data_to_callback at src/mpack/mpack-reader.c:1240`

**Root cause.** mpack_print_element() is a recursive pretty-printer: for every array or map element it calls itself again with 'depth + 1'. The 'depth' parameter is used only to compute leading indentation ('for (j = 0; j < depth + 1; ++j)') and is never compared against a limit, so there is no maximum nesting depth. Each opening array/map tag in the untrusted MessagePack stream therefore consumes one additional C stack frame. When the input nests deeply enough (a single 0x91 = fixarray-of-1 byte per array level, or 0x81 = fixmap-of-1 byte per map level), the process exhausts its stack and calls into the guard/unmapped region, which AddressSanitizer reports as 'stack-overflow'. The library is exposed to this through the public one-call wrapper mpack_print_data_to_callback() (and mpack_print_data_to_file / mpack_print_data_to_buffer), which routes raw bytes straight into the recursive printer.

**Impact.** Deterministic denial of service (crash) of any program that pretty-prints untrusted MessagePack through the MPack debug/print API. A ~16 KB input (16384 bytes of 0x91 plus one leaf byte) reliably aborts the process. Because the trigger is a plain byte stream with no authentication and no valid-payload requirement, this is remotely reachable wherever such data is printed (e.g. a service, log pipeline or CLI that dumps received MessagePack). Repeated requests can be used to keep the process down. Full attacker control of execution is not established: the failure is a stack exhaustion handled by ASAN's (or the OS guard page's) abort, not a controllable overwrite.

**Remediation.** Impose an explicit maximum recursion depth in the printer and stop (or emit an ellipsis) instead of recursing further. Concretely, add a depth limit constant (e.g. MPACK_PRINT_MAX_DEPTH) and guard the recursive calls at mpack-reader.c:1136 and :1154: 'if (depth >= MPACK_PRINT_MAX_DEPTH) { mpack_print_append_cstr(print, "..."); return; }'. Alternatively (or additionally) convert mpack_print_element() to an iterative traversal using an explicit heap/stack-allocated work list, so printer cost is bounded by the input size rather than by the C stack. The upstream project's own test harness (test/fuzz/fuzz.c) already needs a 1024-level guard for exactly this reason; the library itself must own the limit.

**Exploitation.** Attacker-controlled input: the entire MessagePack byte buffer handed to the print API (network message, file, IPC payload). No valid schema is required - only tag bytes.

Practical impact: reliable crash / DoS. On an ASAN build it is an immediate abort; on a plain release build the same input walks off the thread stack into the guard page and dies with SIGSEGV. It is not a reliable RCE primitive: the recursion is deterministic stack growth, and the abort happens before any attacker-influenced write, so there is no control-flow hijack to chain. (In exotic no-guard-page thread configurations a native stack overflow could corrupt adjacent memory, but that is not demonstrable here.)

Concrete exploit steps:
  1. Identify a sink that pretty-prints attacker bytes, e.g. code calling mpack_print_data_to_callback(data, size, cb, ctx) or mpack_print_data_to_file.
  2. Craft an input of N nested single-element arrays: the byte 0x91 repeated N times (each 0x91 opens one more nesting level), terminated by any leaf such as 0xc0 (nil). N >= ~16000 exhausts an 8 MB stack under ASAN; use 16384 to be safe.
  3. Deliver the payload (e.g. as the body of a message the target prints). The target recurses N times in mpack_print_element and aborts.

Exploit PoC (pure shell/python, no compiler needed to craft the payload):
  python3 -c "open('poc_deep_array.bin','wb').write(b'\x91'*16384 + b'\xc0')"
  # then feed poc_deep_array.bin to the target built from harness.c (see reproducer_command).

A map-nesting variant reaches the identical defect through the map branch (mpack-reader.c:1154):
  python3 -c "open('poc_deep_map.bin','wb').write(b'\x81'*16384 + b'\xc0\xc0')"

---

## Finding 2: Unchecked element_size * count multiplication in mpack_expect_array_alloc_impl() yields an attacker-controlled multi-GB allocation (DoS; heap overflow on 32-bit)

- **Severity**: medium
- **CWE**: CWE-789 (Memory Allocation with Excessive Size Value); CWE-190 (Integer Overflow or Wraparound)
- **Location**: `src/mpack/mpack-expect.c:477 in mpack_expect_array_alloc_impl (MPACK_MALLOC(element_size * count) with no overflow or size check on the multiplication)`

**Root cause.** mpack_expect_array_alloc_impl() reads an array element count from the untrusted stream (count, from an array16/array32 header) and then allocates the backing buffer with 'void* p = MPACK_MALLOC(element_size * count);' at mpack-expect.c:477. The multiplication is performed in size_t with no overflow check and no upper bound check on the product. count is only constrained by the caller-supplied max_count (a legitimate caller may pass UINT32_MAX to mean 'accept any array'), and element_size is fixed by the caller's element type. On a 64-bit target the product 8 * 0xFFFFFFFF = 34359738360 bytes (~34 GB) is passed straight to malloc, so a 6-byte input requests a 34 GB allocation. On a 32-bit target the product can wrap modulo 2^32 and produce a small (or zero) allocation, which is then filled element-by-element, i.e. a heap buffer overflow.

**Impact.** Resource-exhaustion denial of service on 64-bit: the attacker controls the exact size of a single allocation request from a few bytes of input, so any allocator must refuse it (under ASAN the process aborts; a plain allocator returns NULL and the library degrades to mpack_error_memory, which still lets an attacker force repeated very large allocation attempts). On 32-bit size_t the same unchecked multiplication is a memory-safety bug: a count chosen so that element_size * count wraps yields an undersized heap buffer that is subsequently written element-by-element, giving a heap buffer overflow (potential info leak / memory corruption). The defect is in library code; the harness merely calls the documented public API and does not bypass any library check.

**Remediation.** Validate the product before allocating. In mpack_expect_array_alloc_impl(), reject the request when the multiplication would overflow or exceed a sane limit, e.g.: 'if (count > (size_t)max_count || (element_size != 0 && count > SIZE_MAX / element_size)) { mpack_reader_flag_error(reader, mpack_error_too_big); return NULL; }' before the MPACK_MALLOC at mpack-expect.c:477. Because max_count is already a caller-supplied uint32_t, the bound check 'count > max_count' also closes the excessive-size case. Apply the same guard to any other MPACK_MALLOC(n * size) site (e.g. mpack_read_bytes_alloc_impl at mpack-reader.c:520, node-page allocation at mpack-node.c:325).

**Exploitation.** Attacker-controlled input: the array header count in an untrusted MessagePack buffer that the application parses with the Expect API (mpack_expect_array_alloc / mpack_expect_array_or_nil_alloc). The attacker chooses count freely; element_size is set by the application, and max_count is often generous.

Practical impact: DoS by allocation (64-bit) or heap buffer overflow (32-bit). It is a resource-exhaustion / memory-safety primitive rather than a direct code-execution primitive on 64-bit, because on 64-bit the oversized request simply fails.

Concrete exploit steps:
  1. Find a target that parses arrays via the Expect API with a fixed element_size (e.g. sizeof(uint64_t) = 8) and a permissive max_count.
  2. Send an array32 header announcing a huge element count (0xdd followed by 0xFF 0xFF 0xFF 0xFF = 4294967295 elements), plus at least one element byte so the non-zero path runs.
  3. On 64-bit the library requests 8 * 0xFFFFFFFF = ~34 GB and the process aborts (ASAN) / the allocation fails; on 32-bit, choose count so element_size * count wraps (e.g. element_size = 8, count = 0x20000000 -> product wraps to 0) to obtain an undersized buffer that the following element writes overflow.

Exploit PoC (6 bytes, packed as the AFL-discovered crash input):
  # bytes: dd ff ff ff ff c2   (array32 count=0xFFFFFFFF, then one 0xc2=false element)
  python3 -c "open('poc_expect_oob.bin','wb').write(bytes.fromhex('ddffffffffc2'))"
  # feed poc_expect_oob.bin to the harness built from harness.c (see reproducer_command);
  # ASAN aborts with: 'out of memory: allocator is trying to allocate 0x7fffffff8 bytes'
  # at mpack_expect_array_alloc_impl /src/mpack/src/mpack/mpack-expect.c:477.

---
