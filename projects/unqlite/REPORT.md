# UnQLite

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-190, CWE-416, CWE-476
**Upstream report**: [#186](https://github.com/symisc/unqlite/issues/186), [#188](https://github.com/symisc/unqlite/issues/188), [#189](https://github.com/symisc/unqlite/issues/189), [#190](https://github.com/symisc/unqlite/issues/190), [#191](https://github.com/symisc/unqlite/issues/191), [#192](https://github.com/symisc/unqlite/issues/192)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Heap use after free in ExprFreeTree()

- **Severity**: high
- **CWE**: CWE-416
- **Location**: `src/unqlite.c:32485 ExprFreeTree`

**Exploitation.** Likely: attacker-controlled Jx9 script drives the compiler cleanup path; an aliased expression node is freed and read again (READ of 8 bytes). Heap grooming could turn the UAF into control-flow corruption; at minimum it is a deterministic crash (DoS) of any embedder calling unqlite_compile.

---

## Finding 2: Heap buffer overflow in jx9MemObjStore()

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/unqlite.c:31546 jx9MemObjStore`

**Exploitation.** Likely: a malformed compiled script underflows the VM operand stack and reads jx9_value metadata outside the allocation; attacker-controlled script text reaches this path. Adjacent heap contents influence the flags/type read, so this can cascade into type confusion and memory corruption.

---

## Finding 3: Null pointer dereference in ExprFreeTree()

- **Severity**: high
- **CWE**: CWE-476
- **Location**: `src/unqlite.c:32485 ExprFreeTree`

**Exploitation.** Confirmed null-pointer dereference in the compile-time expression cleanup path, triggered by a json_decode/array-index script; deterministic crash (DoS) of unqlite_compile.

---

## Finding 4: Null pointer dereference in GenStateEmitExprCode()

- **Severity**: high
- **CWE**: CWE-476
- **Location**: `src/unqlite.c:20175 GenStateEmitExprCode`

**Exploitation.** Confirmed null-pointer dereference in the bytecode emitter, reachable with malformed sprintf()/format expression scripts; deterministic crash (DoS) of unqlite_compile.

---

## Finding 5: Null pointer dereference in jx9CompileForeach()

- **Severity**: high
- **CWE**: CWE-476
- **Location**: `src/unqlite.c:18920/18944 jx9CompileForeach`

**Exploitation.** Confirmed null-pointer dereference: jx9VmPopInstr() returns NULL on a malformed foreach header and the compiler dereferences pInstr->p3 without a check; deterministic crash (DoS) of unqlite_compile.

---

## Finding 6: Heap buffer overflow in jx9_value_is_string()

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/unqlite.c:8608 jx9_value_is_string`

**Exploitation.** Likely: malformed sprintf() arguments underflow the operand stack and read a jx9_value outside the allocation; script-controlled. Adjacent heap contents determine the flags read, enabling type confusion / memory corruption.

---

## Finding 7: Heap buffer overflow in jx9CompileIf()

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/unqlite.c:19046 jx9CompileIf`

**Exploitation.** Likely: attacker-controlled Jx9 script with unbalanced parentheses in an if/elseif condition makes the compiler read token metadata past the end of the token array; contents of adjacent heap influence the parse and can lead to further memory-safety violations. Deterministic crash (DoS) of unqlite_compile.

---

## Finding 8: Heap buffer overflow in jx9MemObjAdd()

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `src/unqlite.c:31777 jx9MemObjAdd`

**Exploitation.** Likely: malformed compiled script underflows the operand stack during an overloaded + operation and reads jx9_value metadata outside the allocation; attacker-controlled heap layout can drive type confusion. Deterministic crash (DoS).

---

## Finding 9: Undefined behavior signed shift overflow in IntHash()

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/unqlite.c:22151 IntHash`

**Exploitation.** UB only: a script-controlled huge array/hashmap subscript causes a signed 64-bit left-shift overflow in the integer hash. No memory corruption observed beyond the UB, but the resulting bucket index is undefined and can mis-direct lookups (data corruption / inconsistent state); the sanitizer build traps (SIGILL).

---

## Finding 10: Undefined behavior signed integer overflow in jx9InputFormat()

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/unqlite.c:12290 jx9InputFormat`

**Exploitation.** UB only: script-controlled width digits in a sprintf()/printf() format string overflow the signed int width accumulator. No immediate memory corruption, but the overflowed width is undefined and can produce incorrect bounds/formatting decisions; the sanitizer build traps (SIGILL).

---

## Finding 11: Undefined behavior signed integer overflow in SyHexStrToInt64()

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/unqlite.c:28256 SyHexStrToInt64`

**Exploitation.** UB only: a long script-controlled hexadecimal literal/number overflows the signed 64-bit accumulator during conversion. No memory corruption observed; the resulting value is undefined (data corruption) and the sanitizer build traps (SIGILL).

---

## Finding 12: Undefined behavior shift exponent too large in VmByteCodeExec()

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `src/unqlite.c:44470 VmByteCodeExec`

**Exploitation.** UB only: a script-controlled shift count reaches the VM SHL handler without masking/validation. The result is undefined and differs across compilers/architectures; the recovering build continues into an unbounded VM loop (timeout), while the trap build aborts (SIGILL).

---
