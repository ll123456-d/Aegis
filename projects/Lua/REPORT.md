# Lua 5.4.4

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-122 (heap buffer overflow), CWE-125 (mainly out-of-bounds read, accompanied by CWE-416 UAF and CWE-787 loadDebug out-of-bounds write), CWE-758 (Reliance on Undefined Behavior), CWE-770 (Unrestricted Resource Allocation)
**Upstream report**: (withheld for double-blind review)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: luaU_undump lacks operand validation; luaV_execute crashes on malformed bytecode (heap OOB read/write, use-after-free, SEGV)

- **Severity**: high
- **CWE**: CWE-125 (mainly out-of-bounds read, accompanied by CWE-416 UAF and CWE-787 loadDebug out-of-bounds write)
- **Location**: `lvm.c luaV_execute (lvm.c:1445 OP_LOADK and 38 other places) / lvm.c:644 luaV_concat / lundump.c:252 loadDebug`

**Root cause.** When luaU_undump deserializes a precompiled chunk it reads the instruction array f->code via loadInt but performs no bounds checking on the instruction operands (constant index GETARG_Bx/Ax, register number, upvalue index GETARG_B, jump offset sBx). After a successful undump the harness calls lua_pcall to execute the chunk, and luaV_execute dereferences those out-of-range operands against the code/constant table k/upvals array/Lua stack: OP_LOADK reads 4 bytes past the 4-byte code array via k+GETARG_Bx; OP_GETUPVAL/OP_SETUPVAL index cl->upvals out of bounds causing a use-after-free (reading a freed hash-table node); luaV_concat reads past the stack by an attacker-chosen index; and loadDebug writes f->upvalues[i].name out of bounds using an independently-loaded count n. A single malformed .luac of a few dozen bytes triggers it reliably.

**Impact.** Any endpoint that accepts untrusted Lua bytecode (games, Redis, Wireshark, NGINX and other embedded-Lua applications, sandboxes that load network bytecode via luaL_loadbufferx) can be crashed by a single small file (DoS). OP_LOADK-class out-of-bounds reads can leak adjacent heap-object contents (info leak); the loadDebug out-of-bounds write corrupts TString* pointers of neighboring heap objects (memory corruption with a write primitive that could, with heap-layout control, escalate toward code execution — though Lua's GC and heap layout make practical RCE non-trivial).

**Remediation.** Validate at load time in luaU_undump: after loadCode, walk every instruction and reject if OP_LOADK/OP_LOADKX constant index Bx/Ax >= nk, GET/SETUPVAL index B >= nupvalues, or register references >= maxstacksize; the loadDebug upvalue-name count must equal the sizeupvalues set by loadUpvalues (or be rejected). Also cap all loadSize/loadInt counts (e.g. relative to input size or a sane limit) to keep allocation bounded.

**Exploitation.** The attacker fully controls the instruction stream and constant table. Exploit chain: (1) craft a valid chunk and set an OP_LOADK's Bx far beyond the constant-table length (the POCs here set 1 constant and a Bx pointing past it); undump accepts it; (2) on lua_pcall, luaV_execute at lvm.c:1445 does k+GETARG_Bx(i), an out-of-bounds 4-byte read written back into a register — ASAN aborts instantly, and a plain official gcc build also segfaults (exit 139), proving real reachability; (3) OP_GETUPVAL/OP_SETUPVAL variants treat cl->upvals[OOB B] as an UpVal* and dereference arbitrary heap addresses (POC id:000016 is a UAF reading a freed 768-byte hash node); (4) the loadDebug variant (id:000066) writes an 8-byte name pointer past f->upvalues during undump, which — with heap grooming — can plant a TString* pointing at attacker-controlled data into an adjacent object, a write primitive. Honest assessment: stable crash (DoS) on stock builds; OOB reads leak adjacent heap data; full RCE requires heap feng-shui plus GC bypass and was not demonstrated, so this is conservatively DoS + info leak + potential memory corruption.

---

## Finding 2: luaU_undump does not validate numparams<=maxstacksize; luaD_precall fills args past the Lua stack (heap OOB write)

- **Severity**: high
- **CWE**: CWE-122 (heap buffer overflow)
- **Location**: `ldo.c:558 / ldo.c:523 luaD_precall`

**Root cause.** undump loads numparams and maxstacksize as two independent byte fields without checking numparams<=maxstacksize. When lua_pcall calls the function, luaD_precall reserves only maxstacksize slots (checkstackGCp(L, fsize)) and then the argument-completion loop `for(;narg<nfixparams;narg++) setnilvalue(s2v(L->top++))` writes numparams arguments. With numparams=131 (0x83) and maxstacksize=1 (0x01) the loop writes past the 720-byte heap-allocated Lua stack; ASAN catches a WRITE of size 1 8 bytes past the stack region.

**Impact.** Any process executing the malformed chunk corrupts heap objects immediately after the Lua stack at call time — a reliable crash (DoS). The out-of-bounds write lands in adjacent heap memory after the stack array; with controlled heap layout it can overwrite neighboring object headers/data, offering memory-corruption escalation potential (bounded by allocator layout).

**Remediation.** In loadFunction (lundump.c) validate p->numparams <= p->maxstacksize and reject otherwise; or in luaD_precall's LUA_VLCL branch reserve stack for nfixparams+narg (checkstackGCp(L, nfixparams+narg)) instead of only maxstacksize.

**Exploitation.** The attacker controls the mainfunction numparams (0x83=131) and maxstacksize (0x01=1) fields; a 50-byte POC suffices. Steps: (1) craft a valid chunk header passing checkHeader; (2) set numparams=131, maxstacksize=1; (3) luaL_loadbufferx succeeds and lua_pcall triggers luaD_precall's argument-completion loop, writing nil TValues past the stack until ASAN's redzone (8 bytes later) aborts. On a non-ASAN build the loop keeps zeroing adjacent heap blocks. Because the written value is a fixed nil (tt=0, value=0), corruption is a zeroing primitive that can crash later GC/object access; enlarging numparams extends the overwrite span. Honest assessment: reliable DoS; in multi-tenant server scenarios a single malicious chunk can crash the parsing process remotely; escalation to RCE would require turning the nil-write into a controlled pointer/length write, which is not demonstrated.

---

## Finding 3: loadStringN accepts unbounded string lengths; malformed bytecode triggers gigantic allocation / out-of-memory DoS

- **Severity**: medium
- **CWE**: CWE-770 (Unrestricted Resource Allocation)
- **Location**: `lundump.c:122 loadStringN -> lstring.c luaS_createlngstrobj -> lmem.c:192 luaM_malloc_`

**Root cause.** loadStringN reads the string length with `size_t size = loadSize(S)` (loadUnsigned(S, ~(size_t)0), unbounded) and, if size>LUAI_MAXSHORTLEN, directly calls luaS_createlngstrobj(L, size) to allocate that many bytes. Encoding the source length as 0x1fffff0000099 (~2^53) or 0x1cf9e5e5d007d makes ASAN abort with allocation-size-too-big (exceeds the 0x10000000000 limit); encoding 0x470000018 (≈18 GB) makes the allocator actually attempt the allocation and die with out-of-memory. Neither path compares the length against any cap or the remaining input size.

**Impact.** A few dozen bytes of malicious chunk makes the Lua process request allocations up to ~2^53 bytes or ~18 GB — ASAN aborts immediately; on stock builds realloc fails -> luaM_error / out-of-memory, or the Linux OOM-killer kills the process. Pure resource-exhaustion DoS, ideal for remotely taking down services that parse untrusted bytecode; no data corruption.

**Remediation.** Cap size in loadStringN against a sane bound (remaining input size, or a constant tied to the chunk size); pass an explicit limit to the length loadUnsigned (loadSize(S, max)).

**Exploitation.** The attacker controls the source string length field (first item of loadFunction). Steps: (1) craft a valid 0x1bLua header passing checkHeader; (2) write 0x1fffff0000099 into the source length (the flip32 POC does this by flipping bytes 31-34 of a valid chunk to 0xff7f7f7f); (3) loadStringN takes the long-string branch and luaS_createlngstrobj requests a gigantic allocation -> ASAN abort / realloc failure on stock builds. Zero-cost, no-privilege, pure remote DoS with a 50-byte file; smaller values such as 0x470000018 (~18 GB) trigger a real OOM that may also pressure co-tenants on the host.

---

## Finding 4: Malformed bytecode triggers undefined behavior in VM/undump (OOB array index, type mismatch, oversized shift); UBSAN traps as SIGILL

- **Severity**: medium
- **CWE**: CWE-758 (Reliance on Undefined Behavior)
- **Location**: `lvm.c luaV_execute / ltm.c luaV_equalobj / lundump.c loadFunction / ltable.c`

**Root cause.** Malformed bytecode makes the VM and undump perform C undefined behavior: luaV_execute indexes arrays out of bounds, luaV_equalobj performs an operation on mismatched types, and ltable.c uses an oversized shift exponent. Because the build uses -fno-sanitize-recover=all, UBSAN traps immediately as SIGILL. The UB shares the same root source as vuln-1 (unvalidated operands) and lets the compiler's assumptions under UB be exploited for data corruption / OOB access.

**Impact.** The UB detected by UBSAN is itself a vulnerability: behavior becomes unpredictable and may manifest as data corruption, out-of-bounds access, crashes, or outputs inconsistent with compiler assumptions. Under the -fno-sanitize-recover=all build, a single malformed chunk SIGILLs the process (DoS). As the same-source manifestation as the ASAN memory errors in vuln-1, these UB points are signals of the more severe memory corruption.

**Remediation.** Fixing vuln-1's root cause (comprehensive operand/count validation in undump) eliminates most of this UB; additionally audit the type-dispatch tables in ltm.c/lvm.c and the shift logic in ltable.c so indices/shift amounts are input-bounded; at build time, prefer UBSAN recovery over trap so fuzzing can continue past one occurrence.

**Exploitation.** The attacker crafts malformed operands exactly as in vuln-1: POC id:000000,sig:04 embeds string.format-related constants to trigger an OOB array index in luaV_execute; id:000050 triggers a type mismatch in luaV_equalobj (invalid tt in a comparison); id:000051 triggers an oversized shift exponent in ltable.c. Steps: (1) provide the malformed bytecode; (2) the load/execute path reaches the UB site; (3) under -fno-sanitize-recover=all the process SIGILLs. Because UB itself is compiler-exploitable (e.g. broken branch assumptions, wrapping pointer arithmetic), the same input on a UBSAN-disabled production build may yield memory corruption different from the debug build — honest assessment: directly observed impact is DoS; semantically UB is an entry point toward memory-safety flaws.

---
