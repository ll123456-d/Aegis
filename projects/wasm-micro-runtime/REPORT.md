# WAMR

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-758
**Upstream report**: [#5156](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5156), [#5157](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5157), [#5158](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5158), [#5159](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5159), [#5160](https://github.com/wasm-micro-runtime/wasm-micro-runtime/issues/5160)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: WAMR AOT loader: out-of-bounds heap read while validating the symbol table (AOT relocation section)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `core/iwasm/aot/aot_loader.c:3531 in validate_symbol_table() (reached from load_relocation_section() aot_loader.c:3571)`

**Root cause.** In load_relocation_section() the end pointer of the symbol-string blob is computed as symbol_buf_end = symbol_buf + total_string_len, where total_string_len is read straight from the untrusted AOT file with read_uint32() and is NEVER clamped to the real end of the module buffer. validate_symbol_table() then performs its read_uint16()/CHECK_BUF bounds checks only against this fabricated symbol_buf_end, so it happily reads a uint16 past the actual heap allocation that holds the attacker-supplied module. There is no check that symbol_buf + total_string_len <= the true section/module end.

**Impact.** A remote attacker who can submit an AOT bytecode blob (any caller of the public wasm_runtime_load() with AOT magic '\0aot') can force the loader to read attacker-chosen offsets past the end of the heap buffer. This is an out-of-bounds heap read of at least 2 bytes with a file-controlled offset; it crashes the loader process (denial of service) and can disclose adjacent heap bytes (information leak into later error paths / parsed symbol names). Reachable pre-instantiation, i.e. the module is never even executed.

**Remediation.** Before calling validate_symbol_table(), validate the claimed string-blob length against the real buffer: e.g. `if (total_string_len == 0 || (uint64)(buf_end - symbol_buf) < (uint64)total_string_len) { set_error_buf("invalid symbol string length"); goto fail; }`. More generally, all length fields read from the AOT file must be checked to fit inside the remaining section (buf_end - buf) before they are used to form pointers; validate_symbol_table() must bounds-check against the true section end rather than a length field taken from the input.

**Exploitation.** Attacker controls: the entire AOT file buffer passed to wasm_runtime_load() (e.g. an uploaded .aot module, or AOT bytecode delivered to an embedded WAMR that accepts remote modules).

Reachability / steps:
1. Craft a buffer whose first 4 bytes are the AOT magic '\x00aot' so get_package_type() selects the AOT loader (aot_load_from_aot_file).
2. Provide an AOT header and a relocation section whose symbol_count/total_string_len fields are internally consistent enough to pass the earlier read_uint32()/CHECK_BUF checks of load_relocation_section().
3. Set the relocation section's total_string_len large enough that symbol_buf + total_string_len points beyond the end of the module heap buffer; symbol_buf_end is fabricated with no clamp.
4. validate_symbol_table() iterates symbol_count times; each iteration calls read_uint16() which (after align_ptr) does CHECK_BUF(p, symbol_buf_end, 2) and then dereferences p. Because the bound is the fabricated pointer, the dereference lands >= 1 byte past the real allocation -> ASAN heap-buffer-overflow (READ of size 2, '0 bytes after N-byte region').

Concrete POC (this report): the 222-byte blob id_0003_9e7eda048cbf.bin (ANSI-C escaped, first bytes):
  "\x00aot\x06\x00\x00\x00\x00\x00\x00\x000\x00\x00\x00\x02\x00\x00\x00\x04\x00>\x00" ...
Running the reconstructed fuzzer on it yields:
  ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 2 ...
  #0 validate_symbol_table aot_loader.c:3531  #1 load_relocation_section aot_loader.c:3571
  0x...  is located 0 bytes after 222-byte region

Practical impact / honesty about RCE: this is a genuine, deterministic memory-safety bug but it is an out-of-bounds READ (not a write). On the target it gives reliable denial-of-service (process abort under ASAN, or a wild read of up to the crafted offset in a non-instrumented build) and a bounded information-disclosure primitive (heap bytes get consumed as symbol strings and can surface in error messages / subsequent parsing). It does not directly give control-flow hijack; turning it into code execution would require a follow-on write primitive, which this bug alone does not provide. Severity is therefore 'high' for availability + info-leak, not a proven RCE.

---

## Finding 2: WAMR fast interpreter: misaligned store of a host pointer (STORE_PTR / void*) while emitting bytecode

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `core/iwasm/interpreter/wasm_loader.c:9676 in wasm_loader_emit_ptr() (called from wasm_loader_prepare_bytecode)`

**Root cause.** The fast-interpreter bytecode emitter stores host pointers at offsets inside the compiled-code buffer that are not 8-byte aligned. wasm_loader_emit_ptr() does STORE_PTR(ctx->p_code_compiled, value), and ctx->p_code_compiled advances by earlier variable-length stores (e.g. a single uint8 opcode), so the next pointer store can land on an address that is not a multiple of 8. The alignment guard (bh_assert) is compiled out because WASM_CPU_SUPPORTS_UNALIGNED_ADDR_ACCESS == 1 on x86_64 (core/config.h:273). Storing a pointer through a misaligned address is undefined behavior per C11 6.3.2.3; UBSAN flags it, but on x86_64 the hardware supports the unaligned store, so there is no memory corruption on the target platform.

**Impact.** On x86_64 the unaligned store is architecturally supported and produces no corruption; the practical impact is limited to a UBSAN abort (SIGILL, exit 132) in the instrumented build. The real risk is portability/robustness: on strict-alignment architectures (or if the alignment guards are re-enabled) this class of store can fault, and relying on undefined behavior is a latent correctness risk. Classified 'low'.

**Remediation.** Emit host-pointer/word stores through memcpy() (or an explicitly unaligned write helper such as STORE_PTR via memcpy) instead of a plain pointer dereference, or ensure ctx->p_code_compiled is advanced with the same padding rule used by the reader. Alternatively keep the bh_assert alignment guards active so a mis-advance is caught. Using memcpy()/put_unaligned() removes the UB while generating identical code on x86_64.

**Exploitation.** Attacker controls: the WASM module bytes parsed by wasm_loader (any caller of the public wasm_runtime_load() on a buffer starting with the WASM magic '\0asm').

Chain: the attacker supplies a valid module header + a code section whose body contains an opcode sequence that makes the fast-interpreter emitter advance p_code_compiled by an odd number of bytes before a pointer-sized (STORE_PTR) emit. Steps:
1. Build a minimal module: magic '\0asm' + version, type section, function section, code section.
2. Put a bytecode body in the code section that triggers a sequence of local/br/ref ops causing an unaligned emit offset before wasm_loader_emit_ptr().
3. wasm_runtime_load() -> wasm_loader_load -> prepare_bytecode -> emit_ptr -> STORE_PTR at an address not multiple of 8 -> UBSAN 'store to misaligned address ... for type void *'.

Exploit code / PoC: the 218-byte module id_0008_d9888fd61703.bin (hex embedded in trigger_paths, starts 00 61 73 6d 01 00 00 00 ...) reproduces it. Reproducer:
  printf '<hex>' | xxd -r -p > poc.bin && ./wasm_runtime_load_repro poc.bin

Honesty about impact: this is NOT a memory-corruption primitive on x86_64 - the store is unaligned but in-bounds and hardware-supported, so there is no exploitable crash or control-flow effect beyond the sanitizer trap (DoS in UBSAN-instrumented builds). The value of the finding is correctness/UB, not a working exploit.

---

## Finding 3: WAMR fast interpreter: misaligned uint16 store while emitting frame-offset metadata (STORE_U16)

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `core/iwasm/common/wasm_runtime_common.h:68 (STORE_U16) inlined into wasm_loader_emit_int16 (wasm_loader.c:9638), called from wasm_loader_push_frame_offset (wasm_loader.c:9993)`

**Root cause.** STORE_U16(addr, value) performs *(uint16_t *)addr = value through a plain pointer. While the fast interpreter pushes/pops frame reference offsets it advances the code pointer by odd amounts (and by 1-byte emits on strict-alignment targets), so the following uint16 store can land on an odd address. The bh_assert alignment guard is compiled out because WASM_CPU_SUPPORTS_UNALIGNED_ADDR_ACCESS == 1 on x86_64 (core/config.h:273). Misaligned access is UB per the C standard.

**Impact.** No memory corruption on x86_64 (unaligned stores are hardware-supported and in-bounds). Practical impact is a UBSAN trap (SIGILL / exit 132) in instrumented builds; portability/robustness risk on strict-alignment targets. Classified 'low'.

**Remediation.** Replace the raw dereference in STORE_U16 (and the other STORE_U* helpers) with memcpy()-based unaligned writes, or keep the alignment guards active; both remove the UB with identical codegen on x86_64.

**Exploitation.** Attacker controls the WASM module bytes parsed by the interpreter loader. By placing an opcode sequence that triggers wasm_loader_push_frame_offset()/push_pop_frame_ref_offset() the emitter writes frame-offset uint16 metadata at an unaligned offset inside the compiled-code buffer.

Steps: (1) craft a module with a code section whose body exercises local/ref ops that push frame offsets; (2) wasm_runtime_load() parses it and emits fast-interp code; (3) STORE_U16 at an odd address -> UBSAN 'store to misaligned address ... for type uint16_t'.

Exploit code / PoC: the 218-byte module id_0005_592180e7a880.bin (hex in trigger_paths; starts 00 61 73 6d ...). Reproducer as in reproducer_command.

Honesty: this is UB only, not a memory-safety or control-flow primitive on x86_64; the observable effect is a sanitizer abort (DoS in UBSAN builds), not a working exploit.

---

## Finding 4: WAMR AOT loader: misaligned uint64 store while emitting x86_64 PLT stubs (init_plt_table)

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `core/iwasm/aot/arch/aot_reloc_x86_64.c:88 in init_plt_table(), called from load_text_section (aot_loader.c:2771)`

**Root cause.** init_plt_table() builds an executable x86_64 PLT by writing the instruction 'mov imm64, rax' (bytes 48 B8 <8-byte imm>) into each PLT entry. The 8-byte immediate is stored with *(uint64 *)p where p = plt + 2 (after the two opcode bytes), i.e. at an offset of 2 bytes from the entry start. When the PLT item size / entry base is not 8-byte aligned this is a misaligned 8-byte store. Intentional code emission on x86_64, UB per the C standard.

**Impact.** No memory corruption on x86_64: the store is in-bounds and hardware-supported; only UBSAN flags it (trap -> SIGILL / exit 132 in instrumented builds). Portability/robustness concern; classified 'low'.

**Remediation.** Write the PLT immediate with memcpy()/an unaligned write helper instead of *(uint64 *)p, or align each PLT entry so p is 8-byte aligned. memcpy() removes the UB with identical codegen on x86_64.

**Exploitation.** Attacker controls the AOT buffer passed to wasm_runtime_load() (magic '\0aot'). When the AOT loader relocates the text section it calls init_plt_table(), which unaligned-stores 8-byte immediates while synthesising PLT stubs.

Steps: (1) craft an AOT file with a text/relocation section that triggers text-section loading and PLT initialisation; (2) aot_load_from_aot_file -> load_text_section -> init_plt_table; (3) the 'mov imm64,rax' immediate store lands at plt+2 (misaligned) -> UBSAN 'store to misaligned address ... for type uint64'.

Exploit code / PoC: the 196-byte AOT blob id_0001_7cc24a405fcf.bin (hex in trigger_paths; starts 00 61 6f 74 06 ...). Reproducer as in reproducer_command.

Honesty: like the other UBSAN findings this is undefined behavior only. The store is in-bounds on x86_64, so there is no corruption, no info leak and no RCE; the only observable effect is a sanitizer abort (DoS in instrumented builds). It matters for portability to strict-alignment architectures.

---

## Finding 5: WAMR fast interpreter: misaligned uint32 store while emitting branch info (STORE_U32)

- **Severity**: low
- **CWE**: CWE-758
- **Location**: `core/iwasm/common/wasm_runtime_common.h:63 (STORE_U32) inlined into wasm_loader_emit_uint32 (wasm_loader.c:9620), via wasm_loader_emit_br_info <- wasm_loader_check_br (wasm_loader.c:11214)`

**Root cause.** STORE_U32(addr, value) performs *(uint32_t *)addr = value through a plain pointer. While emitting fast-interpreter branch info the code pointer is advanced by odd amounts, so the uint32 store of branch metadata can land on an address that is not 4-byte aligned. The alignment bh_assert guard is compiled out because WASM_CPU_SUPPORTS_UNALIGNED_ADDR_ACCESS == 1 on x86_64 (core/config.h:273). Misaligned access is UB per the C standard.

**Impact.** No memory corruption on x86_64 (unaligned store is in-bounds and hardware-supported). Observable effect is a UBSAN trap (SIGILL / exit 132) in instrumented builds; portability/robustness risk. Classified 'low'.

**Remediation.** Use a memcpy()-based unaligned store in STORE_U32 (and the other STORE_U* helpers), or re-enable the alignment guard so a mis-advance is asserted. Removes the UB with identical x86_64 codegen.

**Exploitation.** Attacker controls the WASM module bytes parsed by the interpreter loader. A code section containing a branch (br/br_if/br_table) whose target processing calls wasm_loader_emit_br_info() forces a uint32 branch-info store at a misaligned offset.

Steps: (1) craft a module whose code body contains branch instructions; (2) during wasm_loader_prepare_bytecode, check_branch_block -> wasm_loader_check_br -> wasm_loader_emit_br_info -> wasm_loader_emit_uint32 -> STORE_U32 at an unaligned address; (3) UBSAN 'store to misaligned address ... for type uint32_t'.

Exploit code / PoC: the 218-byte module id_0053_ce664f3fec74.bin (hex in trigger_paths; starts 00 61 73 6d ...). Reproducer as in reproducer_command.

Honesty: UB only; not a memory-safety or control-flow primitive on x86_64. The observable effect is a sanitizer abort (DoS in UBSAN builds), not a working exploit.

---
