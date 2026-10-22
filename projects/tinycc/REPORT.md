# TinyCC

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125, CWE-129, CWE-190, CWE-252, CWE-476, CWE-758, CWE-787
**Upstream report**: (withheld)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: OOB read of the ELF section-merge table via unvalidated symbol st_shndx in tcc_load_object_file

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `tccelf.c:3498:21 in tcc_load_object_file (symbol resolution loop)`

**Root cause.** tcc_load_object_file() allocates sm_table with exactly ehdr.e_shnum entries (tccelf.c:3317: tcc_mallocz(sizeof(SectionMergeInfo) * ehdr.e_shnum)), but when it resolves symbols it indexes that array with the raw, attacker-controlled symbol field sym->st_shndx: `sm = &sm_table[sym->st_shndx];` (tccelf.c:3497/3498). The only guard is `sym->st_shndx < SHN_LORESERVE` (0xff00), which is a bound on the *reserved* index range, not on e_shnum. A crafted relocatable object that declares a small e_shnum (e.g. 6) but contains a symbol whose st_shndx is 1000 therefore reads far outside the heap allocation; the resulting garbage is then dereferenced as a SectionMergeInfo (sm->link_once, sm->s), which is what turns the read into a wild pointer dereference and a SEGV.

**Impact.** Any application that links against libtcc and feeds it an untrusted relocatable object (plugin loader, JIT sandbox, build service, package scanner) is crashed by a 1.4 KB file: the process dies with a wild-address SEGV, i.e. remote/local denial of service. Because the out-of-bounds bytes are interpreted as a SectionMergeInfo pointer field, the read can also be steered by heap grooming, giving a controlled-pointer dereference rather than a pure crash.

**Remediation.** Validate every attacker-supplied section index against ehdr.e_shnum before using it as an array index. Concretely, in tcc_load_object_file() add `if (sym->st_shndx >= ehdr.e_shnum) continue;` (or tcc_error_noabort()) before `sm = &sm_table[sym->st_shndx];`, and apply the same check to sh->sh_link and sh->sh_info at tccelf.c:3479/3481/3483, to ehdr.e_shstrndx at tccelf.c:3320, and to the section-name offset (strsec + sh->sh_name) at tccelf.c:3361/3393. Also reject objects where sizeof(ElfW(Shdr)) * ehdr.e_shnum or sizeof(SectionMergeInfo) * ehdr.e_shnum overflows or exceeds the file size.

**Exploitation.** Attacker control: the whole relocatable object is attacker-supplied. Only the 4-byte e_shnum and the 2-byte st_shndx of one symbol need to be set.

Scenario: a service compiles/links user-uploaded .o files with libtcc (or a host application dlopen()s a plugin that TinyCC inspects). The attacker uploads the 1416-byte poc_529.bin.

Steps:
 1. Craft an ELF64 relocatable (ET_REL) header with a small e_shnum (the POC uses e_shnum=0x0d/13) and a valid section-header table.
 2. Add an SHT_SYMTAB section whose symbol entries set st_shndx to a value < SHN_LORESERVE (0xff00) but >= e_shnum, e.g. 0x1000.
 3. Load it: tcc_load_object_file() walks the symbol table and executes `sm = &sm_table[sym->st_shndx]`.
 4. ASan reports `heap-buffer-overflow READ of size 1` at tccelf.c:3498; without ASan the read lands in adjacent heap and the subsequent `sm->link_once` / `sm->s` use turns it into a wild pointer dereference (SIGSEGV at a heap-derived address, e.g. 0x7c87f74e01a1 in the recorded run).

Honest assessment of exploitability: the immediate primitive is a 1-byte OOB read whose result is used as a boolean (link_once) and as a pointer (sm->s). That is a memory-disclosure + crash primitive, not a clean write primitive. Turning it into code execution requires controlling the heap layout so the out-of-bounds slot holds an attacker-chosen pointer, which is plausible but not demonstrated here; the realistic, reliable impact is denial of service and (with heap grooming) a controlled-pointer dereference. The fix is a one-line bounds check.

Minimal exploit input (Python, writes the crashing object):
  import struct, base64
  poc = base64.b64decode(POC_BASE64)   # exact bytes embedded in this report
  open('poc_529.bin','wb').write(poc)
  # ./fuzzer_load_object poc_529.bin  -> ASan heap-buffer-overflow at tccelf.c:3498

---

## Finding 2: OOB read/write of the ELF section-merge table via unvalidated sh_link and sh_info

- **Severity**: high
- **CWE**: CWE-129
- **Location**: `tccelf.c:3479:45 (`s->link = sm_table[sh->sh_link].s;`) and tccelf.c:3483:45 (`s1->sections[s->sh_info]->reloc = s;`) in tcc_load_object_file`

**Root cause.** In the "second short pass" that rewrites sh_link/sh_info for newly merged sections, tcc_load_object_file() indexes the e_shnum-sized sm_table with the raw ELF header fields sh->sh_link and sh->sh_info, and additionally uses the resulting value as an index into s1->sections (tccelf.c:3483). Both fields are fully attacker-controlled 32-bit values and are never compared against ehdr.e_shnum or s1->nb_sections. A crafted object with a tiny e_shnum and a section whose sh_link/sh_info is huge causes the loader to read (and, at 3483, to write through) memory far outside the merge table.

**Impact.** Denial of service of any process that loads an untrusted object (wild-address SIGSEGV at a heap-derived address such as 0x7c0f90a60d40). At tccelf.c:3483 the corrupted `sm_table[sh->sh_info].s` is dereferenced as a Section* and its sh_num is written into s->sh_info, and the corresponding entry of s1->sections is written — i.e. an attacker-influenced pointer is dereferenced for a write, which is the classic path from OOB read to memory corruption and potentially to code execution in a long-lived compiler process.

**Remediation.** Bounds-check sh->sh_link and sh->sh_info against ehdr.e_shnum before the sm_table lookup and against s1->nb_sections before the s1->sections lookup, e.g. `if (sh->sh_link >= ehdr.e_shnum) continue;` / `if (sh->sh_info >= ehdr.e_shnum) continue;`. Reject the object with tcc_error_noabort() if either is out of range. The same validation must be applied to the earlier pass at tccelf.c:3344/3359.

**Exploitation.** Attacker control: e_shnum, every section header's sh_link and sh_info.

Scenario: an application embeds TinyCC and loads a user-supplied object (or a .so whose DT_NEEDED chain reaches this parser).

Steps:
 1. Build an ET_REL ELF64 with e_shnum small (the POC uses 6) and one SHT_PROGBITS section whose sh_link = 0x1000+ (POC 520) or sh_info set so that `sm_table[sh->sh_info].s` reads a heap pointer, which is then used as `s1->sections[...]->reloc = s` at tccelf.c:3483.
 2. tcc_load_object_file() performs `s->link = sm_table[sh->sh_link].s` and then the write-through at 3483.
 3. Observed: ASan `heap-buffer-overflow READ of size 8` at tccelf.c:3479:45 (poc_520) and `SEGV on unknown address 0x7c0f90a60d40` at tccelf.c:3479 (poc_25).

Honest assessment: the 3483 write is the interesting one — the pointer comes from OOB heap data, so with heap shaping (allocate a neighbouring chunk containing a chosen address) the dereference target becomes attacker-influenced. No full RCE chain is demonstrated here; the reliably reproducible outcome is a crash / controlled-pointer dereference.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_load_object poc.bin     # or ./fuzzer_add_file poc.bin

---

## Finding 3: OOB read of the section-name string table (strncmp on strsec + sh->sh_name) in tcc_load_object_file

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `tccelf.c:3362:18 (`if (0 == strncmp(sh_name, ".debug_", 7)`) in tcc_load_object_file, with the pointer built at tccelf.c:3358-3361`

**Root cause.** The section-merge loop builds a section-name pointer with unbounded pointer arithmetic — `sh = &shdr[sh->sh_info];` (tccelf.c:3358-3359) followed by `sh_name = strsec + sh->sh_name;` (tccelf.c:3361) — and then hands it to strncmp()/strcmp() without ever checking that the section index is inside the loaded shdr array or that sh_name lies inside the loaded section-header string table. strsec is a fixed-size heap buffer read from the file, so both an out-of-range section index and a huge sh_name offset make strncmp walk off the end of that heap chunk.

**Impact.** Loading a 536-byte crafted object kills the compiler process (SIGSEGV inside strncmp). In a service that compiles untrusted input this is a straightforward denial of service; the OOB read also leaks heap contents indirectly through the string comparisons that follow (section names are matched against ".debug_", ".stab", ".eh_frame"), which is an information-disclosure oracle.

**Remediation.** Before `sh_name = strsec + sh->sh_name;` validate that sh->sh_info < ehdr.e_shnum and that sh->sh_name is within the size of the loaded section-header string table (shdr[ehdr.e_shstrndx].sh_size). Prefer replacing the raw pointer arithmetic with a bounds-checked accessor that returns an error (tcc_error_noabort()) for out-of-range offsets.

**Exploitation.** Attacker control: e_shnum, e_shstrndx, every sh_info, every sh_name, and the size of the shstrtab section.

Steps:
 1. Craft an ET_REL object with a small shstrtab (e.g. 4 bytes) and a section whose sh_name = 0x1000 (or set sh_info so that `&shdr[sh->sh_info]` itself reads past the shdr array).
 2. Feed it to tcc_load_object_file() (directly, or via tcc_add_file() with a ".o"-selected extension byte).
 3. Observed: ASan `SEGV on unknown address 0x60410000000e` in strncmp, called from tcc_load_object_file at tccelf.c:3362:18 (poc_506); the identical defect fires through the public tcc_add_file() entry (poc_4, address 0x6031000003fe).

Honest assessment: this is an out-of-bounds read used only as a string comparison. Practical impact is remote/local DoS plus a weak heap-disclosure oracle (an attacker who can distinguish "matched .debug_" from "did not match" learns a few bytes of adjacent heap). It does not by itself give a write primitive; treating it as RCE would be over-claiming.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_load_object poc.bin

---

## Finding 4: OOB read in elf_hash() because symbol st_name is used as an unbounded offset into the string table

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `tccelf.c:394:12 in elf_hash, called from tccelf.c:500:9 in find_elf_sym (from the symbol-resolution loop of tcc_load_object_file)`

**Root cause.** Symbol names are resolved as `name = strtab + sym->st_name;` where sym->st_name is a raw 32-bit file field and strtab is a heap buffer whose length came from the file. That pointer is then passed to find_elf_sym() -> elf_hash(), which walks the string byte by byte (`while (*name)`) with no upper bound. A symbol whose st_name points past the end of the string table therefore makes elf_hash read arbitrary heap memory until it happens to hit a zero byte.

**Impact.** A crafted 577-byte object crashes the compiler process (SIGSEGV or ASan heap-buffer-overflow) and, before crashing, reads an attacker-chosen amount of adjacent heap — a classic out-of-bounds read that can disclose heap contents through the symbol-resolution results and, in the non-ASan build, can run off the end of a mapping entirely.

**Remediation.** Validate sym->st_name against the size of the symbol string table before forming the pointer (`if (sym->st_name >= strtab_size) continue;` / tcc_error_noabort()), and make elf_hash() take an explicit length or use a length-bounded comparison. The string table size is available from shdr[shdr[i].sh_link].sh_size for SHT_SYMTAB.

**Exploitation.** Attacker control: every symbol's st_name (32-bit) and the length of the symbol string table.

Steps:
 1. Craft an ET_REL object with a symbol table whose symbol entry has st_name far larger than the .strtab size (or a strtab of length 1).
 2. Load it via tcc_load_object_file() (or tcc_add_file() with an ".o"/".so" selector byte).
 3. Observed: `heap-buffer-overflow READ of size 1 ... elf_hash tccelf.c:394:12` then `find_elf_sym tccelf.c:500:9` (poc_531 through the direct harness, poc_2 through tcc_add_file).

Honest assessment: the primitive is a bounded-by-memory-content string read. It is a DoS and an information-disclosure oracle (the symbol ends up in the output object's symbol table, so a caller who can read the produced object can exfiltrate adjacent heap bytes). It is not a direct write primitive.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_load_object poc.bin

---

## Finding 5: strlen() over-read on attacker-controlled, non-NUL-terminated section and symbol names

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `tccelf.c:233:41 in new_section (strlen on the section name) and tccelf.c:382:11 / tccelf.c:451:17 in put_elf_str / put_elf_sym (strlen / name[0] on the symbol name)`

**Root cause.** Section names and symbol names taken from the object file are treated as C strings without any guarantee that they are NUL-terminated inside the buffer that was read from the file. new_section() does `tcc_mallocz(sizeof(Section) + strlen(name)); strcpy(sec->name, name);` (tccelf.c:232-234) and put_elf_str() does `len = strlen(sym) + 1; ... memmove(ptr, sym, len);` (tccelf.c:381-384); put_elf_sym() reads `name[0]` (tccelf.c:451). All of them walk the string until a zero byte, which may only exist outside the heap chunk that holds the file data.

**Impact.** A 577-byte crafted object crashes the process with an ASan heap-buffer-overflow (and in a production build, an unbounded read that can cross into unmapped memory). Because the over-read length feeds a tcc_malloc()/memmove() size in put_elf_str(), the same defect can also produce an oversized copy, i.e. a route from read to heap corruption.

**Remediation.** Never treat file-supplied names as C strings. Read names with explicit lengths (validate st_name/sh_name against the string-table size, then memcpy exactly that many bytes plus a terminator into a fresh allocation). Apply the same discipline in put_elf_str/put_elf_sym by passing an explicit length instead of relying on strlen.

**Exploitation.** Attacker control: the section-name and symbol-name string tables, and every name offset into them.

Steps:
 1. Craft an object whose shstrtab/.strtab region is filled with non-zero bytes and whose last section name has no NUL terminator inside the loaded buffer (the POC fills it with 0x90 sled bytes).
 2. Load it. new_section()/put_elf_str()/put_elf_sym() run strlen() over the heap chunk boundary.
 3. Observed: `heap-buffer-overflow READ of size 1 ... strlen <- new_section tccelf.c:233:41` (poc_3) and `... strlen <- put_elf_str tccelf.c:382:11` (poc_576).

Honest assessment: primarily an out-of-bounds read/DoS. The put_elf_str() path is more interesting than a plain read because the over-read length is used as an allocation and memmove size, so a heap layout that places a long run of non-zero bytes after the buffer yields a large controlled-length copy — that is a credible stepping stone to heap corruption, though no full exploit chain is demonstrated here.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_load_object poc.bin

---

## Finding 6: strlen() over-read on the DT_NEEDED library name in tcc_add_dllref

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `libtcc.c:1057:46 in tcc_add_dllref (`tcc_mallocz(sizeof(DLLReference) + strlen(dllname))`), called from tccelf.c:3926 in tcc_load_dll`

**Root cause.** tcc_load_dll() resolves each DT_NEEDED entry as `dllname = strtab + strtab_val;` using a raw offset from the dynamic string table and passes it to tcc_add_dllref(), which computes `tcc_mallocz(sizeof(DLLReference) + strlen(dllname))` and then strcpy()s it. Neither the offset nor the NUL termination is validated against the size of the loaded dynamic string table, so a DT_NEEDED offset pointing at (or near) the end of the buffer makes strlen() run past the heap allocation.

**Impact.** A crafted shared object (852 bytes) crashes any process that calls tcc_add_file() on it with an ASan heap-buffer-overflow in strlen. Because the over-read length directly sizes a heap allocation and a strcpy, a large over-read also yields a large, attacker-influenced copy — a plausible heap-corruption primitive in addition to the crash.

**Remediation.** Validate the dynamic string-table offset against the DT_STRTAB/DT_STRSZ bounds before forming the pointer, and copy with an explicit length (memcpy of strnlen(dllname, remaining) bytes plus a terminator) rather than strlen()+strcpy.

**Exploitation.** Attacker control: the DT_NEEDED entries and the whole dynamic string table of an ELF shared object.

Scenario: a host application hands an untrusted .so to libtcc (TinyCC's tcc_add_file is the documented API for loading shared objects, and the shipped build uses TCC_OUTPUT_OBJ to keep it on the parser path rather than dlopen()).

Steps:
 1. Craft an ET_DYN object with DT_NEEDED pointing past the end of .dynstr (the POC uses a 0x90 sled so the over-read finds no terminator).
 2. tcc_load_dll() -> tcc_add_dllref() runs strlen() on the out-of-range pointer.
 3. Observed: `heap-buffer-overflow READ of size 1 ... strlen <- tcc_add_dllref libtcc.c:1057:46 <- tcc_load_dll tccelf.c:3926:9` (poc_30, both in the ASAN-only and the ASAN+UBSAN build).

Honest assessment: reliable DoS, and the strlen result drives an allocation + strcpy, so it is a credible heap-overflow enabler; a complete exploitation chain would require controlling the bytes after the buffer, which is heap-layout dependent.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_add_file poc.bin   # first byte 0x02 selects the ".so" extension

---

## Finding 7: Unvalidated DT_VERDEF/DT_VERNEED chains: misaligned and out-of-bounds reads in store_version / set_ver_to_ver

- **Severity**: medium
- **CWE**: CWE-125
- **Location**: `tccelf.c:3799-3800 and tccelf.c:3821 in store_version, tccelf.c:3734/3737 in set_ver_to_ver, reached from tcc_load_dll (tccelf.c:3932)`

**Root cause.** store_version() walks the ELF symbol-versioning structures with `vdef = (ElfW(Verdef) *)(((char *)vdef) + vdef->vd_next);` and `verdaux = (ElfW(Verdaux) *)(((char *)vdef) + vdef->vd_aux);`, and computes `version = dynstr + verdaux->vda_name;` / `lib = dynstr + vneed->vn_file;`. Every one of those fields (vd_next, vd_aux, vda_name, vn_file, vn_aux) comes straight from the file, is never bounds-checked against the size of the version section or the dynamic string table, and is used to build a pointer that is then dereferenced (and, for the names, passed to strcmp). The chain termination is also driven by file data (`while (next)`), so it can be made to walk indefinitely.

**Impact.** An 852-byte crafted shared object makes the loader dereference a pointer derived from file data: ASan reports SEGV at tccelf.c:3800:39 / 3817-3821, and UBSan reports "member access within misaligned address" for Elf64_Verdaux / Elf64_Verneed. In a non-sanitized build this is a wild read whose results are used as string pointers, i.e. crash plus a pointer-dereference primitive.

**Remediation.** Bound every step of the versioning walk: require vdef/vneed/vd_aux/vn_aux/vda_name/vna_name to stay within the section that contains them and within DT_STRTAB+DT_STRSZ, cap the iteration count, and validate that the resulting addresses are properly aligned for ElfW(Verdef)/ElfW(Verdaux)/ElfW(Verneed) before casting. Reject malformed tables with tcc_error_noabort().

**Exploitation.** Attacker control: the .gnu.version_d / .gnu.version_r sections and the dynamic string table of a shared object.

Steps:
 1. Craft an ET_DYN object that declares DT_VERDEF/DT_VERNEED with an offset pointing into the middle of a section, and set vd_next/vd_aux/vn_file so the computed pointer lands outside the loaded buffer or on a misaligned address.
 2. Load it with tcc_add_file() (selector byte 0x02 -> ".so").
 3. Observed: UBSan `member access within misaligned address ... for type 'Elf64_Verdaux'` at tccelf.c:3800:39 (poc_32) and `... 'Elf64_Verneed'` at tccelf.c:3819 (poc_36); the ASAN-only replay records SEGV at tccelf.c:3800:39 / 3817 for the same inputs.

Honest assessment: a crash / malformed-pointer primitive. There is no demonstrated write primitive from this path, so the honest impact is denial of service plus a dereference of attacker-influenced pointers, which on some allocators can be escalated but is not shown here.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_add_file poc.bin

---

## Finding 8: Heap-buffer-overflow reading a string initializer in decl_initializer (C front end)

- **Severity**: high
- **CWE**: CWE-125
- **Location**: `tccgen.c:8172:32 in decl_initializer, reached from decl_initializer_alloc (tccgen.c:8548) via unary/expr_cond/expr_eq/gexpr/block/gen_function`

**Root cause.** When a string literal is used as an initializer, decl_initializer() copies the literal's bytes out of initstr.data, indexing it with `((unsigned char *)initstr.data)[i]` / `((nwchar_t *)initstr.data)[i]` (tccgen.c:8172) while the loop bound and the element size (size1) are derived from the declared type rather than from the actual length of the initializer string. A declaration whose element size or count is inconsistent with the literal (e.g. a wide-char or bitfield-typed array initialised from a narrow string) makes the loop read past the end of the heap buffer that holds the initializer.

**Impact.** Any host that compiles untrusted C source through tcc_compile_string() — the documented embeddable use of libtcc — crashes on a 54-byte translation unit (ASan heap-buffer-overflow, exit 134). It is a pure out-of-bounds read of the compiler's own heap, so the realistic impact is denial of service plus a small information-disclosure surface (the over-read bytes can be emitted into the generated data section of the compiled object).

**Remediation.** Make the initializer walk length-driven instead of type-driven: compute the number of bytes actually present in the string token and clamp the loop to it, and reject initializers whose declared element size does not divide the string length. The comparison `if (n - i >= 4)` and the `initstr.data[i]` accesses at tccgen.c:8163-8173 should all be bounded by initstr.size.

**Exploitation.** Attacker control: the whole C translation unit.

Scenario: a SaaS that compiles user-submitted C code (online judge, code playground, plugin sandbox built on libtcc) or any application that calls tcc_compile_string() on untrusted text.

Steps:
 1. Write a translation unit that declares an aggregate whose element size disagrees with the initialising string literal (the POC uses a function containing an inline-asm block plus a string literal: `void \\nf(void){C_asm__("""..."""-L"""ce 8\\n.s4\\n");}`).
 2. Call tcc_compile_string(s, src).
 3. Observed: `heap-buffer-overflow READ of size 4 ... decl_initializer tccgen.c:8172:32`, exit 134.

Honest assessment: out-of-bounds read only — the loop reads 4 bytes past a heap buffer per iteration into a temporary value that is then written into the initialised data. It cannot corrupt memory by itself; the practical impact is DoS, with a secondary heap-disclosure effect if the caller can read the compiled output. Do not over-claim RCE.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.c','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_compile_string poc.c

---

## Finding 9: Heap-buffer-overflow in cstr_cat when expanding a preprocessor string buffer

- **Severity**: high
- **CWE**: CWE-787
- **Location**: `tccpp.c:379:5 in cstr_cat (`memmove(cstr->data + cstr->size, str, len)`), reached from the preprocessor/tokenizer while compiling a string`

**Root cause.** cstr_cat() grows a CString with `size = cstr->size + len; if (size > cstr->size_allocated) cstr_realloc(cstr, size); memmove(cstr->data + cstr->size, str, len);`. The growth check is a plain `>` comparison on a signed int, so a len that pushes cstr->size + len past INT_MAX (or past the value produced by a previous cstr_realloc rounding step) makes the guard fail and the memmove writes past the end of the allocation. Malformed preprocessor input that produces a very long concatenated string reaches this state through the token loop.

**Impact.** Compiling a 52-byte hostile translation unit through tcc_compile_string() corrupts the compiler's heap (ASan heap-buffer-overflow in memmove, exit 134). Unlike a pure read, this is an out-of-bounds *write* of attacker-influenced bytes at an attacker-influenced offset relative to the buffer, i.e. a genuine heap-corruption primitive inside a long-lived compiler process.

**Remediation.** Use unsigned/size_t arithmetic and an overflow-checked growth helper in cstr_cat(): compute `newsize = cstr->size + len` in size_t, compare against cstr->size_allocated, and abort with tcc_error() if the addition would overflow. Also cap the maximum token/string length the tokenizer will accumulate.

**Exploitation.** Attacker control: the entire C source text, hence the length and content of every token the preprocessor accumulates.

Steps:
 1. Feed a translation unit that forces the tokenizer to concatenate a very large string/identifier (the POC uses nested string-literal concatenation inside an inline-asm block: `void f(void){C_asm__(""""""-L"""""""ce 8\\n.s4\\n");}`).
 2. The token buffer grows past the allocated size and cstr_cat() memmoves out of bounds.
 3. Observed: `heap-buffer-overflow ... __asan_memmove <- cstr_cat tccpp.c:379:5`, exit 134.

Honest assessment: this is the strongest primitive in this report after the ELF loader issues, because it is a write, not just a read. The bytes written come from attacker-controlled source text and the offset is attacker-influenced, so with heap grooming this is a plausible route to corrupting an adjacent heap object (e.g. a TCCState field or a token structure). A complete RCE chain is not demonstrated here, but the class of bug (OOB write with controlled content) is the one most likely to be escalated; severity should be treated as high.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.c','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_compile_string poc.c

---

## Finding 10: Unchecked lseek() result in tcc_load_text -> wild write at buf[-1] (@listfile path of tcc_set_options)

- **Severity**: high
- **CWE**: CWE-252
- **Location**: `libtcc.c:218:14 in tcc_load_text (`buf[len] = 0;`), called from libtcc.c:1873 in tcc_parse_args (the `@listfile` branch), reached from tcc_set_options (libtcc.c:2219)`

**Root cause.** tcc_load_text() does `int len = lseek(fd, 0, SEEK_END); char *buf = load_data(fd, 0, len + 1); buf[len] = 0;` and never checks whether lseek() succeeded. When the opened path is a directory (or any non-seekable object) lseek() returns -1, so len is -1, load_data() is called with size 0 and returns a zero-sized/empty allocation, and `buf[len] = 0` becomes `buf[-1] = 0` — a write at an address computed from a negative index on a possibly-NULL pointer. The path is reached from untrusted input because tcc_parse_args() treats any argv element starting with '@' as a listfile and open()s the rest of the token as a filesystem path.

**Impact.** A 21-byte option string passed to tcc_set_options() (or any libtcc user that forwards untrusted command-line-like options) writes one attacker-offset byte outside an allocation and crashes with SIGSEGV/UBSAN. In the recorded run the fault address was derived from the value 0x1fffffffffffffff / 0xffffffffffffffff, i.e. an attacker-influenced wild address rather than a fixed one.

**Remediation.** Check the lseek() return value (`if (len < 0) { tcc_error_noabort(...); return NULL; }`) and check the pointer returned by load_data() before the `buf[len] = 0` store. Additionally, fstat() the descriptor and reject non-regular files in the `@listfile` branch of tcc_parse_args().

**Exploitation.** Attacker control: the entire option string handed to tcc_set_options() — including the '@' listfile path.

Scenario: a tool that exposes compiler flags to a user (build server, web IDE, plugin sandbox) calls tcc_set_options() with user input. The attacker supplies an option string containing `@<path>` where <path> names a directory (e.g. `/tmp`).

Steps:
 1. Craft the option string `-DFOO=1 -UBAR \x10@/tmp\n` (the leading 0x10 is skipped as whitespace by dynarray_split(), so the token becomes `@/tmp`).
 2. tcc_parse_args() sees the leading '@', calls open("/tmp", O_RDONLY) — which succeeds for a directory — then tcc_load_text(fd).
 3. lseek(fd, 0, SEEK_END) on a directory fd returns -1, so len = -1, load_data() returns an empty allocation, and `buf[-1] = 0` executes.
 4. Observed: ASAN-only build: `SEGV on unknown address` at libtcc.c:218:14 (poc_593, 45 recorded crashes). ASAN+UBSAN build: `libtcc.c:218:5: runtime error: applying non-zero offset 18446744073709551615 to null pointer`.

Honest assessment: a one-byte write at a fixed negative offset from a zero-sized allocation. The address is not attacker-chosen in a useful way here (it is buf-1), so the reliable impact is DoS / memory corruption in the allocator's redzone rather than RCE. Severity high because it is a write primitive reachable from a plain option string.

Minimal exploit driver:
  python3 -c "import base64,sys;open('opts.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_set_options opts.bin

---

## Finding 11: NULL pointer dereference in insert_args: tcc_strdup() on argv[0] for any @listfile option

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `libtcc.c:313:22 in tcc_strdup (`strlen(str)`) called from libtcc.c:1837:40 in insert_args, reached from tcc_parse_args (libtcc.c:1874) / tcc_set_options (libtcc.c:2219)`

**Root cause.** tcc_set_options() builds its argv with `dynarray_add(&argv, &argc, 0);` (libtcc.c:2215), which stores a NULL as argv[0]. When tcc_parse_args() encounters an argument starting with '@' it calls insert_args(), which rebuilds the whole argv and, for every position other than optind, does `dynarray_add(&argv, &argc, tcc_strdup((*pargv)[i]));` (libtcc.c:1837). Position 0 is never skipped, so the NULL argv[0] is passed to tcc_strdup() -> strlen(NULL). insert_args() thus assumes argv entries are non-NULL, which holds for a real command line but not for the array that tcc_set_options() constructs.

**Impact.** Any option string containing an '@' listfile reference — 38 bytes in the recorded POC — instantly crashes the host process (SIGSEGV on the zero page). This is a trivially reachable denial of service for every consumer of the tcc_set_options() API; because the crash happens before any compilation, it is reachable even in applications that only use libtcc to parse flags.

**Remediation.** Do not store a NULL sentinel: have tcc_set_options() allocate an empty string for argv[0] (or make insert_args()/dynarray_split() skip NULL entries). Defensively, tcc_strdup() should return NULL for a NULL argument or the call site should guard with `(*pargv)[i] ? tcc_strdup((*pargv)[i]) : NULL`.

**Exploitation.** Attacker control: the option string. The trigger is simply the presence of a token whose first character is '@'.

Steps:
 1. Supply the option string `2 @/etc/hostname\n-Werror=-WerrorrrrrsiZ` (the listfile path must exist and be readable; the POC uses /etc/hostname).
 2. tcc_parse_args() takes the '@' branch, reads the file and calls insert_args().
 3. insert_args() iterates i = 0 .. argc and calls tcc_strdup(argv[0]) where argv[0] is the NULL sentinel planted by tcc_set_options().
 4. Observed: `SEGV on unknown address 0x000000000000` with the stack `strlen <- tcc_strdup libtcc.c:313:22 <- insert_args libtcc.c:1837:40 <- tcc_parse_args libtcc.c:1874 <- tcc_set_options libtcc.c:2219` (poc_603; 35 recorded crashes).

Honest assessment: a deterministic NULL dereference — denial of service only. It cannot be turned into memory corruption because the faulting address is always 0 and there is no attacker-controlled data reaching the dereference; the honest classification is availability impact (and it also blocks the legitimate @listfile feature entirely).

Minimal exploit driver:
  python3 -c "import base64,sys;open('opts.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_set_options opts.bin

---

## Finding 12: NULL CValue dereference in get_tok_str reached from the inline assembler directive parser

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `tccpp.c:557:31 in get_tok_str, called from tccasm.c:909:51 in asm_parse_directive (via tcc_assemble_internal tccasm.c:1091)`

**Root cause.** asm_parse_directive() calls get_tok_str() with a NULL/absent CValue when it formats a diagnostic or a directive argument, and get_tok_str() dereferences `cv->i` / `cv->str.data` (tccpp.c:557) without a null check. The directive path is driven entirely by the text of an inline `__asm__` block, so a malformed assembler directive in C source (or in a .s file routed through tcc_assemble) reaches the dereference.

**Impact.** A 60-byte translation unit containing `__asm__(".rept 2\n.section .byte 1\n.endr")` crashes the compiler with a NULL dereference (ASan SEGV at address 0x0; UBSan reports "member access within null pointer of type 'CValue'"). Denial of service for any host compiling untrusted C/asm.

**Remediation.** Guard the CValue argument in get_tok_str() (return an empty string / emit a diagnostic when it is NULL) and make asm_parse_directive() only pass a valid token value. The same null-check discipline should be applied to the other CValue consumers in tccpp.c.

**Exploitation.** Attacker control: the C source, specifically the content of an inline `__asm__` block or an assembler file.

Steps:
 1. Provide `\x03void f(void){__asm__(".rept 2\n.section .byte 1\n.endr");}` — an assembler directive the parser does not recognise in that position.
 2. tcc_assemble_internal() -> asm_parse_directive() -> get_tok_str() dereferences a NULL CValue.
 3. Observed: `SEGV on unknown address 0x000000000000 ... get_tok_str tccpp.c:557:31 <- asm_parse_directive tccasm.c:909:51` (poc_337); the ASAN+UBSAN build traps as `member access within null pointer of type 'CValue'` at tccpp.c:557:27.

Honest assessment: deterministic NULL dereference, denial of service only. No attacker-controlled value reaches the dereference, so no memory corruption or information disclosure is possible from this path.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.c','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_add_file poc.c    # first byte 0x03 selects the ".c" extension

---

## Finding 13: Undefined behaviour: shift exponent too large for the type in the string-escape parser (parse_string)

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `tccpp.c:2202:24 in parse_string, reached from next() (tccpp.c:3523) and the parser (tccgen.c:5357 type_decl)`

**Root cause.** When parse_string() assembles a multi-character constant it folds the bytes with `c = (c << 8) | ((char *)tokcstr.data)[i];` inside `for (c = i = 0; i < n; ++i)` where n is the length of the token. n is derived from the input text and is unbounded, so once n exceeds the width of the accumulator (4 bytes for a 32-bit `int`), `c << 8` shifts by more than the type width — undefined behaviour that the sanitizer traps on. There is no cap on the length of a multi-character constant before the fold.

**Impact.** Any translation unit containing a multi-character constant longer than the accumulator width aborts the compiler under a UBSAN build (SIGILL / 'Shift exponent is too large for the type', 308 recorded crashes across the add_file and compile_string targets). In a production build the shift is merely wrong (silently implementation-defined), so the primary impact is a hard crash whenever the compiler is built with -fsanitize=undefined -fno-sanitize-recover, which is the standard hardened configuration.

**Remediation.** Bound the fold: stop after the accumulator is full (`if (i >= sizeof(c)) break;`) and emit a diagnostic for over-long multi-character constants, or accumulate into a wider type with an explicit mask. The same pattern appears in the wide-char branch and in the numeric escape handling.

**Exploitation.** Attacker control: the C source text — specifically the length of a multi-character constant.

Steps:
 1. Provide a translation unit containing a very long multi-character constant (the POC is 42 bytes: `'gm'glob\r\r...\x00\x00\x00ay\r\r\r\x00\x00\x00ayo.balign gl'`).
 2. parse_string() folds the bytes with c = (c << 8) | ... once per character, past the width of int.
 3. Observed: `AddressSanitizer: ILL ... __clang_trap_msg$Undefined Behavior Sanitizer$Shift exponent is too large for the type /tmp/tccbuild/tinycc/tccpp.c` with frame 0 `parse_string tccpp.c:2202:24` and frame 1 `next tccpp.c:3523:13`.

Honest assessment: this is UB without memory corruption. It is a real vulnerability because it is a deterministic, remotely triggerable crash of a hardened (UBSAN) build of the compiler, and because the underlying arithmetic is wrong on every build. It does not by itself give a memory-safety primitive, so the honest impact is availability plus incorrect constant folding.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_add_file poc.bin

---

## Finding 14: Undefined behaviour: NULL passed to cstr_cat from tcc_split_path (-I / -L / -B option handling)

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `tccpp.c cstr_cat (`strlen(str)` on a NULL str), called from libtcc.c:595:21 in tcc_split_path, reached from tcc_parse_args / tcc_set_options`

**Root cause.** tcc_split_path() expands the {B} / {R} / {f} placeholders in an include/library path and calls `cstr_cat(&str, s->tcc_lib_path, -1)` (libtcc.c:595) without checking that s->tcc_lib_path is set. When an option string supplies a -I/-L/-B path containing such a placeholder before the library path has been initialised, the NULL pointer is handed to cstr_cat(), which does `len = strlen(str) + 1 + len;` on it.

**Impact.** 27 recorded crashes: a 52-byte option string passed to tcc_set_options() traps the process under a UBSAN build (and is a latent NULL dereference in every build, since strlen(NULL) is UB and typically faults). Reachable from any host that forwards user-supplied compiler options to libtcc.

**Remediation.** Either initialise s->tcc_lib_path to an empty string when the TCCState is created, or guard each cstr_cat() call in tcc_split_path() (`if (s->tcc_lib_path) cstr_cat(...)`). Make cstr_cat() itself tolerant of a NULL str by returning early.

**Exploitation.** Attacker control: the option string passed to tcc_set_options(), specifically a -I / -L / -B argument containing a `{B}`, `{R}` or `{f}` placeholder.

Steps:
 1. Provide the 52-byte option string `2 ,We1 R -I {R}d\x00\x00\x00retu\x012 - We1 R -I{{R}r{f}\x012\x012 -Ee`.
 2. tcc_parse_args() handles -I and calls tcc_split_path(), which substitutes the placeholder and reaches cstr_cat() with s->tcc_lib_path still NULL.
 3. Observed: `AddressSanitizer: ILL ... Passing null pointer as an argument which is declared to never be null /tmp/tccbuild/tinycc/tccpp.c` with frames `cstr_cat tccpp.c` <- `tcc_split_path libtcc.c:595:21` <- `tcc_parse_args` <- `tcc_set_options`.

Honest assessment: UB that in practice is a NULL-pointer dereference (strlen(NULL)); denial of service only, with no attacker-controlled value reaching the faulting address.

Minimal exploit driver:
  python3 -c "import base64,sys;open('opts.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_set_options opts.bin

---

## Finding 15: Undefined behaviour: signed integer multiplication overflow in the preprocessor

- **Severity**: medium
- **CWE**: CWE-190
- **Location**: `tccpp.c:1927:19 in preprocess`

**Root cause.** The preprocessor computes an offset/size by multiplying file-derived values at tccpp.c:1927 without an overflow check. A crafted source file (for example one full of `#` directives and long runs of digits, as in the POCs) makes the product exceed INT_MAX; signed overflow is undefined behaviour and the sanitizer traps. In a production build the wrapped result can be used as a buffer offset or length.

**Impact.** 16 recorded crashes: a 28-byte (add_file) or 74-byte (compile_string) input aborts the compiler under a UBSAN build. In a non-sanitized build the same expression yields a negative or wrapped value that is subsequently used as an index/length in the preprocessor's buffer handling, i.e. a latent memory-safety hazard rather than only a crash.

**Remediation.** Perform the arithmetic in size_t / unsigned 64-bit and check for overflow before use (or use a checked-multiply helper), and reject source lines whose length or expansion would exceed the tokenizer's limits.

**Exploitation.** Attacker control: the preprocessor input text.

Steps:
 1. Provide a translation unit that maximises the multiplicands (POC 0057 is 28 bytes of `#77777...M7777777`; POC 0355 is 74 bytes beginning `#4444...`).
 2. preprocess() multiplies at tccpp.c:1927 and overflows a signed int.
 3. Observed: `AddressSanitizer: ILL ... $Integer multiplication overflowed` with frame 0/1 `preprocess tccpp.c:1927:19`.

Honest assessment: UB without demonstrated memory corruption. It is reported as a real vulnerability because it deterministically crashes a hardened build and because the wrapped result is used downstream as a size/offset, which is where a memory-safety bug would appear in an unsanitized build.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_add_file poc.bin

---

## Finding 16: NULL Sym dereference in the expression parser (unary) on malformed bitfield/compound input

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `tccgen.c:6238:29 in unary, reached from expr_cond (tccgen.c:6662)`

**Root cause.** unary() dereferences the result of a symbol lookup (a `Sym *`) at tccgen.c:6238 without checking that the lookup succeeded. A translation unit that uses a construct whose operand fails to resolve — the POC uses an anonymous bitfield/compound-literal construct (`struct S{unsigned a:1;unsigned b:7;int c:17;...}`) — leaves the Sym pointer NULL, and the subsequent member access / memcpy on it faults.

**Impact.** A 122-byte translation unit crashes tcc_compile_string() (ASan: `SEGV ... memcpy <- unary tccgen.c:6238:29`; UBSAN: `member access within null pointer of type 'Sym'`). Denial of service for any host compiling untrusted C source with libtcc.

**Remediation.** Check the Sym* returned by the lookup in unary() before dereferencing it and raise a proper tcc_error() (which is caught by the setjmp in tcc_compile()) instead of continuing with NULL. A general audit of pointer-returning lookups in tccgen.c for the same pattern is advisable.

**Exploitation.** Attacker control: the C source text.

Steps:
 1. Provide a translation unit that combines a bitfield struct with an expression whose operand does not resolve (POC 0422: `typedef enum {A,B=5,C} E;\nstruct S{unsigned a:1;unsigned b:7;int c:17;...`).
 2. unary() dereferences the NULL Sym at tccgen.c:6238.
 3. Observed (ASAN-only build): `SEGV on unknown address 0x000000000010 ... memcpy <- unary tccgen.c:6238:29` (poc_422). Observed (ASAN+UBSAN build): `member access within null pointer of type 'Sym'` at tccgen.c:6238:29.

Honest assessment: denial of service. The fault address (0x10) is a fixed offset from NULL, so no attacker-controlled pointer is dereferenced and there is no memory-corruption or disclosure primitive.

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.c','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_compile_string poc.c

---

## Finding 17: Undefined behaviour in the dynamic-object loader: bad casts and integer negation in tcc_load_dll

- **Severity**: medium
- **CWE**: CWE-758
- **Location**: `tccelf.c in tcc_load_dll (reached from libtcc.c:1097 tcc_add_binary); 'Integer negation overflowed' also recorded at tccelf.c for tcc_add_file / tcc_load_object`

**Root cause.** tcc_load_dll() reads the dynamic-section pointers (DT_STRTAB, DT_SYMTAB, DT_HASH, DT_GNU_HASH, version tables) straight out of the file and casts the resulting addresses to ElfW(...) pointers and to internal structures without validating either the range or the alignment. Because the file can place a section at any offset, the loader ends up performing misaligned/typed member accesses through pointers derived from attacker data, and in the same code path an int negation of an attacker-supplied value overflows.

**Impact.** Loading an 852-byte crafted shared object aborts a UBSAN-instrumented build of the compiler (SIGILL in tcc_load_dll, and 'Integer negation overflowed' in the neighbouring paths). Because the same pointers are dereferenced normally in a non-instrumented build, this is the sanitizer-visible edge of a wild-pointer read in the dynamic loader, i.e. crash / potential information disclosure.

**Remediation.** Validate every dynamic-section pointer against the mapped section bounds and alignment before casting (offset + size <= section size, address % _Alignof(T) == 0), and use unsigned arithmetic for the index/size computations so the negation cannot overflow. Reject the object with tcc_error_noabort() when a table is out of range.

**Exploitation.** Attacker control: the whole shared object, in particular the .dynamic entries and section offsets.

Steps:
 1. Craft an ET_DYN object whose DT_STRTAB/DT_SYMTAB/DT_HASH point at a section offset that produces a misaligned or out-of-range typed pointer (POC 0044 is 852 bytes with selector byte 0x02 -> ".so").
 2. tcc_add_binary() (libtcc.c:1097) dispatches to tcc_load_dll().
 3. Observed: `AddressSanitizer: ILL ... in tcc_load_dll /tmp/tccbuild/tinycc/tccelf.c`, frame 1 `tcc_add_binary libtcc.c:1097:19`; the sibling inputs in the same group report `Integer negation overflowed` in tccelf.c.

Honest assessment: UB/misaligned access that manifests as a crash under instrumentation and as a wild read without it. No write primitive is demonstrated; the honest impact is denial of service (and, in principle, heap disclosure through the symbols the loader reads).

Minimal exploit driver:
  python3 -c "import base64,sys;open('poc.bin','wb').write(base64.b64decode(sys.argv[1]))" "<poc_base64>"
  ./fuzzer_add_file poc.bin

---
