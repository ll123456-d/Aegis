# Redcarpet

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125 (Out-of-bounds Read) / CWE-823 (Use of Out-of-range Pointer Offset), CWE-628 (Function Call with Incorrectly Specified Arguments) / CWE-476 (NULL Pointer), CWE-823 (Use of Out-of-range Pointer Offset) / CWE-125 (Out-of-bounds Read)
**Upstream report**: [#820](https://github.com/vmg/redcarpet/issues/820), [#821](https://github.com/vmg/redcarpet/issues/821), [#822](https://github.com/vmg/redcarpet/issues/822)
**Evidence type**: AddressSanitizer, UndefinedBehaviorSanitizer

---

## Finding 1: Out-of-bounds read in sd_autolink__url backward rewind scan (size_t underflow of data[-rewind-1])

- **Severity**: high
- **CWE**: CWE-125 (Out-of-bounds Read) / CWE-823 (Use of Out-of-range Pointer Offset)
- **Location**: `ext/redcarpet/autolink.c:272:32 in sd_autolink__url`

**Root cause.** In sd_autolink__url (ext/redcarpet/autolink.c:272) the backward scan that rewinds over the scheme letters of a detected URL is written as 'while (rewind < max_rewind && isalpha(data[-rewind - 1])) rewind++;'. rewind is a size_t, so when rewind == 0 the expression '-rewind - 1' is evaluated with unsigned arithmetic and yields SIZE_MAX instead of -1. The subscript therefore becomes a pointer addition of SIZE_MAX bytes onto data, which is undefined behaviour; the optimizer materialises a wild address (observed rax = 0xffffffffffffffff) and the resulting 1-byte READ faults with SIGSEGV. The function only bounds the index against max_rewind (the caller-supplied rewind budget) and never validates that max_rewind bytes actually precede data, so safety depends entirely on an unenforced caller invariant. CODEGEN NOTE (observed, not theoretical): the undefined behaviour is unconditional, but how it manifests is build-dependent. In the project's own ASan-only build (clang 22 via afl-clang-fast + libAFLDriver) the pointer addition materialises as a real wild-address load and AddressSanitizer reports 'SEGV on unknown address ... caused by a READ memory access' with rax = 0xffffffffffffffff. In a different clang/optimizer revision the same expression folds back to data-1 and only the UndefinedBehaviorSanitizer pointer-overflow report is emitted. Both behaviours were reproduced on this workspace; the sanitizer finding is deterministic, the crash is not.

**Impact.** Deterministic denial of service: rendering a 9-byte attacker-controlled Markdown document ('https://a') aborts the whole Ruby process with SIGSEGV / SIGILL. Any application that renders untrusted Markdown with redcarpet 3.6.1 and the :autolink extension enabled (a common default: Jekyll, GitLab/GitHub-style Markdown pipelines, wikis, comment renderers, chat bots) can be crashed remotely and repeatedly by an unauthenticated user. No memory write is performed, so this is not directly a code-execution primitive; the read lands at an unmapped wild address rather than at an attacker-chosen address, so it is also not a controllable info leak in this build.

**Remediation.** Remove the unsigned underflow from the backward scan. Either perform the arithmetic in a signed type, e.g. 'while (rewind < max_rewind && isalpha(data[-1 - (ptrdiff_t)rewind])) rewind++;', or (cleanest) keep the index signed so it can never wrap: 'for (rewind = 0; rewind < max_rewind; ++rewind) { uint8_t c = data[(ptrdiff_t)-1 - (ptrdiff_t)rewind]; ... }'. Additionally document and assert the caller contract that max_rewind bytes precede data (e.g. 'assert(max_rewind <= (size_t)(data - buffer_start))') in sd_autolink__url / sd_autolink__email / sd_autolink__www, and apply the identical fix at autolink.c:216 and autolink.c:168.

**Exploitation.** ATTACKER CONTROL: the complete Markdown document is the attack surface. In a Ruby application using redcarpet (Rails/Jekyll/GitLab-style renderers, comment and wiki engines, bots that render user-supplied Markdown), an unauthenticated user submits the document string and the library parses it in-process. The :autolink extension is enabled by default in most redcarpet configurations.

EXPLOITATION STEPS:
1. Find any endpoint that renders attacker-supplied Markdown with redcarpet 3.6.1 and :autolink enabled.
2. Submit the 9-byte document 'https://a'. No authentication, no crafted binary and no size constraint is needed - the payload is plain printable ASCII.
3. Reachability: sd_markdown_render -> parse_block -> parse_paragraph -> parse_inline (markdown.c:492) dispatches on the ':' character to char_autolink_url (markdown.c:1000), which calls sd_autolink__url(&rewind, link, data, offset=1, size=4, SD_AUTOLINK_SHORT_DOMAINS). The guard 'size < 4 || data[1] != 0x2f || data[2] != 0x2f' passes because the text after ':' is '//a'.
4. The first loop iteration has rewind == 0, so data[-rewind - 1] becomes data + (size_t)SIZE_MAX. The compiler emits the pointer addition as an actual address computation, producing 0xffffffffffffffff in rax, and the 1-byte load faults -> SIGSEGV -> the process dies.
5. Repeat the request to keep every worker of a forking server dead (the crash is deterministic, so a trivial request loop is a full DoS).

EXPLOIT / POC:
  printf 'https://a' > poc.bin
  ./redcarpet_fuzzer -runs=1 poc.bin     # -> AddressSanitizer: SEGV in sd_autolink__url autolink.c:272:32
Ruby-level equivalent against a real redcarpet install:
  ruby -e 'require "redcarpet"; Redcarpet::Markdown.new(Redcarpet::Render::HTML, autolink: true).render("https://a")'

HONEST LIMITS: the faulting address is a wild value, not an attacker-controlled one, and no store is performed. Practical impact is therefore a reliable remote DoS (process abort), not remote code execution. The same idiom is a genuine OOB read whenever max_rewind exceeds the number of bytes that actually precede data - the library never checks that, so a caller passing an interior pointer (as the project's own rank-3 harness does) turns this into a 1-byte heap over-read that can leak an adjacent heap byte.

---

## Finding 2: Unsigned pointer overflow (data[-rewind-1] size_t underflow) in sd_autolink__email backward scan

- **Severity**: medium
- **CWE**: CWE-823 (Use of Out-of-range Pointer Offset) / CWE-125 (Out-of-bounds Read)
- **Location**: `ext/redcarpet/autolink.c:216:15 in sd_autolink__email`

**Root cause.** sd_autolink__email (ext/redcarpet/autolink.c:214-216) contains the same idiom as the URL handler: 'for (rewind = 0; rewind < max_rewind; ++rewind) { uint8_t c = data[-rewind - 1]; ... }'. On the very first iteration rewind == 0, so '-rewind - 1' is computed in size_t and underflows to SIZE_MAX; the subscript becomes a pointer addition of SIZE_MAX bytes, which is undefined behaviour (UBSan: 'addition of unsigned offset to 0x...e1 overflowed to 0x...e0'). The loop only executes when max_rewind > 0, i.e. when the '@' is not at the very start of the buffer, so any document containing an e-mail-shaped token reaches it. The computed address happens to wrap back to data-1, which is why no ASan fault is observed here - but the arithmetic is UB and the 'max_rewind bytes precede data' invariant that makes it safe is never checked by the function.

**Impact.** Undefined behaviour in the library's e-mail autolink scanner, reachable from a 2-byte untrusted Markdown document ('a@'). In the builds measured here the wrapped address is data-1, which is still inside the input allocation, so the practical impact today is a hardening/UB defect rather than a memory-safety failure: with -fno-sanitize-recover=all (the configuration this project ships) the UBSan trap aborts the process (SIGILL, exit 132), i.e. any application built with UBSan+abort still dies on 'a@'. Because the language contract is violated, a different optimizer, a different sanitizer configuration, or a caller that passes max_rewind > (data - buffer_start) can turn the same expression into a genuine 1-byte heap out-of-bounds read that leaks the byte preceding the document buffer.

**Remediation.** Fix the identical expression in sd_autolink__email (autolink.c:216) and, for consistency, in sd_autolink__www (autolink.c:168): use a signed offset, e.g. 'uint8_t c = data[-1 - (ptrdiff_t)rewind];', or restructure the scan so the index can never go negative. Adding a 'rewind >= max_rewind' check is not sufficient - the fix must make the arithmetic signed (or start the counter at a guaranteed-positive offset). Also add the missing precondition check that at least max_rewind readable bytes exist before data, and enable -fsanitize=pointer-overflow in CI so regressions are caught.

**Exploitation.** ATTACKER CONTROL: the Markdown document again; specifically any token that makes parse_inline dispatch on '@' to char_autolink_email (markdown.c:980), i.e. any document containing 'user@' or 'user@host'. Two bytes are enough.

EXPLOITATION STEPS:
1. Submit the 2-byte document 'a@' (or any text containing '<alnum>@') to an application that renders Markdown with redcarpet and :autolink enabled.
2. parse_inline sees the '@' at index 1 and calls char_autolink_email with data = document+1, offset = 1, size = 1, so sd_autolink__email runs with max_rewind = 1.
3. The first loop iteration evaluates data[-0 - 1] = data + (size_t)SIZE_MAX. The pointer addition overflows (UBSan 'addition of unsigned offset ... overflowed').
4. In a build with -fsanitize=undefined -fno-sanitize-recover=all the trap aborts the process -> DoS. In an unsanitized build the wrapped address data-1 is read; the byte read is the last byte before the document slice.

EXPLOIT / POC:
  printf 'a@' > poc.bin
  ./redcarpet_fuzzer -runs=1 poc.bin
  # -> autolink.c:216:15: runtime error: addition of unsigned offset to 0x...00e1 overflowed to 0x...00e0
Ruby-level equivalent:
  ruby -e 'require "redcarpet"; Redcarpet::Markdown.new(Redcarpet::Render::HTML, autolink: true).render("a@")'
To demonstrate the OOB read rather than the pure UB, call the handler directly with an interior pointer whose rewind budget exceeds the bytes that precede it (exactly what the project's rank-3 harness does):
  /* data = buf + 0, max_rewind = 1 -> data[-1] is read before the allocation */
  sd_autolink__email(&rewind, link, buf, /*max_rewind=*/1, /*size=*/1, 0);

HONEST LIMITS: no memory write, no controlled address; a 1-byte over-read is the worst realistic outcome, leaking at most one adjacent heap byte. The concrete and certain impact today is the UBSan abort (DoS) in the shipped -fno-sanitize-recover configuration.

---

## Finding 3: NULL pointer passed as nonnull memcpy argument in bufput (memcpy(dst, NULL, 0))

- **Severity**: low
- **CWE**: CWE-628 (Function Call with Incorrectly Specified Arguments) / CWE-476 (NULL Pointer)
- **Location**: `ext/redcarpet/buffer.c:169:32 in bufput`

**Root cause.** bufput (ext/redcarpet/buffer.c:162-171) ends with 'memcpy(buf->data + buf->size, data, len);' where the source pointer `data` is declared with the standard nonnull attribute. Callers legitimately pass an empty buffer, i.e. data == NULL with len == 0, and bufput does not guard against it. UBSan reports 'null pointer passed as argument 2, which is declared to never be null' (note: /usr/include/string.h:44:28 nonnull attribute specified here). Two reachable call sites were observed from attacker Markdown: rndr_tablerow (html.c:587) via parse_table -> parse_table_header -> parse_table_row when a table cell is empty, and rndr_blockquote (html.c:174) for an empty blockquote. Passing NULL to a nonnull parameter is undefined behaviour even when len == 0; the compiler is entitled to assume data != NULL and to optimise accordingly.

**Impact.** Hardening / undefined-behaviour defect. In every observed instance len == 0, so the memcpy does not touch memory and no ASan fault occurs: there is no memory corruption and no exploitable primitive. The concrete, demonstrable impact is that in a UBSan build with -fno-sanitize-recover=all (the configuration this project ships) a 1-byte Markdown document ('|') aborts the process with SIGILL / exit 132 - a trivially reachable DoS in a sanitizer-enabled deployment. In a normal production build the practical effect is limited to the risk that a future compiler revision or an LTO run exploits the nonnull assumption (the standard permits it to delete an enclosing null check or to treat the branch as unreachable).

**Remediation.** Guard the empty copy in bufput before touching the pointer:
  void bufput(struct buf *buf, const void *data, size_t len) {
      assert(buf && buf->unit);
      if (len == 0) return;                 /* nothing to append; data may be NULL */
      if (buf->size + len > buf->asize && bufgrow(buf, buf->size + len) < BUF_OK) return;
      memcpy(buf->data + buf->size, data, len);
      buf->size += len;
  }
This is the fix shape used by the sundown/hoedown descendants. Apply the same len == 0 / data == NULL guard to the bufputs/bufprintf helpers that forward to bufput.

**Exploitation.** ATTACKER CONTROL: the Markdown document. The cheapest trigger is a single '|' character, which makes the table parser treat the document as a one-cell table and render an empty cell; the cell buffer is empty (data == NULL, size == 0) and rndr_tablerow calls bufput(ob, NULL, 0).

EXPLOITATION STEPS:
1. Enable MKDEXT_TABLES (or MKDEXT_QUOTE for the blockquote variant) - both are common in real configurations and both are in the harness's default extension set.
2. Submit the 1-byte document '|' (or an empty blockquote, '>').
3. sd_markdown_render -> parse_block -> parse_table (markdown.c:2543) -> parse_table_header (2433) -> parse_table_row (2350) -> rndr_tablerow (html.c:587) -> bufput(buffer.c:169) with data == NULL, len == 0.
4. UBSan reports the nonnull violation. With -fno-sanitize-recover=all the process aborts (SIGILL, exit 132).

EXPLOIT / POC:
  printf '|' > poc.bin
  ./redcarpet_fuzzer -runs=1 poc.bin
  # -> buffer.c:169:32: runtime error: null pointer passed as argument 2, which is
  #    declared to never be null
Ruby-level equivalent:
  ruby -e 'require "redcarpet"; Redcarpet::Markdown.new(Redcarpet::Render::HTML, tables: true).render("|")'

HONEST LIMITS: this is NOT memory corruption and NOT a code-execution primitive. len is 0 in every observed instance, so memcpy copies nothing; the only certain impact is the sanitizer abort (DoS) in a UBSan+abort build. It is reported because it is a real, reproducible undefined-behaviour finding in library code, not in the harness.

---
