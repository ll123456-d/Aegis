# tmux

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: UBSAN nonnull-attribute violation: expanding #{S=...} format with zero sessions makes sort_qsort call qsort(NULL,0,...), causing SIGILL DoS

- **Severity**: medium
- **CWE**: CWE-476
- **Location**: `/src/tmux/sort.c:49 sort_qsort() -> qsort(base=NULL, nmemb=0, size=8, cmp)`

**Root cause.** In tmux next-3.8's sort.c, sort_get_sessions() collects sessions into a static pointer l (initially NULL). When the server has no sessions at all (the fuzz harness always has zero; in real life a freshly started server before any new-session), the RB_FOREACH loop body never runs so l stays NULL and i=0, yet sort_qsort(l=NULL, i=0, sizeof *l, sort_session_cmp, sort_crit) is still invoked. sort_qsort() unconditionally reaches its else branch (qsort(l, len, size, cmp)) when sort_crit->order is neither SORT_END nor SORT_ORDER -- the global static sort_crit is zero-initialized so order=0=SORT_ACTIVITY -- i.e. qsort(NULL, 0, 8, cmp). glibc declares qsort's base/compar parameters __nonnull, and passing NULL to a parameter declared never-to-be-null is undefined behavior per the C standard. Trigger path: the %if/%elif directives in cmd-parse.y call format_expand() on the format string immediately during parsing; the #{S=...} token (FORMAT_SESSIONS modifier) goes format_replace -> format_loop_sessions -> sort_get_sessions, hitting this empty-list path when no sessions exist.

**Impact.** This is undefined behavior without memory corruption: stock glibc qsort returns immediately for nmemb<=1 and never touches base, so ordinary distro builds (no UBSAN) neither crash nor corrupt memory. However: 1) under OSS-Fuzz-style/hardened builds (CFLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all, UBSAN halt-on-error), __clang_trap_msg executes a ud2 illegal instruction and the process reliably dies with SIGILL (exit=132) -- an attacker who makes tmux parse a command containing a #{S=...} format string while no session exists can repeatedly trigger this denial of service; 2) the UB is libc-dependent and qsort's empty-list behavior on musl/FreeBSD libc may differ, creating cross-platform inconsistency risk. CWE-476 (NULL argument passed to a function).

**Remediation.** Add an empty-list guard at the top of sort_qsort(): extend `if (sort_crit->order == SORT_END) return;` to `if (sort_crit->order == SORT_END || len == 0 || l == NULL) return;`. Fixing sort_qsort is the recommended single-point fix because all 10 sorting call sites in sort.c (sort_get_sessions/clients/panes/winlinks/buffers/key_bindings, etc.) share this helper, eliminating the whole class of qsort(NULL,0) issues. Alternatives: return early from each sort_get_*() when i == 0 after the collection loop, or initialize the global sort_crit to SORT_END so the empty path returns early.

**Exploitation.** What the attacker controls: any input source that can inject commands/format strings into tmux's command parser -- commands under control mode (tmux -C), configuration files loaded via ~/.tmux.conf or tmux -f <file> (the %if/%elif format strings are expanded at parse time), the source-file command, and every command accepting a -F format string (display-message, list-sessions, list-windows, ...).

Practical impact: no memory corruption -- this is undefined behavior (ub_issue). Under UBSAN halt-on-error builds it is a reliable process crash (SIGILL, exit=132) usable as denial of service; ordinary distro builds (no UBSAN, glibc) do not crash and there is no realistic standalone exploit, yet it remains a confirmed vulnerability that OSS-Fuzz-class projects require to be fixed.

Concrete exploit steps:
1. Put the tmux server in a state with zero sessions (tmux start-server without attach, or tmux -C control mode).
2. Make the server parse a command containing a #{S=...} format string. Minimal triggering input (save as poc.bin):
   %if #{S=:#{host},x}\na\n%elif #{==:#{session_name},y}\nb\n%else\nc\n%endif\n
   Real tmux config form: %if "#{S=:#{host},x}" ... %endif.
3. Against the fuzz harness run: ./tmux_cmd_parse_fuzzer poc.bin -> UBSAN trap -> SIGILL (exit=132).

Exploit code/PoC (fuzz harness):
  $ printf '%%if #{S=:#{host},x}\na\n%%elif #{==:#{session_name},y}\nb\n%%else\nc\n%%endif\n' > poc.bin
  $ UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./tmux_cmd_parse_fuzzer poc.bin
  Running LLVMFuzzerInitialize ...
  continue...
  Illegal instruction (core dumped)   # exit=132 (SIGILL)

Real tmux trigger (.tmux.conf / tmux -f, server with no sessions):
  %if "#{S=:#{host},x}"
  set -g status-left "x"
  %endif

Honesty note: this is an UB-level issue, not a directly exploitable memory-corruption bug; it has no realistic value on non-hardened builds, but it is a genuine, reliably triggerable undefined behavior from untrusted input that becomes DoS under hardened/debug/OSS-Fuzz builds.

---
