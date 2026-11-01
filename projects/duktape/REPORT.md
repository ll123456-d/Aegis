# Duktape

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-674
**Upstream report**: (withheld)
**Evidence type**: AddressSanitizer

---

## Finding 1: Native stack exhaustion in Duktape regexp executor via zero-width self-backreference (process crash / DoS)

- **Severity**: medium
- **CWE**: CWE-674
- **Location**: `src-input/duk_regexp_executor.c:99 duk__match_regexp() (native-stack probe, no-op) with recursive self-call at src-input/duk_regexp_executor.c:330 (DUK_REOP_SPLIT2); amalgamation lines prep/nondebug/duktape.c:111600 and 111831`

**Root cause.** Duktape's regexp executor recurses in C for backtracking constructs such as DUK_REOP_SPLIT2 (src-input/duk_regexp_executor.c:330). A backreference that refers to its own enclosing capture group, as in /(\1+)/, compiles to a branch that recursively calls duk__match_regexp() at the same input position, so recursion depth grows without consuming input (a zero-width recursion cycle). duk__match_regexp() has exactly two guards (src-input/duk_regexp_executor.c:99-105): the native stack probe duk_native_stack_check() and a logical counter checked against DUK_USE_REGEXP_EXECUTOR_RECLIMIT (10000). In the shipped prep/nondebug configuration DUK_USE_NATIVE_STACK_CHECK is #undef'ed (prep/nondebug/duk_config.h:3094), which turns duk_native_stack_check() into a no-op, and the logical limit of 10000 frames needs more native stack (about 3-10 MiB depending on instrumentation) than an 8 MiB main stack - or a 256 KiB-1 MiB worker-thread stack - can supply. The native stack is therefore exhausted and the host process dies before the engine can raise the intended caught RangeError.

**Impact.** A deterministic denial of service from an 18-byte untrusted script. Duktape is an in-process embeddable engine, so the stack overflow aborts the whole host application (SIGABRT under the ASAN build; SIGSEGV in non-sanitized builds with constrained stacks, e.g. exit 139 with a 256 KiB stack). Any application that evaluates attacker-influenced ECMAScript (plugins/mods, device configuration scripts, rule or template expressions, user-supplied regexp patterns passed to RegExp) can be crashed reliably and repeatedly, causing service unavailability and loss of the engine heap state. No memory corruption or code execution was observed.

**Remediation.** 1) Enable the native stack guard in production builds: define DUK_USE_NATIVE_STACK_CHECK in duk_config.h with a real implementation (for example a macro comparing the current frame/stack pointer against a per-thread limit, as in examples/cmdline/duk_cmdline.c) so duk_native_stack_check() raises DUK_STR_NATIVE_STACK_LIMIT / RangeError instead of overrunning the stack. 2) For stack-constrained deployments (workers with 256 KiB-1 MiB stacks) additionally lower DUK_USE_REGEXP_EXECUTOR_RECLIMIT so the logical limit fires before the native one. 3) Fix the root cause in the executor: detect no-progress recursion in duk__match_regexp (e.g. refuse a recursive call at an unchanged input position when the pattern contains a self-referential backreference, or add a per-position iteration guard) so that zero-width cycles fail fast with a caught RangeError. 4) Defense in depth: evaluate untrusted scripts in a separate process or thread with a bounded stack and a supervising watchdog, and/or enable DUK_USE_EXEC_TIMEOUT_CHECK. Add regression tests for /(\1+)/, /((a)\2)+/ and similar self-referential quantified groups.

**Exploitation.** Attacker control and delivery:
An attacker who can get ECMAScript text evaluated by the embedded Duktape engine controls the regular-expression source compiled by the engine. Realistic delivery vectors for Duktape (an embeddable engine) are: user-supplied plugin/module scripts, device or application configuration scripts, server-side rule/filter/template expressions, and fields that an application feeds into the RegExp constructor (e.g. a search pattern or validation regex taken from a request). The payload is only 18 bytes, so it fits in almost any input field, and it needs no output, no timing dependency and no prior state.

Exploitation steps:
1. Attacker supplies the script text  /(\1+)/.test("a");  (optionally hidden inside a larger, otherwise valid script, or expressed as new RegExp("(\\1+)").test("a") when only a pattern string is attacker-controlled - both variants were verified to crash).
2. Duktape compiles the pattern. \1 inside capture group 1 is a self-referential backreference; the compiler emits a capture plus a quantified group whose bytecode backtracking path is DUK_REOP_SPLIT2.
3. Executing the match calls duk__match_regexp() for the SPLIT2 branch at src-input/duk_regexp_executor.c:330. That branch recurses at the same input position (zero-width), so recursion depth grows without consuming any input character.
4. Each level consumes a native stack frame. The engine's logical guard (recursion_depth vs DUK_USE_REGEXP_EXECUTOR_RECLIMIT = 10000, checked at line 101) is either reached only after ~3-10 MiB of stack, and the native-stack probe duk_native_stack_check() at line 100 is compiled to nothing because prep/nondebug/duk_config.h:3094 does #undef DUK_USE_NATIVE_STACK_CHECK.
5. The recursion hits the thread's guard page: the process takes SIGSEGV (non-ASAN, stack-constrained builds: verified exit 139 with a 256 KiB stack) or SIGABRT under the ASAN build (verified: exit 134, 247 duk__match_regexp frames, SUMMARY: AddressSanitizer: stack-overflow). A single evaluation kills the whole host process (Duktape is in-process), and the attacker can repeat it on every request/script load.

Practical exploit code (attacker payloads, all verified against a 2 MiB stack):
  /(\1+)/.test("a");                    // 18 bytes, direct literal
  "a".replace(/(\1+)/, "x");            // via String.prototype.replace
  /(\1+)/.exec("a");                    // via RegExp.prototype.exec
  new RegExp("(\\1+)").test("a");       // pattern arrives as a plain string
  var s = "(\\1+)"; new RegExp(s).exec("a");

A minimal vulnerable host pattern (the attacker only controls the script string):
  duk_context *ctx = duk_create_heap_default();
  duk_eval_raw(ctx, attacker_script, strlen(attacker_script),
               DUK_COMPILE_EVAL | DUK_COMPILE_SAFE | DUK_COMPILE_NOSOURCE | DUK_COMPILE_NOFILENAME);
  /* never returns if attacker_script contains the 18-byte payload */

Honest impact assessment:
What is proven is native stack exhaustion in library code, i.e. a denial-of-service primitive: no out-of-bounds write, no use-after-free and no attacker-controlled data in the overflowing frames was observed, so remote code execution is not demonstrated and should not be claimed. On normal pthread/OS threads the stack guard page converts the overrun into SIGSEGV, which terminates the process. Because the engine is embedded, the crash is not confined to a sandbox: it takes down the host application, and on a multi-tenant or network-facing service this gives the attacker a reliable, cheap, repeatable process-kill. In deployments that run untrusted scripts on threads with small stacks (256 KiB - 1 MiB, common for worker threads on embedded/MCU-class systems) the crash happens without any sanitizer, which widens the affected population. A code-execution scenario would require an execution environment where the native stack has no guard page and is adjacent to attacker-influenced memory; that is not the default on the platforms Duktape targets, so it is listed only as a theoretical amplifier. Note also that script-level mitigations do not help: length limits, a regexp step limit and DUK_USE_EXEC_TIMEOUT_CHECK all fail to stop it, because the recursion happens in native C code faster than any timeout, and the input is already tiny.

---
