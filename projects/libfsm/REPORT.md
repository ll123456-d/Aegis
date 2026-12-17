# libfsm

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-617
**Upstream report**: [#522](https://github.com/katef/libfsm/issues/522), [#523](https://github.com/katef/libfsm/issues/523)
**Evidence type**: AddressSanitizer

---

## Finding 1: Unchecked-invariant abort in the regex compiler: anchored counted repeat leaves min > max (comp_iter_repeated assert)

- **Severity**: medium
- **CWE**: CWE-617
- **Location**: `src/libre/ast_compile.c:555 in comp_iter_repeated()  [assert(min <= max)]; root cause src/libre/ast_analysis.c:1129 and :1140`

**Root cause.** ast_analysis.c rewrites an anchored repeated subtree to 'at most one occurrence' by assigning n->u.repeat.max = 1 (line 1129 for AST_FLAG_ANCHORED_START, line 1140 for AST_FLAG_ANCHORED_END). The rewrite is guarded only by 'n->u.repeat.min > 0' and never clamps or revalidates min against the new max. For any attacker-supplied counted repeat with min >= 2 over an anchored subtree (e.g. the valid PCRE pattern '(\A){2}' or '(\z){2}') the AST is left with min=2 > max=1. comp_iter_repeated() in ast_compile.c:555 asserts the (min <= max) invariant, so the process aborts. This is exactly the 'assert-only bounds checks that vanish under NDEBUG' risk recorded in the project profile.

**Impact.** Assert-enabled builds (OSS-Fuzz, debug builds, and any distribution build that does not define NDEBUG): a deterministic abort() reachable from a single attacker-controlled regex -> denial of service of the process that calls re_comp(). Release (NDEBUG) builds: the assert disappears and the anchored repeat is compiled as ONE occurrence instead of min occurrences (e.g. '(\A){2}' is compiled like '(\A){1}'), i.e. the compiled FSM silently accepts/rejects a different language than the pattern describes. No memory-corruption primitive was demonstrated: the sanitizer signal is AddressSanitizer's DEADLYSIGNAL handler reacting to the abort() raised by __assert_fail, not an independent heap/stack fault, and no UBSan 'runtime error:' line is emitted.

**Remediation.** In src/libre/ast_analysis.c, when the anchored-repeat rewrite fires, clamp the lower bound as well as the upper one instead of only lowering max, e.g. replace the bare 'n->u.repeat.max = 1;' at lines 1129 and 1140 with 'n->u.repeat.max = 1; if (n->u.repeat.min > 1) { n->u.repeat.min = 1; }' (or, if the semantic intent is that a start/end anchor can only match once, reject the pattern as unsatisfiable and set AST_FLAG_UNSATISFIABLE). Additionally, make the compiler defensive rather than assert-only: in comp_iter_repeated() replace 'assert(min <= max)' with an explicit runtime guard that returns a compile error when min > max, so the invariant is enforced in NDEBUG builds too.

**Exploitation.** ATTACKER CONTROL / SCENARIO. re_comp() is the public, documented entry point of libfsm's regex front end (include/re/re.h:136) and is what an application calls to compile a regex it did not author. The attacker controls the whole pattern string plus the dialect and the flag mask; in a real deployment the pattern arrives from a request body, a URL/query parameter, a config field, a CLI argument, a log-filter expression, or a ruleset that a lower-privileged user can edit. Any service that compiles user-supplied regexes with this library (a filtering proxy, a WAF/allow-list engine, a log pipeline, a CI tool) is a target.
PRACTICAL IMPACT. Two distinct outcomes, both security-relevant:
  (a) Assert-enabled build -> deterministic process abort. One 9-byte request body ('(\A){2}') kills the worker. Repeated requests give a cheap, reliable remote denial of service against the whole service; in a single-threaded or restart-on-crash supervisor this is a full outage.
  (b) Release (NDEBUG) build -> the assert is compiled out and the repeat is lowered as a single occurrence. The resulting FSM is a DIFFERENT language than the pattern the operator wrote. For a security control that is built out of compiled regexes (e.g. an allow-list, a block-list, a token validator), a silently weakened matcher is a policy-bypass primitive: the operator believes they are enforcing '(\A){2}' (or any anchored counted repeat) while the machine enforces a laxer language. This is a correctness/integrity failure, not memory corruption.
EXPLOIT STEPS (reproduce a DoS):
  1. Attacker submits a regex pattern that contains an anchor inside a counted group with a lower bound >= 2, e.g. '(\A){2}' or '(\z){2}' (both are legal PCRE).
  2. The dialect parser builds AST_EXPR_REPEAT{min=2, max=2} whose child carries AST_FLAG_ANCHORED_START/END.
  3. ast_analysis.c:1125-1129 (start anchor) / :1136-1140 (end anchor) sets n->u.repeat.max = 1 because min > 0; min is left at 2.
  4. re_comp() -> ast_compile() -> comp_iter_repeated() hits assert(min <= max) and calls abort(). The process dies.
  5. For the NDEBUG variant, stop at step 3: the compile succeeds and the caller silently gets a one-occurrence FSM.
MINIMAL EXPLOIT INPUT (9 bytes, exact bytes, no fuzzer required): 41 7c 28 5c 41 29 7b 32 7d = dialect RE_PCRE, flags 0x7c, pattern '(\A){2}'. Emit it with: printf '\x41\x7c\x28\x5c\x41\x29\x7b\x32\x7d' > poc.bin
EQUIVALENT EXPLOIT CODE (calls the library directly, no harness):
  struct re_err err; memset(&err,0,sizeof err); err.e = RE_ESUCCESS;
  const char *p = "(\\A){2}";
  struct fsm *fsm = re_comp(RE_PCRE, fsm_sgetc, &p, NULL, RE_ANCHORED, &err);  /* abort() here in assert builds */
HONESTY NOTE. This is not an RCE and there is no demonstrated memory-corruption chain: with the assert removed (NDEBUG control build) the same input exits 0 with 'Execution successful.', and the sanitizer report is a DEADLYSIGNAL wrapper around abort(), with zero UBSan runtime errors and no heap/stack-overflow marker. The real-world severity is therefore DoS (assert builds) plus silent matcher miscompilation (release builds); the latter is a policy-bypass risk that depends on what the embedding application does with the compiled FSM.

---

## Finding 2: Unchecked-invariant abort in the AST rewriter: nested counted repeat violates the repeat-combination range assertion (rewrite_repeat assert)

- **Severity**: medium
- **CWE**: CWE-617
- **Location**: `src/libre/ast_rewrite.c:500 in rewrite_repeat()  [assert(w - v > i - h + k - j)]; reached from re_parse (src/libre/re.c:117) <- re_comp (src/libre/re.c:196)`

**Root cause.** rewrite_repeat() in src/libre/ast_rewrite.c combines a nested counted repeat a{h,i}{j,k} into a{h*j, i*k}. Before combining it asserts that the result's range does not exceed the sum of the input ranges: 'assert(w - v > i - h + k - j)' where v=h*j and w=i*k (ast_rewrite.c:500). That inequality is false whenever both repeats have degenerate ranges (h == i and j == k), because then w - v == 0 and i - h + k - j == 0, so the assertion is 0 > 0. A non-capturing group wrapping a fixed repeat, e.g. the valid PCRE pattern '(?:b{2}){4}', produces exactly h=i=2, j=k=4, and aborts the process. The code comment itself admits the invariant is not understood ('I don't know why this is true'), so it is a developer assumption, not a proven property; it is enforced only by assert() and therefore vanishes under NDEBUG.

**Impact.** Assert-enabled builds (OSS-Fuzz, debug builds, and any build that does not define NDEBUG): a deterministic abort() reachable from a single attacker-controlled regex -> denial of service of the process that calls re_comp(). Release (NDEBUG) builds: the assert is compiled out and the NDEBUG control build shows the same input completes cleanly ('Execution successful.', exit 0), i.e. this particular assertion is over-strict and the release-build behaviour is not observed to be wrong. Severity is therefore DoS in assert-enabled builds; no memory corruption and no miscompilation was observed for this bug. The sanitizer signal is AddressSanitizer's DEADLYSIGNAL handler wrapping the abort() raised by __assert_fail, with zero UBSan runtime errors.

**Remediation.** At src/libre/ast_rewrite.c:500, replace the assert-only invariant with real control flow: if the range condition does not hold, take the conservative path (do not combine the two repeats; leave a{h,i}{j,k} un-rewritten, which the surrounding code already supports) instead of aborting, e.g. 'if (!(w - v > i - h + k - j)) { /* cannot combine; fall through to the un-rewritten case */ } else { ... }'. If the property is genuinely required, prove it and turn the assert into a returned compile error so NDEBUG builds behave identically. The same treatment should be applied to the other assert()-only invariants in this function (h != AST_COUNT_UNBOUNDED, j != AST_COUNT_UNBOUNDED) so that no attacker-supplied pattern can terminate the process.

**Exploitation.** ATTACKER CONTROL / SCENARIO. Same untrusted surface as vuln-1 but a different code path and a different input shape: the attacker supplies a regex whose AST contains a counted repeat directly over another counted repeat. In real deployments the pattern comes from a request body, a query parameter, a config/rules file, or a CLI argument handed to a tool that compiles regexes with libfsm's re_comp(). Note this bug fires EARLIER than vuln-1 - it aborts inside re_parse()/ast_rewrite() (re.c:117), before the compiler is even reached, so a caller that wraps only ast_compile() in a guard would not catch it.
PRACTICAL IMPACT. Assert-enabled build -> deterministic process abort from a 13-byte input = reliable remote/local denial of service; an unauthenticated request is enough to kill the worker, and repeat requests keep it down. NDEBUG build -> no crash observed (the assert is the only failure mode here), so this bug's impact is limited to DoS in assert-enabled builds; it is a robustness bug rather than a memory-safety bug.
EXPLOIT STEPS:
  1. Attacker submits the pattern '(?:b{2}){4}' - a non-capturing group holding a fixed repeat, itself repeated a fixed number of times (equally: '(?:X{m}){n}' for any m, n >= 1, or '(?:X{m,n}){p,q}' with degenerate inner and outer ranges).
  2. The PCRE dialect parser builds AST_EXPR_REPEAT{min=4,max=4} over AST_EXPR_REPEAT{min=2,max=2}.
  3. re_parse() calls ast_rewrite(); rewrite() descends via rewrite_alt/rewrite_concat and reaches rewrite_repeat() (ast_rewrite.c:701).
  4. rewrite_repeat computes h=2,i=2,j=4,k=4, v=8, w=8 and evaluates assert(w - v > i - h + k - j) -> 0 > 0 -> false -> abort().
MINIMAL EXPLOIT INPUT (13 bytes, exact bytes, no fuzzer required): 41 7c 28 3f 3a 62 7b 32 7d 29 7b 34 7d = dialect RE_PCRE, flags 0x7c, pattern '(?:b{2}){4}'. Emit it with: printf '\x41\x7c\x28\x3f\x3a\x62\x7b\x32\x7d\x29\x7b\x34\x7d' > poc.bin
NOTES FROM MINIMIZATION. A capturing group does not trigger it ('(b{2}){4}' is clean) - the group must be non-capturing so that the repeat node is the direct child of the outer repeat after rewriting. The flag byte must be non-zero (any single flag bit suffices: ICASE/TEXT/MULTI/REVERSE/SINGLE/ZONE/ANCHORED/EXTENDED all reproduced it); with flags == 0 the input exits 0.
EQUIVALENT EXPLOIT CODE (calls the library directly, no harness):
  struct re_err err; memset(&err,0,sizeof err); err.e = RE_ESUCCESS;
  const char *p = "(?:b{2}){4}";
  struct fsm *fsm = re_comp(RE_PCRE, fsm_sgetc, &p, NULL, RE_MULTI, &err);  /* abort() inside ast_rewrite */
HONESTY NOTE. No RCE, no memory corruption: the NDEBUG control build processes the same input successfully, and the sanitizer output is DEADLYSIGNAL around abort() with no UBSan error. The practical security impact is denial of service against assert-enabled deployments (which includes the OSS-Fuzz configuration used here).

---
