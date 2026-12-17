# tiny-regex-c

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-125
**Upstream report**: [#104](https://github.com/kokke/tiny-regex-c/issues/104)
**Evidence type**: AddressSanitizer

---

## Finding 1: Global-buffer-overflow: stale re_compiled[] CHAR_CLASS token reads past the static ccl_buf[40] in re_compile()/matchrange()

- **Severity**: medium
- **CWE**: CWE-125
- **Location**: `src/re.c:312 in matchrange (reached via matchcharclass re.c:349 -> matchone re.c:388 -> matchpattern re.c:522 -> re_matchp re.c:95)`

**Root cause.** re_compile() keeps its token table (static regex_t re_compiled[30], re.c:114) and its character-class buffer (static unsigned char ccl_buf[40], re.c:115) in process-global statics that are never reset between calls. When a character class is being parsed the token is published BEFORE the class body is validated: re.c:191 sets re_compiled[j].type = CHAR_CLASS and re.c:226 sets re_compiled[j].u.ccl = &ccl_buf[buf_begin]. The three overflow guards around the two-byte escaped write are mutually inconsistent (re.c:200 uses '>= MAX_CHAR_CLASS_LEN - 1' while re.c:211 and re.c:218 use '>= MAX_CHAR_CLASS_LEN'), and every one of them exits with a bare 'return 0' at re.c:203 / re.c:214 / re.c:222 that SKIPS the NUL terminator written at re.c:225. A 40-byte pattern such as '[' followed by 39 'a' therefore fills ccl_buf[1..39] with 39 non-NUL bytes and returns NULL, leaving ccl_buf unterminated. A subsequent re_compile() call whose body never writes re_compiled[0] -- the lone-trailing-backslash branch at re.c:140-168 is disabled by 'if (pattern[i+1] != 0)' -- returns a NON-NULL handle whose first token is still the stale CHAR_CLASS pointing into that unterminated buffer. matchcharclass() then walks the buffer looking for a terminator, and matchrange() reads ccl_buf[40], one byte past the end of the 40-byte array.

**Impact.** Any process that calls the public API (re_compile / re_match / re_matchp) on more than one attacker-supplied pattern is affected. The out-of-bounds read is a deterministic, reproducible process abort under AddressSanitizer or any hardened build (SIGABRT, exit 134), i.e. a remote denial of service for services that compile untrusted patterns (log processors, WAF/rule engines, input validators, search boxes). The byte that is read comes from adjacent global memory and feeds a range comparison in matchrange(), so it can also silently flip a match/no-match decision; no write primitive and no information-leak channel were demonstrated, so full code execution is not realistic from this bug alone.

**Remediation.** Do not publish a token before its data is complete, and always terminate the class buffer before any early return. Concretely: (1) move the re_compiled[j].u.ccl = &ccl_buf[buf_begin] assignment (re.c:226) so that it happens only on the success path, after the guards; (2) replace the three inconsistent bounds checks (re.c:200, re.c:211, re.c:218) with a single check that reserves room for both the payload byte and the NUL terminator, e.g. 'if (ccl_bufidx >= MAX_CHAR_CLASS_LEN - 1) return 0;' uniformly; (3) write the terminator before bailing out, or clear the shared state at the top of re_compile() with 'memset(re_compiled, 0, sizeof(re_compiled)); ccl_buf[0] = 0;' so that a failed compile can never leave a stale, non-NULL-looking token behind. The upstream narrow guard added at re.c:237-240 (commit 1a279e0) only patches one specific malformed pattern and does not fix this structural state-reuse problem.

**Exploitation.** ATTACKER CONTROL: the attacker fully controls the pattern string handed to re_compile() / re_match() / re_matchp(). No special privileges, no file access and no prior state are needed beyond the service having compiled at least one earlier pattern in the same process (which is the normal case for any long-running service).

PRACTICAL IMPACT: a guaranteed one-byte out-of-bounds READ at ccl_buf[40], which under ASan or a hardened build aborts the process (SIGABRT / exit 134). In a non-ASan build the read returns an adjacent global byte that is then used as the upper bound of a range comparison, so an attacker can additionally nudge match results. There is no write primitive, so this is a denial-of-service / logic-corruption bug, not a memory-corruption-to-RCE bug; claiming RCE would be dishonest.

CONCRETE EXPLOIT STEPS (against a service that compiles user patterns, e.g. a log-search or rule engine):
  1. Request 1: submit the pattern '[abc]z' (or any valid class pattern) so that re_compiled[0] becomes a CHAR_CLASS whose u.ccl points at &ccl_buf[1] and the buffer is NUL-terminated.
  2. Request 2: submit the 40-byte pattern '[' + 39 x 'a'. re_compile() overwrites ccl_buf[1..39] with non-NUL bytes and returns NULL at re.c:222 WITHOUT writing the terminator, leaving re_compiled[0] as a stale CHAR_CLASS over an unterminated buffer.
  3. Request 3: submit the single-byte pattern '\'. The escape branch body is skipped, so re_compiled[0] is untouched and re_compile() returns a NON-NULL handle. Any match attempt against it (re_match / re_matchp) walks the class buffer and reads ccl_buf[40].
  4. Repeat step 3 (or interleave steps 2-3) to keep aborting the worker; with a threaded / worker-pool service this is a cheap, repeatable remote DoS.

EXPLOIT PoC: the self-contained C program embedded in reproducer_command below performs exactly these three calls in one process and aborts with the ASan report. Equivalent one-liner against the fuzzer binary (state-dependent, so all inputs go to ONE process):
  ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0 ./tiny_regex_c_fuzzer \
    prime1.bin prime2.bin prime3.bin crash.bin

---
