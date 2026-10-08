# woff2

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-628
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: woff2 encode path ConvertTTFToWOFF2 calls memcpy(NULL,0) for the empty transformed loca table, triggering a UBSAN nonnull-attribute violation

- **Severity**: low
- **CWE**: CWE-628
- **Location**: `src/store_bytes.h:49 in woff2::StoreBytes <- src/woff2_enc.cc:270 in ConvertTTFToWOFF2`

**Root cause.** TransformGlyfAndLocaTables (src/transform.cc:297-298) sets the transformed loca table to data=NULL and length=0 at the end of the encoding transform (loca becomes an empty table after transformation). Then the table-writing loop of ConvertTTFToWOFF2 (src/woff2_enc.cc:263-272) iterates OutputOrderedTags and, for the original 'loca' tag, obtains that empty table via FindTable(tag ^ 0x80808080) and, without a NULL check, calls StoreBytes(table_to_store->data, table_to_store->length, ...) (store_bytes.h:47-51), which executes memcpy(&dst[*offset], NULL, 0). C standard 7.24.2.1 requires memcpy pointer arguments to be valid even for a zero-length copy; libc declares the second parameter with the __nonnull attribute (string.h:44), so UBSAN's nonnull-attribute check fires immediately.

**Impact.** In builds that enable -fsanitize=undefined -fsanitize-trap (as in this task's AFL++ fuzz build), any TTF input containing glyf and loca tables aborts the process with SIGILL (exit 132), a single-request denial of service. In default report mode or production builds, the zero-length memcpy touches no memory, encoding completes normally, and there is no memory corruption, no information disclosure, and no path to RCE. The UB also produces persistent noise in fuzzing/CI, masking genuine memory-safety bugs.

**Remediation.** 1) Preferred: in the woff2_enc.cc table-writing loop (~lines 263-272), skip zero-length tables or check for NULL: if (table_to_store->length > 0) { StoreBytes(...); }. 2) Or short-circuit zero length inside StoreBytes (store_bytes.h:47-51): if (len > 0) memcpy(&dst[*offset], data, len); *offset += len;. 3) Or, in transform.cc:297-298, do not set transformed_loca->data to NULL; point it at a static empty buffer so no invalid pointer is carried. 4) Defense-in-depth: filter out all length==0 tables before writing in ConvertTTFToWOFF2.

**Exploitation.** The attacker controls the presence and contents of the glyf/loca tables in the input TTF byte stream; any valid TrueType font containing glyf and loca tables (a normal system font is enough, and the minimal 180-byte POC embedded below also suffices) triggers the issue -- no malformed input is required.

Practical impact:
1) DoS: under a trap-mode UBSAN build, ConvertTTFToWOFF2 hits SIGILL at store_bytes.h:49 and terminates the process. An attacker only needs to make a target service (e.g. a font upload/convert/subset API) encode an arbitrary valid TTF to crash that service process with a single request.
2) Log/alert noise: in report mode, every encoding prints 'runtime error: null pointer passed as argument 2' to stderr, which can amplify logs or disturb monitoring.
3) No RCE / no information disclosure: a len=0 memcpy reads and writes no bytes, and NULL is never dereferenced. This is a violation of libc's __nonnull contract (UB) and cannot be turned into a memory-corruption primitive.

Exploit steps:
1. Obtain any TTF containing glyf+loca (e.g. DejaVuSans.ttf or the embedded POC below).
2. Submit it to a target calling woff2::ConvertTTFToWOFF2.
3. Internally: ReadFontCollection -> NormalizeFontCollection -> TransformFontCollection -> TransformGlyfAndLocaTables; transform.cc:297-298 sets the transformed loca table to data=NULL,length=0.
4. The table-writing loop at woff2_enc.cc:270 fetches that empty table via FindTable('loca'^0x80808080) and calls StoreBytes(NULL,0) -> memcpy(&transform_buf[off], NULL, 0).
5. Trap build -> SIGILL terminates the process; report build -> prints the runtime error and returns normally.

A ready-to-use triggering program (minimal reproducer) is given in reproducer_command; the triggering input is embedded in trigger_paths[0].

---
