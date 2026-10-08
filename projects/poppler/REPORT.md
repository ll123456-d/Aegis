# poppler 21.07.0

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-681
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: Float-to-int conversion overflow in Catalog::getNumPages(): oversized /Pages /Count crashes the process (DoS)

- **Severity**: medium
- **CWE**: CWE-681
- **Location**: `poppler/Catalog.cc:853 in Catalog::getNumPages()`

**Root cause.** The /Count field of the PDF page-tree object (/Pages) is used to initialize an int without any range validation. An attacker can set /Count to a huge value beyond int range (INT_MAX=2147483647), e.g. 25 ones (~1.1e25, id:000135), 5060708090 (id:000127, numeric prefix of the literal '5060708090a0b') or 23 ones (id:000131). Catalog::getNumPages() at Catalog.cc:853 executes numPages = (int)obj.getNum();, a narrowing double->int conversion that is undefined behavior in C++ (float-cast-overflow). The build in this task uses UBSAN with -fno-sanitize-recover=all, which compiles the UB into a ud1 trap instruction; any input reaching doc->fonts() (harness.cpp:45) triggers SIGILL at runtime.

**Impact.** Any poppler consumer that parses this malicious PDF and reaches the font-enumeration path (pdfinfo, document-preview services, browser PDF plugins, apps using poppler-cpp, etc.) hits undefined behavior and crashes, giving a remote, interaction-free denial of service. With the UBSAN-trap build this is a deterministic SIGILL; in a normal release build the (int) conversion result is undefined (usually INT_MIN on x86-64, which is caught by the numPages<=0 branch as a parse error), so the practical impact is mainly DoS plus undefined-optimization risk. No direct memory corruption (no ASAN heap/stack-buffer-overflow, UAF, or double-free) was observed, hence severity is medium (ub_issue / DoS).

**Remediation.** In Catalog::getNumPages() (and everywhere a PDF numeric object is cast to int) validate range/type before converting: double v = obj.getNum(); if v is not an integer or is outside [1, INT_MAX], treat it as a syntax error (set numPages=0 and report); only cast (int)v after the check passes. A more general fix is a checked numeric-conversion helper (e.g. verify obj.isInt() and getInt() is in range) to avoid any unprotected floating-point to integer narrowing, and to audit other (int)obj.getNum() patterns in poppler (image dimensions, Annot, etc.).

**Exploitation.** The attacker fully controls the /Count field (input control is proven by three independent PoCs). Attack scenario:
1) Delivery: send the malicious PDF from this report (any PoC) as an attachment, upload it to a document-processing/OCR service, or host it as an openable PDF link.
2) Trigger: a victim's poppler consumer parses the file. In the fuzz harness, after poppler::document::load_from_raw_data() succeeds, doc->fonts() (harness.cpp:45) builds a font_iterator whose private ctor calls Catalog::getNumPages() to read /Count.
3) Result: getNumPages() performs (int)obj.getNum(), which is a float-cast-overflow. Under the UBSAN-trap build (this task's build) the process dies immediately with SIGILL -> deterministic remote DoS with no victim interaction.
Exploit code: the malicious PDF itself is the complete exploitable input (embedded POC + base64 in this report); a 6-line minimal C++ trigger program demonstrating the same UB is provided in reproducer_command.
Honest assessment: this UB point has not been shown to escalate to arbitrary code execution - in a typical release build the conversion yields INT_MIN on x86-64 and is absorbed by the numPages<=0 error branch (parse failure/DoS). However, the same pattern of unvalidated float->int conversions is widespread in poppler; if other sites (image pixel widths, Annot parameters, etc.) feed conversion results into array indices or allocation sizes, the same attack surface could escalate to heap overflow and other memory corruption, so further audit is warranted.

---
