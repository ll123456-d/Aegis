# Little CMS 2

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-843
**Upstream report**: (withheld for double-blind review)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: lcms2 LUT optimizer casts interpolation function pointer to an incompatible type; a malicious ICC triggers UBSAN undefined behavior and process abort (DoS)

- **Severity**: low
- **CWE**: CWE-843
- **Location**: `src/cmsopt.c:781 (mis-typed assignment); src/cmslut.c:1451 (UBSAN-detected bad call)`

**Root cause.** In the LUT optimization path OptimizeByResampling (src/cmsopt.c:781), when a pipeline contains only a CLUT stage (no pre/post curves), lcms assigns the 16-bit CLUT interpolation function pointer `Interpolation.Lerp16` (type `_cmsInterpFn16`, third parameter `const cmsInterpParams*`) to the pipeline-level evaluator `Dest->Eval16Fn` (type `_cmsPipelineEval16Fn`, third parameter `const void*`) via an explicit cast. Later FixWhiteMisalignment (cmsopt.c:582) calls it through cmsPipelineEval16 (cmslut.c:1451), invoking the actual function TetrahedralInterp16 (cmsintrp.c:724) through an incompatible function-pointer type -- undefined behavior per the C standard (function type mismatch). On x86-64 the ABI happens to be compatible (all pointer arguments pass in the same registers), so production builds do not misbehave, but UBSAN's function check detects it and, with `-fno-sanitize-recover=all`, aborts.

**Impact.** Any ICC that cmsOpenProfileFromMem/cmsOpenProfileFromFile can open (no malformation required; a valid profile containing a 3D LUT suffices, e.g. the official seed alltags.icc or the 504-byte matrix-shaper profile) triggers this undefined behavior as soon as the application reaches the WriteOutputLUT/optimization path (typically cmsGetPostScriptCRD/cmsGetPostScriptCSA -- print/PDF colour-conversion flows -- or cmsCreateTransform). On builds that enable UBSAN's function check with -fno-sanitize-recover=all (OSS-Fuzz/CI/debug builds), the process dies with SIGABRT, giving an attacker who can deliver a malicious ICC file a remote denial-of-service primitive. Production (non-sanitizer) builds show no memory corruption under the current ABI, but the UB itself is a genuine defect whose effect could change under future compiler optimizations.

**Remediation.** Do not cast the function pointer at cmsopt.c:781. Add an adapter with the exact `_cmsPipelineEval16Fn` signature that casts `void*` back to `const cmsInterpParams*` and calls `Lerp16` (see the fix snippet in the exploitation section), so Eval16Fn's type matches the callee exactly. Audit other optimized evaluators (PrelinEval16, etc.) the same way; upstream could alternatively unify the third parameter of `_cmsInterpFn16` and `_cmsPipelineEval16Fn` to `const void*` and cast inside the interpolators.

**Exploitation.** Attack scenario: lcms2 is widely used to parse untrusted ICC profiles -- OS colour management, Ghostscript/ImageMagick and other imaging/printing tools, browser colour management, RAW photo processing, printer drivers. An attacker embeds a malicious ICC in an image (EXIF/ICC chunk), PDF, or uploads a profile; the target opens it and reaches PostScript CRD/CSA generation (print/PDF colour conversion) or cmsCreateTransform. Steps: (1) supply any valid ICC containing a 3D CLUT (this report's 504-byte matrix-shaper PoC or the official alltags.icc); (2) cmsOpenProfileFromMem succeeds; (3) the app calls cmsGetPostScriptCRD/CSA (or any path reaching WriteOutputLUT->OptimizeByResampling); (4) cmsopt.c:781 casts Lerp16 and stores it as Eval16Fn; (5) FixWhiteMisalignment->cmsPipelineEval16 calls TetrahedralInterp16 through the wrong type -- UBSAN flags it and SIGABRT under -fno-sanitize-recover=all. Honest assessment: no memory corruption, no code execution; the practical impact is remote DoS only on targets built with strict UBSAN; production builds are unaffected. Exploit code: min_repro.c (public API only) + poc.icc, both in reproducer_command; running it yields the UBSAN abort. Fix snippet:

---
