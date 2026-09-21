/* Copyright 2026 <system> Harness Generation Agent
 *
 * quickjs_readobject_fuzzer: a clean, pure deserialization fuzz target for
 * QuickJS JS_ReadObject() (binary bytecode / object-graph deserializer).
 *
 * Design rationale (vs. the pre-existing fuzz/fuzz_bytecode.c):
 *   - fuzz_bytecode.c spends most of its body on unrelated JS_Eval setup, only
 *     stamps the 'QCAM' magic when data[0]%2==0, and never varies the read
 *     flags. This harness forwards the raw fuzz bytes straight into the
 *     deserializer and systematically exercises the flag combinations.
 *
 * Skeleton (per input):
 *   for each mode in {BYTECODE, BYTECODE|REFERENCE, REFERENCE,
 *                     BYTECODE|REFERENCE|SAB}:
 *       JS_ReadObject(fuzz_data, mode)
 *         -> (if not exception) JS_EvalFunction(exec)
 *
 * The 4-mode loop matters: the 5 known repro issues in /work are
 * driven by object graphs that are NOT 'QCAM' bytecode (poc0 starts with
 * `01 05 00 0c`), and only crash under specific flag sets.  Running one
 * representative of each deserialization mode per input guarantees both the
 * known repro paths and broad systematic flag coverage.
 *
 * Coverage map:
 *   - deserialization: JS_ReadObjectAtoms / JS_ReadObjectRec /
 *     JS_ReadFunctionBytecode (get_u32 OOB, CWE-125) / JS_ReadString /
 *     JS_DupAtomRT (atom index OOB, CWE-125) / JS_ReadFunctionTag (negative
 *     count heap write, CWE-787)
 *   - execution: JS_CallInternal (zero-bytecode OOB read, undersized frame
 *     stack OOB read, CWE-125)
 */
#include "quickjs.h"
#include "quickjs-libc.h"

#include <stdint.h>
#include <stdlib.h>

/* -------------------------------------------------------------------------
 * One-time fuzzer setup.  There is intentionally no cached global runtime:
 * every input gets a fresh JSRuntime/JSContext so that deserialized objects,
 * atoms and GC state cannot accumulate across iterations.  Accumulated state
 * would turn per-input heap bugs into "leak" noise and could hide or create
 * state-dependent crashes.  All per-run setup therefore lives in
 * LLVMFuzzerTestOneInput (see initialization_summary in harness_report.json).
 * ----------------------------------------------------------------------- */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    return 0;
}

/* Bounds the number of interrupt checkpoints executed by JS_EvalFunction so a
 * maliciously decoded function cannot hang the fuzzer in an infinite loop. */
static int nbinterrupts;

static int interrupt_handler(JSRuntime *rt, void *opaque) {
    nbinterrupts++;
    return (nbinterrupts > 100);
}

static void reset_nbinterrupts(void) {
    nbinterrupts = 0;
}

/* Deserialization modes exercised for every input.  Order matters: the first
 * entry (plain JS_READ_OBJ_BYTECODE) reproduces the known poc_driver crashes. */
static const int kReadFlags[4] = {
    JS_READ_OBJ_BYTECODE,                                       /* func/module */
    JS_READ_OBJ_BYTECODE | JS_READ_OBJ_REFERENCE,               /* +obj refs   */
    JS_READ_OBJ_REFERENCE,                                      /* obj graph   */
    JS_READ_OBJ_BYTECODE | JS_READ_OBJ_REFERENCE | JS_READ_OBJ_SAB,
};

/* Try to deserialize + execute under one flag set.  Returns 0 normally; the
 * per-iteration runtime is torn down by the caller. */
static void try_read_object(JSContext *ctx, const uint8_t *data, size_t size,
                            int flags) {
    JSValue obj = JS_ReadObject(ctx, data, size, flags);

    if (JS_IsException(obj)) {
        /* Drain the pending exception; the returned value is freed with the
         * per-iteration runtime. */
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
        return;
    }

    /* Deserialization succeeded: execute the decoded function/module.
     * Required to reach the JS_CallInternal execution-stage bugs. */
    if (JS_VALUE_GET_TAG(obj) == JS_TAG_MODULE) {
        if (JS_ResolveModule(ctx, obj) < 0) {
            JS_FreeValue(ctx, obj);
            return;
        }
        js_module_set_import_meta(ctx, obj, 0, 1);
    }
    reset_nbinterrupts();
    JSValue result = JS_EvalFunction(ctx, obj);
    if (JS_IsException(result)) {
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
    } else {
        JS_FreeValue(ctx, result);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* At least a 4-byte QCAM magic (bytecode) or an object header. */
    if (size < 4)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    if (!rt)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }

    /* Guards: 64 MB heap limit, 64 KB stack limit, instruction interrupt.
     * Prevents deep recursive deserialization (JS_ReadObjectRec) and
     * infinite decoded bytecode loops from becoming harness-level faults. */
    JS_SetMemoryLimit(rt, 0x4000000);   /* 64 MB */
    JS_SetMaxStackSize(rt, 0x10000);    /* 64 KB */
    JS_SetInterruptHandler(rt, interrupt_handler, NULL);

    /* `data` stays alive for the whole iteration, so ROM_DATA zero-copy refs
     * would be safe here as well; the REFERENCE/SAB modes are covered above. */
    for (int i = 0; i < 4; i++) {
        try_read_object(ctx, data, size, kReadFlags[i]);
    }

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}
