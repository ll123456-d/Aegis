/* FuzzAgent harness for E2E benchmark task vigile2e_oss-fuzz_410939009 (QuickJS).
 *
 * This file is a verbatim reuse of the OSS-Fuzz official harness
 *   fuzz/fuzz_compile.c   (project: quickjs, https://github.com/google/oss-fuzz)
 * Target discovery (rank-1, authoritative E2E target): fuzz_compile.
 *
 * The harness feeds untrusted JS source (data/size) through the full
 *   compile -> serialize -> deserialize -> execute pipeline:
 *     1. JS_Eval(..., JS_EVAL_FLAG_COMPILE_ONLY | JS_EVAL_TYPE_MODULE)  compile only
 *     2. js_std_await(ctx, obj)                                         instantiate module
 *     3. JS_WriteObject(..., JS_WRITE_OBJ_BYTECODE)                     serialize to bytecode
 *     4. JS_ReadObject(..., JS_READ_OBJ_BYTECODE)                       deserialize bytecode
 *     5. JS_ResolveModule + JS_EvalFunction + js_std_loop              execute
 * One path therefore covers the JS parser, the bytecode encoder/decoder
 * and module evaluation (the ground-truth crash is reachable through it).
 *
 * Runtime/context are created per input inside LLVMFuzzerTestOneInput
 * (JS_NewRuntime -> JS_NewContext -> test_one_input_init).  This mirrors
 * the upstream OSS-Fuzz harness exactly; no external initialization is
 * required to fuzz this entry point.
 */

#include "quickjs.h"
#include "quickjs-libc.h"
#include "cutils.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    uint8_t *null_terminated_data = malloc(size + 1);
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    JSValue obj = JS_Eval(ctx, (const char *)null_terminated_data, size, "<none>", JS_EVAL_FLAG_COMPILE_ONLY | JS_EVAL_TYPE_MODULE);
    free(null_terminated_data);
    //TODO target with JS_ParseJSON
    if (JS_IsException(obj)) {
        js_std_free_handlers(rt);
        JS_FreeValue(ctx, obj);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    obj = js_std_await(ctx, obj);
    size_t bytecode_size;
    uint8_t* bytecode = JS_WriteObject(ctx, &bytecode_size, obj, JS_WRITE_OBJ_BYTECODE);
    JS_FreeValue(ctx, obj);
    if (!bytecode) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    obj = JS_ReadObject(ctx, bytecode, bytecode_size, JS_READ_OBJ_BYTECODE);
    js_free(ctx, bytecode);
    if (JS_IsException(obj)) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    reset_nbinterrupts();
    /* this is based on
     * js_std_eval_binary(ctx, bytecode, bytecode_size, 0);
     * modified so as not to exit on JS exception
     */
    JSValue val;
    if (JS_VALUE_GET_TAG(obj) == JS_TAG_MODULE) {
        if (JS_ResolveModule(ctx, obj) < 0) {
            JS_FreeValue(ctx, obj);
            js_std_free_handlers(rt);
            JS_FreeContext(ctx);
            JS_FreeRuntime(rt);
            return 0;
        }
        js_module_set_import_meta(ctx, obj, FALSE, TRUE);
    }
    val = JS_EvalFunction(ctx, obj);
    if (JS_IsException(val)) {
        js_std_dump_error(ctx);
    } else {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val);
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);

    return 0;
}
