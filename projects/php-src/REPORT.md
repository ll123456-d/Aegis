# PHP

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476
**Upstream report**: (withheld)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: NULL pointer dereference in Random\Randomizer::__unserialize() when the serialized members array omits the readonly Engine $engine property

- **Severity**: high
- **CWE**: CWE-476
- **Location**: `ext/random/randomizer.c:534 (Random\Randomizer::__unserialize -> Z_OBJ_P(zengine)) -> ext/random/randomizer.c:30 (randomizer_common_init -> engine_object->ce); reached from ext/standard/var_unserializer.re:305 (var_destroy delayed __unserialize) and ext/standard/var.c:1581 (PHP_VAR_UNSERIALIZE_DESTROY)`

**Root cause.** The internal class Random\Randomizer declares a readonly typed property with no default: 'public readonly Engine $engine;' (ext/random/random.stub.php:139). Because of that it starts life as IS_PROP_UNINIT. Random\Randomizer::__unserialize() (randomizer.c:506) only validates that the attacker-supplied members array has exactly one element and that element 0 is an array; it then calls object_properties_load(&randomizer->std, members[0]). An empty member array such as 'i:0;a:0:{}' loads no property at all, so $engine stays uninitialized. The next statement, zend_read_property(..., silent=true) at randomizer.c:533, uses the BP_VAR_IS fetch mode; zend_std_read_property() therefore skips the 'typed property must not be accessed before initialization' error path and returns &EG(uninitialized_zval) (IS_UNDEF, value.obj == NULL). Z_OBJ_P() on that zval yields NULL, and randomizer_common_init(randomizer, NULL) at randomizer.c:534 immediately evaluates engine_object->ce at randomizer.c:30. There is no IS_OBJECT / NULL / initialized check anywhere between the property read and the dereference, and the EG(exception) check at randomizer.c:528 runs before the read, so it cannot catch this case.

**Impact.** Deterministic denial of service against any PHP process that calls unserialize() on attacker-controlled data and lets the payload resolve Random\Randomizer (the documented default allowed_classes=true permits it). A 39-byte serialized string crashes the process: in an unsanitized production build the engine_object->ce load reads address 0x10 and takes a SIGSEGV; in the instrumented fuzz build the compiler-emitted UBSan null/type-mismatch check traps with SIGILL (exit code 132). Under PHP-FPM, every request carrying the payload kills the worker that handles it, and a small request loop burns through the worker pool, so the impact is sustained availability loss of the whole service, not just a single request. Only a NULL read is involved: no attacker-controlled write, no memory corruption and no code-execution primitive was observed, so confidentiality and integrity are not directly affected.

**Remediation.** Validate the property before handing it to randomizer_common_init(). In Random\Randomizer::__unserialize(), after object_properties_load(), require the 'engine' member to be present and to be an object of a class implementing Random\Engine, e.g.:

    zval *zengine = zend_read_property(randomizer->std.ce, &randomizer->std, "engine", strlen("engine"), /* silent */ true, NULL);
    if (Z_TYPE_P(zengine) != IS_OBJECT || !instanceof_function(Z_OBJCE_P(zengine), random_ce_Random_Engine)) {
        zend_throw_exception(NULL, "Invalid serialization data for Random\\Randomizer object", 0);
        RETURN_THROWS();
    }
    randomizer_common_init(randomizer, Z_OBJ_P(zengine));

Also reject an empty or missing member array explicitly (require the 'engine' key to be among the members before calling object_properties_load), and add a defensive NULL check plus ZEND_ASSERT(engine_object) at the top of randomizer_common_init() so future callers cannot pass NULL. Applications that must consume untrusted serialized data should use a strict allowed_classes whitelist that excludes Random\Randomizer, or switch to a non-executable format such as JSON. Fixing this specific bug does not remove the general risk of calling unserialize() on user input.

**Exploitation.** Attacker model: the attacker only needs to control a byte string that reaches PHP's unserialize() -- a cookie or hidden form field, a cache/message-queue value, an API body, or a session store that uses the php_serialize handler. No authentication, no privileges and no knowledge of heap layout are required.

Step-by-step exploit chain:
1. Send the 39-byte payload O:17:"Random\Randomizer":1:{i:0;a:0:{}}. The parser parses an object of class Random\Randomizer (the class exists in every stock PHP >= 8.2 build because ext/random cannot be disabled) whose single members entry is index 0 with value 'a:0:{}' (an empty array). Because the class has __unserialize, the parser stores the members array and defers the call.
2. At the end of the unserialize() call, PHP_VAR_UNSERIALIZE_DESTROY -> var_destroy() (var_unserializer.re:305) invokes Random\Randomizer::__unserialize([0 => []]).
3. __unserialize sees exactly one element whose value is an array, so both validation branches pass; object_properties_load() receives the empty array and assigns nothing, leaving the readonly typed $engine as IS_PROP_UNINIT.
4. zend_read_property(..., silent=true) is a BP_VAR_IS read, so instead of raising the uninitialized-typed-property error it returns &EG(uninitialized_zval); Z_OBJ_P() turns that into NULL.
5. randomizer_common_init(randomizer, NULL) evaluates NULL->ce (offset 0x10 of zend_object) and the process dies: SIGSEGV in a normal build, SIGILL from the UBSan trap in the sanitizer build. Execution never returns to the application.

Working PoC (PHP one-liner, stock PHP >= 8.2):
    php -r 'unserialize(file_get_contents("poc_min.bin"));'   # Segmentation fault (exit 139)
    # inline form (note the doubled backslash, PHP double-quoted string):
    php -r 'unserialize("O:17:\"Random\\Randomizer\":1:{i:0;a:0:{}}");'

Networked DoS PoC (illustrative; the endpoint must pass the body to unserialize()):
    #!/usr/bin/env python3
    import urllib.request
    POC = b'O:17:"Random\\Randomizer":1:{i:0;a:0:{}}'
    TARGET = "http://victim.example/index.php?fallback=1"
    for _ in range(200):
        req = urllib.request.Request(TARGET, data=POC)
        try:
            print(urllib.request.urlopen(req, timeout=5).status)
        except Exception as exc:
            print("worker died or request failed:", exc)

Honest limits: this is a pure NULL read at a fixed offset (zend_object.ce). The typed property assignment path enforces 'Engine' via zend_verify_property_type(strict=true), so the attacker cannot instead plant a forged pointer in $engine; an omitted property is the only way to reach NULL, and nothing is written before the fault. There is therefore no memory-corruption, info-leak or remote-code-execution primitive in this bug -- the realistic outcome is reliable, cheap, repeatable process termination (DoS), which still matters for a library that is routinely fed untrusted data. The evidence shows the exact same failure for the AFL crash file and for the minimized 39-byte input, with the identical faulting PC offset 0x14ae437 across four replays (ASLR only changes the base address).

---
