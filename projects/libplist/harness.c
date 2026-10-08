/*
 * libFuzzer harness for libplist (libimobiledevice/libplist)
 *
 * Target: plist_from_memory() -> plist_sort() -> plist_free()
 *
 * Note：
 *  - plist_from_memory is the auto format detection entry (binary/XML/JSON/OpenStep),
 *    A single LLVMFuzzerTestOneInput can cover all four parsers.
 *  - After parsing succeeds, call plist_sort(root) to fully reproduce plistutil -s (--sort)
 *    the target vulnerability path（in src/plist.c plist_sort, the NEXT_KEY/KEY_STRVAL macro has no
 *    null-pointer-dereference caused by the NULL guard).
 *  - Global initialization of libplist parsers is done in src/plist.c
 *    __attribute__((constructor)) libplist_initialize done automatically,
 *    Therefore LLVMFuzzerInitialize requires no additional global state.
 *
 * Compile (full-library linking by Environment Agent):
 *   clang -fsanitize=fuzzer,address -I <ws>/include -I <ws>/src \
 *         -I <ws>/libcnary/include -DPACKAGE_VERSION=\"2.6.0\" -DHAVE_STRNDUP \
 *         harness.c src/*.c libcnary/*.c
 */
#include <plist/plist.h>

#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    /* libplist's parser initialization is done automatically by __attribute__((constructor)),
     * No extra global state is needed here. Keep this entry point for future extensions (e.g., loading external dictionary/config). */
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Defense: skip empty input. plist_from_memory returns PLIST_ERR_INVALID_ARG when length==0,
     * return early here to avoid pointless calls. */
    if (size == 0) {
        return 0;
    }

    /* The length parameter of plist_from_memory is uint32_t. libFuzzer actual input is far smaller than 4GiB,
     * But oversized input is skipped directly to avoid semantic ambiguity after truncation (the parser reads by the truncated length and will not read out of bounds,
     * but skipping is cleaner). */
    if (size > UINT32_MAX) {
        return 0;
    }

    plist_t root = NULL;
    plist_err_t err = plist_from_memory((const char *)data, (uint32_t)size, &root, NULL);

    if (err == PLIST_ERR_SUCCESS && root != NULL) {
        /* Reproduce plistutil -s path：sort the parsed tree to reach the target vulnerability point. */
        plist_sort(root);
        /* plist_free(NULL) is safe; here root is freed only if non-NULL. */
        plist_free(root);
    }
    /* root remains NULL on parse failure; no need to free. */
    return 0;
}
