/*
 * Fuzz harness for H3 local IJ functions -- i.e. OSS-Fuzz issue 51208 / ARVO 51208
 * the target fuzzerLocalIj.
 *
 * This file reuses the logic of upstream src/apps/fuzzers/fuzzerLocalIj.c:25-75 line by line
 * (the inputArgs struct layout, testTwoIndexes(), and the invocation of LLVMFuzzerTestOneInput
 * The order is exactly the same; the only change is the removal of the #include of "aflHarness.h": this snapshot's
 * The header file is missing from the src/apps/applib/include/ directory (the directory only contains args.h / benchmark.h /
 * kml.h / test.h / utility.h); directly reusing the original files will fail to compile due to missing headers,
 * This in turn causes the entire CMake configure stage to fail (CMakeLists.txt:163 lists that .h in
 * APP_SOURCE_FILES). The responsibility of AFL_HARNESS_MAIN(sizeof(inputArgs)) at the end of the original file is now handled by
 * The semantically equivalent adaptation layer at the end of this file handles:
 *   - The macro expands to nothing when H3_USE_LIBFUZZER is defined (as OSS-Fuzz / src/build.sh does),
 *     main is provided by $LIB_FUZZING_ENGINE (libFuzzer);
 *   - Otherwise provide an AFL++-style main (supports --generate to produce fixed-length all-zero seeds,
 *     and single-file argument reads 32 bytes then calls LLVMFuzzerTestOneInput).
 *
 * Target vulnerability (H3-LOCALIJ-OOB-READ / CWE-125, CWE-129) trigger path:
 *   LLVMFuzzerTestOneInput                       (fuzzerLocalIj.c:45)
 *     -> localIjToCell(args->index, {i,j}, 0, &out)   (fuzzerLocalIj.c:58)
 *       -> ijToIjk                              (coordijk.c:530, no range validation)
 *       -> localIjkToCell                       (localij.c:302)
 *          res == 0 branch: bounds check only tests the upper bound
 *          `ijk->i > 1 || ijk->j > 1 || ijk->k > 1` (localij.c:320)
 *          —— negative numbers completely bypass
 *       -> _unitIjkToDigit returns INVALID_DIGIT(7)   (coordijk.c:254)
 *       -> _getBaseCellNeighbor: baseCellNeighbors[baseCell][7]  (baseCells.c:901)
 *          baseCellNeighbors declared as [NUM_BASE_CELLS][7] (baseCells.h:39)
 *          -> global-buffer-overflow READ
 *
 * build (consistent with src/build.sh):
 *   $CC $CFLAGS -DH3_PREFIX="" -DH3_USE_LIBFUZZER=1 \
 *       -Isrc/apps/applib/include -Isrc/h3lib/include -Ibuild/src/h3lib/include \
 *       -c harness.c -o harness.o
 *   $CC $CFLAGS $LIB_FUZZING_ENGINE -rdynamic harness.o -o fuzzerLocalIj lib/libh3.a
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h3api.h"

/* Layout is identical to upstream fuzzerLocalIj.c:25-31: 8+8+4+4+4 = 28 bytes,
 * Padded to 32 bytes due to 8-byte alignment; therefore the fuzz input must be >= 32 bytes. */
typedef struct {
    H3Index index;
    H3Index index2;
    int i;
    int j;
    uint32_t mode;
} inputArgs;

/* Consistent with upstream fuzzerLocalIj.c:33-43 */
void testTwoIndexes(H3Index index, H3Index index2) {
    int64_t distance;
    H3_EXPORT(gridDistance)(index, index2, &distance);
    int64_t size;
    H3Error err = H3_EXPORT(gridPathCellsSize)(index, index2, &size);
    if (!err) {
        H3Index *output = calloc(size, sizeof(H3Index));
        H3_EXPORT(gridPathCells)(index, index2, output);
        free(output);
    }
}

/* Consistent with upstream fuzzerLocalIj.c:45-75 */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < sizeof(inputArgs)) {
        return 0;
    }
    const inputArgs *args = (const inputArgs *)data;

    // Note that index and index2 need to be in the approximate area for these
    // tests to make sense.
    // Test with mode set to 0 since that is expected to yield more interesting
    // results.
    testTwoIndexes(args->index, args->index2);
    H3Index out;
    CoordIJ ij = {.i = args->i, .j = args->j};
    H3Error err = H3_EXPORT(localIjToCell)(args->index, &ij, 0, &out);
    if (!err) {
        testTwoIndexes(args->index, out);
    }

    H3_EXPORT(cellToLocalIj)(args->index, args->index2, 0, &ij);

    // Test again with mode
    uint32_t mode = args->mode;
    err = H3_EXPORT(localIjToCell)(args->index, &ij, mode, &out);
    if (!err) {
        testTwoIndexes(args->index, out);
    }

    H3_EXPORT(cellToLocalIj)(args->index, args->index2, mode, &ij);

    return 0;
}

/* ---------------------------------------------------------------------------
 *  Equivalent adaptation layer for AFL_HARNESS_MAIN(sizeof(inputArgs)) in the original aflHarness.h.
 * empty when H3_USE_LIBFUZZER is defined (libFuzzer provides main);
 * Otherwise provide a main consistent with the semantics of upstream aflHarness.h:47-68.
 * ------------------------------------------------------------------------ */
#ifndef H3_USE_LIBFUZZER

/**
 * Generate an AFL++ test case file of length expectedSize filled with zeros.
 * Semantically equivalent to generateTestCase() at upstream aflHarness.h:37-45, but with its write defect fixed
 * (upstream uses a 1-byte object as the source and calls fwrite expectedSize times, which reads out of bounds under ASAN).
 */
static int generateTestCase(const char *filename, size_t expectedSize) {
    FILE *fp = fopen(filename, "wb");
    if (fp == NULL) {
        fprintf(stderr, "ERROR: Failed to open %s.\n", filename);
        return 1;
    }
    uint8_t *buf = (uint8_t *)calloc(expectedSize > 0 ? expectedSize : 1, 1);
    if (buf == NULL) {
        fprintf(stderr, "ERROR: Failed to allocate %zu bytes.\n", expectedSize);
        fclose(fp);
        return 1;
    }
    size_t written = fwrite(buf, 1, expectedSize, fp);
    free(buf);
    if (written != expectedSize) {
        fprintf(stderr, "ERROR: Error writing\n.\n");
        fclose(fp);
        return 1;
    }
    fclose(fp);
    return 0;
}

/**
 * AFL++ entry point. Usage:
 *   ./fuzzerLocalIj --generate <file>   # generate a 32-byte all-zero seed
 *   ./fuzzerLocalIj <file>              # read a 32-byte test case and execute it
 */
int main(int argc, char *argv[]) {
    if (argc == 3) {
        if (strcmp(argv[1], "--generate") != 0) {
            fprintf(stderr,
                    "ERROR: Invalid option (should be --generate, otherwise "
                    "look at aflHarness.h to see options).\n");
            return 1;
        }
        return generateTestCase(argv[2], sizeof(inputArgs));
    }
    if (argc != 2) {
        fprintf(stderr, "ERROR: Should have one argument (test case file)\n.\n");
        return 1;
    }
    const char *filename = argv[1];
    FILE *fp = fopen(filename, "rb");
    if (fp == NULL) {
        fprintf(stderr, "ERROR: Failed to open %s.\n", filename);
        return 1;
    }
    uint8_t data[sizeof(inputArgs)];
    if (fread(&data, sizeof(inputArgs), 1, fp) != 1) {
        fprintf(stderr, "ERROR: Error reading\n.\n");
        fclose(fp);
        return 1;
    }
    fclose(fp);
    return LLVMFuzzerTestOneInput(data, sizeof(inputArgs));
}

#endif  // H3_USE_LIBFUZZER
