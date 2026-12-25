/*
 * libxls fuzz harness -- main entry xls_open_buffer (rank 1)
 *
 * Covered paths:
 *   1. xls_open_buffer: full OLE2 + BIFF parsing chain (including the <CVE> fix area
 *      read_MSAT family, see src/ole.c)
 *   2. xls_summaryInfo: OLE summary property parsing (rank 3 coverage gap)
 *   3. xls_getCSS: fixed 65535 buffer + strcat output path (rank 4 coverage gap)
 *   4. xls_getWorkSheet + xls_parseWorkSheet: worksheet record parsing (rank 5)
 *
 * Global initialization requirement: none. xls_open_buffer is self-contained (internally ole2_open_buffer handles its own
 * allocates/frees OLE2 structures), no need for LLVMFuzzerInitialize to do expensive one-time setup.
 */
#include "xls.h"

#include <stdint.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Defense: empty input has no parsing value, return directly to avoid spurious crash on 0-length input. */
    if (size == 0) {
        return 0;
    }

    xls_error_t outError = LIBXLS_OK;
    xlsWorkBook *pWB = xls_open_buffer(data, size, NULL, &outError);
    if (!pWB) {
        return 0;
    }

    /* OLE summary property parsing: xls_dumpSummary directly uses the file-controlled secList->offset /
     * secHead->numProperties / plist->sectionOffset are used for pointer arithmetic and strdup,
     * A malformed offset can cause an out-of-bounds read (rank 3 coverage gap). */
    xlsSummaryInfo *pSI = xls_summaryInfo(pWB);
    xls_close_summaryInfo(pSI);

    /* CSS output path: fixed malloc(65535) buffer + unbounded strcat append, loop count
     * i < pWB->xfs.count is controlled by the file (rank 4 coverage gap). */
    char *css = xls_getCSS(pWB);
    free(css);

    /* Worksheet record parsing: call xls_parseWorkSheet per sheet (rank 5 target,
     * also a coverage path of the existing fuzz_xls.c). */
    for (unsigned int i = 0; i < pWB->sheets.count; i++) {
        xlsWorkSheet *pWS = xls_getWorkSheet(pWB, (int)i);
        if (pWS) {
            xls_parseWorkSheet(pWS);
            xls_close_WS(pWS);
        }
    }

    xls_close_WB(pWB);
    return 0;
}

#ifdef __cplusplus
}
#endif
