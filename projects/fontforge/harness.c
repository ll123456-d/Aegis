/* FontForge _ReadSplineFont fuzz harness
 *
 * Goal: drive the FontForge top-level parsing entry _ReadSplineFont via a libFuzzer-compatible entry point,
 *       It sniffs by magic number and dispatches to all of TTF/WOFF/SVG/SFD/PDF/PFA/CFF/BDF/Ikarus etc.
 *       font parser, the choice that covers the largest attack surface in a single harness.
 *
 * Key points:
 *  - fuzz input is wrapped with fmemopen() into an in-memory FILE* stream (_ReadSplineFont internally will
 *   Responsible for fclose on that stream; the harness must not close it again).
 *  - filename is fixed to "seed.ttf": a magic sniff hit goes straight to the in-memory parser; magic
 *    On failure, fall back by extension; does not fopen a disk file (no such file on disk, safe).
 *  - call doinitFontForgeMain() in LLVMFuzzerInitialize (internally does
 *    FindProgRoot(NULL) + InitSimpleStuff() + default_encoding setup),
 *   Also set no_windowing_ui = 1 to skip the GUI/progress-bar branch.
 *  - return value is released with SplineFontFree(); NULL means parse failure (normal path).
 */
#ifndef _GNU_SOURCE   /* provides the fmemopen declaration; avoids conflicts with the command-line -D_GNU_SOURCE */
#define _GNU_SOURCE
#endif

#include <fontforge-config.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fontforge/splinefont.h"
#include "fontforge/splineutil.h"
#include "fontforge/start.h"

/* Global variables declared in fontforge.h; lightweight extern here to avoid pulling in all GUI headers */
extern int no_windowing_ui;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    no_windowing_ui = 1;
    doinitFontForgeMain();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    FILE *file = fmemopen((void *)data, size, "rb");
    if (file == NULL)
        return 0;

    /* Note: _ReadSplineFont is responsible for closing file internally (fclose, or after setting to NULL, by
     * specific parser closes it), the harness must not fclose again. */
    SplineFont *sf = _ReadSplineFont(file, "seed.ttf", 0);
    if (sf != NULL) {
        SplineFontFree(sf);
    }
    return 0;
}
