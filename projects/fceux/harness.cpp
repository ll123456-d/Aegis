/*
 * Fuzz harness for FCEUX -- movie (.fm2) text/binary parser.
 *
 * Target: bool LoadFM2(MovieData& movieData, EMUFILE* fp, int size, bool stopAfterHeader)
 *         declared in src/movie.h, defined in src/movie.cpp
 *
 * LoadFM2 is a pure in-memory parser: it consumes an EMUFILE and fills a
 * MovieData structure. It does not touch emulator/PPU/APU globals, so no
 * emulator initialization is required.
 *
 * Build: C++ (the target is a C++ API)
 */

#include <cstddef>
#include <cstdint>
#include <climits>
#include <vector>

#include "emufile.h"   /* EMUFILE, EMUFILE_MEMORY */
#include "movie.h"     /* MovieData, LoadFM2 */
#include "git.h"       /* SI_UNSET (input device enums) */

/*
 * One-time global setup. LoadFM2 has no global dependencies, so there is
 * nothing expensive to prepare here; the hook is kept for interface parity
 * and future use.
 */
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == nullptr || size == 0)
        return 0;

    /* LoadFM2 takes the buffer length as an int. */
    size_t n = (size > (size_t)INT_MAX) ? (size_t)INT_MAX : size;

    /* In-memory stream over a copy of the fuzz bytes (EMUFILE_MEMORY keeps a
     * pointer to the vector, so the vector must outlive the stream). */
    std::vector<u8> buf(data, data + n);
    EMUFILE_MEMORY stream(&buf);

    MovieData md;
    /* MovieData's constructor does not initialize ports[]; the binary-chunk
     * record size computation reads them, so set a defined value. */
    md.ports[0] = SI_UNSET;
    md.ports[1] = SI_UNSET;
    md.ports[2] = SI_UNSET;

    /* stopAfterHeader=false: parse the whole movie, including any trailing
     * binary frame chunk (reached through a 'binary 1' key + '|' record). */
    LoadFM2(md, &stream, (int)n, false);

    return 0;
}
