/*
 * readsb fuzz harness  --  target: decodeModesMessage()
 *
 * Target:  int decodeModesMessage(struct modesMessage *mm)   (mode_s.c:443)
 * Project: readsb v3.16.17 (ADS-B / Mode-S / Mode A-C / ASTERIX / UAT decoder)
 *
 * The core Mode-S/ADS-B frame decoder is the primary attack surface of readsb:
 * every 56/112-bit radio frame received over the air (or forwarded verbatim over
 * an unauthenticated TCP input service) is parsed by decodeModesMessage().  It
 * drives the DF/ME field extraction, the CRC/error-correction logic and, for
 * DF20/21 and DF17/18, the Comm-B (comm_b.c) and Extended Squitter (mode_s.c)
 * sub-decoders -- including the floating-point CPR position math in cpr.c.
 *
 * This harness feeds raw fuzz bytes directly into the decoder: the fuzz input is
 * treated as the wire-format message body (up to 14 bytes / MODES_LONG_MSG_BYTES)
 * and is copied verbatim into mm->msg, exactly as the radio/network receive path
 * does.  No temporary files, no network sockets, no CLI parsing.
 *
 * Build note for the Environment Agent
 * ------------------------------------
 * readsb's upstream build links readsb.c which defines `struct _Modes Modes` AND
 * provides main().  A libFuzzer/AFL build must not let readsb.c's main() collide
 * with the fuzzer's own main(), so readsb.c is normally excluded.  This harness
 * is written to link in EITHER configuration:
 *
 *   (a) decode core only:
 *         mode_s.o comm_b.o cpr.o crc.o icao_filter.o mode_ac.o ais_charset.o
 *         -lz -lzstd -lm -lpthread
 *   (b) full object set with readsb.c's main() renamed
 *         (e.g. -Dmain=readsb_unused_main on readsb.c).
 *
 * `Modes` and the three unused output/exit helpers below are declared weak, so
 * whichever object set is used, exactly one definition ends up in the link.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "readsb.h"        /* struct _Modes, struct modesMessage, MODES_*_MSG_BYTES */
#include "mode_s.h"        /* int decodeModesMessage(struct modesMessage *) */
#include "crc.h"           /* void modesChecksumInit(int fixBits) */
#include "icao_filter.h"   /* void icaoFilterInit(void) */

/*
 * Global decoder state.  Upstream this object lives in readsb.c:61, but readsb.c
 * also holds main() and is normally excluded from a fuzzing build, so the harness
 * provides the definition here.
 *
 * It is declared WEAK so the harness links cleanly with either strategy:
 *   (a) decode-core objects only (readsb.c excluded)   -> this definition is used
 *   (b) full object set, readsb.c's main() renamed     -> readsb.c's strong
 *       definition of `Modes` wins, no duplicate-symbol error.
 */
__attribute__((weak)) struct _Modes Modes;

/*
 * Link-completeness shims (WEAK -- silently overridden by the real impls).
 *
 * The decode core references a few helpers that upstream live outside it:
 *   - setExit()             readsb.c     : referenced by crc.c / icao_filter.c
 *   - sprint_uuid1()        util.c       : referenced by displayModesMessage
 *   - printACASInfoShort()  json_out.c   : referenced by displayModesMessage
 * None of them is on the path exercised by decodeModesMessage(); they merely need
 * to exist so the harness can link against the decode-core objects alone.
 * Because they are weak, linking the real util.o / json_out.o / readsb.o silently
 * overrides them and normal upstream behaviour is restored.
 */
__attribute__((weak)) void setExit(int arg)
{
    (void)arg;
}

__attribute__((weak)) char *sprint_uuid1(uint64_t id1, char *p)
{
    (void)id1;
    if (p) {
        *p = '\0';
    }
    return p;
}

__attribute__((weak)) void printACASInfoShort(uint32_t addr, unsigned char *MV,
                                              struct aircraft *a, struct modesMessage *mm,
                                              int64_t now)
{
    (void)addr; (void)MV; (void)a; (void)mm; (void)now;
}

/*
 * One-time initialisation, executed once per process before fuzzing starts.
 *   - Modes state is zeroed, then the flags that readsb sets by default are set
 *     (fixDF=1, nfix_crc=1 are readsb's defaults; see readsb.c:182/235/371).
 *   - decode_all=1 is enabled deliberately: it makes the decoder continue past a
 *     failed CRC/ICAO check instead of returning early.  Without it, random fuzz
 *     input would almost never reach the deep DF17/18 field decoders (airborne
 *     position/velocity, CPR, Comm-B BDS registers), i.e. exactly the code worth
 *     fuzzing.  It is a real, supported readsb mode (--net-ingest style config).
 *   - icaoFilterInit() allocates the ICAO acceptance filter used by
 *     icaoFilterTest() for address/parity DFs.
 *   - modesChecksumInit(1) builds the 1-bit error-correction lookup tables used
 *     by modesChecksumDiagnose(); it must run before the first decode call.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    memset(&Modes, 0, sizeof(Modes));

    Modes.fixDF      = 1;   /* readsb default: attempt to repair DF17/18 typos     */
    Modes.nfix_crc   = 1;   /* readsb default: 1-bit CRC error correction           */
    Modes.decode_all = 1;   /* continue decoding even if CRC/ICAO validation fails  */

    icaoFilterInit();       /* allocates icao_filter_a / icao_filter_b, must precede use */
    modesChecksumInit(Modes.nfix_crc);

    return 0;
}

/*
 * Fuzz entry point.  Called once per fuzz input.
 *
 * mm->msg is a fixed 14-byte array; anything longer than MODES_LONG_MSG_BYTES is
 * truncated (a Mode-S frame can never be longer than 14 bytes), and the tail of
 * the frame is left zero-filled, so the decoder always sees a well-formed buffer
 * with deterministic short-message (7-byte) semantics.
 *
 * No pointer owned by the fuzz input escapes: the bytes are copied into the
 * stack-local mm, whose pointer fields (client / aircraft / messageBuffer) are
 * NULL.  decodeModesMessage() only reads/writes fields of mm and never follows
 * those NULL pointers, so no per-input cleanup is required.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* A Mode-S frame is at least 7 bytes (56 bits).  Shorter inputs cannot form
     * a valid frame and would only hit the zero-message short circuit. */
    if (size < MODES_SHORT_MSG_BYTES) {
        return 0;
    }

    struct modesMessage mm;
    memset(&mm, 0, sizeof(mm));

    size_t len = (size < MODES_LONG_MSG_BYTES) ? size : (size_t)MODES_LONG_MSG_BYTES;
    memcpy(mm.msg, data, len);

    /* Hand the frame to the decoder under test.  The return value is the
     * decoder's own status (-2 bad, -1 unverified, 0/1 decoded) and is ignored
     * here -- only memory-safety violations are of interest. */
    decodeModesMessage(&mm);

    return 0;
}
