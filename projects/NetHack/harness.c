/*
 * NetHack 5.0.1 (commit 7b2e7e8) libFuzzer harness
 *
 * Target: src/restore.c  get_plname_from_file(NHFILE *, char *, boolean)
 *
 * The function reads an attacker-controlled int "plname-size" from a save
 * file and then asks the save-file layer to read that many bytes into the
 * fixed-size stack buffer `char plbuf[PL_NSIZ_PLUS]` (49 bytes):
 *
 *     Sfi_int(nhfp, &pltmpsiz, "plname-size");
 *     Sfi_char(nhfp, plbuf, "plname", pltmpsiz);   <-- no bounds check
 *
 * Sfi_* go through the NHFILE function-pointer table.  For the "historical"
 * (structlevel) save format the historical_sfi_* procs in src/sfstruct.c
 * simply call mread() -> read(fd, buf, cnt).  The harness therefore only
 * needs a file descriptor that yields the fuzz bytes plus a correctly
 * initialised NHFILE; no game/window state is required.
 *
 * Input layout consumed by the target:
 *   bytes 0..3 : native int32 (structlevel historical, little-endian on x86)
 *                = pltmpsiz, number of plname bytes that follow
 *   bytes 4..  : plname data
 *
 * Both real call sites are exercised.  dorecover()/restgamestate() call
 * with name_only=TRUE; get_saved_info() calls with name_only=FALSE for a
 * validated save whose plname-size is PL_NSIZ_PLUS.  The harness mirrors
 * that: name_only=FALSE only when pltmpsiz == PL_NSIZ_PLUS (so the internal
 * plbuf[] is entirely defined by the input and any eos() overrun is
 * input-driven), name_only=TRUE otherwise.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/syscall.h>

#include "hack.h"

/* One memfd (or unlinked temp file) is reused for every input.  It is
 * truncated, rewritten and rewound per iteration. */
static int g_fd = -1;

static int
open_fuzz_fd(void)
{
#ifdef SYS_memfd_create
    int fd = (int) syscall(SYS_memfd_create, "nethack-plname-fuzz", 0);

    if (fd >= 0)
        return fd;
#endif
    /* Portable fallback: an unlinked temporary file. */
    {
        char tmpl[] = "/tmp/nh_plname_XXXXXX";
        int fd = mkstemp(tmpl);

        if (fd >= 0)
            (void) unlink(tmpl);
        return fd;
    }
}

/* One-time process setup.  sf_init() fills in sfiprocs[historical] with the
 * historical_sfi_* function table used when nhfp.structlevel is TRUE. */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void) argc;
    (void) argv;

    sf_init();
    g_fd = open_fuzz_fd();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    NHFILE nhfp;
    char outbuf[PL_NSIZ_PLUS];
    int32_t pltmpsiz = 0;
    boolean name_only;
    ssize_t nw;

    /* Need at least the 4-byte "plname-size" value.  A shorter file would
     * make mread() hit the error path; that is a harness artefact, not a
     * target bug, so skip it. */
    if (size < sizeof(int32_t) || g_fd < 0)
        return 0;

    /* Replace the file contents with this input and rewind. */
    if (ftruncate(g_fd, 0) != 0 || lseek(g_fd, 0, SEEK_SET) != 0)
        return 0;
    nw = write(g_fd, data, size);
    if (nw != (ssize_t) size || lseek(g_fd, 0, SEEK_SET) != 0)
        return 0;

    /* NHFILE for a structlevel ("historical") save-file read.  Every other
     * field (fpdef, fplog, nhfpconvert, ...) is unused on this path and is
     * zeroed. */
    memset(&nhfp, 0, sizeof nhfp);
    nhfp.fd = g_fd;
    nhfp.mode = READING;
    nhfp.ftype = NHF_SAVEFILE;
    nhfp.fnidx = historical;
    nhfp.structlevel = TRUE;
    nhfp.fieldlevel = FALSE;
    nhfp.eof = FALSE;

    /* dorecover() uses this "return despite error" flag so that a short
     * read marks nhfp.eof instead of calling pline()/panic().  Reset it on
     * every iteration because mread() overwrites it with -1 at EOF. */
    restoreinfo.mread_flags = 1;

    memset(outbuf, 0, sizeof outbuf);

    /* Mirror the two real call sites (see comment at top of file). */
    memcpy(&pltmpsiz, data, sizeof pltmpsiz);
    name_only = (pltmpsiz == (int32_t) PL_NSIZ_PLUS) ? FALSE : TRUE;

    get_plname_from_file(&nhfp, outbuf, name_only);

    return 0;
}
