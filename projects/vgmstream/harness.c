/*
 * libFuzzer harness for vgmstream (libvgmstream public API).
 *
 * Target: int libvgmstream_open_stream(libvgmstream_t* lib, libstreamfile_t* libsf, int subsong)
 *         (src/base/api_decode_open.c:158), followed by
 *         int libvgmstream_render(libvgmstream_t* lib)   (src/base/api_decode_play.c:59).
 *
 * Rationale
 * ---------
 * libvgmstream_open_stream() is the top level, exported entry point of the library. It accepts an
 * attacker supplied stream through a caller provided libstreamfile_t (a pure IO abstraction), and
 * drives load_vgmstream() -> init_vgmstream_from_STREAMFILE() -> detect_vgmstream_format(), which
 * calls all 569 registered format parsers (src/vgmstream_init.c). libvgmstream_render() then runs
 * the codec decoders (src/coding/), the layout handlers (src/layout/) and the mixer on data
 * derived from the same buffer.
 *
 * The whole input shim lives in this file: the fuzzer byte buffer is exposed as a libstreamfile_t
 * with the 5 required callbacks (read / get_size / get_name / open / close). No disk IO, no real
 * filesystem, no state that survives an iteration.
 *
 * Control bytes
 * -------------
 * The two trailing bytes of the input are used as *control* bytes so the fuzzer can steer which
 * extension / subsong / config the library sees, without disturbing the leading bytes (which carry
 * the magic numbers most parsers dispatch on):
 *
 *   data[size-1] (low nibble) -> fake filename extension (see fuzz_ext_table)
 *   data[size-2]              -> subsong index + optional decode config flags
 *
 * Everything else, including those two bytes, is passed verbatim as stream content.
 *
 * Return value contract
 * ---------------------
 * A non-zero return from libvgmstream_open_stream() is a *normal* rejection (the input is not a
 * recognised format) and must never be treated as a crash. Likewise a negative render return just
 * means "decode done"/"error" and ends the render loop early.
 *
 * Companion files (see FUZZ_ALLOW_COMPANIONS below)
 * -------------------------------------------------
 * vgmstream opens companion / sub files relative to the current filename (sidecars, segments,
 * subfiles, body files). fuzz_sf_open() can emulate that by handing back a new streamfile over the
 * same bytes, bounded to FUZZ_SF_MAX_OPEN_DEPTH levels. It is OFF by default because vgmstream
 * leaks streamfiles on failure paths that are only reachable once a companion open succeeds (see
 * "suspected_real_bugs" in harness_report.json), which makes any run with LeakSanitizer enabled --
 * libFuzzer's default -- abort on the first rejected input. Build with
 * -DFUZZ_ALLOW_COMPANIONS=1 (and -detect_leaks=0, or an LSAN suppression for the paths listed in
 * the report) to trade leak detection for that extra reach.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "libvgmstream.h"

/* ------------------------------------------------------------------------- */
/* configuration                                                             */

/* Emulate companion / sub file opens over the same buffer. Off by default, see the file header. */
#ifndef FUZZ_ALLOW_COMPANIONS
#define FUZZ_ALLOW_COMPANIONS 0
#endif

/* max size of the fake filename handed to the library (libstreamfile_t::get_name) */
#define FUZZ_SF_NAME_SIZE 256

/* how many nested companion-file opens we emulate over the same buffer.
 * Bounded on purpose: it lets parsers reach their "open a companion file" code paths
 * (sidecars, segments, subfiles, body files) while making an unbounded self-recursive
 * open loop impossible. */
#define FUZZ_SF_MAX_OPEN_DEPTH 2

/* upper bound of libvgmstream_render() calls per input (never loop unbounded) */
#define FUZZ_MAX_RENDERS 4

/* ------------------------------------------------------------------------- */
/* in-memory libstreamfile_t over the fuzzer buffer                          */

typedef struct {
    const uint8_t* data;   /* fuzzer buffer (read only, never modified) */
    size_t size;           /* buffer size */
    int depth;             /* nested-open depth, see FUZZ_SF_MAX_OPEN_DEPTH */
    char name[FUZZ_SF_NAME_SIZE];
} fuzz_sf_priv_t;

/* read 'length' bytes at 'offset' into 'dst'; returns the number of bytes copied (0 = EOF/error) */
static int fuzz_sf_read(void* user_data, uint8_t* dst, int64_t offset, int length) {
    const fuzz_sf_priv_t* priv = (const fuzz_sf_priv_t*)user_data;

    if (!priv || !dst || !priv->data)
        return 0;
    if (length <= 0)
        return 0;
    if (offset < 0 || (uint64_t)offset >= (uint64_t)priv->size)
        return 0;

    size_t avail = priv->size - (size_t)offset;
    size_t to_copy = ((size_t)length < avail) ? (size_t)length : avail;

    memcpy(dst, priv->data + offset, to_copy);
    return (int)to_copy;
}

static int64_t fuzz_sf_get_size(void* user_data) {
    const fuzz_sf_priv_t* priv = (const fuzz_sf_priv_t*)user_data;
    if (!priv)
        return 0;
    return (int64_t)priv->size;
}

static const char* fuzz_sf_get_name(void* user_data) {
    const fuzz_sf_priv_t* priv = (const fuzz_sf_priv_t*)user_data;
    if (!priv)
        return "";
    return priv->name;
}

/* only ever called on libstreamfile_t objects created by fuzz_sf_open(); the stack
 * allocated root object is passed with external_libsf=true and is never closed here. */
static void fuzz_sf_close(struct libstreamfile_t* libsf) {
    if (!libsf)
        return;
    free(libsf->user_data);
    free(libsf);
}

#if FUZZ_ALLOW_COMPANIONS
/* portable ASCII-only case-insensitive compare (avoids <strings.h> strcasecmp) */
static int fuzz_ascii_casecmp(const char* a, const char* b) {
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb)
            return (int)ca - (int)cb;
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static bool fuzz_name_has_ext(const char* filename, const char* ext) {
    const char* dot = strrchr(filename, '.');
    if (!dot || dot[1] == '\0')
        return false;
    return fuzz_ascii_casecmp(dot + 1, ext) == 0;
}
#endif /* FUZZ_ALLOW_COMPANIONS */

/* Emulate opening a companion / sub file: hand back a new streamfile over the same bytes,
 * named as requested (vgmstream derives extensions and paths from this name).
 * With FUZZ_ALLOW_COMPANIONS=0 this models a filesystem that contains only the input file. */
static struct libstreamfile_t* fuzz_sf_open(void* user_data, const char* filename) {
#if FUZZ_ALLOW_COMPANIONS
    const fuzz_sf_priv_t* priv = (const fuzz_sf_priv_t*)user_data;
    struct libstreamfile_t* libsf;
    fuzz_sf_priv_t* new_priv;

    if (!priv || !filename)
        return NULL;

    /* Deliberately refuse TXTH companions.
     * init_vgmstream_txth() (src/meta/txth.c:220) opens "<name>.txth" / "<name>.ext.txth" /
     * ".txth" through open_txth() and, when parse_txth() then fails, returns at
     * src/meta/txth.c:236 without calling clean_txth(), leaking that STREAMFILE. Because this
     * harness makes every companion open succeed, that path is hit by virtually every rejected
     * input. TXTH is still fully reachable directly, via the ".txth" extension selector. */
    if (fuzz_name_has_ext(filename, "txth"))
        return NULL;

    if (priv->depth >= FUZZ_SF_MAX_OPEN_DEPTH)
        return NULL;

    libsf = (struct libstreamfile_t*)calloc(1, sizeof(struct libstreamfile_t));
    if (!libsf)
        return NULL;

    new_priv = (fuzz_sf_priv_t*)calloc(1, sizeof(fuzz_sf_priv_t));
    if (!new_priv) {
        free(libsf);
        return NULL;
    }

    new_priv->data = priv->data;
    new_priv->size = priv->size;
    new_priv->depth = priv->depth + 1;
    snprintf(new_priv->name, sizeof(new_priv->name), "%s", filename);

    libsf->user_data = new_priv;
    libsf->read = fuzz_sf_read;
    libsf->get_size = fuzz_sf_get_size;
    libsf->get_name = fuzz_sf_get_name;
    libsf->open = fuzz_sf_open;
    libsf->close = fuzz_sf_close;

    return libsf;
#else
    /* the virtual filesystem holds exactly one file: the fuzz input itself */
    (void)user_data;
    (void)filename;
    return NULL;
#endif
}

/* ------------------------------------------------------------------------- */
/* fuzz-controlled fake filename extension                                   */

/* 16 entries so the 4 low bits of the last input byte map directly (see the % below).
 * Extensions are chosen to unblock the extension-gated parsers: several formats share the
 * same magic and are only told apart by check_extensions(), and the two text formats
 * (.txtp -> txtp_parse, .txth -> parse_txth) require their own extension outright. */
static const char* const fuzz_ext_table[] = {
    "",             /* 0: extensionless (many parsers require exactly this) */
    ".vgmstream",   /* 1: generic "unknown format" extension */
    ".txtp",        /* 2: TXTP text playlist -> txtp_parse() */
    ".txth",        /* 3: TXTH text header   -> parse_txth() */
    ".wav",         /* 4 */
    ".vag",         /* 5 */
    ".adx",         /* 6 */
    ".hca",         /* 7 */
    ".mp3",         /* 8 */
    ".ss2",         /* 9 */
    ".dsp",         /* 10 */
    ".brstm",       /* 11 */
    ".at3",         /* 12 */
    ".aac",         /* 13 */
    ".sli",         /* 14 */
    ".pos"          /* 15 */
};
#define FUZZ_EXT_COUNT (sizeof(fuzz_ext_table) / sizeof(fuzz_ext_table[0]))

/* ------------------------------------------------------------------------- */
/* libFuzzer entry points                                                    */

/* One-time global setup. vgmstream keeps no global mutable state and needs no database,
 * so this only validates that the linked library exposes the API version the harness was
 * compiled against, and warms up the (per-context) allocation paths once. */
int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;

    uint32_t version = libvgmstream_get_version();
    if (version != ((uint32_t)(LIBVGMSTREAM_API_VERSION_MAJOR << 24) |
                    (uint32_t)(LIBVGMSTREAM_API_VERSION_MINOR << 16) |
                    (uint32_t)(LIBVGMSTREAM_API_VERSION_PATCH << 0))) {
        fprintf(stderr, "vgmstream: libvgmstream API version mismatch (got %08x)\n", version);
        abort();
    }

    /* warm up: a context is created and destroyed per input, so make sure that works */
    libvgmstream_t* lib = libvgmstream_init();
    if (!lib)
        abort();
    libvgmstream_free(lib);

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    libvgmstream_t* lib = NULL;
    libstreamfile_t libsf;
    fuzz_sf_priv_t priv;
    libvgmstream_config_t cfg;
    uint8_t ext_ctl, sub_ctl;
    int subsong, err, i;

    /* need the two trailing control bytes */
    if (size < 2)
        return 0;

    ext_ctl = data[size - 1];
    sub_ctl = data[size - 2];

    /* --- input shim: expose the fuzzer buffer as a libstreamfile_t --------- */
    memset(&priv, 0, sizeof(priv));
    priv.data = data;
    priv.size = size;
    priv.depth = 0;
    snprintf(priv.name, sizeof(priv.name), "fuzz%s",
             fuzz_ext_table[ext_ctl % FUZZ_EXT_COUNT]);

    memset(&libsf, 0, sizeof(libsf));
    libsf.user_data = &priv;
    libsf.read = fuzz_sf_read;
    libsf.get_size = fuzz_sf_get_size;
    libsf.get_name = fuzz_sf_get_name;
    libsf.open = fuzz_sf_open;
    libsf.close = fuzz_sf_close; /* not invoked for this stack object (external_libsf=true) */

    /* --- context ---------------------------------------------------------- */
    lib = libvgmstream_init();
    if (!lib)
        return 0;

    /* config: mostly fixed, a few knobs driven by the control byte so the fuzzer can
     * explore the mixing / downmix / output-format paths as well as plain decoding.
     * loop_count is pinned to 1 to keep render() bounded. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.loop_count = 1.0;
    cfg.ignore_loop = (sub_ctl & 0x08) ? true : false;
    cfg.auto_downmix_channels = (sub_ctl & 0x10) ? 2 : 0;
    cfg.stereo_track = (sub_ctl & 0x20) ? 1 : 0;
    cfg.force_sfmt = (sub_ctl & 0x40) ? LIBVGMSTREAM_SFMT_PCM16 : (libvgmstream_sfmt_t)0;
    libvgmstream_setup(lib, &cfg);

    subsong = sub_ctl & 0x07; /* 0 = default/first subsong */

    /* --- target 1: open (runs all 569 format parsers) --------------------- */
    /* public API contract: "< 0 on error"; LIBVGMSTREAM_OK is 0 */
    err = libvgmstream_open_stream(lib, &libsf, subsong);
    if (err >= 0) {
        /* --- target 2: decode (codecs, layouts, mixer), bounded ----------- */
        for (i = 0; i < FUZZ_MAX_RENDERS; i++) {
            err = libvgmstream_render(lib);
            if (err < 0)
                break;
            if (lib->decoder && lib->decoder->done)
                break;
        }
    }

    /* --- teardown: always, on every path (closes the loaded stream too) --- */
    libvgmstream_free(lib);
    return 0;
}
