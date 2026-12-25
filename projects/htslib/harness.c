/*
 * AEGIS fuzz harness -- htslib 1.24
 *
 * Target function : htsFile *hts_hopen(hFILE *fp, const char *fn, const char *mode)
 *                   [hts.c:1469]
 * Input source    : direct_buffer
 * Fuzz entry      : int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
 *                   (C, extern "C" ABI)
 *
 * Strategy:
 *   1) Copy the entire fuzz input into an hFILE mem: virtual file and call
 *      hts_hopen("data", "rb"). This is the first stage in the library for
 *      handling untrusted byte streams: it reads magic via hts_detect_format2,
 *      decides SAM/BAM/CRAM/VCF/BCF/FASTA/FASTQ/BGZF, and handles htsget and
 *      crypt4gh redirects (hts.c:1493-1560, max_loops=5 loop bound).
 *   2) Depending on the detected format, pass the same htsFile to the
 *      corresponding read-only decoder so that a single entry point also
 *      reaches downstream parsers:
 *        SAM/BAM/CRAM -> sam_hdr_read + sam_read1 (on the CRAM path
 *                        cram_next_slice / cram_decode_slice are reached
 *                        naturally); VCF/BCF -> bcf_hdr_read + bcf_read;
 *                        FASTA/FASTQ/BED/text -> hts_getline line by line.
 *      Perform reads only -- no sam_open("/dev/null")-style round-trip
 *      encoding -- to keep determinism and minimize side effects.
 *   3) If format detection fails (non-HTS data), pass the same data to
 *      bgzf_hopen/bgzf_read to directly cover the BGZF decompression path
 *      bgzf_read_block. The two paths are mutually exclusive; the same buffer
 *      is read only once.
 *
 * Memory ownership:
 *   After a successful hopen("mem:", "rb:", copy, size), copy is owned by the
 *   hFILE and eventually released by hclose()/hts_close(); the harness must
 *   not free it again.
 *   When hts_hopen() fails it does not close the supplied hFILE (the error
 *   path in hts.c only sets hfile_orig->preserve to 0 and returns NULL), so
 *   the harness must call hclose().
 *   When bgzf_hopen() fails it likewise does not take over the hFILE, so
 *   hclose() is required; on success bgzf_close() performs cleanup.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "htslib/bgzf.h"
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/kstring.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/* Maximum records/lines parsed per input: prevents overly long loops on
 * malformed input. */
#define MAX_ITEMS    512
/* Maximum bytes decompressed per input on the BGZF path: avoids decompression
 * bombs slowing down fuzzing. */
#define MAX_BGZF_OUT (64 * 1024)

/* Carry fuzz data in a mem: virtual file.
 * The ':' in "rb:" makes hopen use the mem: vopen entry
 * (hfile.c:1317-1337 -> hopenv_mem), which accepts the (buffer, size) arguments;
 * on success, ownership of buffer transfers to the hFILE. */
static hFILE *mem_hfile(const uint8_t *data, size_t size)
{
    uint8_t *copy;
    hFILE *fp;

    if (size == 0)
        return NULL;

    copy = (uint8_t *)malloc(size);
    if (copy == NULL)
        return NULL;
    memcpy(copy, data, size);

    fp = hopen("mem:", "rb:", copy, size);
    /* On failure hopenv_mem has already freed copy; on success it must not be
     * freed again. */
    return fp;
}

/* SAM / BAM / CRAM read-only path */
static void read_sequence(htsFile *fp)
{
    sam_hdr_t *hdr;
    bam1_t *b;
    int n = 0;

    hdr = sam_hdr_read(fp);
    if (hdr == NULL)
        return;

    /* Force the header to be fully parsed (@SQ/@RG/@PG lines, etc.) */
    (void)sam_hdr_count_lines(hdr, "SQ");
    (void)sam_hdr_count_lines(hdr, "RG");
    (void)sam_hdr_count_lines(hdr, "PG");

    b = bam_init1();
    if (b != NULL) {
        while (sam_read1(fp, hdr, b) >= 0 && ++n < MAX_ITEMS)
            ;
        bam_destroy1(b);
    }
    sam_hdr_destroy(hdr);
}

/* VCF / BCF read-only path */
static void read_variant(htsFile *fp)
{
    bcf_hdr_t *hdr;
    bcf1_t *rec;
    int n = 0;

    hdr = bcf_hdr_read(fp);
    if (hdr == NULL)
        return;

    rec = bcf_init();
    if (rec != NULL) {
        while (bcf_read(fp, hdr, rec) >= 0 && ++n < MAX_ITEMS)
            ;
        bcf_destroy(rec);
    }
    bcf_hdr_destroy(hdr);
}

/* FASTA / FASTQ / BED / SAM(text) / VCF(text) line-by-line path */
static void read_text(htsFile *fp)
{
    kstring_t str = { 0, 0, NULL };
    int n = 0;

    while (hts_getline(fp, '\n', &str) >= 0 && ++n < MAX_ITEMS)
        ;
    free(str.s);
}

/* Fallback path when format detection fails: drive BGZF decompression directly
 * (bgzf_read -> bgzf_read_block). */
static void read_bgzf(const uint8_t *data, size_t size)
{
    hFILE *hfp;
    BGZF *bg;
    uint8_t buf[4096];
    size_t total = 0;

    hfp = mem_hfile(data, size);
    if (hfp == NULL)
        return;

    bg = bgzf_hopen(hfp, "rb");
    if (bg == NULL) {
        /* bgzf_hopen does not take over hfp on failure, so close it here. */
        (void)hclose(hfp);
        return;
    }

    while (total < MAX_BGZF_OUT) {
        ssize_t got = bgzf_read(bg, buf, sizeof(buf));
        if (got <= 0)
            break;
        total += (size_t)got;
    }
    bgzf_close(bg);   /* Also closes the underlying hfp. */
}

/* One-time global initialization: only side-effect-free log level setting and
 * library version query. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    /* Suppress per-error log lines so fuzz output is not flooded. */
    hts_set_log_level(HTS_LOG_ERROR);
    /* Trigger htslib internal lazy initialization (hfile scheme/plugin
     * registration). */
    (void)hts_version();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    hFILE *memfile;
    htsFile *fp;
    const htsFormat *fmt;

    if (data == NULL || size == 0)
        return 0;   /* mem: backend needs a non-empty buffer */

    memfile = mem_hfile(data, size);
    if (memfile == NULL)
        return 0;

    fp = hts_hopen(memfile, "data", "rb");
    if (fp == NULL) {
        /* Detection failed: hts_hopen does not take over memfile, so the
         * harness closes it. */
        (void)hclose(memfile);
        read_bgzf(data, size);   /* Fallback covers the plain BGZF/gzip path. */
        return 0;
    }

    fmt = hts_get_format(fp);
    switch (fmt != NULL ? fmt->format : unknown_format) {
    case sam:
    case bam:
    case cram:
        read_sequence(fp);
        break;
    case vcf:
    case bcf:
        read_variant(fp);
        break;
    case empty_format:
    case text_format:
    case bed:
    case fasta_format:
    case fastq_format:
        read_text(fp);
        break;
    default:
        /* Redirect formats such as htsget / crypt4gh are handled or rejected
         * by hts_hopen in this environment. */
        break;
    }

    hts_close(fp);
    return 0;
}
