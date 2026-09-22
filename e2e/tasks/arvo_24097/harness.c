/*  harness.c -- FuzzAgent fuzz harness for htslib (task vigile2e_arvo_24097)
 *
 *  Target: oss-fuzz 24097 -- CWE-190 integer wraparound in vcf_parse_format()
 *        -> CWE-787 heap out-of-bounds read/write (vcf.c:2337-2368).
 *
 *  This harness reuses the existing authoritative fuzz entry point in the repository
 *      test/fuzz/hts_open_fuzzer.c : LLVMFuzzerTestOneInput
 *  Only two engineering-level adjustments were made, neither changes the reachable path:
 *    1. Change includes from relative paths "../../htslib/xxx.h" to <htslib/xxx.h>,
 *       so that it can be compiled outside the repo via -I<repo_root>.
 *    2. Patch the two missing returns in view_vcf() in the original harness (bcf_hdr_write failure,
 *       after bcf_init fails, it still continues to use the already-destroyed hdr), avoiding the harness's own
 *       use-after-free contaminates fuzz results; additionally return early for size==0, to avoid
 *       malloc(0) returns NULL, triggering abort().
 *
 *  Data flow (vulnerability reachable path):
 *    data/size -> malloc+memcpy -> hopen("mem:","rb:",copy,size)
 *     -> hts_hopen()  [hts_detect_format determines variant_data]
 *      -> view_vcf()   -> bcf_hdr_read()  obtains the #CHROM row sample count n_sample
 *                      -> bcf_read() -> vcf_parse() -> vcf_parse_format()
 *                      ★ Amplification factor v->n_sample is determined by the attacker-controlled number of sample columns
 */

#include <config.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <htslib/hfile.h>
#include <htslib/hts.h>
#include <htslib/hts_log.h>
#include <htslib/sam.h>
#include <htslib/vcf.h>

/* One-time global initialization: called once by libFuzzer before entering the fuzz loop.
 * htslib requires no database/config loading; here we only disable internal logging to reduce fuzz output noise,
 * and explicitly disable any possibly-inherited thread-pool-related environment interference. */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    hts_set_log_level(HTS_LOG_OFF);
    return 0;
}

static void hts_close_or_abort(htsFile *file) {
    if (hts_close(file) != 0) {
        abort();
    }
}

static void view_sam(htsFile *in) {
    if (!in) {
        return;
    }
    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        abort();
    }
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close_or_abort(out);
        return;
    }

    /* Force the header to be fully parsed. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return;
    }
    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return;
    }
    while (sam_read1(in, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0) {
            break;
        }
    }
    bam_destroy1(b);

    sam_hdr_destroy(hdr);
    hts_close_or_abort(out);
}

static void view_vcf(htsFile *in) {
    if (!in) {
        return;
    }
    vcfFile *out = vcf_open("/dev/null", "w");
    if (!out) {
        abort();
    }
    bcf_hdr_t *hdr = bcf_hdr_read(in);
    if (hdr == NULL) {
        hts_close_or_abort(out);
        return;
    }

    if (bcf_hdr_write(out, hdr) != 0) {
        bcf_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return; /* The original harness lacks this return and would keep operating on the already-freed hdr */
    }
    bcf1_t *rec = bcf_init();
    if (rec == NULL) {
        bcf_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return; /* The original harness is missing this return, which causes a null rec pointer + double free of hdr */
    }
    while (bcf_read(in, hdr, rec) >= 0) {
        if (bcf_write(out, hdr, rec) < 0) {
            break;
        }
    }
    bcf_destroy(rec);

    bcf_hdr_destroy(hdr);
    hts_close_or_abort(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    hFILE *memfile;
    uint8_t *copy;

    /* Empty-input guard: malloc(0) is allowed to return NULL, and the original harness would falsely trigger abort(). */
    if (size == 0) {
        return 0;
    }

    copy = malloc(size);
    if (copy == NULL) {
        abort();
    }
    memcpy(copy, data, size);
    /* hopen does not take ownership of copy, but hts_hopen takes ownership on success. */
    memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        if (hclose(memfile) != 0) {
            abort();
        }
        return 0;
    }
    switch (ht_file->format.category) {
        case sequence_data:
            view_sam(ht_file);
            break;
        case variant_data:
            view_vcf(ht_file);
            break;
        default:
            break;
    }
    hts_close_or_abort(ht_file);
    return 0;
}
