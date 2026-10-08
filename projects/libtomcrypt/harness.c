/* VulnPilot fuzz harness for libtomcrypt
 * Target : der_decode_sequence_flexi
 *          (src/pk/asn1/der/sequence/der_decode_sequence_flexi.c:547,
 *           declared in src/headers/tomcrypt_pk.h:1014)
 * Task   : 12020689def24601, Target Discovery rank 1
 *
 * Design points：
 *  - Target the most generic ASN.1 DER "flexi" decoder: accepts a raw DER byte stream + length,
 *    Recursively build the ltc_asn1_list linked list. Pure in-memory interface, no I/O, no network,
 *    A single LLVMFuzzerTestOneInput call is sufficient to fully drive it.
 *    This file is the fix point for CVE-2018-0739 (DER flexi decoding stack overflow); current protection is
 *    LTC_DER_MAX_RECURSION(=30) depth counting + per-layer XMALLOC.
 *  - Must call crypt_mp_init("ltm") in LLVMFuzzerInitialize()：
 *    flexi decoder stores INTEGER nodes as MPI, der_decode_sequence_flexi.c:156
 *    There exists `if (ltc_mp.name == NULL) { err = CRYPT_INVALID_ARG; goto error; }`
 *     Guard —— when MPI backend is not initialized all INTEGER branches are directly rejected，coverage drops sharply；
 *    Also der_sequence_free() will call ltc_mp_clear() on INTEGER nodes,
 *    The release path also depends on the backend being ready.
 *  - The target path does not involve any hash/cipher dispatch, so register_all_hashes() is not needed.
 */

#include <stdint.h>
#include <stddef.h>

#include "tomcrypt.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Defensive cap: avoid oversized inputs dragging down the fuzz process on recursive/allocation paths.
 * libFuzzer/AFL's max_len is usually much smaller than this; this is just a fallback protection. */
#define MAX_INPUT_SIZE (1024UL * 1024UL)

/* One-time global initialization; libFuzzer calls it once before starting fuzz */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
   (void)argc;
   (void)argv;

   /* Initialize the multi-precision arithmetic backend (this repository defaults to libtommath; see makefile / sources.cmake) */
   if (crypt_mp_init("ltm") != CRYPT_OK) {
      return -1; /* fail immediately if backend unavailable, to avoid pointless no-op runs */
   }

   return 0;
}

/* fuzz entry: called once per iteration */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
   ltc_asn1_list *out = NULL;
   unsigned long inlen;
   int err;

   /* Skip empty input directly (when size==0, the decoder only allocates an empty node, no test value) */
   if (data == NULL || size == 0 || size > MAX_INPUT_SIZE) {
      return 0;
   }

   /* der_decode_sequence_flexi's inlen is an [in/out] parameter: on input, the number of available bytes */
   inlen = (unsigned long)size;

   err = der_decode_sequence_flexi(data, &inlen, &out);

   /* Only on successful return does *out point to a valid linked list, and it must then be freed,
    * Otherwise linked-list memory accumulates and leaks with each iteration, causing false-positive OOM on the fuzzer side.
    * The failure path internally has already called der_sequence_free(l)，and must never free it a second time。 */
   if (err == CRYPT_OK && out != NULL) {
      der_free_sequence_flexi(out);
   }

   return 0;
}

#ifdef __cplusplus
}
#endif
