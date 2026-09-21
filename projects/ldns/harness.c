/*
 * <system> fuzz harness — ldns (NLnet Labs) 1.9.3
 *
 * Target: ldns_wire2pkt()   [wire2host.c:406]
 *     ldns_status ldns_wire2pkt(ldns_pkt **packet, const uint8_t *data, size_t len)
 *
 * ldns_wire2pkt is the main entry point for parsing DNS wire messages: it directly consumes
 * Untrusted byte stream, looped over according to qdcount/ancount/nscount/arcount in the header
 * ldns_wire2rr -> ldns_wire2rdf -> ldns_wire2dname, covering the entire wire parsing chain
 * (Historical CVE-2017-1000231 / CVE-2017-1000232 and bugfixes #50/#51, #403 all lie on this path).
 *
 * Pre-initialization: none. The function creates the object itself internally via ldns_pkt_new(); on success it is returned via *packet,
 * On failure it internally calls ldns_pkt_free() and does not write *packet (remains NULL), so on the harness side we treat
 * Initializing pkt to NULL and then uniformly calling ldns_pkt_free(pkt) is safe and free of double-free.
 *
 * Build (Environment Agent):
 *   clang -fsanitize=fuzzer,address,undefined -I<src_root> \
 *         harness.c .libs/libldns.a -lssl -lcrypto -o ldns_wire2pkt_fuzzer
 *
 * License: library source unrelated to this harness belongs to NLnet Labs; this file is used solely for fuzzing.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <ldns/ldns.h>

/* DNS message minimum length = 12-byte fixed header; shorter input doesn't even have a complete header. */
#define LDNS_MIN_WIRE_LEN 12

/*
 * LLVMFuzzerInitialize —— one-time initialization.
 *
 * ldns_wire2pkt requires no global state (no zone loading, no keys, no network, no FILE*),
 * Therefore no expensive initialization is done here, only a single deterministic warm-up call:
 * It both verifies that the harness and libldns are correctly linked, and triggers ahead of time any possible lazy initialization inside the library,
 * So that the timing loop does not count the overhead of the first call as jitter.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	static const uint8_t zero_hdr[LDNS_MIN_WIRE_LEN] = {0};
	ldns_pkt *warmup = NULL;

	(void)argc;
	(void)argv;

	/* All-zero header: qd/an/ns/ar counts are all 0, parsing succeeds immediately with no side effects. */
	(void) ldns_wire2pkt(&warmup, zero_hdr, sizeof(zero_hdr));
	ldns_pkt_free(warmup);

	return 0;
}

/*
 * LLVMFuzzerTestOneInput -- libFuzzer / AFL++ entry point.
 * (C has no name mangling; this is the equivalent of an extern "C" signature.)
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ldns_pkt *pkt = NULL;

	/* Empty input and input shorter than 12 bytes do not constitute a DNS message, skip directly,
	 * Avoid counting meaningless short inputs toward coverage. */
	if (size < LDNS_MIN_WIRE_LEN) {
		return 0;
	}

	/* Hand the fuzzer's raw byte stream directly to the wire parsing entry point.
	 * Success -> pkt points to the newly created packet; failure -> pkt remains NULL (already freed internally). */
	(void) ldns_wire2pkt(&pkt, data, size);

	/* ldns_pkt_free(NULL) is safe (packet.c:919 has an if (packet) guard),
	 * Therefore both the success and failure paths can be uniformly freed, without double-free. */
	ldns_pkt_free(pkt);
	pkt = NULL;

	return 0;
}
