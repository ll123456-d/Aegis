/**
 * @file harness.c  libFuzzer harness for baresip sdp_decode_multipart()
 *
 * Target   : int sdp_decode_multipart(const struct pl *ctype_prm,
 *                                     struct mbuf *mb)
 * Source   : src/sdp.c:103  (declared in src/core.h:261 -- internal header)
 * Reachable: pre-authentication from any inbound SIP INVITE / 18x / 200 OK
 *            that carries a "multipart/mixed" body (src/call.c:1993,
 *            src/call.c:2615).
 *
 * The harness drives the exact production call chain:
 *
 *     sdp_decode_multipart(&msg->ctyp.params, msg->mb);   -- src/call.c:1993
 *     sdp_decode(call->sdp, msg->mb, false);              -- unconditional
 *
 * Two parameterisations are exercised per fuzz input so that both inputs of
 * the target (the Content-Type parameter blob and the body mbuf) are fuzzed:
 *
 *   call 1 -- whole input is the multipart body, boundary is a fixed token.
 *             A seed corpus of real multipart/mixed bodies therefore reaches
 *             the part-splitting logic on the very first mutation.
 *   call 2 -- first line of the input is the `boundary=` parameter value,
 *             the remainder is the body.  Fuzzes the ctype parameter parse
 *             (`re_regex(..., "boundary=[~]+", &bnd)`) and the 73-byte
 *             bnd_str buffer in sdp_decode_multipart().
 *
 * Build (static, no libFuzzer main):
 *   clang -I<ws>/include -I<ws>/src -I<libre>/include -c harness.c
 * Build (full fuzz target, done by the Environment Agent):
 *   clang -fsanitize=fuzzer,address harness.c <baresip objs> -lre ...
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <re.h>
#include <baresip.h>
#include "core.h"


/* Fixed boundary used by call 1 ("whole input is the body").  It matches the
 * boundary used by the upstream test test_call_multipart (test/call.c:3652)
 * so that a corpus entry copied from that test drives the happy path. */
static const char fixed_bnd[] = "bnd42";

/* Upper bound on the boundary token we are willing to build a parameter
 * string from.  The target copies it into a 73-byte stack buffer
 * (char bnd_str[73], re_snprintf "--%r"), so anything beyond ~70 bytes is
 * rejected by the target itself; 128 keeps the malloc small. */
#define BND_MAX 128

/* Upper bound on a single fuzz input.  libFuzzer's default -max_len is 4096;
 * this only protects against a hand-supplied giant corpus file. */
#define INPUT_MAX (1u << 20)


/**
 * Run one (ctype_prm, mbuf) pair through the target and then through the
 * downstream SDP parser, mirroring src/call.c:1993.
 *
 * @param bnd      Boundary token bytes (without the "boundary=" prefix)
 * @param bnd_len  Length of @bnd
 * @param body     Raw multipart/mixed body bytes
 * @param body_len Length of @body
 */
static void run_multipart(const char *bnd, size_t bnd_len,
			  const uint8_t *body, size_t body_len)
{
	struct sdp_session *sess = NULL;
	struct mbuf *mb = NULL;
	struct pl ctype_prm;
	struct sa laddr;
	char *prm = NULL;

	if (!bnd || !bnd_len || bnd_len > BND_MAX)
		return;

	/* ---- ctype_prm = "boundary=<bnd>" -------------------------------- */
	prm = malloc(9 + bnd_len);
	if (!prm)
		return;

	memcpy(prm, "boundary=", 9);
	memcpy(prm + 9, bnd, bnd_len);

	ctype_prm.p = prm;
	ctype_prm.l = 9 + bnd_len;

	/* ---- mb = body --------------------------------------------------- */
	mb = mbuf_alloc(body_len + 1);
	if (!mb)
		goto out;

	if (body_len && mbuf_write_mem(mb, body, body_len))
		goto out;

	/* mbuf_write_mem() leaves pos == end == body_len; rewind so the
	 * parser starts at the first byte (same as test/call.c:3695). */
	mb->pos = 0;

	/* ---- TARGET ------------------------------------------------------ */
	(void)sdp_decode_multipart(&ctype_prm, mb);

	/* ---- downstream consumer (src/call.c:1993) ----------------------- *
	 * call.c discards the multipart return value with (void) and hands the
	 * *mutated* mbuf to sdp_decode() unconditionally.  If the multipart
	 * parser left mb->pos / mb->end inconsistent (it writes them from
	 * regex-derived offsets with no mb->size check -- src/sdp.c:74), the
	 * over-read surfaces here.                                                */
	sa_init(&laddr, AF_INET);
	if (0 == sdp_session_alloc(&sess, &laddr))
		(void)sdp_decode(sess, mb, false);

out:
	mem_deref(sess);   /* mem_deref(NULL) is a no-op */
	mem_deref(mb);
	free(prm);
}


/**
 * One-time process setup.  Everything the target needs from libre is a
 * working allocator, but libre_init() is cheap and makes the harness
 * independent of link order / lazy constructor behaviour.
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	(void)libre_init();

	return 0;
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *nl;

	if (!data || size == 0 || size > INPUT_MAX)
		return 0;

	/* Parameterisation 1: fixed boundary, whole input is the body. */
	run_multipart(fixed_bnd, sizeof(fixed_bnd) - 1, data, size);

	/* Parameterisation 2: first line == boundary parameter value. */
	nl = memchr(data, '\n', size);
	if (nl) {
		size_t bnd_len = (size_t)(nl - data);
		const uint8_t *body = nl + 1;
		size_t body_len = size - bnd_len - 1;

		/* tolerate CRLF line endings in the corpus */
		if (bnd_len && data[bnd_len - 1] == '\r')
			bnd_len--;

		if (bnd_len)
			run_multipart((const char *)data, bnd_len,
				      body, body_len);
	}

	return 0;
}
