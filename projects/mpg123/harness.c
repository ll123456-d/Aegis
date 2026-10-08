/*
 * mpg123 feed-mode fuzz harness
 *
 * Target: mpg123_feed (rank 1) — stream/feed entry point accepting untrusted
 * bytes. Following the OSS-Fuzz standard driver pattern for mpg123:
 *
 *   mpg123_init() -> mpg123_new(NULL,&err) -> mpg123_open_feed(mh)
 *   -> per input: mpg123_feed(mh, data, size)
 *   -> drain: loop mpg123_decode_frame() until NEED_MORE / DONE / ERR
 *
 * This drives the full decode path: get_next_frame -> read_frame
 * (frame header + framesize computation), parse_new_id3 (ID3v2 tag
 * parsing, the historic malloc(length+1) attack surface), and
 * layer1/2/3 decoding (including CVE-2006-1655 layer3 III_i_stereo
 * path).
 *
 * Global one-time setup (library decode tables) lives in
 * LLVMFuzzerInitialize; the handle is created fresh per input so every
 * fuzz case is independent and reproducible.
 */

#include "mpg123.h"

#include <stddef.h>
#include <stdint.h>

/* Upper bound on decode_frame drain iterations. Each iteration consumes
 * at least one MPEG frame (~3456 bytes max of input). 512 iterations would
 * decode a very long stream, but under AFL++ (ASAN + generic C decoder) that
 * costs ~60ms per input and starves the fuzzer. 64 frames still fully covers
 * frame parsing, ID3 and layer1/2/3 decode paths while keeping per-input
 * execution fast enough for productive fuzzing. */
#define MAX_DRAIN_ITERS 64

#ifdef __cplusplus
extern "C" {
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	/* Library global init: builds layer1/2/3 decode tables and probes
	 * available decoders. Must run once before mpg123_new(). */
	if (mpg123_init() != MPG123_OK)
		return -1;

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	int err = MPG123_OK;
	int rc;
	mpg123_handle *mh;
	off_t num;
	unsigned char *audio;
	size_t bytes;
	int iters;

	/* Empty input: nothing to feed or decode. */
	if (size == 0)
		return 0;

	/* Fresh handle per input -> clean, reproducible state. NULL decoder
	 * lets the library pick the best available decoder. */
	mh = mpg123_new(NULL, &err);
	if (mh == NULL)
		return 0;

	/* Suppress any stderr noise from the decoder (improves fuzz throughput). */
	mpg123_param(mh, MPG123_ADD_FLAGS, MPG123_QUIET, 0.0);

	/* Put the handle into feed mode (no filesystem dependency). */
	if (mpg123_open_feed(mh) != MPG123_OK) {
		mpg123_delete(mh);
		return 0;
	}

	/* Feed the raw fuzz bytes into the internal buffer chain. */
	mpg123_feed(mh, data, size);

	/* Drain: decode frames until the buffer needs more data or the
	 * stream ends. This is where read_frame/parse_new_id3/layer1-3
	 * decode actually run. */
	for (iters = 0; iters < MAX_DRAIN_ITERS; ++iters) {
		rc = mpg123_decode_frame(mh, &num, &audio, &bytes);

		if (rc == MPG123_NEED_MORE || rc == MPG123_DONE || rc == MPG123_ERR)
			break;
		if (rc == MPG123_NEW_FORMAT)
			continue; /* output format changed; keep decoding */
		if (rc == MPG123_OK) {
			/* One frame decoded into the internal buffer; audio/bytes
			 * point at it. We do not consume the PCM output — the
			 * decode/synth work already happened. */
			continue;
		}
		/* Any other error/message code: stop draining. */
		break;
	}

	mpg123_delete(mh);
	return 0;
}

#ifdef __cplusplus
}
#endif
