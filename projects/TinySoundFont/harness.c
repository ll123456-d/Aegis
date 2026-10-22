/*
 * Aegis fuzz harness -- TinySoundFont (tsf.h)
 *
 * Target function : tsf_load_memory(const void* buffer, int size)      [tsf.h:375]
 * Fuzz entry point: LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
 *
 * Why this target
 * ---------------
 * tsf_load_memory() is the public TSFDEF in-memory entry point of the SoundFont2
 * parser.  It builds a `struct tsf_stream` over a `struct tsf_stream_memory`
 * pointing at the caller's buffer and calls tsf_load(), which walks the
 * RIFF/LIST chunks and drives the whole parser:
 *
 *   tsf_load_memory -> tsf_load -> tsf_riffchunk_read
 *                                -> HandleChunk  (TSF_MALLOC sized from chunk.size)
 *                                -> tsf_load_samples (float buffer from chunk.size)
 *                                -> tsf_load_presets (hydra array indexing)
 *
 * No filesystem access, no global state, fully deterministic -- a single
 * LLVMFuzzerTestOneInput call reaches every parser defect of interest.
 *
 * The harness therefore only has to forward data/size, then drive the loaded
 * SoundFont once through the synth path so that the interpolated sample reads
 * inside tsf_voice_render are exercised as well.
 *
 * Build
 * -----
 * tsf.h is a header-only library and its implementation section is guarded by
 * TSF_IMPLEMENTATION, so this translation unit defines that macro and compiles
 * the library into itself -- there is no separate tsf.c to link.
 *
 *   clang -fsanitize=fuzzer,address,undefined -O1 -g \
 *         -I <repo_root> harness.c -o fuzz_tsf -lm
 *
 * <repo_root> is the directory that contains tsf.h.  -DTSF_NO_STDIO is set
 * below in the source itself (it only removes the stdio-based
 * tsf_load_filename path, which this harness never uses).
 */

/* tsf.h implementation -> must be defined before including the header. */
#define TSF_IMPLEMENTATION
/* Only the in-memory path is needed; drop the stdio / tsf_load_filename code. */
#define TSF_NO_STDIO
#include "tsf.h"

#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <stdio.h>

/* ------------------------------------------------------------------------- *
 * Minimal valid SoundFont2 blob (484 bytes), copied verbatim from
 * examples/example1.c ("a minimal SoundFont with a single looping saw-wave
 * sample/instrument/preset").
 *
 * It is used by LLVMFuzzerInitialize() as a one-time self-check that the
 * harness <-> library wiring actually works: if this known-good file stops
 * parsing, the harness (not the fuzzer input) is at fault.
 * ------------------------------------------------------------------------- */
#define TEN0 0,0,0,0,0,0,0,0,0,0
static const unsigned char kMinimalSf2[] =
{
	'R','I','F','F',220,1,0,0,'s','f','b','k',
	'L','I','S','T',88,1,0,0,'p','d','t','a',
	'p','h','d','r',76,TEN0,TEN0,TEN0,TEN0,0,0,0,0,TEN0,0,0,0,0,0,0,0,255,0,255,0,1,TEN0,0,0,0,
	'p','b','a','g',8,0,0,0,0,0,0,0,1,0,0,0,'p','m','o','d',10,TEN0,0,0,0,'p','g','e','n',8,0,0,0,41,0,0,0,0,0,0,0,
	'i','n','s','t',44,TEN0,TEN0,0,0,0,0,0,0,0,0,TEN0,0,0,0,0,0,0,0,1,0,
	'i','b','a','g',8,0,0,0,0,0,0,0,2,0,0,0,'i','m','o','d',10,TEN0,0,0,0,
	'i','g','e','n',12,0,0,0,54,0,1,0,53,0,0,0,0,0,0,0,
	's','h','d','r',92,TEN0,TEN0,0,0,0,0,0,0,0,50,0,0,0,0,0,0,0,49,0,0,0,34,86,0,0,60,0,0,0,1,TEN0,TEN0,TEN0,TEN0,0,0,0,0,0,0,0,
	'L','I','S','T',112,0,0,0,'s','d','t','a','s','m','p','l',100,0,0,0,86,0,119,3,31,7,147,10,43,14,169,17,58,21,189,24,73,28,204,31,73,35,249,38,46,42,71,46,250,48,150,53,242,55,126,60,151,63,108,66,126,72,207,
		70,86,83,100,72,74,100,163,39,241,163,59,175,59,179,9,179,134,187,6,186,2,194,5,194,15,200,6,202,96,206,159,209,35,213,213,216,45,220,221,223,76,227,221,230,91,234,242,237,105,241,8,245,118,248,32,252
};
#undef TEN0

/* Scratch buffer for the synth-drive tail: RENDER_FRAMES frames of stereo s16.
 * Static so it does not consume 1 KiB of stack on every input. */
#define RENDER_FRAMES 256
static short g_out[RENDER_FRAMES * 2];

/* ------------------------------------------------------------------------- *
 * Drive a successfully loaded SoundFont through the synth once.
 *
 * tsf_set_max_voices() is called first on purpose.  A freshly loaded tsf has
 * voices == NULL and voiceNum == 0, and tsf_note_on() then evaluates
 * `vEnd = v + f->voiceNum` on that NULL pointer (tsf.h:1569; the same pattern
 * appears in tsf_note_off at tsf.h:1670 and tsf_render_float).  That is
 * technically UB and UBSan flags it on *every* successful load, which would
 * drown out the real parser findings.  Pre-allocating the voice array keeps the
 * drive path clean without changing which parser or synth code runs.
 * See "suspected_real_bugs" in harness_report.json for the library-side issue.
 * ------------------------------------------------------------------------- */
static void harness_drive(tsf* f)
{
	if (!f) return;
	tsf_set_output(f, TSF_STEREO_INTERLEAVED, 44100, 0.0f);
	if (tsf_get_presetcount(f) <= 0) return;
	if (!tsf_set_max_voices(f, 8)) return;   /* allocation failed: skip cleanly */
	tsf_note_on(f, 0, 60, 1.0f);
	tsf_note_on(f, 0, 72, 1.0f);
	tsf_render_short(f, g_out, RENDER_FRAMES, 0);
	tsf_note_off_all(f);
}

/* ------------------------------------------------------------------------- *
 * One-time global setup (called once by libFuzzer before fuzzing starts).
 * ------------------------------------------------------------------------- */
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	tsf* f;
	(void)argc;
	(void)argv;

	f = tsf_load_memory(kMinimalSf2, (int)sizeof(kMinimalSf2));
	if (!f)
	{
		/* Not fatal for the fuzzing run itself, but it means the harness or
		 * the library wiring is broken -- surface it loudly. */
		fprintf(stderr, "[harness] WARNING: known-good SF2 self-check failed to load\n");
		return 0;
	}
	harness_drive(f);   /* same sequence the fuzz entry point uses, trusted input */
	tsf_close(f);
	return 0;
}

/* ------------------------------------------------------------------------- *
 * Fuzz entry point.
 * ------------------------------------------------------------------------- */
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	tsf* f;

	/* Reject inputs that cannot even hold a RIFF fourcc. */
	if (size < 4) return 0;

	/* The size parameter of tsf_load_memory() is a *signed* int and is stored
	 * straight into the unsigned tsf_stream_memory.total.  A negative value
	 * would make every short read look like a full one and turn the library
	 * into an out-of-bounds reader -- i.e. a harness bug, not a target bug.
	 * libFuzzer never feeds more than -max_len bytes, but guard anyway. */
	if (size > (size_t)INT_MAX) return 0;

	f = tsf_load_memory(data, (int)size);
	if (!f) return 0;              /* invalid SoundFont: nothing to drive */

	harness_drive(f);
	tsf_close(f);
	return 0;
}
