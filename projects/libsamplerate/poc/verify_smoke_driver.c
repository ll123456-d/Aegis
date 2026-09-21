/*
** Smoke-test driver for the libsamplerate src_process fuzz harness.
** Builds a small standalone libsamplerate and feeds a sweep of benign
** inputs through LLVMFuzzerTestOneInput.  Run under ASAN/UBSAN so any
** harness bug (as opposed to a target bug) crashes here.
*/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerInitialize (int *argc, char ***argv) ;
int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size) ;

static uint8_t g_buf [1 << 15] ;

static void
set32 (uint8_t *p, uint32_t v)
{	p [0] = (uint8_t) (v & 0xff) ;
	p [1] = (uint8_t) ((v >> 8) & 0xff) ;
	p [2] = (uint8_t) ((v >> 16) & 0xff) ;
	p [3] = (uint8_t) ((v >> 24) & 0xff) ;
}

static void
run_case (const char *name, int conv, int cix, int flags,
	uint32_t in, uint32_t out, uint32_t seed, int nsamples)
{	size_t n = 16 + ((nsamples > 0) ? (size_t) nsamples : 0) ;
	if (n > sizeof (g_buf))
		n = sizeof (g_buf) ;
	memset (g_buf, 0, n) ;
	g_buf [0] = (uint8_t) conv ;
	g_buf [1] = (uint8_t) cix ;
	g_buf [2] = (uint8_t) flags ;
	set32 (g_buf + 4, in) ;
	set32 (g_buf + 8, out) ;
	set32 (g_buf + 12, seed) ;
	for (int i = 16 ; i < (int) n ; i++)
		g_buf [i] = (uint8_t) ((uint32_t) (i * 2654435761u) >> 13) ;

	printf ("-- %-30s conv=%d cix=%d flags=0x%02x in=%5u out=%5u seed=%08x samples=%d\n",
		name, conv, cix, flags, in, out, seed, nsamples) ;
	fflush (stdout) ;
	LLVMFuzzerTestOneInput (g_buf, n) ;
	printf ("   pass\n") ;
}

int
main (void)
{
	LLVMFuzzerInitialize (NULL, NULL) ;

	/* Trivial / short inputs. */
	LLVMFuzzerTestOneInput (NULL, 0) ;
	run_case ("header-only zero", 0, 0, 0, 0, 0, 0, 0) ;

	static const uint32_t seeds [] = {
		0x00000000u, 0xffffffffu, 0x80000000u, 0x0000ffffu, 0xffff0000u,
		0x00008000u, 0x8000ffffu,
	} ;
	static const uint32_t in_frames [] = { 1, 33, 100, 512, 1024 } ;
	static const uint32_t out_frames [] = { 1, 200, 1024 } ;

	/* Sweep converters 0..4, channel table 0..7, eoi on/off, several seeds. */
	for (int conv = 0 ; conv < 5 ; conv++)
	for (int cix = 0 ; cix < 8 ; cix++)
	for (int eoi = 0 ; eoi <= 1 ; eoi++)
	for (int s = 0 ; s < 3 ; s++)
		run_case ("sweep", conv, cix, eoi | 0x20, /* batches = 4+1=5 */
			in_frames [s], out_frames [s], seeds [s], 256) ;

	/* Extreme ratio upsample/downsample with larger sample region. */
	run_case ("upsample 256x", 2, 1, 0x1f, 1024, 1024, 0x0000ffffu, 4096) ;
	run_case ("downsample 1/256", 4, 0, 0x00, 1024, 1024, 0x00000000u, 4096) ;
	run_case ("best upsample", 0, 5, 0x01, 512, 1024, 0xffff0000u, 2048) ;
	run_case ("linear 128ch", 4, 7, 0x09, 300, 300, 0x80000000u, 4096) ;
	run_case ("zoh 128ch eoi", 3, 7, 0x01, 300, 300, 0x00008000u, 4096) ;
	run_case ("empty-input flush", 2, 2, 0x01, 0, 64, 0x80000000u, 0) ;
	run_case ("medium multi batch", 1, 6, 0x3f, 1024, 1024, 0x8000ffffu, 8192) ;

	/* Full-sample-buffer drive. */
	run_case ("max samples", 2, 3, 0x1d, 1024, 1024, 0x40000000u, (1 << 15) - 16) ;

	printf ("ALL_SMOKE_PASSED\n") ;
	return 0 ;
}
