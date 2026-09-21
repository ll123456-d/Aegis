/*
** libsndfile fuzz harness
**
** Targets: sf_open_virtual (in-memory parsing entry) + sf_readf_float (decoding) + sf_command (metadata)
**
** Design notes:
**   1. Reuse the official OSS-Fuzz harness structure (ossfuzz/sndfile_fuzzer.cc):
**      SF_VIRTUAL_IO memory callbacks -> sf_open_virtual(SFM_READ) -> sf_readf_float frame-by-frame loop.
**   2. Harden the VIO callbacks: clamp seek/read offsets to [0, length], handle count<=0,
**      Avoid undefined behavior in the callbacks themselves masking the real target defect.
**   3. Add the sf_command metadata query paths (cue/instrument/loop/broadcast/channel_map/
**      embed/log/signal_max), covering chunk/strings handling code beyond header parsing.
**   4. Use LLVMFuzzerInitialize to reserve global initialization (this target needs no expensive global state).
**
** Build reference: ./autogen.sh && ./configure --disable-shared --enable-ossfuzzers && make V=1
**   (sanitizer recommendation: address+undefined)
*/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sndfile.h>
#include <inttypes.h>

/* Virtual file state corresponding to each fuzz input */
typedef struct
{
	sf_count_t offset;
	sf_count_t length;
	const unsigned char *data;
} VIO_DATA;

/* ---- SF_VIRTUAL_IO callbacks (robust version) ---- */

static sf_count_t vfget_filelen (void *user_data)
{
	VIO_DATA *vf = (VIO_DATA *)user_data;
	return vf->length;
}

static sf_count_t vfseek (sf_count_t offset, int whence, void *user_data)
{
	VIO_DATA *vf = (VIO_DATA *)user_data;
	sf_count_t new_offset;

	switch (whence)
	{
		case SEEK_SET:
			new_offset = offset;
			break;

		case SEEK_CUR:
			new_offset = vf->offset + offset;
			break;

		case SEEK_END:
			new_offset = vf->length + offset;
			break;

		default:
			new_offset = vf->offset;
			break;
	}

	/* Clamp to [0, length] to avoid negative offset / out-of-bounds causing callback UB */
	if (new_offset < 0)
		new_offset = 0;
	else if (new_offset > vf->length)
		new_offset = vf->length;

	vf->offset = new_offset;
	return vf->offset;
}

static sf_count_t vfread (void *ptr, sf_count_t count, void *user_data)
{
	VIO_DATA *vf = (VIO_DATA *)user_data;

	if (count <= 0)
		return 0;

	if (vf->offset < 0)
		vf->offset = 0;

	if (vf->offset >= vf->length)
	{
		vf->offset = vf->length;
		return 0;
	}

	/* Truncated read up to buffer end, to avoid memcpy out-of-bounds */
	if (vf->offset + count > vf->length)
		count = vf->length - vf->offset;

	memcpy (ptr, vf->data + vf->offset, (size_t)count);
	vf->offset += count;

	return count;
}

static sf_count_t vfwrite (const void *ptr, sf_count_t count, void *user_data)
{
	(void)ptr;
	(void)count;
	(void)user_data;

	/* Read-only virtual file */
	return 0;
}

static sf_count_t vftell (void *user_data)
{
	VIO_DATA *vf = (VIO_DATA *)user_data;
	return vf->offset;
}

/* ---- supplementary coverage for the sf_command metadata path ---- */

static void exercise_metadata_commands (SNDFILE *sndfile, const SF_INFO *info)
{
	uint32_t cue_count = 0;
	SF_CUES cues;
	SF_INSTRUMENT instrument;
	SF_LOOP_INFO loop_info;
	SF_BROADCAST_INFO broadcast_info;
	SF_EMBED_FILE_INFO embed_info;
	SF_INFO current_info;
	char log_buf[1024];
	double signal_max = 0.0;
	int *channel_map = NULL;

	/* Parse log (internally snprintf writes back to the caller's buffer) */
	sf_command (sndfile, SFC_GET_LOG_INFO, log_buf, sizeof (log_buf));

	/* Current SF_INFO */
	memset (&current_info, 0, sizeof (current_info));
	sf_command (sndfile, SFC_GET_CURRENT_SF_INFO, &current_info, sizeof (current_info));

	/* Embedded file info */
	memset (&embed_info, 0, sizeof (embed_info));
	sf_command (sndfile, SFC_GET_EMBED_FILE_INFO, &embed_info, sizeof (embed_info));

	/* Cue data (cue chunk parsed from the file header, copied to the caller's buffer) */
	sf_command (sndfile, SFC_GET_CUE_COUNT, &cue_count, sizeof (cue_count));
	memset (&cues, 0, sizeof (cues));
	sf_command (sndfile, SFC_GET_CUE, &cues, sizeof (cues));

	/* Instrument info */
	memset (&instrument, 0, sizeof (instrument));
	sf_command (sndfile, SFC_GET_INSTRUMENT, &instrument, sizeof (instrument));

	/* Loop info */
	memset (&loop_info, 0, sizeof (loop_info));
	sf_command (sndfile, SFC_GET_LOOP_INFO, &loop_info, sizeof (loop_info));

	/* Broadcast (BEXT) info */
	memset (&broadcast_info, 0, sizeof (broadcast_info));
	sf_command (sndfile, SFC_GET_BROADCAST_INFO, &broadcast_info, sizeof (broadcast_info));

	/* Channel mapping: datasize must be sizeof(int) * channels */
	if (info->channels > 0)
	{
		channel_map = (int *)malloc (sizeof (int) * (size_t)info->channels);
		if (channel_map != NULL)
		{
			sf_command (sndfile, SFC_GET_CHANNEL_MAP_INFO, channel_map,
				(int)(sizeof (int) * (size_t)info->channels));
			free (channel_map);
		}
	}

	/* Compute the signal peak (triggers the full decode path) */
	sf_command (sndfile, SFC_CALC_SIGNAL_MAX, &signal_max, sizeof (signal_max));
}

/* ---- fuzz engine entry point ---- */

extern "C" int LLVMFuzzerInitialize (int *argc, char ***argv)
{
	/* libsndfile requires no expensive global initialization (no database/config loading).
	** Keep this function to satisfy libFuzzer's global initialization convention. */
	(void)argc;
	(void)argv;
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
	VIO_DATA vio_data;
	SF_VIRTUAL_IO vio;
	SF_INFO sndfile_info;
	SNDFILE *sndfile = NULL;
	float *read_buffer = NULL;

	/* Return directly on empty input, to avoid 0-length input triggering a meaningless path */
	if (size == 0)
		return 0;

	/* Initialize SF_VIRTUAL_IO callbacks */
	vio.get_filelen = vfget_filelen;
	vio.seek = vfseek;
	vio.read = vfread;
	vio.write = vfwrite;
	vio.tell = vftell;

	/* Initialize VIO user data: point directly to fuzz input buffer */
	vio_data.data = data;
	vio_data.length = (sf_count_t)size;
	vio_data.offset = 0;

	memset (&sndfile_info, 0, sizeof (SF_INFO));

	/* Main chain entry: parse file header from in-memory byte stream (covers guess_file_type,
	** psf_binheader_readf and read_header parsers for ~40 formats) */
	sndfile = sf_open_virtual (&vio, SFM_READ, &sndfile_info, &vio_data);

	if (sndfile == NULL)
		goto EXIT_LABEL;

	if (sndfile_info.channels <= 0 || sndfile_info.channels > 1024 * 1024)
		goto EXIT_LABEL;

	/* Allocate decode output buffer (read frame by frame to keep memory usage stable) */
	read_buffer = (float *)malloc (sizeof (float) * (size_t)sndfile_info.channels);
	if (read_buffer == NULL)
		goto EXIT_LABEL;

	/* Frame-by-frame decoding: triggers decode paths such as ADPCM block decoding, FLAC buffer copying, PCM/float conversion, etc. */
	while (sf_readf_float (sndfile, read_buffer, 1))
	{
		/* Decode result has already been written to read_buffer, no-op here */
	}

	/* Supplement coverage of the sf_command metadata query path */
	exercise_metadata_commands (sndfile, &sndfile_info);

EXIT_LABEL:

	if (sndfile != NULL)
		sf_close (sndfile);

	free (read_buffer);

	return 0;
}
