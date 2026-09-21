// libvips fuzz harness — target: vips_image_new_from_buffer
//
// target function:
//   VipsImage *vips_image_new_from_buffer(const void *buf, size_t len,
//                                        const char *option_string, ...)
//   to decode an image from a memory buffer. This is the unified untrusted-input
//   (jpeg/png/tiff/heif/webp/gif/jxl/jp2k/svg/...) across all foreign loaders,
//   entry point; the format is auto-detected internally via vips_foreign_find_load_buffer().
//
// Initialization (LLVMFuzzerInitialize):
//   - VIPS_INIT(*argv[0]): initialize the libvips runtime (registers all operations, signals, etc.)
//   - vips_concurrency_set(1): disable multithreading for determinism and to avoid thread resource leaks
//
// Notes:
//   libvips loads pixel data lazily; vips_image_new_from_buffer() only parses
//   the header; to hit the real pixel-decode path of each decoder, call
//   vips_avg() to force reading all pixels.

#include <vips/vips.h>

extern "C" int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	if (VIPS_INIT(*argv[0]))
		return -1;

	// single-threaded: more stable and faster under fuzzing
	vips_concurrency_set(1);

	return 0;
}

extern "C" int
LLVMFuzzerTestOneInput(const guint8 *data, size_t size)
{
	VipsImage *image;
	double avg;

	if (size == 0)
		return 0;

	// --- target function call: untrusted image data -> format detection + decode ---
	if (!(image = vips_image_new_from_buffer(data, size, "", nullptr)))
		return 0;

	// limit the decoded image size to avoid OOM on extreme dimensions (see vips_fuzzer's
	// 10000x10000x256 limit)
	if (image->Xsize > 10000 ||
		image->Ysize > 10000 ||
		image->Bands > 256) {
		g_object_unref(image);
		return 0;
	}

	// forces the pixel-decode path (lazy loading -> actually decode all pixels),
	// covers the pixel-decode functions of every format loader.
	(void) vips_avg(image, &avg, nullptr);

	g_object_unref(image);

	return 0;
}
