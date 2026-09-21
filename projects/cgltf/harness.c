/*
 * cgltf in-memory parsing fuzz harness
 *
 * Target function (see target_functions.json):
 *   rank1 cgltf_parse                         —— main in-memory parse entry (GLB + embedded jsmn JSON)
 *   rank2 cgltf_validate                      —— size validator after successful parse
 *   rank3 cgltf_load_buffer_base64            —— base64 decoder (fragile no-NUL-termination contract)
 *   rank4 cgltf_accessor_unpack_floats        —— accessor float unpack
 *   rank5 cgltf_accessor_unpack_indices       —— accessor index unpack
 *
 * Single-input main chain: cgltf_parse -> cgltf_load_buffers(GLBin/data:URI in-memory) -> [cgltf_validate] ->
 *             iterates accessors executing unpack_floats/unpack_indices -> cgltf_free
 *  - data[0]&1 decides whether to validate first: 1=contract path (parse->validate->unpack);
 *    0=out-of-contract path (parse->direct unpack). The unpack family of functions itself does not re-check the buffer_view upper bound,
 *   Skipping validate and unpacking directly can expose out-of-bounds accessor reads/writes (the official contract requires validate first).
 *  - most inputs that fail parse go to fuzz_base64_probe: treat the input as a "non-NUL-terminated" base64 string and decode directly
 *    cgltf_load_buffer_base64. This function has no input-length parameter and terminates reading solely on an illegal character; when the input happens to
 *    consist entirely of valid base64 characters, the inner loop runs past the end of the buffer -> ASAN redzone out-of-bounds read (the real vulnerability).
 *
 * Compile (Environment Agent):
 *   clang -O1 -g -fsanitize=fuzzer,address,undefined -I<source dir containing cgltf.h> harness.c -o <fuzz>
 *
 * Note: the input buffer is valid for the entire duration of the LLVMFuzzerTestOneInput call (data->json/bin alias the input),
 * satisfying cgltf_parse's requirements on input lifetime.
 */
#define CGLTF_IMPLEMENTATION
#include "cgltf.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Harness self-protection cap: prevents input-derived oversized accessors / oversized base64 demands from causing the harness
 * Self OOM allocation (OOM is not a target bug and would pollute fuzz results). */
#define MAX_UNPACK_ELEMENTS   (1u << 20)   /* upper limit on unpacked output element count for a single accessor */
#define MAX_ACCESSORS_SCAN    4096u        /* upper limit on the number of accessors per single scan */
#define MAX_BASE64_PROBE_SIZE (1u << 16)   /* upper limit on input length for the base64 direct-decode sub-path */

/* The cgltf library's default allocator is static and cannot be referenced externally; malloc/free wrappers are provided here,
 * Assigned to cgltf_options.memory, ensuring parse/cgltf_free/base64 all use a consistent allocator throughout. */
static void* vp_alloc(void* user, cgltf_size size)
{
	(void)user;
	return malloc(size);
}

static void vp_free(void* user, void* ptr)
{
	(void)user;
	free(ptr);
}

/* Float unpacking for a single accessor: first query available floats with out=NULL, then unpack in full after allocation.
 * The out buffer is allocated as accessor->count*num_components, which is large enough (if the sparse branch writes out of bounds to out,
 * this is a bug in the library's lack of input validation, left to ASAN to catch). */
static void fuzz_unpack_floats_one(const cgltf_accessor* acc)
{
	cgltf_size available = cgltf_accessor_unpack_floats(acc, NULL, 0);
	if (available == 0 || available > MAX_UNPACK_ELEMENTS)
	{
		return;
	}

	cgltf_float* out = (cgltf_float*)vp_alloc(NULL, available * sizeof(cgltf_float));
	if (out == NULL)
	{
		return;
	}

	cgltf_accessor_unpack_floats(acc, out, available);
	vp_free(NULL, out);
}

/* Index unpacking for a single integer scalar accessor (primitive indices are of this kind).
 * Cover both paths with two output widths:
 *   - Native width (== index_component_size): triggers the memcpy fast path on compact stride
 *   - 4-byte widened: per-element path where index data is pad-written */
static void fuzz_unpack_indices_one(const cgltf_accessor* acc)
{
	if (acc->type != cgltf_type_scalar)
	{
		return;
	}

	cgltf_component_type ct = acc->component_type;
	if (ct != cgltf_component_type_r_8u &&
	    ct != cgltf_component_type_r_16u &&
	    ct != cgltf_component_type_r_32u)
	{
		return;
	}

	cgltf_size count = acc->count; /* when out==NULL unpack_indices returns accessor->count */
	if (count == 0 || count > MAX_UNPACK_ELEMENTS)
	{
		return;
	}

	const cgltf_size widths[2] = { cgltf_component_size(ct), 4u };
	int w;
	for (w = 0; w < 2; ++w)
	{
		void* out = vp_alloc(NULL, count * widths[w]);
		if (out == NULL)
		{
			return;
		}
		cgltf_accessor_unpack_indices(acc, out, widths[w], count);
		vp_free(NULL, out);
	}
}

/* Traverse all accessors in the parse output, perform float/index unpacking */
static void fuzz_unpack_accessors(cgltf_data* gltf)
{
	if (gltf == NULL || gltf->accessors_count > MAX_ACCESSORS_SCAN)
	{
		return;
	}

	cgltf_size i;
	for (i = 0; i < gltf->accessors_count; ++i)
	{
		const cgltf_accessor* acc = &gltf->accessors[i];
		fuzz_unpack_floats_one(acc);
		fuzz_unpack_indices_one(acc);
	}
}

/* Independent base64 direct-decode subpath: treat the fuzz input as a non-NUL-terminated base64 string.
 * cgltf_load_buffer_base64(options, size, base64, out) has no base64 length parameter,
 * The inner while(buffer_bits < 8) only stops upon reading an illegal character (including NUL). Here the expected output byte count
 * Take full input length (4*size/3 > size), so that a fully valid base64 input necessarily reads past the end of the buffer -> ASAN catches it. */
static void fuzz_base64_probe(const uint8_t* data, size_t size)
{
	if (size < 4 || size > MAX_BASE64_PROBE_SIZE)
	{
		return;
	}

	cgltf_options options;
	memset(&options, 0, sizeof(options));
	options.memory.alloc_func = vp_alloc;
	options.memory.free_func = vp_free;

	void* out = NULL;
	cgltf_result res = cgltf_load_buffer_base64(&options, (cgltf_size)size, (const char*)data, &out);
	(void)res;
	if (out != NULL)
	{
		vp_free(NULL, out);
	}
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
	/* This library has no global/expensive one-time initialization (no database/config loading), so an empty implementation is fine */
	(void)argc;
	(void)argv;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size == 0)
	{
		return 0;
	}

	cgltf_options options;
	memset(&options, 0, sizeof(options)); /* type=invalid auto-detect; json_token_count=0 auto */
	options.memory.alloc_func = vp_alloc;
	options.memory.free_func = vp_free;

	cgltf_data* gltf = NULL;
	cgltf_result res = cgltf_parse(&options, data, size, &gltf);

	if (res != cgltf_result_success)
	{
		/* parse did not succeed (the vast majority of random inputs): go through the base64-direct-decode sub-path to cover rank3 */
		fuzz_base64_probe(data, size);
		return 0;
	}

	/* Fill buffer data: GLB embedded bin aliases the input buffer directly, data: URI goes through base64 decoding.
	 * gltf_path is passed NULL to disable external file IO, keeping it pure in-memory fuzz. */
	cgltf_load_buffers(&options, gltf, NULL);

	if (data[0] & 1)
	{
		/* Contract path: parse -> validate -> unpack */
		cgltf_validate(gltf);
		fuzz_unpack_accessors(gltf);
	}
	else
	{
		/* Out-of-contract path: parse -> unpack directly (skip validate to expose out-of-bounds read/write) */
		fuzz_unpack_accessors(gltf);
	}

	cgltf_free(gltf);
	return 0;
}
