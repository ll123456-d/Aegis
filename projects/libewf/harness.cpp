/*
 * VulnPilot fuzz harness —— libewf (EnCase EWF forensic image parsing library)
 *
 * Target function: libewf_handle_open_file_io_pool  (libewf/libewf_handle.c:3868)
 *
 * Input model (first 2 bytes are control bytes, remaining bytes are EWF segment file data):
 *   - control byte bit 15 set -> split the remaining data into 2 libbfio memory range，
 *     Constitutes multi-segment file set（.E01 + .E02 scenario），covering cross-file-set parsing；
 *   - control byte bit 15 cleared -> entire remaining data as a single segment file,
 *     Consistent with the input model of ossfuzz/handle_fuzzer.cc, the tests/data seeds can be directly reused.
 *
 * Overlay chain: segment file header -> segment descriptor -> chunk table (table/table2) -> volume geometry parameters
 *           -> metadata(header values / hash values) -> chunk lookup
 *           -> self-implemented DEFLATE/Huffman decompression -> data copy
 *           -> （LEF logical image） root file entry
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Keep consistent with ossfuzz/handle_fuzzer.cc: common headers are included under extern "C" protection */
 */
extern "C" {

#include <common.h>
#include <libewf.h>

#if defined( HAVE_LOCAL_LIBBFIO )
/* In local (source-tree) libbfio mode, the aggregate header libbfio.h does not exist,
 * Only scattered headers; include them one by one (consistent with the handling of ossfuzz/ossfuzz_libbfio.h).
 */
#include <libbfio_definitions.h>
#include <libbfio_error.h>
#include <libbfio_extern.h>
#include <libbfio_handle.h>
#include <libbfio_memory_range.h>
#include <libbfio_pool.h>
#include <libbfio_types.h>
#else
#include <libbfio.h>
#endif

#if !defined( _LIBBFIO_H ) && !defined( HAVE_LOCAL_LIBBFIO )

/* Some build/static-analysis environments only provide a minimal libbfio header with basic types,
 * Missing memory range and pool API. Here we supplement declarations with signatures consistent with libbfio's public header;
 * When the real libbfio.h (defining _LIBBFIO_H) or a local libbfio header (HAVE_LOCAL_LIBBFIO)
 * When present, this section is skipped by #if, avoiding duplicate declaration conflicts.
 */
#include <libcerror.h>

extern int libbfio_handle_free(
     libbfio_handle_t **handle,
     libcerror_error_t **error );

extern int libbfio_memory_range_initialize(
     libbfio_handle_t **handle,
     libcerror_error_t **error );

extern int libbfio_memory_range_set(
     libbfio_handle_t *memory_range_handle,
     uint8_t *memory_range_start,
     size_t memory_range_size,
     libcerror_error_t **error );

extern int libbfio_pool_initialize(
     libbfio_pool_t **pool,
     int number_of_handles,
     int maximum_number_of_open_handles,
     libcerror_error_t **error );

extern int libbfio_pool_append_handle(
     libbfio_pool_t *pool,
     int *entry_index,
     libbfio_handle_t *handle,
     int access_flags,
     libcerror_error_t **error );

extern int libbfio_pool_free(
     libbfio_pool_t **pool,
     libcerror_error_t **error );

#endif /* !defined( _LIBBFIO_H ) && !defined( HAVE_LOCAL_LIBBFIO ) */

#if !defined( LIBEWF_HAVE_BFIO )

/* libewf_handle_open_file_io_pool in the public header is wrapped by the LIBEWF_HAVE_BFIO conditional;
 * When the build environment does not define this macro, it must be explicitly declared（consistent with the handling in ossfuzz/handle_fuzzer.cc:32-44），
 * Otherwise the function in libewf_handle.c is still compiled, but there is no visible prototype in the header file.
 * return 1 on success，-1 on failure
 */
LIBEWF_EXTERN \
int libewf_handle_open_file_io_pool(
     libewf_handle_t *handle,
     libbfio_pool_t *file_io_pool,
     int access_flags,
     libewf_error_t **error );

#endif /* !defined( LIBEWF_HAVE_BFIO ) */

#if !defined( LIBBFIO_OPEN_READ )
#define LIBBFIO_OPEN_READ			0x01
#endif

/* Control byte length (first 2 bytes determine input model), also serves as minimum input length
 */
#define EWF_FUZZ_CONTROL_SIZE			2
#define EWF_FUZZ_MAXIMUM_NUMBER_OF_SEGMENTS	2
#define EWF_FUZZ_READ_BUFFER_SIZE		512
#define EWF_FUZZ_READ_ITERATIONS		128
#define EWF_FUZZ_READ_OFFSET_STEP		497
#define EWF_FUZZ_IDENTIFIER_SIZE		64
#define EWF_FUZZ_MAXIMUM_STRING_SIZE		1024
#define EWF_FUZZ_MAXIMUM_NUMBER_OF_VALUES	16

/* One-time global initialization: when libewf parsing fails, it outputs error messages via notify stream,
 * Must be muted in the fuzz environment, otherwise stderr will become a throughput bottleneck.
 * (Usage: see tests/ewf_test_handle.c:4684)
 */
int LLVMFuzzerInitialize(
     int *argc,
     char ***argv )
{
	( void ) argc;
	( void ) argv;

	libewf_notify_set_verbose(
	 0 );

	( void ) libewf_notify_set_stream(
	         NULL,
	         NULL );

	return( 0 );
}

/* Wrap a piece of memory into a libbfio memory range handle and append it to pool.
 * returns 1 on success；on return pool takes ownership of handle（this function does not retain handle reference）。
 * Return -1 on failure and guarantee no handle leak.
 */
static int ewf_fuzz_pool_append_memory_range(
             libbfio_pool_t *file_io_pool,
             const uint8_t *memory_range_data,
             size_t memory_range_size,
             int *entry_index )
{
	libbfio_handle_t *file_io_handle = NULL;
	int result                       = -1;

	if( libbfio_memory_range_initialize(
	     &file_io_handle,
	     NULL ) != 1 )
	{
		return( -1 );
	}
	if( libbfio_memory_range_set(
	     file_io_handle,
	     (uint8_t *) memory_range_data,
	     memory_range_size,
	     NULL ) != 1 )
	{
		goto on_error;
	}
	if( libbfio_pool_append_handle(
	     file_io_pool,
	     entry_index,
	     file_io_handle,
	     LIBBFIO_OPEN_READ,
	     NULL ) != 1 )
	{
		goto on_error;
	}
	/* pool takes over management of handle
	 */
	file_io_handle = NULL;
	result         = 1;

on_error:
	if( file_io_handle != NULL )
	{
		( void ) libbfio_handle_free(
		         &file_io_handle,
		         NULL );
	}
	return( result );
}

int LLVMFuzzerTestOneInput(
     const uint8_t *data,
     size_t size )
{
	libbfio_pool_t *file_io_pool      = NULL;
	libewf_handle_t *handle           = NULL;
	libewf_file_entry_t *file_entry   = NULL;

	const uint8_t *segment_data[ EWF_FUZZ_MAXIMUM_NUMBER_OF_SEGMENTS ] = { NULL, NULL };
	size_t segment_size[ EWF_FUZZ_MAXIMUM_NUMBER_OF_SEGMENTS ]         = { 0, 0 };

	uint8_t buffer[ EWF_FUZZ_READ_BUFFER_SIZE ];
	uint8_t identifier[ EWF_FUZZ_IDENTIFIER_SIZE ];
	uint8_t value_string[ EWF_FUZZ_MAXIMUM_STRING_SIZE ];

	off64_t media_offset       = 0;
	size64_t file_entry_size   = 0;
	size64_t media_size        = 0;
	uint64_t number_of_sectors = 0;
	uint32_t number_of_values  = 0;
	uint32_t value_iterator    = 0;
	uint32_t value_32bit       = 0;
	uint16_t value_16bit       = 0;
	uint16_t input_model       = 0;
	uint8_t major_version      = 0;
	uint8_t minor_version      = 0;
	uint8_t value_8bit         = 0;
	int8_t compression_level   = 0;
	size_t payload_size        = 0;
	size_t split_offset        = 0;
	size_t value_string_size   = 0;
	int number_of_segments     = 1;
	int read_iterator          = 0;
	int segment_index          = 0;
	int entry_index            = 0;

	if( size <= EWF_FUZZ_CONTROL_SIZE )
	{
		return( 0 );
	}
	/* The first 2 bytes determine the input model; the remaining bytes are EWF segment file data
	 */
	input_model  = ( (uint16_t) data[ 0 ] << 8 ) | (uint16_t) data[ 1 ];
	payload_size = size - EWF_FUZZ_CONTROL_SIZE;

	segment_data[ 0 ] = &( data[ EWF_FUZZ_CONTROL_SIZE ] );
	segment_size[ 0 ] = payload_size;

	if( ( ( input_model & 0x8000 ) != 0 )
	 && ( payload_size > 1 ) )
	{
		/* Split into two segment files to cover multi-segment file set parsing.
		 * （split_offset lies in [1, payload_size - 1]，ensuring both segments are non-empty）
		 */
		split_offset = ( (size_t) ( input_model & 0x7fff ) % ( payload_size - 1 ) ) + 1;

		segment_size[ 0 ] = split_offset;
		segment_data[ 1 ] = &( data[ EWF_FUZZ_CONTROL_SIZE + split_offset ] );
		segment_size[ 1 ] = payload_size - split_offset;
		number_of_segments = 2;
	}
	if( libbfio_pool_initialize(
	     &file_io_pool,
	     0,
	     0,
	     NULL ) != 1 )
	{
		return( 0 );
	}
	for( segment_index = 0;
	     segment_index < number_of_segments;
	     segment_index++ )
	{
		if( ewf_fuzz_pool_append_memory_range(
		     file_io_pool,
		     segment_data[ segment_index ],
		     segment_size[ segment_index ],
		     &entry_index ) != 1 )
		{
			goto on_error_libbfio;
		}
	}
	if( libewf_handle_initialize(
	     &handle,
	     NULL ) != 1 )
	{
		goto on_error_libbfio;
	}
	if( libewf_handle_open_file_io_pool(
	     handle,
	     file_io_pool,
	     LIBEWF_OPEN_READ,
	     NULL ) != 1 )
	{
		goto on_error_libewf;
	}
	/* The following metadata getters all ignore return values: open has already succeeded, individual unsupported features
	 * Should not interrupt subsequent coverage (deeper chunk table / decompression paths)
	 */
	( void ) libewf_handle_segment_files_corrupted(
	         handle,
	         NULL );

	( void ) libewf_handle_segment_files_encrypted(
	         handle,
	         NULL );

	( void ) libewf_handle_get_bytes_per_sector(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_sectors_per_chunk(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_number_of_sectors(
	         handle,
	         &number_of_sectors,
	         NULL );

	( void ) libewf_handle_get_chunk_size(
	         handle,
	         (size32_t *) &value_32bit,
	         NULL );

	( void ) libewf_handle_get_error_granularity(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_compression_method(
	         handle,
	         &value_16bit,
	         NULL );

	( void ) libewf_handle_get_compression_values(
	         handle,
	         &compression_level,
	         &value_8bit,
	         NULL );

	( void ) libewf_handle_get_media_type(
	         handle,
	         &value_8bit,
	         NULL );

	( void ) libewf_handle_get_media_flags(
	         handle,
	         &value_8bit,
	         NULL );

	( void ) libewf_handle_get_format(
	         handle,
	         &value_8bit,
	         NULL );

	( void ) libewf_handle_get_segment_file_version(
	         handle,
	         &major_version,
	         &minor_version,
	         NULL );

	( void ) libewf_handle_get_segment_file_set_identifier(
	         handle,
	         buffer,
	         16,
	         NULL );

	( void ) libewf_handle_get_md5_hash(
	         handle,
	         buffer,
	         16,
	         NULL );

	( void ) libewf_handle_get_sha1_hash(
	         handle,
	         buffer,
	         20,
	         NULL );

	( void ) libewf_handle_get_number_of_acquiry_errors(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_number_of_sessions(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_number_of_tracks(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_number_of_checksum_errors(
	         handle,
	         &value_32bit,
	         NULL );

	( void ) libewf_handle_get_media_size(
	         handle,
	         &media_size,
	         NULL );

	/* Traverse header values：override libewf_header_values.c's metadata string parsing */
	 * (this module is the most memory_allocate-concentrated location in the project)
	 */
	if( libewf_handle_get_number_of_header_values(
	     handle,
	     &number_of_values,
	     NULL ) == 1 )
	{
		if( number_of_values > EWF_FUZZ_MAXIMUM_NUMBER_OF_VALUES )
		{
			number_of_values = EWF_FUZZ_MAXIMUM_NUMBER_OF_VALUES;
		}
		for( value_iterator = 0;
		     value_iterator < number_of_values;
		     value_iterator++ )
		{
			identifier[ 0 ] = 0;

			if( libewf_handle_get_header_value_identifier(
			     handle,
			     value_iterator,
			     identifier,
			     EWF_FUZZ_IDENTIFIER_SIZE,
			     NULL ) != 1 )
			{
				continue;
			}
			value_string_size = EWF_FUZZ_MAXIMUM_STRING_SIZE;

			if( libewf_handle_get_utf8_header_value_size(
			     handle,
			     identifier,
			     strlen( (char *) identifier ) + 1,
			     &value_string_size,
			     NULL ) != 1 )
			{
				continue;
			}
			if( value_string_size > EWF_FUZZ_MAXIMUM_STRING_SIZE )
			{
				value_string_size = EWF_FUZZ_MAXIMUM_STRING_SIZE;
			}
			value_string[ 0 ] = 0;

			( void ) libewf_handle_get_utf8_header_value(
			         handle,
			         identifier,
			         strlen( (char *) identifier ) + 1,
			         value_string,
			         value_string_size,
			         NULL );
		}
	}
	/* Iterate over hash values: cover hash string parsing and checksum comparison paths
	 */
	if( libewf_handle_get_number_of_hash_values(
	     handle,
	     &number_of_values,
	     NULL ) == 1 )
	{
		if( number_of_values > EWF_FUZZ_MAXIMUM_NUMBER_OF_VALUES )
		{
			number_of_values = EWF_FUZZ_MAXIMUM_NUMBER_OF_VALUES;
		}
		for( value_iterator = 0;
		     value_iterator < number_of_values;
		     value_iterator++ )
		{
			identifier[ 0 ] = 0;

			if( libewf_handle_get_hash_value_identifier(
			     handle,
			     value_iterator,
			     identifier,
			     EWF_FUZZ_IDENTIFIER_SIZE,
			     NULL ) != 1 )
			{
				continue;
			}
			value_string_size = EWF_FUZZ_MAXIMUM_STRING_SIZE;

			if( libewf_handle_get_utf8_hash_value_size(
			     handle,
			     identifier,
			     strlen( (char *) identifier ) + 1,
			     &value_string_size,
			     NULL ) != 1 )
			{
				continue;
			}
			if( value_string_size > EWF_FUZZ_MAXIMUM_STRING_SIZE )
			{
				value_string_size = EWF_FUZZ_MAXIMUM_STRING_SIZE;
			}
			value_string[ 0 ] = 0;

			( void ) libewf_handle_get_utf8_hash_value(
			         handle,
			         identifier,
			         strlen( (char *) identifier ) + 1,
			         value_string,
			         value_string_size,
			         NULL );
		}
	}
	/* For LEF logical image (.L01/.Lx01), take the root file entry,
	 * Covers libewf_file_entry.c / libewf_single_files.c (existing harness completely blank)
	 */
	if( libewf_handle_get_root_file_entry(
	     handle,
	     &file_entry,
	     NULL ) == 1 )
	{
		( void ) libewf_file_entry_get_size(
		         file_entry,
		         &file_entry_size,
		         NULL );

		value_string_size = EWF_FUZZ_MAXIMUM_STRING_SIZE;

		if( libewf_file_entry_get_utf8_name_size(
		     file_entry,
		     &value_string_size,
		     NULL ) == 1 )
		{
			if( value_string_size > EWF_FUZZ_MAXIMUM_STRING_SIZE )
			{
				value_string_size = EWF_FUZZ_MAXIMUM_STRING_SIZE;
			}
			value_string[ 0 ] = 0;

			( void ) libewf_file_entry_get_utf8_name(
			         file_entry,
			         value_string,
			         value_string_size,
			         NULL );
		}
		( void ) libewf_file_entry_free(
		         &file_entry,
		         NULL );
	}
	/* Driver media read: This is the only path that can reach chunk lookup -> decompression(DEFLATE/BZIP2) -> copy chain. */
	 * (including libewf_huffman_tree_build where VP-01 resides)
	 */
	for( read_iterator = 0;
	     read_iterator < EWF_FUZZ_READ_ITERATIONS;
	     read_iterator++ )
	{
		if( ( media_size > 0 )
		 && ( media_offset >= (off64_t) media_size ) )
		{
			break;
		}
		if( libewf_handle_read_buffer_at_offset(
		     handle,
		     buffer,
		     EWF_FUZZ_READ_OFFSET_STEP,
		     media_offset,
		     NULL ) == -1 )
		{
			break;
		}
		media_offset += EWF_FUZZ_READ_OFFSET_STEP;
	}
	( void ) libewf_handle_close(
	         handle,
	         NULL );

on_error_libewf:
	if( file_entry != NULL )
	{
		( void ) libewf_file_entry_free(
		         &file_entry,
		         NULL );
	}
	( void ) libewf_handle_free(
	         &handle,
	         NULL );

on_error_libbfio:
	/* handle still holds a reference to file_io_pool; close/release handle first, then release pool
	 */
	if( file_io_pool != NULL )
	{
		( void ) libbfio_pool_free(
		         &file_io_pool,
		         NULL );
	}
	return( 0 );
}

} /* extern "C" */
