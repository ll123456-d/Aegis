/*
 * harness.c -- libFuzzer harness for libimobiledevice
 *
 * Target function (rank 1, src/afc.c:243):
 *
 *   static afc_error_t afc_receive_data(afc_client_t client,
 *                                       char **bytes,
 *                                       uint32_t *bytes_recv);
 *
 * afc_receive_data is the single chokepoint through which every AFC response
 * from the (untrusted) device is parsed: ~20 public AFC APIs call it.  It
 * reads a 40-byte AFCPacket header, derives
 *       entire_len = (uint32_t)header.entire_length - sizeof(AFCPacket)
 *       this_len   = (uint32_t)header.this_length   - sizeof(AFCPacket)
 * and then does  buf = malloc(entire_len)  followed by a receive of
 * this_len bytes into buf with no check that this_len <= entire_len.
 *
 * ---------------------------------------------------------------------------
 * BUILD NOTES (important -- read before wiring this into the build system)
 * ---------------------------------------------------------------------------
 *  1. afc_receive_data is `static`, so this translation unit must pull in the
 *     target source directly:
 *         #include "afc.c"          (below)
 *     => compile with  -I <src-root> -I <src-root>/include -I <src-root>/src
 *     => src/afc.c must NOT also be compiled as a separate library object,
 *        otherwise every non-static AFC symbol is defined twice (duplicate
 *        symbol at link time).
 *
 *  2. The transport is replaced by a deterministic stub.  This file provides
 *     its own definitions of
 *         service_receive()
 *         service_receive_with_timeout()
 *     which drain a global cursor over the fuzz buffer instead of talking to a
 *     socket.  Therefore src/service.c and src/idevice.c must NOT be linked
 *     into the fuzz target, or these two symbols become duplicates.
 *
 *  3. Everything else that afc.c references (the plist_ functions from
 *     libplist-2.0, the mutex_ macros from libimobiledevice-glue, and the
 *     unused idevice_ and service_ helpers) comes from the normal library
 *     dependencies.  If libplist-2.0 is not available in the build
 *     environment it must be stubbed out (see harness_report.json "notes").
 *
 * ---------------------------------------------------------------------------
 * FUZZ INPUT LAYOUT (byte offsets, all multi-byte fields little-endian)
 * ---------------------------------------------------------------------------
 *    0 ..  7   magic      must be "CFA6LPAA"
 *    8 .. 15   entire_length   (uint64)  -> entire_len = value - 40 (uint32)
 *   16 .. 23   this_length     (uint64)  -> this_len   = value - 40 (uint32),
 *                                          must be >= 40
 *   24 .. 31   packet_num      (uint64)  must equal client->afc_packet->packet_num
 *                                          (the constructor sets it to 0)
 *   32 .. 39   operation       (uint64)  AFC_OP_STATUS(1) / AFC_OP_DATA(2) /
 *                                          AFC_OP_FILE_OPEN_RES(0x0E) /
 *                                          AFC_OP_FILE_TELL_RES(0x11)
 *   40 .. end  packet body, consumed by the stubbed transport
 *
 * Minimal heap-buffer-overflow trigger (a valid seed is shipped alongside this
 * harness): entire_length = 40 (entire_len = 0 -> malloc(0)) and
 * this_length = 41 (this_len = 1) with at least one body byte present, after
 * which the stub writes 1 byte into a zero-sized allocation.
 *
 * The harness itself contains no per-input logic: the fuzz bytes are forwarded
 * verbatim to afc_receive_data through the stub.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Pull in the translation unit that defines the static target function. */
#include "afc.c"

/* ------------------------------------------------------------------------ *
 *  Deterministic transport stub                                            *
 *  (do NOT link src/service.c or src/idevice.c when building this harness)  *
 * ------------------------------------------------------------------------ */

static const uint8_t *g_fuzz_data = NULL;
static size_t         g_fuzz_size = 0;
static size_t         g_fuzz_off  = 0;

/*
 * Mirrors the argument validation and the short-read semantics of the real
 * service_receive_with_timeout() (src/service.c:156): it never writes more
 * than `size` bytes, it may return fewer bytes than requested, it returns 0
 * bytes once the input is exhausted (exactly what a socket does at EOF), and
 * it refuses to touch a NULL or zero-size destination.
 */
service_error_t service_receive_with_timeout(service_client_t client, char *data,
                                             uint32_t size, uint32_t *received,
                                             unsigned int timeout)
{
	uint32_t left;
	uint32_t n;

	(void)timeout;

	if (!client || !client->connection || !data || size == 0) {
		return SERVICE_E_INVALID_ARG;
	}

	left = (g_fuzz_off < g_fuzz_size) ? (uint32_t)(g_fuzz_size - g_fuzz_off) : 0;
	n = (size < left) ? size : left;
	if (n > 0) {
		memcpy(data, g_fuzz_data + g_fuzz_off, n);
		g_fuzz_off += n;
	}
	if (received) {
		*received = n;
	}

	return SERVICE_E_SUCCESS;
}

service_error_t service_receive(service_client_t client, char *data, uint32_t size,
                                uint32_t *received)
{
	return service_receive_with_timeout(client, data, size, received, 30000);
}

/* ------------------------------------------------------------------------ *
 *  One-time global setup                                                   *
 * ------------------------------------------------------------------------ */

static service_client_t g_service_client = NULL;
static afc_client_t     g_afc_client     = NULL;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	struct idevice_connection_private *conn;
	struct service_client_private *svc;

	(void)argc;
	(void)argv;

	/* fake connection: only needed so that the stub's argument validation
	 * (client->connection != NULL) matches the real code path */
	conn = (struct idevice_connection_private *)calloc(1, sizeof(*conn));
	if (!conn) {
		return -1;
	}
	conn->device           = NULL;
	conn->type             = CONNECTION_NETWORK;
	conn->data             = NULL;
	conn->ssl_data         = NULL;
	conn->ssl_recv_timeout = (unsigned int)-1;
	conn->status           = IDEVICE_E_SUCCESS;

	/* fake service client: this is what afc_client->parent points at */
	svc = (struct service_client_private *)calloc(1, sizeof(*svc));
	if (!svc) {
		return -1;
	}
	svc->connection = (idevice_connection_t)conn;
	g_service_client = (service_client_t)svc;

	/* public constructor: allocates client->afc_packet and initialises
	 * client->mutex (src/afc.c:95) */
	if (afc_client_new_with_service_client(g_service_client, &g_afc_client) != AFC_E_SUCCESS) {
		g_afc_client = NULL;
		return -1;
	}

	/* afc_receive_data aborts with AFC_E_OP_HEADER_INVALID unless the packet
	 * number carried by the header matches this field; the constructor sets
	 * it to 0, pin it explicitly so the input layout is stable. */
	g_afc_client->afc_packet->packet_num = 0;

	return 0;
}

/* ------------------------------------------------------------------------ *
 *  Fuzz entry point                                                        *
 * ------------------------------------------------------------------------ */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char    *buf        = NULL;
	uint32_t bytes_recv = 0;

	/* shorter than one AFCPacket header: nothing for the target to parse */
	if (size < sizeof(AFCPacket)) {
		return 0;
	}
	if (!g_afc_client) {
		return 0;
	}

	g_fuzz_data = data;
	g_fuzz_size = size;
	g_fuzz_off  = 0;

	(void)afc_receive_data(g_afc_client, &buf, &bytes_recv);

	/* on success the target hands ownership of the data buffer to us */
	free(buf);

	return 0;
}
