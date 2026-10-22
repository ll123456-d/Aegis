/*
 * Aegis libFuzzer harness for picoquic
 *
 * Target: picoquic_incoming_packet()  (picoquic/packet.c:2476)
 *   int picoquic_incoming_packet(picoquic_quic_t* quic, uint8_t* bytes,
 *       size_t packet_length, struct sockaddr* addr_from, struct sockaddr* addr_to,
 *       int if_index_to, unsigned char received_ecn, uint64_t current_time);
 *
 * This is the public API that feeds one raw attacker-controlled UDP datagram into a
 * QUIC context.  One call drives the whole receive path:
 *
 *   picoquic_incoming_packet
 *     -> picoquic_incoming_packet_ex      (coalesced-segment loop)
 *       -> picoquic_incoming_segment
 *         -> picoquic_parse_header_and_decrypt
 *           -> picoquic_parse_packet_header  (long / short header parsing)
 *           -> picoquic_remove_header_protection_inner  (header protection removal)
 *           -> AEAD decrypt
 *           -> picoquic_incoming_version_negotiation / retry / initial handlers
 *             -> picoquic_decode_frames  (on a successfully decrypted payload)
 *
 * Build note: only the public headers are used, so the harness compiles against
 * picoquic/picoquic.h + picoquic/picoquic_utils.h with no picotls header on the
 * include path (picoquic.h only forward-declares ptls_iovec_t).  At link time the
 * usual picoquic-core dependencies (picotls, OpenSSL, pthread) are required.
 *
 * Usage / build:
 *   clang -c -I<picoquic-src>/picoquic harness.c -o harness.o
 *   clang -fsanitize=fuzzer,address -I<picoquic-src>/picoquic harness.c \
 *         -lpicoquic-core -lpicotls-core -lpicotls-openssl -lcrypto -lpthread
 *
 * Runtime hint: run the fuzzer with the working directory set to the picoquic source
 * root (that is what the project's own CTest configuration does, see the
 * WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} rule in CMakeLists.txt) so that the test
 * certificate pair certs/cert.pem + certs/key.pem is found and a real server-side
 * context is created.  See fuzz_find_test_certificates() below for the full search
 * order and for the PICOQUIC_FUZZ_CERT_DIR / PICOQUIC_SRC / PICOQUIC_FUZZ_SRC_DIR
 * overrides.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "picoquic.h"
#include "picoquic_utils.h"

/* ------------------------------------------------------------------ */
/* Tunables                                                           */
/* ------------------------------------------------------------------ */

/* Bounded so that a long fuzz run cannot grow the connection table without limit. */
#ifndef PICOQUIC_FUZZ_MAX_CONNECTIONS
#define PICOQUIC_FUZZ_MAX_CONNECTIONS 8u
#endif

/* The ALPN offered by the server context; Initial packets are accepted for it. */
#ifndef PICOQUIC_FUZZ_ALPN
#define PICOQUIC_FUZZ_ALPN "h3"
#endif

/*
 * Minimum datagram length handed to the target.
 *
 * picoquic_parse_packet_header() (packet.c:480) dereferences bytes[0] before any
 * length check and its own comment states "in any case, we need at least 17 bytes".
 * The project's simulated receive loop (tls_api_one_endpoint_dequeue, tls_api_test.c)
 * likewise only dispatches datagrams with packet->length > 16.  Enforcing the same
 * floor here guarantees that a crash can never be blamed on a harness-induced
 * out-of-bounds read.
 */
#define PICOQUIC_FUZZ_MIN_DATAGRAM 17u

/* ------------------------------------------------------------------ */
/* Per-process global state (created once in LLVMFuzzerInitialize)    */
/* ------------------------------------------------------------------ */

static picoquic_quic_t* g_quic = NULL;
static uint64_t g_simulated_time = 0;
static struct sockaddr_in g_addr_from;
static struct sockaddr_in g_addr_to;

/* Fixed reset seed: keeps stateless-reset / token behaviour deterministic. */
static uint8_t g_reset_seed[PICOQUIC_RESET_SECRET_SIZE] = {
    0x9d, 0x2c, 0x41, 0x7a, 0x13, 0xb8, 0x60, 0xe5,
    0x04, 0xdf, 0x8b, 0x37, 0xa1, 0x59, 0xc6, 0x72
};

/* ------------------------------------------------------------------ */
/* Test-certificate discovery                                         */
/* ------------------------------------------------------------------ */

static int fuzz_is_readable(const char* path)
{
    return (path != NULL && path[0] != '\0' && access(path, R_OK) == 0);
}

/*
 * Given a candidate directory, try to build a readable cert/key pair from it.
 * Accepts either a source-root directory ("<dir>/certs/cert.pem") or a directory
 * that already is the certs directory ("<dir>/cert.pem").
 */
static int fuzz_build_cert_pair(const char* dir,
    char* cert_out, size_t cert_max, char* key_out, size_t key_max)
{
    if (dir == NULL) {
        return 0;
    }

    if (picoquic_get_input_path(cert_out, cert_max, dir, "certs/cert.pem") == 0 &&
        picoquic_get_input_path(key_out, key_max, dir, "certs/key.pem") == 0 &&
        fuzz_is_readable(cert_out) && fuzz_is_readable(key_out)) {
        return 1;
    }

    if (picoquic_get_input_path(cert_out, cert_max, dir, "cert.pem") == 0 &&
        picoquic_get_input_path(key_out, key_max, dir, "key.pem") == 0 &&
        fuzz_is_readable(cert_out) && fuzz_is_readable(key_out)) {
        return 1;
    }

    return 0;
}

/*
 * Locate the certificate pair shipped in <picoquic>/certs/.
 *
 * A server-side context is important: picoquic_create() sets
 * quic->enforce_client_only when cert_file_name or key_file_name is NULL, and
 * picoquic_incoming_initial() then rejects every Initial packet with
 * PICOQUIC_ERROR_SERVER_BUSY (packet.c:113) *before* the header-protection and
 * AEAD code runs.  Without certificates the harness would only ever exercise the
 * clear-text header parser, so the full parse/decrypt surface would be lost.
 *
 * Search order:
 *   1. $PICOQUIC_FUZZ_CERT_DIR   (explicit override)
 *   2. $PICOQUIC_SRC             (source root)
 *   3. picoquic_solution_dir     (global set by picoquic_set_solution_dir)
 *   4. ., .., ../.., ../../.., ... (covers "run from the build directory")
 *   5. PICOQUIC_FUZZ_SRC_DIR     (optional -D compile-time override)
 */
static int fuzz_find_test_certificates(char* cert_out, size_t cert_max,
    char* key_out, size_t key_max)
{
    static const char* const relative_dirs[] = {
        ".", "..", "../..", "../../..", "../../../..", "../../../../.."
    };
    const char* env;
    size_t i;

    env = getenv("PICOQUIC_FUZZ_CERT_DIR");
    if (fuzz_build_cert_pair(env, cert_out, cert_max, key_out, key_max)) {
        return 1;
    }

    env = getenv("PICOQUIC_SRC");
    if (fuzz_build_cert_pair(env, cert_out, cert_max, key_out, key_max)) {
        return 1;
    }

    if (fuzz_build_cert_pair(picoquic_solution_dir, cert_out, cert_max, key_out, key_max)) {
        return 1;
    }

    for (i = 0; i < sizeof(relative_dirs) / sizeof(relative_dirs[0]); i++) {
        if (fuzz_build_cert_pair(relative_dirs[i], cert_out, cert_max, key_out, key_max)) {
            return 1;
        }
    }

#ifdef PICOQUIC_FUZZ_SRC_DIR
    if (fuzz_build_cert_pair(PICOQUIC_FUZZ_SRC_DIR, cert_out, cert_max, key_out, key_max)) {
        return 1;
    }
#endif

    return 0;
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry points                                             */
/* ------------------------------------------------------------------ */

/*
 * One-time global setup: build the QUIC context and the two peer addresses.
 * Everything expensive (TLS master context, certificate loading, hash tables)
 * happens here, never inside LLVMFuzzerTestOneInput.
 */
int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    char cert_file[1024];
    char key_file[1024];
    const char* alpn = PICOQUIC_FUZZ_ALPN;

    (void)argc;
    (void)argv;

    /* Peer addresses: two distinct AF_INET tuples.  picoquic uses them for path
     * identification and for the address-based checks in the Initial handler. */
    memset(&g_addr_from, 0, sizeof(g_addr_from));
    g_addr_from.sin_family = AF_INET;
    g_addr_from.sin_addr.s_addr = htonl(0x0A000001u); /* 10.0.0.1 */
    g_addr_from.sin_port = htons(12345);

    memset(&g_addr_to, 0, sizeof(g_addr_to));
    g_addr_to.sin_family = AF_INET;
    g_addr_to.sin_addr.s_addr = htonl(0x0A000002u); /* 10.0.0.2 */
    g_addr_to.sin_port = htons(4433);

    /* Deterministic simulated clock: picoquic_create() stores the pointer and
     * picoquic_get_quic_time() reads it, so the whole receive path runs on
     * simulated time instead of the wall clock. */
    g_simulated_time = 0;

    cert_file[0] = '\0';
    key_file[0] = '\0';

    if (fuzz_find_test_certificates(cert_file, sizeof(cert_file), key_file, sizeof(key_file))) {
        g_quic = picoquic_create(PICOQUIC_FUZZ_MAX_CONNECTIONS,
            cert_file, key_file, NULL, alpn,
            NULL, NULL, NULL, NULL,
            g_reset_seed, g_simulated_time, &g_simulated_time,
            NULL, NULL, 0);

        if (g_quic != NULL) {
            fprintf(stderr, "[harness] server context ready (cert=%s)\n", cert_file);
        }
        else {
            fprintf(stderr, "[harness] picoquic_create() failed with cert=%s key=%s\n",
                cert_file, key_file);
        }
    }

    if (g_quic == NULL) {
        /* Fallback: client-only context.  Still exercises clear-text header
         * parsing, version negotiation and the AEAD attempt, but the Initial
         * handler short-circuits on enforce_client_only. */
        g_quic = picoquic_create(PICOQUIC_FUZZ_MAX_CONNECTIONS,
            NULL, NULL, NULL, alpn,
            NULL, NULL, NULL, NULL,
            g_reset_seed, g_simulated_time, &g_simulated_time,
            NULL, NULL, 0);

        if (g_quic != NULL) {
            fprintf(stderr, "[harness] WARNING: no test certificate found, "
                "falling back to a client-only context (reduced coverage)\n");
        }
    }

    if (g_quic == NULL) {
        fprintf(stderr, "[harness] FATAL: could not create a picoquic context\n");
    }

    return 0;
}

/*
 * The fuzz entry point: forward one datagram into picoquic_incoming_packet().
 *
 * The target takes a non-const uint8_t* and *writes* into the buffer (header
 * protection removal mutates bytes in place, see picoquic_remove_header_protection_inner),
 * so the libFuzzer input is copied into a private buffer first.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    uint8_t packet[PICOQUIC_MAX_PACKET_SIZE];
    size_t packet_length;

    if (g_quic == NULL || data == NULL) {
        return 0;
    }

    if (size < PICOQUIC_FUZZ_MIN_DATAGRAM) {
        return 0;
    }

    packet_length = size;
    if (packet_length > PICOQUIC_MAX_PACKET_SIZE) {
        packet_length = PICOQUIC_MAX_PACKET_SIZE;
    }

    memcpy(packet, data, packet_length);

    /* Advance the simulated clock so successive inputs are not all stamped with
     * the same receive time. */
    g_simulated_time += 1000; /* 1 ms */

    /* Return value deliberately ignored: picoquic_incoming_packet_ex() swallows
     * per-segment errors (it sets ret = 0 and breaks), so the interesting signal
     * is a sanitizer abort, not the return code. */
    (void)picoquic_incoming_packet(g_quic, packet, packet_length,
        (struct sockaddr*)&g_addr_from,
        (struct sockaddr*)&g_addr_to,
        0,   /* if_index_to */
        0,   /* received_ecn */
        g_simulated_time);

    return 0;
}

/*
 * Release the global context at process exit.  This keeps leak checkers quiet for
 * the short-lived single-input reproduction runs; a long fuzzing run intentionally
 * keeps the context (and its connection table) alive between iterations.
 */
__attribute__((destructor))
static void fuzz_harness_teardown(void)
{
    if (g_quic != NULL) {
        picoquic_free(g_quic);
        g_quic = NULL;
    }
}
