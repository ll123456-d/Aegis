/*
 * Fuzz harness for moonlight-common-c
 *
 * Target : int parseRtspMessage(PRTSP_MESSAGE msg, char* rtspMessage, int length)
 *          src/RtspParser.c:161   (declared in src/Rtsp.h:58)
 *
 * parseRtspMessage() is a pure buffer-in / struct-out parser: it copies the
 * caller's buffer into its own malloc(length + 1) allocation and then tokenises
 * the RTSP start line, the header block and the payload. It touches no library
 * globals at all (no AppVersionQuad / StreamConfig / NegotiatedVideoFormat /
 * ListenerCallbacks, no sockets, no crypto context), so the only setup required
 * is zeroing the destination RTSP_MESSAGE struct.
 *
 * Build (the Environment Agent links the library; -DLC_FUZZING is mandatory):
 *   clang -g -O1 -DLC_FUZZING -I <src_root>/src -fsanitize=fuzzer,address \
 *         harness.c <src_root>/src/RtspParser.c -o fuzz_rtsp
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "Rtsp.h"

/*
 * parseRtspMessage() does `malloc(length + 1)` followed by
 * `memcpy(messageBuffer, rtspMessage, length)`, and `length` is the
 * attacker-controlled message size. libFuzzer never generates inputs anywhere
 * near INT_MAX, but cap the size explicitly anyway so that no mutated length
 * can ever turn into an unbounded allocation / OOM inside the fuzzer process.
 */
#define MAX_RTSP_MESSAGE_SIZE (1024 * 1024)

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;

    /*
     * Nothing to initialise: parseRtspMessage() is the only target in this
     * project that needs literally zero library-global state. There is no
     * magic database, config file or crypto context to load.
     */
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    RTSP_MESSAGE msg;
    int ret;

    /* parseRtspMessage() rejects length <= 0 up front (RtspParser.c:178). */
    if (size == 0) {
        return 0;
    }
    if (size > MAX_RTSP_MESSAGE_SIZE) {
        size = MAX_RTSP_MESSAGE_SIZE;
    }

    /*
     * RTSP_MESSAGE is a complete, self-contained struct (verified with
     * clang_ast_extract.py: type, flags, sequenceNumber, protocol, options,
     * payload, payloadLength, messageBuffer, message union) with no pointer
     * field that must be pre-populated. Zeroing it also makes freeMessage()
     * safe on the failure path, where the parser leaves msg->flags == 0.
     */
    memset(&msg, 0, sizeof(msg));

    /*
     * parseRtspMessage() copies the input into its own buffer and only reads
     * from rtspMessage, so the const fuzz buffer is never written to; the
     * cast is therefore safe.
     */
    ret = parseRtspMessage(&msg, (char*)data, (int)size);

    if (ret == RTSP_ERROR_SUCCESS) {
        /*
         * On success msg.flags holds FLAG_ALLOCATED_MESSAGE_BUFFER |
         * FLAG_ALLOCATED_OPTION_ITEMS, so freeMessage() releases both the
         * message buffer and the option list. On the ExitFailure path the
         * parser frees messageBuffer itself and never sets msg->flags, so
         * freeMessage() would be a no-op; we skip it to keep ownership
         * unambiguous.
         */
        freeMessage(&msg);
    }

    return 0;
}
