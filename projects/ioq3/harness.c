/*
 * Fuzz harness for ioquake3 Huff_Decompress() (code/qcommon/huffman.c).
 *
 * Target : void Huff_Decompress(msg_t *mbuf, int offset)
 * Source : code/qcommon/huffman.c
 * Caller : code/server/sv_main.c SV_ConnectionlessPacket() -> Huff_Decompress(msg, 12)
 *
 * Huff_Decompress decodes the adaptive-Huffman compressed tail of an
 * unauthenticated "connect" datagram.  It consumes a 16-bit compressed-length
 * prefix followed by the bit stream, mutates msg->cursize and writes the decoded
 * bytes back into msg->data + offset.  The decoder has a known unchecked
 * bit-read (see the FIXME in the function) inside Huff_Receive/get_bit, which
 * makes it an attractive memory-safety fuzz target.
 *
 * Build example:
 *   clang -g -O1 -fsanitize=fuzzer,address \
 *       -I <src>/code/qcommon -I <src>/code \
 *       harness.c <src>/code/qcommon/huffman.c -o fuzz_huff
 *
 * Only huffman.c is required in addition to this file (it references just
 * memcpy/memset from libc; Com_Error calls in huffman.c are commented out).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "q_shared.h"
#include "qcommon.h"

/* Offset used by the real caller: SV_ConnectionlessPacket() calls
 * Huff_Decompress(msg, 12) after the 0xffffffff -1 marker and command word. */
#define HUFF_OFFSET 12

/* NET_Event() in code/qcommon/net_ip.c receives into byte bufData[MAX_MSGLEN+1]
 * and passes sizeof(bufData) as msg.maxsize. */
#define HUFF_BUF_SIZE (MAX_MSGLEN + 1)

/* NET_GetPacket() drops packets with ret >= net_message->maxsize, therefore
 * cursize <= maxsize - 1 and the payload after the 12-byte header is bounded. */
#define HUFF_MAX_PAYLOAD (HUFF_BUF_SIZE - 1 - HUFF_OFFSET)

/* Huff_Decompress() builds a fresh local Walsh/adaptive-Huffman tree on every
 * call and re-initialises huffman.c's static ``bloc`` cursor, so there is no
 * global state to set up.  This hook exists so libFuzzer/AFL++ can call it. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    byte *buf;
    msg_t msg;
    size_t payload;

    /* The decoder reads a 16-bit compressed-length prefix at buffer[0..1]. */
    if (size < 2)
        return 0;

    payload = size;
    if (payload > (size_t)HUFF_MAX_PAYLOAD)
        payload = (size_t)HUFF_MAX_PAYLOAD;

    /* Mirror the engine receive buffer exactly (MAX_MSGLEN + 1 bytes) so that
     * ASan reports reads past the end of the real network buffer. */
    buf = (byte *)malloc(HUFF_BUF_SIZE);
    if (buf == NULL)
        return 0;
    memset(buf, 0, HUFF_BUF_SIZE);

    /* First 12 bytes of a connectionless "connect" packet are header bytes. */
    memcpy(buf + HUFF_OFFSET, data, payload);

    memset(&msg, 0, sizeof(msg));
    msg.allowoverflow = qtrue;  /* never trigger Com_Error on overflow */
    msg.overflowed    = qfalse;
    msg.oob           = qfalse;
    msg.data          = buf;
    msg.maxsize       = HUFF_BUF_SIZE;
    msg.cursize       = (int)(HUFF_OFFSET + payload);
    msg.readcount     = 0;
    msg.bit           = 0;

    Huff_Decompress(&msg, HUFF_OFFSET);

    free(buf);
    return 0;
}
