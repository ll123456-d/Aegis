# picoquic

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-476 (NULL Pointer Dereference); related CWE-690 (Unchecked Return Value to NULL Pointer Dereference)
**Upstream report**: [#2284](https://github.com/private-octopus/picoquic/issues/2284)
**Evidence type**: UndefinedBehaviorSanitizer

---

## Finding 1: Unchecked NULL return value in picoquic_frames_cid_decode() -> memcpy(cid->id, NULL, 0) (UBSAN nonnull-attribute) on truncated QUIC long-header packets

- **Severity**: low
- **CWE**: CWE-476 (NULL Pointer Dereference); related CWE-690 (Unchecked Return Value to NULL Pointer Dereference)
- **Location**: `picoquic/util.c:947:25 in picoquic_frames_cid_decode (call site picoquic/packet.c:245-246 in picoquic_parse_long_packet_header)`

**Root cause.** picoquic_frames_cid_decode() (picoquic/util.c:937-952) never checks whether its first helper returned NULL. It starts with 'bytes = picoquic_frames_uint8_decode(bytes, bytes_max, &cid->id_len)'. picoquic_frames_uint8_decode() (picoquic/util.c:880-890) sets 'bytes = NULL' when the length byte is already at/after the end of the datagram AND, crucially, does NOT write *n in that branch. The next statement is the guard 'if (cid->id_len > PICOQUIC_CONNECTION_ID_MAX_SIZE || bytes + cid->id_len > bytes_max)' -> 'else { memset(cid->id, 0, sizeof(cid->id)); memcpy(cid->id, bytes, cid->id_len); }'. Because picoquic_packet_header is memset to zero at picoquic/packet.c:492 before parsing, cid->id_len is still 0, so 'NULL + 0 > bytes_max' is false, the else branch is taken and the library executes memcpy(cid->id, NULL, 0). The missing check is 'if (bytes == NULL) return NULL;' immediately after the uint8 decode (the pointer arithmetic 'bytes + cid->id_len' on a NULL pointer is itself undefined behaviour). Reachability: any long-header datagram that is long enough for the flags byte (1) + version (4) to decode but truncated exactly at (or before) the second connection-ID length byte drives the second call picoquic_frames_cid_decode() for ph->srce_cnx_id into this path.

**Impact.** Security impact as currently written is LOW and is a robustness/availability issue, not memory corruption: the offending memcpy() has length 0, so no memory is actually read or written and there is no out-of-bounds access, no info leak and no control-flow hijack. Two real consequences remain. (1) Denial of service in any build that traps undefined behaviour: the fuzz/hardened build (-fno-sanitize-recover=all, and equally any production build compiled with -fsanitize=undefined, or with an instrumented memcpy / _FORTIFY_SOURCE that honours the nonnull attribute) aborts the process on a single 17-byte UDP datagram -- an unauthenticated remote crash of a QUIC server endpoint, repeatable at packet rate. (2) A latent NULL-pointer dereference: the correctness of the code depends on cid->id_len happening to be 0. The moment that assumption breaks (the caller stops zero-initialising the header, the parser is refactored so the previous id_len survives, or a different connection-id structure is passed in), the very same statement becomes memcpy(cid->id, NULL, id_len > 0) -- a guaranteed NULL-pointer read of up to 255 bytes. It is also a compiler-dependent time bomb: at -O2 a compiler is free to assume the memcpy source is non-NULL and may transform or reorder the surrounding code in ways the author did not intend.

**Remediation.** Check the return value of the length decode before using the pointer, in picoquic_frames_cid_decode() (picoquic/util.c:937):
    const uint8_t* picoquic_frames_cid_decode(const uint8_t* bytes, const uint8_t* bytes_max, picoquic_connection_id_t* cid)
    {
        bytes = picoquic_frames_uint8_decode(bytes, bytes_max, &cid->id_len);
        if (bytes == NULL || cid->id_len > PICOQUIC_CONNECTION_ID_MAX_SIZE || bytes + cid->id_len > bytes_max) {
            cid->id_len = 0;          /* keep the structure consistent on the error path */
            return NULL;
        }
        memset(cid->id, 0, sizeof(cid->id));
        memcpy(cid->id, bytes, cid->id_len);
        return bytes + cid->id_len;
    }
This fixes both the NULL source pointer and the undefined 'NULL + id_len' pointer arithmetic. The same defensive pattern should be applied to the sibling helpers in util.c (picoquic_frames_uint16/32/64_decode callers) and to picoquic_parse_long_packet_header() (picoquic/packet.c:244-248), whose compound condition also hides the NULL return inside a single boolean expression. Upstream hardening: compile with -Wnonnull and treat the UBSAN nonnull-attribute check as an error in CI (already the case in this build via -fno-sanitize-recover=all).

**Exploitation.** ATTACKER MODEL. Unauthenticated, off-path/on-path network attacker who can send a UDP datagram to a picoquic server's QUIC port (e.g. a server using picoquic as its QUIC/H3 stack). No handshake, no certificate, no token and no key material are required: the defect is in the clear-text long-header parser, which runs BEFORE header-protection removal and BEFORE AEAD decryption.

ATTACK SURFACE / REACHABILITY. One datagram -> picoquic_incoming_packet (packet.c:2488) -> picoquic_incoming_packet_ex (packet.c:2452) -> picoquic_incoming_segment (packet.c:2143) -> picoquic_parse_header_and_decrypt (packet.c:791) -> picoquic_parse_packet_header (packet.c:497) -> picoquic_parse_long_packet_header (packet.c:246) -> picoquic_frames_cid_decode (util.c:947). Note the harness's minimum-length floor is 17 bytes and the real receive path accepts any datagram the kernel delivers, so a 17-byte UDP payload is a complete attack.

PRECONDITIONS. (a) The first byte has bit 0x80 set (long header). (b) bytes 1..4 decode as a version that picoquic accepts at this stage -- the fuzzer used 0xFF00001B, which the source defines as PICOQUIC_SEVENTEENTH_INTEROP_VERSION (picoquic_internal.h:226) and for which picoquic_get_version_index() returns >= 0, so ret stays 0 and the connection-ID decode is reached; 0x00000001 (QUIC v1) works identically. (c) The dest_cnx_id length byte at offset 5 is such that the dest_cnx_id consumes the datagram up to its last byte, so the srce_cnx_id length byte falls one past the end.

STEP-BY-STEP EXPLOIT.
  1. Build the 17-byte datagram: c6 ff 00 00 1b 0b 00 00 00 00 00 00 00 00 00 00 00
     c6 = long-header form + fixed bit; ff 00 00 1b = version 0xFF00001B; 0b = dest_cnx_id length 11, which consumes bytes 6..16, i.e. exactly the remaining 11 bytes; the srce_cnx_id length byte would be at offset 17, which does not exist.
  2. Deliver it:  python3 send_poc.py <server-ip> <port>   (see code below).
  3. Server-side effect in a UB-trapping build: UBSAN fires at picoquic/util.c:947:25 ('null pointer passed as argument 2, which is declared to never be null'), the process aborts (SIGABRT, rc=134) and the whole QUIC endpoint goes down. In a build without UBSAN the call is a zero-length memcpy from NULL, so the observable effect is a benign return; only the compiler's freedom to exploit the violated nonnull contract remains.
  4. Repeat at packet rate for a sustained denial of service (each datagram is stateless, so no rate-limiting token or connection state is needed to reach the sink).

EXPLOIT CODE (remote DoS against a real picoquic server; change host/port):
    #!/usr/bin/env python3
    import socket, sys, time
    POC = bytes.fromhex('c6ff00001b0b0000000000000000000000')
    host, port = sys.argv[1], int(sys.argv[2])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    while True:
        s.sendto(POC, (host, port))   # 17-byte long-header packet, no handshake required
        time.sleep(0.01)

HONEST ASSESSMENT / LIMITS. Full remote code execution is NOT achievable through this defect as it stands. The memcpy length is 0, so no attacker-controlled byte is written anywhere and no address is corrupted; there is no buffer overflow, no use-after-free and no attacker-influenced pointer. The exploitable outcomes are (i) remote unauthenticated denial of service in any build that traps undefined behaviour or that honours the nonnull attribute in an instrumented/fortified memcpy, and (ii) a latent NULL-pointer read that turns into a genuine crash (and, with an attacker-influenced allocation layout, into a potentially worse fault) the moment the implicit 'cid->id_len == 0' assumption is broken by a code change. It should therefore be fixed as a defensive-hardening / correctness defect, not because it is currently weaponisable. No CVE-style memory-corruption chain should be claimed for it.

---
