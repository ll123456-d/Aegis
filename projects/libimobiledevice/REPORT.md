# libimobiledevice

**Reproduced from**: fuzz harness / build script / seed corpus in this directory
**Weakness class**: CWE-122
**Upstream report**: [#1761](https://github.com/libimobiledevice/libimobiledevice/issues/1761)
**Evidence type**: AddressSanitizer

---

## Finding 1: Heap buffer overflow in afc_receive_data(): receive length (this_length) is not validated against the allocation length (entire_length)

- **Severity**: high
- **CWE**: CWE-122
- **Location**: `src/afc.c:314 in afc_receive_data (write) / src/afc.c:311 in afc_receive_data (malloc)`

**Root cause.** afc_receive_data() computes two independent lengths from the attacker-controlled AFCPacket header and uses them inconsistently. The heap allocation is sized from header.entire_length (entire_len = (uint32_t)entire_length - sizeof(AFCPacket), src/afc.c:308/311), but the subsequent receive -- service_receive(client->parent, buf, this_len, &recv_len) at src/afc.c:314 -- is sized from header.this_length (this_len = (uint32_t)this_length - sizeof(AFCPacket), src/afc.c:309). The only validation performed on this_length is 'this_length >= sizeof(AFCPacket)' (src/afc.c:293); there is no check that this_len <= entire_len. A device (or anything that can put bytes on the AFC stream) that sets this_length > entire_length therefore makes the library memcpy() up to this_len attacker-controlled bytes into a buffer only entire_len bytes long, writing past the end of the heap allocation. Because entire_length may legitimately be as small as sizeof(AFCPacket) (40), entire_len can be 0 and the overflow happens against a 1-byte (ASAN) / 16-byte (glibc) chunk, i.e. the write starts immediately inside adjacent heap metadata.

**Impact.** Heap buffer overflow with attacker-controlled length AND attacker-controlled content in the HOST process that talks to the device (idevicebackup2, ifuse, afcclient, libgpod, gvfs/afc, any third-party app embedding libimobiledevice). The overflow corrupts adjacent heap objects, including glibc chunk headers, so the practical consequences range from a reliable remote denial of service (SIGABRT/segfault of the host application) to heap-metadata corruption that can be turned into an arbitrary-write primitive and, with heap grooming plus an address leak, into code execution in the host process. The vulnerable routine is the single chokepoint behind ~20 public AFC APIs (afc_read_directory, afc_get_device_info, afc_file_open, afc_file_read, afc_file_write, afc_file_seek, ...), so almost any AFC operation performed against a hostile device reaches it. Threat model: a malicious or compromised iOS device, a rogue USB 'charging' device / USB proxy that impersonates one, or a network peer when AFC is tunnelled over Wi-Fi (libimobiledevice supports network connections), i.e. no code execution on the host is needed beforehand -- connecting the host to the device is enough.

**Remediation.** Validate the two header lengths against each other before allocating or receiving, in afc_receive_data() (src/afc.c, around lines 293-314). Minimal fix: after computing the lengths, reject the packet when this_len > entire_len, and bound both by a sane maximum, e.g.
    if (header.this_length > header.entire_length) {
        debug_info("Invalid AFCPacket: this_length > entire_length");
        return AFC_E_OP_HEADER_INVALID;
    }
    if (header.entire_length < sizeof(AFCPacket) ||
        header.entire_length > (uint64_t)UINT32_MAX + sizeof(AFCPacket)) {
        return AFC_E_OP_HEADER_INVALID;
    }
placed immediately after the existing 'header.this_length < sizeof(AFCPacket)' check and before the entire_len/this_len subtractions, so that the uint32_t truncation/subtraction underflow (entire_length < 40 -> ~4 GiB malloc) is also covered. Additionally size the allocation from the same value that bounds the receive (or re-check 'this_len <= entire_len' at the malloc site), and treat a device-supplied length that exceeds the remaining packet as a protocol error instead of a trusted buffer size.

**Exploitation.** ATTACKER CONTROL. Everything the parser consumes is device-supplied: magic (must be 'CFA6LPAA'), entire_length, this_length, packet_num and the packet body. The only constraints on a triggering packet are: magic == 'CFA6LPAA', packet_num == client->afc_packet->packet_num, this_length >= 40, and this_length > entire_length. The attacker also chooses the byte values that are copied.

PRIMITIVE OBTAINED. One heap buffer overflow per AFC response, of length (this_len - entire_len) bytes beyond the allocation, with fully controlled content, into a buffer whose size the attacker also picks (entire_len, i.e. from 1 byte up). Note that the same primitive can be replayed at will: the attacker sends one malicious header per AFC transaction and the library allocates a fresh undersized buffer each time, so repeated grooming is possible within a single connection.

CONCRETE EXPLOIT STEPS.
  1. Reach the parser: connect the host to the rogue device (or start a network AFC session) and cause      any AFC operation -- e.g. open the connection and list the root directory (afc_read_directory), or      simply let the tool issue its first AFC request. The device replies with an AFCPacket whose      entire_length is small (e.g. 40) and whose this_length is large (e.g. 0x1000).
  2. Layout the heap: because entire_len is attacker-chosen and small, the vulnerable malloc(entire_len)      is served from a small-size bin. The attacker pads the body so that the overflow lands on the      header of a chosen neighbouring chunk (or on the top chunk size) rather than on unmapped memory.
  3. Overflow: the memcpy into buf writes the attacker bytes over the following chunk's prev_size/size      fields. Overwriting a size field with an attacker value, or corrupting the top-chunk size, is the      standard entry point to tcache/fastbin poisoning, overlapping-chunk construction and (on builds      without the relevant mitigations) an unsafe unlink.
  4. Convert to control: free/realloc the corrupted chunk and have the allocator return an      attacker-chosen pointer; write a function pointer (or a GOT entry, or a hook) and trigger the call.      On modern glibc (>= 2.32) the tcache is safe-linked, so a heap address leak is normally required to      forge the pointer; the leak is plausible in this code base because the same device supplies plist      and directory-listing data that is copied into host buffers.
  5. Minimum viable attack: step 1 alone is already a remote DoS -- ASAN builds abort (SIGABRT, exit      134) and non-instrumented builds typically crash in free()/malloc() shortly afterwards when the      corrupted chunk is reused. A malicious device can therefore reliably kill any host application      that talks to it.

POC CODE. The minimal 42-byte packet that triggers the primitive (write 2 bytes past a 1-byte heap allocation) is:
    python3 -c "import struct,sys; sys.stdout.buffer.write(
        b'CFA6LPAA' + struct.pack('<Q', 40)   # entire_length -> entire_len = 0 -> malloc(0)
      + struct.pack('<Q', 42)                 # this_length   -> this_len   = 2 -> receive 2 bytes
      + struct.pack('<Q', 0)                  # packet_num
      + struct.pack('<Q', 2)                  # operation = AFC_OP_DATA
      + b'AB')" > poc.bin
Scaling the overflow is a one-field change: keep entire_length = 40 (so the allocation stays tiny) and raise this_length to the desired write length, then supply that many body bytes. With entire_length = 52 / this_length = 64 the same defect produces a 24-byte overflow past a 12-byte allocation, and with this_length = 2^32-1 the request size truncates to ~4 GiB -- the attacker simply stops sending data whenever the corrupted region is large enough.

HONEST ASSESSMENT. Memory corruption, arbitrary-length, attacker-controlled, in the host process: this is a genuine security defect, not merely a robustness bug. Full code execution is realistic but is not demonstrated by the fuzzer finding alone -- it requires the standard heap-grooming work and, on a hardened glibc, an address leak. What IS demonstrable with the evidence in this report is (a) a deterministic, remote, unauthenticated crash/DoS of the host process (exit 134, reproduced 9/9 times) and (b) controlled corruption of heap memory adjacent to an attacker-sized allocation, which is the precondition for heap exploitation. Treat it as high severity.

---
