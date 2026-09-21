// Fuzz harness for Bento4 (AP4_File / AP4_AtomFactory MP4 parsing path).
//
// Primary target (rank 1): AP4_File::AP4_File(AP4_ByteStream&, bool moov_only=false)
//   - Full MP4 parse driven from a single byte buffer: the constructor runs
//     ParseStream() which loops over AP4_AtomFactory::CreateAtomFromStream,
//     recursively parses container atoms (moov -> trak -> mdia -> minf -> stbl),
//     constructs AP4_Movie/AP4_Track, and reaches the sample-table parsing.
//
// Variant targets (rank 2/3): after the full-file parse we rewind the stream to
// offset 0 and drive the lower-level AP4_AtomFactory entry points directly. This
// focuses the same input on the atom size special-value handling (size==0 extends
// to EOF, size==1 triggers the 64-bit size path) and the bytes_available boundary
// checks that are the historic Bento4 CVE hotspots.
//
// Allocation contract: the fuzz input buffer `data` of exactly `size` bytes is
// passed verbatim to AP4_MemoryByteStream, which copies EXACTLY `size` bytes into
// an internal AP4_DataBuffer (no padding / guard slack added by this harness).
// Any out-of-bounds read/write in the parser lands at the real buffer boundary so
// ASan/UBSan can catch it. No NUL-termination is used because AP4_MemoryByteStream
// is an explicit (pointer, size) API, not a C string API.

#include "Ap4.h"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    // No global setup required: AP4_DefaultAtomFactory is stack-allocated by the
    // AP4_File constructor; AP4_MemoryByteStream needs no environment.
    (void)argc;
    (void)argv;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Guard against empty / oversized input.
    // The MP4 parser expects at least an 8-byte atom header, so a 0-length buffer
    // is not meaningful. AP4_Size is a 32-bit unsigned int; inputs larger than
    // that would be truncated by the (AP4_Size) cast below.
    if (size == 0 || size > 0xFFFFFFFFu) {
        return 0;
    }

    // Wrap the exact fuzz buffer (size-limited to AP4_Size).
    // AP4_MemoryByteStream is reference-counted (protected destructor), so it is
    // heap-allocated and released once the parse is complete.
    AP4_ByteStream* stream = new AP4_MemoryByteStream(data, (AP4_Size)size);

    {
        // Rank 1: full MP4 parse via the AP4_File constructor.
        // Components (e.g. AP4_AtomSampleTable) AddReference() the stream
        // themselves, so the file is destroyed before our Release() to guarantee
        // no use-after-free.
        AP4_File file(*stream);
    }

    {
        // Rank 3: container recursion entry. Rewind first so the same input is
        // parsed from the top. The container destructor deletes all children
        // (AP4_AtomParent::~AP4_AtomParent -> m_Children.DeleteReferences()),
        // so no manual cleanup is required.
        AP4_DefaultAtomFactory factory;
        AP4_AtomParent        container;
        AP4_LargeSize         bytes_available = (AP4_LargeSize)size;
        stream->Seek(0);
        factory.CreateAtomsFromStream(*stream, bytes_available, container);
    }

    {
        // Rank 2: single-atom entry (size special-value focus). Rewind and parse
        // exactly one atom with bytes_available bound to the input length. The
        // function decrements bytes_available as it consumes the stream.
        AP4_DefaultAtomFactory factory;
        AP4_LargeSize         bytes_available = (AP4_LargeSize)size;
        AP4_Atom*             atom = NULL;
        stream->Seek(0);
        factory.CreateAtomFromStream(*stream, bytes_available, atom);
        delete atom;
    }

    stream->Release();
    return 0;
}
