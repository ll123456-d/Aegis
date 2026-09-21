// <system> fuzz harness for mp4v2 (TechSmith fork)
// Target chain: MP4ReadProvider -> MP4Dump / MP4ReadSample / MP4ReadSampleFromTime
//
// Primary target rank1: MP4ReadProvider
//   fuzz input bytes go through a custom MP4FileProvider callback (open/seek/read/write/close/size)
//   as an in-memory buffer fed directly to the full atom tree parser (MP4File::Read -> Open +
//   ReadFromFile + CacheProperties), no temp files needed. Library-visible buffer boundaries match the fuzz input
//   strictly consistent (exactly data/size); any out-of-bounds read/write by the parser will be caught by ASan at the true boundary.
//
// Depth pass after successful parse:
//   * MP4Dump(h, false)            -- rank3: recursively traverse the atom tree, driving the mp4property reader
//   * bounded MP4ReadSample scan       -- rank2: covers mp4track.cpp cached-sample memcpy path
//   * Bounded MP4ReadSampleFromTime    -- rank5: covers the stts timestamp table mapping path
//
// Memory contract: the sample output buffer is allocated by the library (MP4Malloc), always freed with MP4Free.
// This file is pure C style and can be compiled by gcc/clang (C mode) and g++/clang++ (C++ mode);
// mp4v2 headers include extern "C" guards, so linking the C ABI against the C++ static library is not a problem.

#include <mp4v2/mp4v2.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------- in-memory provider state ------------------------- */

typedef struct MemFile {
    const uint8_t* data; /* points to the current fuzz input buffer */
    int64_t size;
    int64_t pos;
} MemFile;

/* Current fuzz input, assigned at the top of LLVMFuzzerTestOneInput,
   Consumed synchronously by MP4ReadProvider -> MP4File::Read.
   libFuzzer/AFL++ both call the entry point single-threaded, so global state is safe. */
static const uint8_t* g_data = NULL;
static size_t g_size = 0;

/* --------------------- MP4FileProvider callback implementation ---------------------- */
/* Semantics see include/mp4v2/file.h:30-43 and libplatform/io/File.cpp:
   Except for open, each callback returns 0 for success and non-zero for failure; open returns NULL on failure. */

static void* provider_open(const char* name, MP4FileMode mode) {
    (void)name;
    (void)mode; /* MP4ReadProvider always opens with MODE_READ */
    MemFile* f = (MemFile*)malloc(sizeof(MemFile));
    if (f == NULL) return NULL;
    f->data = g_data;
    f->size = (int64_t)g_size;
    f->pos = 0;
    return f; /* non-NULL means success */
}

static int provider_seek(void* handle, int64_t pos) {
    MemFile* f = (MemFile*)handle;
    /* Negative position clamped to 0; out-of-bounds reads are handled by the read side returning 0 bytes,
       the library's ReadBytes will throw its own end-of-file exception accordingly. */
    f->pos = (pos < 0) ? 0 : pos;
    return 0;
}

static int provider_read(void* handle, void* buffer, int64_t size,
                         int64_t* nin, int64_t maxChunkSize) {
    (void)maxChunkSize;
    MemFile* f = (MemFile*)handle;
    *nin = 0;
    if (size <= 0) return 0;
    if (f->pos < 0) f->pos = 0;
    if (f->pos >= f->size) return 0; /* EOF: 0 bytes available */
    {
        int64_t avail = f->size - f->pos;
        int64_t n = (size < avail) ? size : avail;
        memcpy(buffer, f->data + f->pos, (size_t)n);
        f->pos += n;
        *nin = n;
    }
    return 0;
}

static int provider_write(void* handle, const void* buffer, int64_t size,
                          int64_t* nout, int64_t maxChunkSize) {
    (void)handle;
    (void)buffer;
    (void)maxChunkSize;
    /* The MP4Read read-only path never triggers a write; a fake success is sufficient. */
    *nout = size;
    return 0;
}

static int provider_close(void* handle) {
    free(handle);
    return 0;
}

static int64_t provider_size(void* handle) {
    return ((MemFile*)handle)->size;
}

#ifdef __cplusplus
extern "C" {
#endif

/* One-time initialization: disable library logging. MP4File::Dump / MP4Atom::Dump are both
   MP4_LOG_VERBOSE1 level, fully suppressed under MP4_LOG_NONE, won't spam the screen,
   while keeping ASan/UBSan output readable. */
int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc;
    (void)argv;
    MP4LogSetLevel(MP4_LOG_NONE);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0; /* guard against empty input */

    g_data = data;
    g_size = size;

    MP4FileProvider provider;
    memset(&provider, 0, sizeof(provider));
    provider.open  = provider_open;
    provider.seek  = provider_seek;
    provider.read  = provider_read;
    provider.write = provider_write;
    provider.close = provider_close;
    provider.size  = provider_size;

    /* Primary target rank1: full atom tree parsing */
    MP4FileHandle h = MP4ReadProvider("fuzz.m4a", &provider);
    if (h == MP4_INVALID_FILE_HANDLE) return 0;

    /* rank3: recursively walk the atom tree (full coverage of the mp4property reader).
       No output at all under MP4_LOG_NONE. */
    MP4Dump(h, false);

    /* rank2 + rank5: bounded sample read scan (mp4track cached-sample memcpy
       path + stts timestamp mapping). Boundaries are hardcoded to prevent a single pathological input from causing
       fuzzer hangs in a large loop. */
    {
        const uint32_t kMaxTracks = 4;
        const MP4SampleId kMaxSamples = 16;
        uint32_t numTracks = MP4GetNumberOfTracks(h, NULL, 0);
        uint32_t t;
        for (t = 0; t < numTracks && t < kMaxTracks; t++) {
            MP4TrackId trackId = MP4FindTrackId(h, (uint16_t)t, NULL, 0);
            if (trackId == MP4_INVALID_TRACK_ID) continue;

            /* rank2: direct sample read */
            {
                MP4SampleId numSamples = MP4GetTrackNumberOfSamples(h, trackId);
                if (numSamples > kMaxSamples) numSamples = kMaxSamples;
                MP4SampleId s;
                for (s = 1; s <= numSamples; s++) {
                    uint8_t* buf = NULL;
                    uint32_t nbytes = 0;
                    MP4Timestamp startTime = 0;
                    MP4Duration duration = 0;
                    MP4Duration renderOffset = 0;
                    bool isSync = false;
                    MP4ReadSample(h, trackId, s, &buf, &nbytes, &startTime,
                                  &duration, &renderOffset, &isSync);
                    if (buf != NULL) MP4Free(buf); /* library-alloc/library-free contract */
                }
            }

            /* rank5: fixed 3 timestamps for time->sample mapping reads */
            {
                MP4Duration dur = MP4GetTrackDuration(h, trackId);
                MP4Timestamp whens[3];
                int k;
                whens[0] = 0;
                whens[1] = (dur > 1) ? (MP4Timestamp)(dur / 2) : 1;
                whens[2] = (dur > 1) ? (MP4Timestamp)(dur - 1) : 1;
                for (k = 0; k < 3; k++) {
                    uint8_t* buf = NULL;
                    uint32_t nbytes = 0;
                    MP4Timestamp st = 0;
                    MP4Duration dd = 0;
                    MP4Duration ro = 0;
                    bool isSync = false;
                    MP4ReadSampleFromTime(h, trackId, whens[k], &buf, &nbytes,
                                          &st, &dd, &ro, &isSync);
                    if (buf != NULL) MP4Free(buf);
                }
            }
        }
    }

    MP4Close(h, 0);
    return 0;
}

#ifdef __cplusplus
} /* extern "C" */
#endif
