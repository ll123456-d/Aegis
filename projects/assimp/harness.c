/*
 * AEGIS fuzz harness -- Assimp (Open Asset Import Library)
 * -------------------------------------------------------------
 * Target function: Assimp::Importer::ReadFileFromMemory
 *   const aiScene* ReadFileFromMemory(const void* pBuffer, size_t pLength,
 *                                     unsigned int pFlags, const char* pHint = "");
 *
 * This harness uses the assimp C API aiImportFileFromMemory(), which creates
 * an Assimp::Importer internally and calls ReadFileFromMemory(pBuffer,
 * pLength, pFlags, pHint) (see code/Common/Assimp.cpp:223-263), following the
 * same code path as the target. With pHint=nullptr, content-based format
 * auto-detection reaches all 70+ format importers (Obj/MD5/CSM/LWO/FBX/glTF,
 * etc.).
 *
 * BUFFER ALLOCATION CONTRACT:
 *   ReadFileFromMemory() wraps pBuffer in a MemoryIOSystem of exactly
 *   pLength bytes, and all parser reads are bounded by that stream size.
 *   Therefore the fuzz buffer (data/dataSize) is passed unchanged: the
 *   allocation size equals dataSize, with no NUL terminator and no trailing
 *   padding, so out-of-bounds accesses are not silently absorbed and real
 *   bugs remain observable to ASan/UBSan.
 */
#include <stdint.h>
#include <stddef.h>

#include <assimp/cimport.h>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

/* No expensive one-time initialization is needed: each C API call creates a
 * new Importer internally. Keep this hook for future global initialization
 * such as attaching a log stream (aiAttachLogStream). */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ReadFileFromMemory() returns NULL directly when pBuffer==NULL or
     * pLength==0, so zero-length input is a no-op; guard early for clarity. */
    if (size == 0) {
        return 0;
    }

    /* Input limit of 1 MB -- matches OSS-Fuzz assimp_fuzzer, preventing OOM
     * and timeouts. */
    if (size > 1024u * 1024u) {
        return 0;
    }

    const unsigned int flags =
        aiProcessPreset_TargetRealtime_Quality | aiProcess_ValidateDataStructure;

    /* pHint=NULL -> content-based format auto-detection.
     * The C API pLength is unsigned int (size <= 1 MB converts safely).
     * On success the scene is owned by the internal Importer and must be
     * released with aiReleaseImport() (which also releases the associated
     * Importer). On failure the importer has already been deleted internally
     * and NULL is returned, so no release is needed. */
    const struct aiScene *scene = aiImportFileFromMemory(
            (const char *)data, (unsigned int)size, flags, NULL);

    if (scene != NULL) {
        aiReleaseImport(scene);
    }

    return 0;
}
