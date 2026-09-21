// <system> fuzz harness: dtNavMesh::addTile (RecastNavigation)
//
// Target attack surface (rank 1):
//   dtNavMesh::addTile(unsigned char* data, int dataSize, int flags,
//                      dtTileRef lastRef, dtTileRef* result)
//   (Detour/Source/DetourNavMesh.cpp:914)
//
// Notes:
//   * addTile directly casts the fuzz input to dtMeshHeader to read magic/version,
//     then uses the attacker-controllable vertCount/polyCount/maxLinkCount and other fields in the header
//     computes each data segment's offset and advances the pointer (dtGetThenAdvanceBufferPointer has no bounds checking),
//     then writes into the links array (when maxLinkCount==0, links[-1] negative index out-of-bounds).
//     never validates dataSize throughout.
//   * addTile modifies the passed-in buffer in place (building the links free list, writing tile pointers, etc.),
//     Therefore libFuzzer's read-only input must be copied into a separate writable buffer.
//   * flags is fixed to 0 (DT_TILE_FREE_DATA not set), otherwise dtNavMesh destruction will
//     dtFree(tile->data) and our free(buf) constitute a double-free.
//   * lastRef=0 (allocate a new tile slot), result points to a stack temporary variable.
//   * Each call creates a new dtNavMesh on the stack and inits it, fully isolating state to avoid the fuzzer
//     cumulative occupation of tile slots causes premature OOM return.

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "DetourNavMesh.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  // This harness has no expensive one-time global state: dtNavMesh is constructed on the stack on each call,
  // The required dtNavMeshParams is also pure stack data. No resources need to be prepared here.
  (void)argc;
  (void)argv;
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Guard against null pointers / size_t->int truncation.
  if (size == 0 || size > static_cast<size_t>(INT_MAX)) {
    return 0;
  }

  // addTile modifies the buffer contents, so make a writable copy.
  unsigned char* buf = static_cast<unsigned char*>(std::malloc(size));
  if (!buf) {
    return 0;
  }
  std::memcpy(buf, data, size);

  // Construct and initialize dtNavMesh on the stack (addTile depends on m_tiles/m_posLookup/m_nextFree,
  // Must init first, otherwise operating on an empty hash table would crash early and fail to exercise the target parsing logic).
  dtNavMesh mesh;
  dtNavMeshParams params;
  std::memset(&params, 0, sizeof(params));
  params.orig[0] = 0.0f;
  params.orig[1] = 0.0f;
  params.orig[2] = 0.0f;
  params.tileWidth = 1.0f;
  params.tileHeight = 1.0f;
  params.maxTiles = 8;   // m_tileBits=3
  params.maxPolys = 64;  // m_polyBits=6  -> saltBits=23>=10, init passes

  if (dtStatusFailed(mesh.init(&params))) {
    std::free(buf);
    return 0;
  }

  dtTileRef result = 0;
  // Hand the entire fuzz input as tile binary data to addTile for parsing.
  mesh.addTile(buf, static_cast<int>(size), /*flags=*/0, /*lastRef=*/0, &result);

  // When flags=0, dtNavMesh destruction won't free tile->data, so the copy can be safely freed here.
  // mesh destructor runs automatically when the function returns.
  std::free(buf);
  return 0;
}
